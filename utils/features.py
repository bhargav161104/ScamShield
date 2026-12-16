"""
URL parsing and feature extraction shared by train.py and the Link Checker.

The SAME feature function is used when training the Random Forest model and
when checking a URL at runtime, so the model always receives features in the
exact order it was trained on (`FEATURE_NAMES`).

NOTE: This module only PARSEs text. It never makes any network request and
never opens the URL.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit

# Ordered list of features given to the Random Forest classifier.
FEATURE_NAMES = [
    "url_length",
    "domain_length",
    "num_dots",
    "num_hyphens",
    "num_digits",
    "num_subdomains",
    "path_length",
    "num_query_params",
    "has_ip",
    "uses_https",
    "has_at_symbol",
    "has_nonstandard_port",
    "double_slash_in_path",
    "suspicious_keyword_count",
    "suspicious_tld",
    "is_shortened",
    "brand_in_non_official_domain",
    "hyphen_in_domain",
    "digits_in_domain",
    "punycode_domain",
]

# Common link shorteners. A shortened link hides its real destination.
SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy",
    "shorturl.at", "ow.ly", "bit.do", "tiny.cc", "s.id", "rebrand.ly",
    "shorte.st", "adf.ly", "bc.vc", "soo.gd", "v.gd", "t.ly", "bl.ink",
    "lnkd.in", "clck.ru", "surl.li", "cutt.us", "abc.xyz",
}

# TLDs often (not always) used by cheap/throwaway phishing domains.
SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "club", "online", "site",
    "live", "icu", "buzz", "click", "link", "work", "fit", "cam", "rest",
    "monster", "quest", "country", "stream", "download", "racing", "win",
    "bid", "loan", "date", "men", "accountant", "science", "party", "review",
}

# Words commonly found in phishing / fake payment URLs.
SUSPICIOUS_KEYWORDS = (
    "login", "signin", "sign-in", "verify", "verification", "secure",
    "security", "account", "update", "kyc", "netbanking", "otp", "upi",
    "refund", "cashback", "lottery", "prize", "winner", "bonus", "wallet",
    "recharge", "loan", "aadhaar", "ekyc", "urgent", "blocked", "suspend",
    "unblock", "recovery", "gift", "free", "win", "offer", "customercare",
    "customer-care", "helpdesk", "support", "password", "confirm", "billing",
    "invoice", "payment", "pay", "claim", "reward", "scratch", "lucky",
    "draw", "submit", "webscr", "id-verify", "apply", "eligibility",
)

# Second-level public suffixes used in India and a few common ones elsewhere.
SECOND_LEVEL_SUFFIXES = (
    "co.in", "org.in", "net.in", "gov.in", "ac.in", "edu.in", "res.in",
    "nic.in", "co.uk", "org.uk", "ac.uk", "com.au", "co.jp", "com.sg",
    "co.za", "com.br",
)

# Brand token -> official domains (registrable domains) for that brand.
# If a brand name appears in a URL but the registrable domain is NOT in this
# list, the URL is trying to impersonate the brand.
BRAND_OFFICIAL_DOMAINS = {
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "onlinesbi.com", "sbicard.com", "sbiyono.sbi"},
    "sbicard": {"sbicard.com", "sbi.co.in"},
    "statebank": {"sbi.co.in", "onlinesbi.sbi", "onlinesbi.com"},
    "hdfc": {"hdfcbank.com", "hdfcsec.com", "hdfclife.com", "hdfcbank.net"},
    "icici": {"icicibank.com", "icicidirect.com"},
    "axis": {"axisbank.com"},
    "axisbank": {"axisbank.com"},
    "kotak": {"kotak.com", "kotak811.com"},
    "pnb": {"pnbindia.in"},
    "punjabnationalbank": {"pnbindia.in"},
    "bankofbaroda": {"bankofbaroda.in"},
    "canara": {"canarabank.com"},
    "unionbank": {"unionbankofindia.co.in"},
    "paytm": {"paytm.com", "paytmbank.com", "paytmmall.com"},
    "phonepe": {"phonepe.com"},
    "googlepay": {"google.com", "pay.google.com"},
    "gpay": {"google.com", "pay.google.com"},
    "razorpay": {"razorpay.com"},
    "payu": {"payu.in", "payumoney.com"},
    "cashfree": {"cashfree.com"},
    "billdesk": {"billdesk.com"},
    "amazon": {"amazon.in", "amazon.com", "amazon.co.uk"},
    "flipkart": {"flipkart.com"},
    "irctc": {"irctc.co.in", "irctc.com"},
    "epfo": {"epfindia.gov.in"},
    "uidai": {"uidai.gov.in"},
    "incometax": {"incometax.gov.in", "incometaxindia.gov.in"},
    "netflix": {"netflix.com"},
    "whatsapp": {"whatsapp.com"},
    "facebook": {"facebook.com"},
    "instagram": {"instagram.com"},
    "indiapost": {"indiapost.gov.in"},
    "swiggy": {"swiggy.com"},
    "zomato": {"zomato.com"},
}

_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")


def is_ip_address(host: str) -> bool:
    """Return True if host looks like an IPv4 address (or IPv6 in brackets)."""
    if not host:
        return False
    if host.startswith("[") and ":" in host:
        return True
    if ":" in host:  # bare IPv6
        return True
    if not _IPV4_RE.match(host):
        return False
    parts = host.split(".")
    return all(0 <= int(p) <= 255 for p in parts)


def registrable_domain(host: str) -> str:
    """Return the approximate 'main' domain of a host name.

    Example: 'login.secure.sbi.co.in' -> 'sbi.co.in'
             'sbi-kyc-update.xyz'      -> 'sbi-kyc-update.xyz'
    """
    host = (host or "").lower().strip(".")
    if not host or is_ip_address(host):
        return host
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    last_two = ".".join(labels[-2:])
    if last_two in SECOND_LEVEL_SUFFIXES:
        return ".".join(labels[-3:])
    return last_two


def parse_url(url: str) -> dict:
    """Parse a URL string safely without any network access.

    If no scheme is present, 'http://' is assumed for parsing only. The returned
    dict contains the original string, a candidate URL with scheme, and parts.
    """
    raw = (url or "").strip()
    candidate = raw if _SCHEME_RE.match(raw) else "http://" + raw
    try:
        parts = urlsplit(candidate)
    except ValueError:
        parts = urlsplit("http://invalid")
    host = (parts.hostname or "").lower().rstrip(".")
    try:
        port = parts.port
    except ValueError:
        port = None
    scheme = (parts.scheme or "").lower()
    path = parts.path or ""
    query = parts.query or ""
    return {
        "raw": raw,
        "candidate": candidate,
        "scheme": scheme,
        "host": host,
        "port": port,
        "path": path,
        "query": query,
        "has_explicit_scheme": bool(_SCHEME_RE.match(raw)),
    }


def find_brand_impersonation(host: str, path: str) -> list[tuple[str, str]]:
    """Return [(brand, official_domains_text)] when a brand appears in a URL
    whose registrable domain does not belong to that brand."""
    if not host:
        return []
    main_domain = registrable_domain(host)
    host_tokens = {t for t in _TOKEN_SPLIT_RE.split(host) if t}
    # Also consider tokens from the path for 'brand' words only when they are
    # clearly separated (e.g. /sbi-login). Path-only tokens are weaker, so we
    # only use them when the host itself is not an official brand domain.
    path_tokens = {t for t in _TOKEN_SPLIT_RE.split(path.lower()) if t}
    compact_host = host.replace("-", "").replace("_", "") .replace(".", "")
    matches: list[tuple[str, str]] = []
    for brand, official in BRAND_OFFICIAL_DOMAINS.items():
        if main_domain in official:
            continue
        found = brand in host_tokens or brand in path_tokens
        if not found and len(brand) >= 5:
            # catches things like 'paytmkyc' or 'phonepeoffer'
            found = brand in compact_host
        if found:
            matches.append((brand, sorted(official)[0]))
    return matches


def extract_url_features(url: str) -> list[float]:
    """Extract the numeric feature vector (order = FEATURE_NAMES)."""
    info = parse_url(url)
    host = info["host"]
    path = info["path"]
    query = info["query"]
    candidate = info["candidate"]
    lower_full = candidate.lower()
    main_domain = registrable_domain(host)

    labels = [l for l in host.split(".") if l]
    num_subdomains = max(len(labels) - 2, 0) if not is_ip_address(host) else 0
    if len(labels) >= 3 and ".".join(labels[-2:]) in SECOND_LEVEL_SUFFIXES:
        num_subdomains = max(len(labels) - 3, 0)

    tld = labels[-1] if labels else ""
    tokens_in_url = set(_TOKEN_SPLIT_RE.split(lower_full))
    keyword_hits = set()
    for kw in SUSPICIOUS_KEYWORDS:
        if "-" in kw or " " in kw:
            if kw in lower_full:
                keyword_hits.add(kw)
        elif kw in tokens_in_url or kw in compact_tokens(lower_full):
            keyword_hits.add(kw)

    brands = find_brand_impersonation(host, path)
    port = info["port"]
    nonstandard_port = 1 if (port is not None and port not in (80, 443)) else 0
    if not host:
        # empty host -> give neutral values; caller should have validated input
        return [0.0] * len(FEATURE_NAMES)

    features = {
        "url_length": float(len(candidate)),
        "domain_length": float(len(host)),
        "num_dots": float(candidate.count(".")),
        "num_hyphens": float(candidate.count("-")),
        "num_digits": float(sum(ch.isdigit() for ch in candidate)),
        "num_subdomains": float(num_subdomains),
        "path_length": float(len(path)),
        "num_query_params": float(len([p for p in query.split("&") if p])),
        "has_ip": float(is_ip_address(host)),
        "uses_https": float(info["scheme"] == "https"),
        "has_at_symbol": float("@" in candidate.split("://", 1)[-1]),
        "has_nonstandard_port": float(nonstandard_port),
        "double_slash_in_path": float("//" in path),
        "suspicious_keyword_count": float(len(keyword_hits)),
        "suspicious_tld": float(tld in SUSPICIOUS_TLDS),
        "is_shortened": float(main_domain in SHORTENER_DOMAINS),
        "brand_in_non_official_domain": float(bool(brands)),
        "hyphen_in_domain": float("-" in host),
        "digits_in_domain": float(sum(ch.isdigit() for ch in host)),
        "punycode_domain": float("xn--" in host),
    }
    return [features[name] for name in FEATURE_NAMES]


def compact_tokens(text: str) -> set[str]:
    """Extra token view: split camelCase-ish/number boundaries partially.

    For URLs like 'sbi.kyc-update.xyz' normal token split already works. This
    helper exists for keywords glued to digits like 'login2verify'."""
    spaced = re.sub(r"([a-zA-Z])(\d)", r"\1 \2", text)
    spaced = re.sub(r"(\d)([a-zA-Z])", r"\1 \2", spaced)
    return set(_TOKEN_SPLIT_RE.split(spaced))
