"""
ScamShield - Machine Learning training script

Trains two models and saves them with Joblib into the `models/` folder:

  1. URL Link Checker  -> Random Forest classifier on URL features
     Dataset: Kaggle "Phishing Site URLs" CSV if present in datasets/,
              otherwise the small built-in demonstration file demo_urls.csv.

  2. Message Checker   -> TF-IDF + Logistic Regression pipeline
     Dataset: built-in demonstration file demo_messages.csv.

Usage (from the ScamShield folder, with the virtual environment active):

    python train.py
    python train.py --dataset datasets\\phishing_site_urls.csv
    python train.py --skip-message
    python train.py --skip-url

IMPORTANT HONESTY NOTE:
  Metrics printed by this script are measured on a held-out test split of the
  dataset used. They are NOT a promise of real-world detection accuracy,
  especially when training on the small demonstration datasets.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from utils.features import FEATURE_NAMES, extract_url_features  # noqa: E402

DATASETS_DIR = os.path.join(PROJECT_ROOT, "datasets")
MODELS_DIR = os.path.join(PROJECT_ROOT, "models")

DEMO_URLS_FILE = "demo_urls.csv"
DEMO_MESSAGES_FILE = "demo_messages.csv"

# Known Kaggle phishing dataset file names, in order of preference.
KAGGLE_URL_CANDIDATES = [
    "phishing_site_urls.csv",
    "Phishing.csv",
    "dataset_phishing.csv",
    "malicious_phish.csv",
    "phishing.csv",
]

URL_COLUMN_NAMES = ["url", "URL", "Url", "link", "Link"]
LABEL_COLUMN_NAMES = ["label", "Label", "type", "Type", "status", "Status", "class", "Class"]

BENIGN_LABELS = {
    "good", "benign", "safe", "legit", "legitimate", "clean", "normal",
    "0", "false", "no",
}
MALICIOUS_LABELS = {
    "bad", "phishing", "malicious", "malware", "defacement", "scam",
    "unsafe", "1", "true", "yes",
}

MAX_URL_TRAINING_ROWS = 120000


def normalize_url_label(value):
    """Convert a dataset label value to 1 (malicious) or 0 (benign). None = invalid."""
    if value is None:
        return None
    try:
        if pd.isna(value):
            return None
    except (TypeError, ValueError):
        pass
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float, np.integer, np.floating)):
        if value == 0:
            return 0
        if value == 1:
            return 1
        return None
    text = str(value).strip().lower()
    if text in BENIGN_LABELS:
        return 0
    if text in MALICIOUS_LABELS:
        return 1
    try:
        number = float(text)
        if number == 0.0:
            return 0
        if number == 1.0:
            return 1
    except ValueError:
        pass
    return None


def find_column(df: pd.DataFrame, candidates: list[str]) -> str | None:
    """Find a column name case-insensitively from candidates."""
    lower_map = {str(col).strip().lower(): col for col in df.columns}
    for name in candidates:
        if name.lower() in lower_map:
            return lower_map[name.lower()]
    return None


def _load_url_dataset(path: str, explicit: bool) -> tuple[pd.DataFrame, str, str]:
    """Load and clean a URL dataset.

    Returns (dataframe with columns url,label, dataset_key, dataset_label).
    """
    if not os.path.exists(path):
        raise FileNotFoundError(f"Dataset file not found: {path}")
    try:
        df = pd.read_csv(path)
    except Exception as exc:
        raise ValueError(f"Could not read CSV file {os.path.basename(path)}: {exc}") from exc

    url_col = find_column(df, URL_COLUMN_NAMES)
    label_col = find_column(df, LABEL_COLUMN_NAMES)
    if url_col is None or label_col is None:
        raise ValueError(
            f"{os.path.basename(path)} must contain a URL column (url/URL/link) and a label column (label/Label/type)."
        )

    working = pd.DataFrame({
        "url": df[url_col].astype("string").fillna("").str.strip(),
        "label": df[label_col],
    })
    before = len(working)

    working["label"] = working["label"].map(normalize_url_label)
    working = working.dropna(subset=["label"])
    working["label"] = working["label"].astype(int)

    valid_mask = working["url"].str.len().between(4, 2048) & working["url"].str.contains(r"[A-Za-z0-9]", regex=True, na=False)
    working = working[valid_mask]
    working = working.drop_duplicates(subset=["url"], keep="first")

    if len(working) < 20:
        raise ValueError(f"Not enough valid rows in {os.path.basename(path)} after cleaning ({len(working)} rows).")
    if working["label"].nunique() < 2:
        raise ValueError(f"{os.path.basename(path)} must contain both malicious and benign examples.")

    removed = before - len(working)
    basename = os.path.basename(path)
    if basename == DEMO_URLS_FILE:
        key, label = "demo", "demo dataset (small hand-written examples)"
    else:
        key = "kaggle" if explicit else "csv"
        label = f"{basename} dataset"
    print(f"[URL] Loaded {len(working)} valid rows from {basename} (removed {removed} invalid/duplicate rows).")
    print(f"[URL] Class balance: benign={int((working['label'] == 0).sum())}, malicious={int((working['label'] == 1).sum())}")
    return working, key, label


def _pick_url_dataset(explicit_path: str | None) -> tuple[pd.DataFrame, str, str]:
    if explicit_path:
        candidate = explicit_path
        if not os.path.isabs(candidate):
            candidate = os.path.join(PROJECT_ROOT, candidate)
        return _load_url_dataset(candidate, explicit=True)

    # Look for a Kaggle-style dataset in datasets/ first.
    for name in KAGGLE_URL_CANDIDATES:
        path = os.path.join(DATASETS_DIR, name)
        if os.path.exists(path):
            return _load_url_dataset(path, explicit=True)

    # Any other CSV with url + label columns (except the messages file).
    try:
        for entry in sorted(os.listdir(DATASETS_DIR)):
            if not entry.lower().endswith(".csv") or entry == DEMO_MESSAGES_FILE or entry == DEMO_URLS_FILE:
                continue
            path = os.path.join(DATASETS_DIR, entry)
            try:
                header = pd.read_csv(path, nrows=1)
            except Exception:
                continue
            if find_column(header, URL_COLUMN_NAMES) and find_column(header, LABEL_COLUMN_NAMES):
                return _load_url_dataset(path, explicit=True)
    except OSError:
        pass

    demo_path = os.path.join(DATASETS_DIR, DEMO_URLS_FILE)
    if not os.path.exists(demo_path):
        raise FileNotFoundError(
            "No URL dataset found. Place your Kaggle phishing CSV in datasets/ or restore datasets/demo_urls.csv."
        )
    print("[URL] No Kaggle dataset found in datasets/. Using the built-in DEMONSTRATION dataset.")
    print("[URL] Demo metrics only show pipeline correctness, NOT real-world detection accuracy.")
    return _load_url_dataset(demo_path, explicit=False)


def compute_metrics(y_true, y_pred) -> dict:
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
    }


def train_url_model(dataset_path: str | None = None) -> dict:
    print("=" * 70)
    print("Training URL Random Forest model")
    print("=" * 70)
    data, dataset_key, dataset_label = _pick_url_dataset(dataset_path)

    # Keep CPU training manageable on very large datasets.
    if len(data) > MAX_URL_TRAINING_ROWS:
        print(f"[URL] Dataset has {len(data)} rows; sampling {MAX_URL_TRAINING_ROWS} stratified rows for CPU-friendly training.")
        data, _ = train_test_split(
            data, train_size=MAX_URL_TRAINING_ROWS, random_state=42, stratify=data["label"]
        )

    urls = data["url"].tolist()
    labels = data["label"].to_numpy()
    print("[URL] Extracting URL features (no URLs are visited)...")
    features = np.asarray([extract_url_features(url) for url in urls], dtype=np.float64)

    x_train, x_test, y_train, y_test = train_test_split(
        features, labels, test_size=0.2, random_state=42, stratify=labels
    )
    print(f"[URL] Train rows: {len(x_train)}, Test rows: {len(x_test)}")

    model = RandomForestClassifier(
        n_estimators=150,
        max_depth=None,
        min_samples_leaf=1,
        random_state=42,
        n_jobs=-1,
        class_weight="balanced",
    )
    model.fit(x_train, y_train)
    predictions = model.predict(x_test)
    metrics = compute_metrics(y_test, predictions)

    print("\n[URL] Test-split evaluation (held-out 20%):")
    print(f"  Accuracy : {metrics['accuracy']}")
    print(f"  Precision: {metrics['precision']}")
    print(f"  Recall   : {metrics['recall']}")
    print(f"  F1-score : {metrics['f1_score']}")
    if dataset_key == "demo":
        print("  NOTE: These numbers are from the small demonstration dataset only.")
        print("        They do NOT represent real-world phishing detection accuracy.")

    os.makedirs(MODELS_DIR, exist_ok=True)
    artifact = {
        "model": model,
        "feature_names": FEATURE_NAMES,
        "trained_on": dataset_key,
        "trained_on_label": dataset_label,
        "metrics": metrics,
        "training_rows": int(len(x_train)),
        "test_rows": int(len(x_test)),
    }
    model_path = os.path.join(MODELS_DIR, "url_model.joblib")
    joblib.dump(artifact, model_path, compress=3)
    meta = {
        "model": "RandomForestClassifier",
        "feature_names": FEATURE_NAMES,
        "dataset": dataset_label,
        "dataset_key": dataset_key,
        "valid_rows": int(len(data)),
        "training_rows": int(len(x_train)),
        "test_rows": int(len(x_test)),
        "test_split_metrics": metrics,
        "note": "Metrics are measured on a held-out test split of the dataset used. They are not real-world accuracy claims.",
    }
    with open(os.path.join(MODELS_DIR, "url_model_meta.json"), "w", encoding="utf-8") as handle:
        json.dump(meta, handle, indent=2)
    print(f"[URL] Saved model to models/url_model.joblib")
    return meta


def _pick_message_dataset(explicit_path: str | None = None) -> pd.DataFrame:
    path = explicit_path or os.path.join(DATASETS_DIR, DEMO_MESSAGES_FILE)
    if not os.path.isabs(path):
        path = os.path.join(PROJECT_ROOT, path)
    if not os.path.exists(path):
        raise FileNotFoundError(f"Message dataset not found: {path}")
    df = pd.read_csv(path)
    text_col = find_column(df, ["message", "text", "Message", "Text", "sms"])
    label_col = find_column(df, LABEL_COLUMN_NAMES)
    if text_col is None or label_col is None:
        raise ValueError("Message dataset must contain 'message' (text) and 'label' columns.")

    working = pd.DataFrame({
        "message": df[text_col].astype("string").fillna("").str.strip(),
        "label": df[label_col],
    })
    before = len(working)
    working["label"] = working["label"].map(normalize_url_label)
    working = working.dropna(subset=["label"])
    working["label"] = working["label"].astype(int)
    working = working[working["message"].str.len().between(5, 5000)]
    working = working.drop_duplicates(subset=["message"], keep="first")
    if len(working) < 20 or working["label"].nunique() < 2:
        raise ValueError("Message dataset needs at least 20 valid rows of both scam and legitimate examples.")
    print(f"[Message] Loaded {len(working)} valid rows from {os.path.basename(path)} (removed {before - len(working)} invalid/duplicate rows).")
    print(f"[Message] Class balance: legitimate={int((working['label'] == 0).sum())}, scam={int((working['label'] == 1).sum())}")
    return working


def train_message_model(dataset_path: str | None = None) -> dict:
    print("=" * 70)
    print("Training Message TF-IDF + Logistic Regression model")
    print("=" * 70)
    data = _pick_message_dataset(dataset_path)
    texts = data["message"].tolist()
    labels = data["label"].to_numpy()

    x_train, x_test, y_train, y_test = train_test_split(
        texts, labels, test_size=0.25, random_state=42, stratify=labels
    )
    print(f"[Message] Train rows: {len(x_train)}, Test rows: {len(x_test)}")

    pipeline = Pipeline([
        ("tfidf", TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, min_df=1, max_features=5000)),
        ("logreg", LogisticRegression(max_iter=1000, class_weight="balanced", C=4.0)),
    ])
    pipeline.fit(x_train, y_train)
    predictions = pipeline.predict(x_test)
    metrics = compute_metrics(y_test, predictions)

    print("\n[Message] Test-split evaluation (held-out 25%):")
    print(f"  Accuracy : {metrics['accuracy']}")
    print(f"  Precision: {metrics['precision']}")
    print(f"  Recall   : {metrics['recall']}")
    print(f"  F1-score : {metrics['f1_score']}")
    print("  NOTE: Trained on a small demonstration dataset. Metrics do NOT prove real-world accuracy.")

    os.makedirs(MODELS_DIR, exist_ok=True)
    artifact = {
        "pipeline": pipeline,
        "trained_on": "demo",
        "trained_on_label": "demo dataset (small hand-written examples)",
        "metrics": metrics,
        "training_rows": int(len(x_train)),
        "test_rows": int(len(x_test)),
    }
    joblib.dump(artifact, os.path.join(MODELS_DIR, "message_model.joblib"), compress=3)
    meta = {
        "model": "Pipeline(TfidfVectorizer, LogisticRegression)",
        "dataset": "demo_messages.csv (small hand-written examples)",
        "valid_rows": int(len(data)),
        "training_rows": int(len(x_train)),
        "test_rows": int(len(x_test)),
        "test_split_metrics": metrics,
        "note": "Metrics are measured on a held-out test split of the small demonstration dataset. They are not real-world accuracy claims.",
    }
    with open(os.path.join(MODELS_DIR, "message_model_meta.json"), "w", encoding="utf-8") as handle:
        json.dump(meta, handle, indent=2)
    print("[Message] Saved model to models/message_model.joblib")
    return meta


def main() -> int:
    parser = argparse.ArgumentParser(description="Train ScamShield machine-learning models.")
    parser.add_argument("--dataset", help="Path to a URL dataset CSV (e.g. Kaggle phishing_site_urls.csv).")
    parser.add_argument("--message-dataset", help="Path to a message dataset CSV (optional).")
    parser.add_argument("--skip-url", action="store_true", help="Skip training the URL model.")
    parser.add_argument("--skip-message", action="store_true", help="Skip training the message model.")
    args = parser.parse_args()

    exit_code = 0
    if not args.skip_url:
        try:
            train_url_model(args.dataset)
        except Exception as exc:
            exit_code = 1
            print(f"[URL] Training failed: {exc}")
    else:
        print("[URL] Skipped.")

    if not args.skip_message:
        try:
            train_message_model(args.message_dataset)
        except Exception as exc:
            exit_code = 1
            print(f"[Message] Training failed: {exc}")
    else:
        print("[Message] Skipped.")

    print("=" * 70)
    print("Training finished." if exit_code == 0 else "Training finished with errors.")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
