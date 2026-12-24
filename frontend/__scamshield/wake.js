/*
 * ScamShield cold-start gate.
 *
 * The Vercel routing layer serves the static wake page for GET/HEAD HTML
 * navigations while the Render free backend is sleeping. This script polls the
 * same-origin /healthz endpoint with bounded retries, then sets a short-lived
 * "awake" cookie and reloads the originally requested URL. Form POSTs never
 * pass through this script and are never replayed.
 */
(function (root, factory) {
  "use strict";
  if (typeof module === "object" && module.exports) {
    module.exports = factory(root);
  } else {
    root.ScamShieldWake = factory(root);
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function (root) {
  "use strict";

  var DEFAULTS = {
    healthUrl: "/healthz",
    pollIntervalMs: 2500,
    requestTimeoutMs: 20000,
    maxWaitMs: 120000,
    maxBackoffMs: 5000,
    readyCookieName: "scamshield_awake",
    readyCookieMaxAgeSeconds: 600
  };

  function isHealthyPayload(payload) {
    return Boolean(payload) &&
      payload.status === "ok" &&
      payload.service === "scamshield";
  }

  function buildReadyCookie(name, maxAgeSeconds, secure) {
    var parts = [
      encodeURIComponent(name) + "=1",
      "Path=/",
      "Max-Age=" + String(maxAgeSeconds),
      "SameSite=Lax"
    ];
    if (secure) {
      parts.push("Secure");
    }
    return parts.join("; ");
  }

  function createWakeController(options) {
    var opts = options || {};
    var config = {
      healthUrl: opts.healthUrl || DEFAULTS.healthUrl,
      pollIntervalMs: opts.pollIntervalMs > 0 ? opts.pollIntervalMs : DEFAULTS.pollIntervalMs,
      requestTimeoutMs: opts.requestTimeoutMs > 0 ? opts.requestTimeoutMs : DEFAULTS.requestTimeoutMs,
      maxWaitMs: opts.maxWaitMs > 0 ? opts.maxWaitMs : DEFAULTS.maxWaitMs,
      maxBackoffMs: opts.maxBackoffMs > 0 ? opts.maxBackoffMs : DEFAULTS.maxBackoffMs
    };
    var fetchImpl = opts.fetch || (typeof root.fetch === "function" ? root.fetch.bind(root) : null);
    var AbortControllerImpl = opts.AbortController ||
      (typeof root.AbortController === "function" ? root.AbortController : null);
    var now = opts.now || function () { return Date.now(); };
    var setTimeoutImpl = opts.setTimeout || function (fn, ms) { return root.setTimeout(fn, ms); };
    var clearTimeoutImpl = opts.clearTimeout || function (id) { root.clearTimeout(id); };
    var onStateChange = opts.onStateChange || function () {};
    var onReady = opts.onReady || function () {};
    var onTimeout = opts.onTimeout || function () {};

    var state = "idle";
    var runToken = 0;
    var timerId = null;
    var activeController = null;

    function setState(nextState, detail) {
      state = nextState;
      onStateChange(nextState, detail || {});
    }

    function abortActive() {
      if (!activeController) {
        return;
      }
      var controller = activeController;
      activeController = null;
      try {
        controller.abort();
      } catch (error) {
        // Ignore abort errors from already completed requests.
      }
    }

    function cancelPending() {
      runToken += 1;
      if (timerId !== null) {
        clearTimeoutImpl(timerId);
        timerId = null;
      }
      abortActive();
    }

    function probeOnce(timeoutMs) {
      if (!fetchImpl) {
        return Promise.resolve({ ok: false, reason: "unsupported" });
      }

      var controller = AbortControllerImpl ? new AbortControllerImpl() : null;
      activeController = controller;
      var requestOptions = {
        method: "GET",
        cache: "no-store",
        credentials: "same-origin",
        headers: { "Accept": "application/json" },
        redirect: "follow"
      };
      if (controller) {
        requestOptions.signal = controller.signal;
      }

      return new Promise(function (resolve) {
        var settled = false;
        var abortTimer = setTimeoutImpl(function () {
          if (settled) {
            return;
          }
          if (controller) {
            abortActive();
          }
          finish({ ok: false, reason: "timeout" });
        }, timeoutMs);

        function finish(result) {
          if (settled) {
            return;
          }
          settled = true;
          clearTimeoutImpl(abortTimer);
          if (activeController === controller) {
            activeController = null;
          }
          resolve(result);
        }

        Promise.resolve()
          .then(function () {
            return fetchImpl(config.healthUrl, requestOptions);
          })
          .then(function (response) {
            if (!response || !response.ok) {
              finish({
                ok: false,
                reason: "http",
                status: response ? response.status : 0
              });
              return null;
            }
            return response.json().then(
              function (payload) {
                finish(isHealthyPayload(payload)
                  ? { ok: true }
                  : { ok: false, reason: "invalid_response" });
              },
              function () {
                finish({ ok: false, reason: "invalid_response" });
              }
            );
          })
          .catch(function (error) {
            if (error && error.name === "AbortError") {
              finish({ ok: false, reason: "timeout" });
            } else {
              finish({ ok: false, reason: "network" });
            }
          });
      });
    }

    function finishTimeout(lastResult) {
      cancelPending();
      var detail = {
        reason: lastResult && lastResult.reason ? lastResult.reason : "timeout"
      };
      setState("timeout", detail);
      onTimeout(detail);
    }

    function beginCheck() {
      cancelPending();
      var token = runToken;
      var deadline = now() + config.maxWaitMs;
      var attempt = 0;

      setState("waking", { attempt: attempt });

      function scheduleRetry(result) {
        if (token !== runToken) {
          return;
        }
        var remaining = deadline - now();
        if (remaining <= 0) {
          finishTimeout(result);
          return;
        }
        var backoff = Math.min(
          config.pollIntervalMs * Math.max(1, attempt),
          config.maxBackoffMs
        );
        var delay = Math.min(backoff, remaining);
        setState("retrying", {
          attempt: attempt,
          reason: result.reason,
          status: result.status
        });
        timerId = setTimeoutImpl(function () {
          timerId = null;
          if (token === runToken) {
            checkOnce();
          }
        }, delay);
      }

      function checkOnce() {
        if (token !== runToken) {
          return;
        }
        var remaining = deadline - now();
        if (remaining <= 0) {
          finishTimeout({ reason: "timeout" });
          return;
        }
        attempt += 1;
        var timeoutMs = Math.min(config.requestTimeoutMs, remaining);
        probeOnce(timeoutMs).then(function (result) {
          if (token !== runToken) {
            return;
          }
          if (result.ok) {
            runToken += 1;
            setState("ready", { attempt: attempt });
            onReady();
            return;
          }
          scheduleRetry(result);
        });
      }

      checkOnce();
    }

    return {
      start: function () {
        if (state === "waking" || state === "retrying" || state === "ready") {
          return;
        }
        beginCheck();
      },
      retry: function () {
        if (state === "waking" || state === "retrying" || state === "ready") {
          return;
        }
        beginCheck();
      },
      stop: function () {
        cancelPending();
        setState("idle");
      },
      getState: function () {
        return state;
      }
    };
  }

  function bootWakePage() {
    if (typeof document === "undefined") {
      return;
    }
    var rootEl = document.querySelector("[data-wake-root]");
    if (!rootEl) {
      return;
    }
    var detailEl = rootEl.querySelector("[data-wake-detail]");
    var statusEl = rootEl.querySelector("[data-wake-status]");
    var errorEl = rootEl.querySelector("[data-wake-error]");
    var retryButton = rootEl.querySelector("[data-wake-retry]");

    function renderState(nextState, detail) {
      var displayState = nextState === "timeout" ? "error" : nextState;
      rootEl.dataset.state = displayState;
      rootEl.setAttribute("aria-busy", displayState === "waking" || displayState === "retrying" ? "true" : "false");
      if (errorEl) {
        errorEl.hidden = nextState !== "timeout";
      }
      if (retryButton) {
        retryButton.disabled = nextState === "waking" || nextState === "retrying";
      }
      if (nextState === "waking") {
        if (statusEl) {
          statusEl.textContent = "Checking secure service availability…";
        }
        if (detailEl) {
          detailEl.textContent = "ScamShield runs on free hosting that rests when idle. The secure backend is starting now and will open your page automatically as soon as it is ready.";
        }
      } else if (nextState === "retrying") {
        if (statusEl) {
          statusEl.textContent = "Still waking up the secure backend. Retrying automatically…";
        }
      } else if (nextState === "ready") {
        if (statusEl) {
          statusEl.textContent = "ScamShield is awake. Opening your page…";
        }
      } else if (nextState === "timeout") {
        if (statusEl) {
          statusEl.textContent = "The secure backend did not respond in time.";
        }
      }
    }

    var controller = createWakeController({
      fetch: typeof window !== "undefined" && window.fetch
        ? window.fetch.bind(window)
        : undefined,
      AbortController: typeof window !== "undefined" ? window.AbortController : undefined,
      onStateChange: renderState,
      onReady: function () {
        if (typeof document === "undefined" || typeof window === "undefined") {
          return;
        }
        var secure = window.location.protocol === "https:";
        document.cookie = buildReadyCookie(
          DEFAULTS.readyCookieName,
          DEFAULTS.readyCookieMaxAgeSeconds,
          secure
        );
        window.location.replace(window.location.href);
      }
    });

    if (retryButton) {
      retryButton.addEventListener("click", function () {
        var current = controller.getState();
        if (current === "waking" || current === "retrying") {
          return;
        }
        controller.retry();
      });
    }

    controller.start();
  }

  if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", bootWakePage);
    } else {
      bootWakePage();
    }
  }

  return {
    DEFAULTS: DEFAULTS,
    isHealthyPayload: isHealthyPayload,
    buildReadyCookie: buildReadyCookie,
    createWakeController: createWakeController
  };
});
