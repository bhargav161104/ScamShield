"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");

const wake = require(path.resolve(__dirname, "../../frontend/__scamshield/wake.js"));

function healthyResponse() {
  return {
    ok: true,
    status: 200,
    json: async () => ({ status: "ok", service: "scamshield" })
  };
}

function statusResponse(status, payload) {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => payload || { status: "unavailable" }
  };
}

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

test("shows waking state and continues automatically when /healthz is ready", async () => {
  const states = [];
  const calls = [];
  const ready = deferred();

  const controller = wake.createWakeController({
    fetch: (url, options) => {
      calls.push({ url, options });
      return Promise.resolve(healthyResponse());
    },
    AbortController,
    onStateChange: (state) => states.push(state),
    onReady: () => ready.resolve()
  });

  controller.start();
  assert.equal(states[0], "waking");
  assert.equal(controller.getState(), "waking");

  await ready.promise;
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, "/healthz");
  assert.equal(calls[0].options.method, "GET");
  assert.equal(calls[0].options.cache, "no-store");
  assert.equal(calls[0].options.credentials, "same-origin");
  assert.equal(calls[0].options.headers.Accept, "application/json");
  assert.equal(controller.getState(), "ready");
});

test("retries safely after HTTP errors and network failures without overlapping requests", async () => {
  const states = [];
  const ready = deferred();
  let calls = 0;
  let active = 0;
  let maxActive = 0;

  const controller = wake.createWakeController({
    fetch: () => {
      calls += 1;
      active += 1;
      maxActive = Math.max(maxActive, active);
      let response;
      if (calls === 1) {
        response = Promise.resolve(statusResponse(503));
      } else if (calls === 2) {
        response = Promise.reject(new Error("network down"));
      } else {
        response = Promise.resolve(healthyResponse());
      }
      return response.finally(() => {
        active -= 1;
      });
    },
    AbortController,
    pollIntervalMs: 5,
    requestTimeoutMs: 100,
    maxWaitMs: 500,
    onStateChange: (state) => states.push(state),
    onReady: () => ready.resolve()
  });

  controller.start();
  await ready.promise;

  assert.equal(calls, 3);
  assert.equal(maxActive, 1);
  assert.ok(states.includes("retrying"));
  assert.equal(states.filter((state) => state === "waking").length, 1);
  assert.equal(controller.getState(), "ready");
});

test("aborts a stalled health request after the per-request timeout and retries", async () => {
  const ready = deferred();
  let calls = 0;
  let aborts = 0;

  const controller = wake.createWakeController({
    fetch: (url, options) => {
      calls += 1;
      if (calls === 1) {
        return new Promise((resolve, reject) => {
          options.signal.addEventListener("abort", () => {
            aborts += 1;
            const error = new Error("aborted");
            error.name = "AbortError";
            reject(error);
          });
        });
      }
      return Promise.resolve(healthyResponse());
    },
    AbortController,
    pollIntervalMs: 5,
    requestTimeoutMs: 25,
    maxWaitMs: 300,
    onReady: () => ready.resolve()
  });

  controller.start();
  await ready.promise;

  assert.equal(aborts, 1);
  assert.equal(calls, 2);
  assert.equal(controller.getState(), "ready");
});

test("stops polling, shows timeout state, and allows one manual retry", async () => {
  const states = [];
  const timedOut = deferred();
  const ready = deferred();
  let mode = "fail";
  let calls = 0;

  const controller = wake.createWakeController({
    fetch: () => {
      calls += 1;
      return Promise.resolve(mode === "ok" ? healthyResponse() : statusResponse(502));
    },
    AbortController,
    pollIntervalMs: 10,
    requestTimeoutMs: 20,
    maxBackoffMs: 15,
    maxWaitMs: 60,
    onStateChange: (state) => states.push(state),
    onTimeout: () => timedOut.resolve(),
    onReady: () => ready.resolve()
  });

  controller.start();
  await timedOut.promise;

  assert.equal(controller.getState(), "timeout");
  assert.ok(states.includes("retrying"));
  const callsAtTimeout = calls;
  await delay(50);
  assert.equal(calls, callsAtTimeout, "polling must stop after the deadline");

  mode = "ok";
  controller.retry();
  await ready.promise;
  assert.equal(controller.getState(), "ready");
  assert.ok(calls > callsAtTimeout);
});

test("treats invalid payloads and malformed JSON as not ready", async () => {
  const states = [];
  const ready = deferred();
  let calls = 0;

  const controller = wake.createWakeController({
    fetch: () => {
      calls += 1;
      if (calls === 1) {
        return Promise.resolve(statusResponse(200, { status: "ok" }));
      }
      if (calls === 2) {
        return Promise.resolve({
          ok: true,
          status: 200,
          json: async () => {
            throw new SyntaxError("bad json");
          }
        });
      }
      return Promise.resolve(healthyResponse());
    },
    AbortController,
    pollIntervalMs: 5,
    requestTimeoutMs: 100,
    maxWaitMs: 500,
    onStateChange: (state) => states.push(state),
    onReady: () => ready.resolve()
  });

  controller.start();
  await ready.promise;

  assert.equal(calls, 3);
  assert.equal(states.filter((state) => state === "retrying").length, 2);
  assert.equal(controller.getState(), "ready");
});

test("builds a secure short-lived awake cookie and validates health payloads", () => {
  assert.equal(
    wake.buildReadyCookie("scamshield_awake", 600, true),
    "scamshield_awake=1; Path=/; Max-Age=600; SameSite=Lax; Secure"
  );
  assert.equal(
    wake.buildReadyCookie("scamshield_awake", 600, false),
    "scamshield_awake=1; Path=/; Max-Age=600; SameSite=Lax"
  );
  assert.equal(wake.isHealthyPayload({ status: "ok", service: "scamshield" }), true);
  assert.equal(wake.isHealthyPayload({ status: "ok" }), false);
  assert.equal(wake.isHealthyPayload(null), false);
});
