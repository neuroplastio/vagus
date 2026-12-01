import assert from "node:assert/strict";
import { test } from "node:test";
import { dial } from "./client.mjs";

function transport(t, ctor) {
  const descriptor = Object.getOwnPropertyDescriptor(globalThis, "WebTransport");
  Object.defineProperty(globalThis, "WebTransport", { configurable: true, value: ctor });
  t.after(() => {
    if (descriptor) Object.defineProperty(globalThis, "WebTransport", descriptor);
    else delete globalThis.WebTransport;
  });
}

test("passes the exact certificate digest or uses browser PKI", async t => {
  transport(t, class {
    closed = Promise.resolve();
    ready = Promise.resolve();
    constructor(url, options) { this.options = options; }
  });
  const url = "https://service.example/echo";
  const pin = new Uint8Array(32).fill(17);
  const next = new Uint8Array(32).fill(18);
  assert.deepEqual((await dial(url, { certificateHashes: [pin, next] })).options, {
    serverCertificateHashes: [{ algorithm: "sha-256", value: pin }, { algorithm: "sha-256", value: next }],
  });
  assert.deepEqual((await dial(url)).options, {});
  await assert.rejects(dial(url, { certificateHashes: [new Uint8Array(31)] }), TypeError);
  await assert.rejects(dial(url, { certificateHashes: [] }), TypeError);
});

test("canceling an in-flight handshake closes the native transport", async t => {
  let closed = false;
  transport(t, class {
    ready = new Promise((_, reject) => { this.reject = reject; });
    closed = this.ready;
    close() { closed = true; this.reject(new Error("closed")); }
  });
  const controller = new AbortController();
  const result = dial("https://service.example/", { signal: controller.signal });
  controller.abort();
  await assert.rejects(result);
  assert.equal(closed, true);
});

test("admission rewrites only the hostname and forwards the endpoint challenge", async t => {
  const id = "a".repeat(52);
  const label = "b".repeat(32);
  const url = "https://" + id + ".relay.example:4433/echo?q=1";
  const api = "https://control.example";
  const pin = new Uint8Array(32).fill(13);
  t.mock.method(globalThis, "fetch", async (request, init) => {
    assert.equal(request.href, api + "/v1/routes/" + id);
    assert.equal(init.redirect, "error");
    assert.equal(init.headers["Web-Derp-Challenge"], "token");
    return new Response(label, {status: 201});
  });
  transport(t, class {
    closed = Promise.resolve();
    ready = Promise.resolve();
    constructor(target, opts) {
      this.target = target;
      assert.deepEqual(opts.serverCertificateHashes[0].value, pin);
    }
  });
  const session = await dial(url, {admissionURL: api, certificateHashes: [pin],
    getChallenge: async endpoint => { assert.equal(endpoint, id); return "token"; }});
  assert.equal(session.target, url.replace(id, label + "." + id));
});

test("admission failure and malformed tickets stop before WebTransport", async t => {
  const options = {admissionURL: "https://control.example"};
  const url = "https://" + "a".repeat(52) + ".relay.example/echo";
  transport(t, class { constructor() { assert.fail("unexpected dial"); } });
  const mock = t.mock.method(globalThis, "fetch", async () => new Response(null, {status: 403}));
  await assert.rejects(dial(url, options), /HTTP 403/);
  mock.mock.mockImplementation(async () => new Response("other.example", {status: 201}));
  await assert.rejects(dial(url, options), /invalid admission response/);
});

test("invalid getChallenge return values fail before fetch", async t => {
  const url = "https://" + "a".repeat(52) + ".relay.example/echo";
  t.mock.method(globalThis, "fetch", async () => { assert.fail("unexpected fetch"); });
  transport(t, class { constructor() { assert.fail("unexpected dial"); } });
  for (const bad of ["", undefined, null, 123, "x".repeat(2049)]) {
    await assert.rejects(
      dial(url, { admissionURL: "https://control.example", getChallenge: async () => bad }),
      TypeError,
    );
  }
});
