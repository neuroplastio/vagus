import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { dial, fetchStatement, install, routeID, statement, ticket, verifyStatement, VagusError } from "./client.mjs";

// The vectors package pin's Go tests check: both must agree on every one.
const vectors = JSON.parse(readFileSync(new URL("../../pin/testdata/vectors.json", import.meta.url)));
const hex = s => Uint8Array.from(s.match(/../g) ?? [], h => parseInt(h, 16));
const toHex = b => Array.from(b, x => x.toString(16).padStart(2, "0")).join("");
const good = vectors.find(v => v.name === "current leaf only");

function transport(t, ctor) {
  const descriptor = Object.getOwnPropertyDescriptor(globalThis, "WebTransport");
  Object.defineProperty(globalThis, "WebTransport", { configurable: true, value: ctor });
  t.after(() => {
    if (descriptor) Object.defineProperty(globalThis, "WebTransport", descriptor);
    else delete globalThis.WebTransport;
  });
}

// A WebTransport that converts its options as WebIDL does: it reads each
// member it knows, serverCertificateHashes among them.
class Recording {
  closed = Promise.resolve();
  ready = Promise.resolve();
  constructor(url, options = {}) {
    const { allowPooling, serverCertificateHashes } = options;
    this.url = url;
    this.options = {};
    if (allowPooling !== undefined) this.options.allowPooling = allowPooling;
    if (serverCertificateHashes !== undefined) this.options.serverCertificateHashes = serverCertificateHashes;
  }
}

for (const v of vectors) {
  test("vector: " + v.name, async () => {
    const run = verifyStatement(hex(v.statement), v.route, new Date(v.now));
    if (v.want !== "ok") {
      await assert.rejects(run, e => e instanceof VagusError && e.code === v.want);
      return;
    }
    const st = await run;
    assert.deepEqual(st.leaves.map(l => toHex(l.sha256)), v.hashes);
    assert.deepEqual(st.noiseKeys.map(n => toHex(n.key)), v.noise ?? []);
    assert.equal(toHex(st.data), v.data ?? "");
    assert.equal(await routeID(st.key), v.route);
  });
}

test("dial pins the hashes of the statement it fetches, without pooling", async t => {
  transport(t, Recording);
  const relay = "https://relay.example";
  t.mock.method(globalThis, "fetch", async (request, init) => {
    assert.equal(request.href, relay + "/v1/statements/" + good.route);
    assert.equal(init.credentials, "omit");
    return new Response(hex(good.statement), { status: 200 });
  });
  const session = await dial("https://" + good.route + ".relay.example/echo", { relayURL: relay, now: new Date(good.now) });
  assert.deepEqual(session.options, {
    serverCertificateHashes: [{ algorithm: "sha-256", value: hex(good.hashes[0]) }],
    allowPooling: false,
  });
});

test("dial takes the page's statement without fetching", async t => {
  transport(t, Recording);
  t.mock.method(globalThis, "fetch", async () => assert.fail("unexpected fetch"));
  const session = await dial("https://" + good.route + ".relay.example/", { statement: hex(good.statement), now: new Date(good.now) });
  assert.equal(session.options.serverCertificateHashes.length, 1);
});

test("dial refuses by name and never opens WebTransport", async t => {
  transport(t, class { constructor() { assert.fail("unexpected dial"); } });
  const url = "https://" + good.route + ".relay.example/";
  const code = c => e => e instanceof VagusError && e.code === c;
  await assert.rejects(dial(url), code("no-statement"));
  t.mock.method(globalThis, "fetch", async () => new Response(null, { status: 404 }));
  await assert.rejects(dial(url, { relayURL: "https://relay.example" }), code("no-statement"));
  const other = vectors.find(v => v.want === "wrong-route");
  await assert.rejects(dial(url, { statement: hex(other.statement), now: new Date(other.now) }), code("wrong-route"));
  await assert.rejects(dial(url, { statement: hex(good.statement), now: new Date("2027-01-01T00:00:00Z") }), code("no-valid-leaf"));
  await assert.rejects(dial(url, { statement: hex("c0ffee") }), code("malformed"));
});

test("a browser that ignores serverCertificateHashes is refused, never dialed with Web PKI", async () => {
  // A fresh module instance, since the probe's answer is kept per page.
  const fresh = await import("./client.mjs?ignores-hashes");
  let dialed = 0, probes = 0;
  const descriptor = Object.getOwnPropertyDescriptor(globalThis, "WebTransport");
  Object.defineProperty(globalThis, "WebTransport", { configurable: true, value: class {
    closed = Promise.resolve();
    ready = Promise.resolve();
    // Like Firefox 114 to 124: allowPooling is known, the hashes are not.
    constructor(url, options = {}) {
      void options.allowPooling;
      if (url.includes("probe")) probes++; else dialed++;
    }
    close() {}
  } });
  try {
    const url = "https://" + good.route + ".relay.example/";
    const code = e => e instanceof fresh.VagusError && e.code === "no-hash-pinning";
    await assert.rejects(fresh.dial(url, { statement: hex(good.statement), now: new Date(good.now) }), code);
    await assert.rejects(fresh.dial(url, { certificateHashes: [new Uint8Array(32)] }), code);
    assert.equal(dialed, 0);
    assert.equal(probes, 1);
    // Opting out needs no pinning, so it still dials.
    await fresh.dial(url, { trustRelayOperator: true });
    assert.equal(dialed, 1);
  } finally {
    if (descriptor) Object.defineProperty(globalThis, "WebTransport", descriptor);
    else delete globalThis.WebTransport;
  }
});

test("without WebTransport, dial refuses by name", async t => {
  transport(t, undefined);
  await assert.rejects(dial("https://" + good.route + ".relay.example/", { trustRelayOperator: true }),
    e => e instanceof VagusError && e.code === "no-webtransport");
});

test("caller's hashes, or browser PKI only when trusting the relay's operator", async t => {
  transport(t, Recording);
  const url = "https://" + good.route + ".relay.example/echo";
  const pin = new Uint8Array(32).fill(17);
  assert.deepEqual((await dial(url, { certificateHashes: [pin] })).options, {
    serverCertificateHashes: [{ algorithm: "sha-256", value: pin }], allowPooling: false,
  });
  assert.deepEqual((await dial(url, { trustRelayOperator: true })).options, {});
  await assert.rejects(dial(url, { certificateHashes: [new Uint8Array(31)] }), TypeError);
  await assert.rejects(dial(url, { certificateHashes: [] }), TypeError);
  await assert.rejects(dial("https://service.example/", { trustRelayOperator: true }), TypeError);
});

test("canceling an in-flight handshake closes the native transport", async t => {
  let closed = false;
  transport(t, class {
    ready = new Promise((_, reject) => { this.reject = reject; });
    closed = this.ready;
    close() { closed = true; this.reject(new Error("closed")); }
  });
  const controller = new AbortController();
  const result = dial("https://" + good.route + ".relay.example/", { trustRelayOperator: true, signal: controller.signal });
  controller.abort();
  await assert.rejects(result);
  assert.equal(closed, true);
});

test("admission rewrites only the hostname and forwards the challenge", async t => {
  const id = good.route;
  const label = "b".repeat(32);
  const url = "https://" + id + ".relay.example:4433/echo?q=1";
  const api = "https://relay.example";
  const pin = new Uint8Array(32).fill(13);
  t.mock.method(globalThis, "fetch", async (request, init) => {
    assert.equal(request.href, api + "/v1/routes/" + id);
    assert.equal(init.redirect, "error");
    assert.equal(init.headers["Vagus-Challenge"], "token");
    return new Response(label, { status: 201 });
  });
  transport(t, Recording);
  const session = await dial(url, { relayURL: api, admission: true, certificateHashes: [pin],
    getChallenge: async endpoint => { assert.equal(endpoint, id); return "token"; } });
  assert.equal(session.url, url.replace(id, label + "." + id));
});

test("admission failure and malformed tickets stop before WebTransport", async t => {
  const options = { relayURL: "https://relay.example", admission: true, trustRelayOperator: true, certificateHashes: [new Uint8Array(32)] };
  const url = "https://" + good.route + ".relay.example/echo";
  transport(t, class { constructor() { assert.fail("unexpected dial"); } });
  const mock = t.mock.method(globalThis, "fetch", async () => new Response(null, { status: 403 }));
  await assert.rejects(dial(url, options), /HTTP 403/);
  mock.mock.mockImplementation(async () => new Response("other.example", { status: 201 }));
  await assert.rejects(dial(url, options), /invalid admission response/);
});

test("invalid getChallenge return values fail before fetch", async t => {
  const url = "https://" + good.route + ".relay.example/echo";
  t.mock.method(globalThis, "fetch", async () => { assert.fail("unexpected fetch"); });
  transport(t, class { constructor() { assert.fail("unexpected dial"); } });
  for (const bad of ["", undefined, null, 123, "x".repeat(2049)]) {
    await assert.rejects(
      dial(url, { relayURL: "https://relay.example", admission: true, certificateHashes: [new Uint8Array(32)], getChallenge: async () => bad }),
      TypeError,
    );
  }
});

test("statement fetches and verifies; fetchStatement is null without one", async t => {
  const relay = "https://relay.example";
  const mock = t.mock.method(globalThis, "fetch", async () => new Response(hex(good.statement), { status: 200 }));
  const st = await statement(relay, good.route, { now: new Date(good.now) });
  assert.equal(new TextDecoder().decode(st.data), "app data");
  mock.mock.mockImplementation(async () => new Response(null, { status: 404 }));
  assert.equal(await fetchStatement(relay, good.route), null);
  await assert.rejects(statement(relay, good.route), e => e.code === "no-statement");
  mock.mock.mockImplementation(async () => new Response(new Uint8Array(4097), { status: 200 }));
  await assert.rejects(fetchStatement(relay, good.route), e => e.code === "malformed");
});

test("ticket asks the relay once and returns only a well-formed label", async t => {
  const label = "c".repeat(32);
  const url = "https://" + good.route + ".relay.example/echo";
  const calls = [];
  const mock = t.mock.method(globalThis, "fetch", async (request, init) => {
    calls.push([request.href, init.method, init.headers["Vagus-Challenge"]]);
    return new Response(label, { status: 201 });
  });
  assert.equal(await ticket("https://relay.example", url, { getChallenge: async () => "token" }), label);
  assert.deepEqual(calls, [["https://relay.example/v1/routes/" + good.route, "POST", "token"]]);
  await assert.rejects(ticket("https://relay.example", "https://not-a-route.relay.example/"), TypeError);
  mock.mock.mockImplementation(async () => new Response("../" + label, { status: 201 }));
  await assert.rejects(ticket("https://relay.example", url), /invalid admission response/);
});

// The admissions package pin's Go tests check: the message a pass's key
// signs and the body sent must be the bytes the relay opens.
const admissions = JSON.parse(readFileSync(new URL("../../pin/testdata/admissions.json", import.meta.url)));

test("a pass is sent as package pin encodes it, and asks no challenge", async t => {
  for (const v of admissions) {
    t.mock.timers.enable({ apis: ["Date"], now: new Date(v.at).getTime() });
    let sent;
    t.mock.method(globalThis, "fetch", async (request, init) => {
      sent = init;
      return new Response("e".repeat(32), { status: 201 });
    });
    const signed = [];
    const sign = async m => { signed.push(toHex(m)); return hex(v.signature); };
    const getChallenge = async () => assert.fail("challenged");
    await ticket("https://control.example", "https://" + v.host + "/x", { pass: hex(v.pass), signAdmission: sign, getChallenge });
    assert.deepEqual(signed, [v.message], v.name);
    assert.equal(toHex(sent.body), v.body, v.name);
    assert.equal(sent.headers["Content-Type"], "application/vnd.vagus.admission+msgpack");
    t.mock.timers.reset();
    t.mock.restoreAll();
  }
});

test("a clock off the relay's signs again on the relay's time", async t => {
  const url = "https://" + good.route + ".relay.example/echo";
  const relayNow = Date.parse("2030-01-01T10:00:00Z");
  const signedAt = [];
  t.mock.method(globalThis, "fetch", async () =>
    new Response("a".repeat(32), { status: signedAt.length === 1 ? 401 : 201, headers: { Date: new Date(relayNow).toUTCString() } }));
  const signAdmission = async m => {
    signedAt.push(Number(new DataView(m.buffer).getBigUint64(m.length - 8)));
    return new Uint8Array(64);
  };
  assert.equal(await ticket("https://relay.example", url, { pass: new Uint8Array(8), signAdmission }), "a".repeat(32));
  assert.equal(signedAt.length, 2);
  assert.equal(signedAt[1], relayNow);
});

test("a refused pass falls back to the challenge; other failures don't", async t => {
  const url = "https://" + good.route + ".relay.example/echo";
  const sign = async () => new Uint8Array(64);
  const statuses = [401, 201];
  const seen = [];
  const mock = t.mock.method(globalThis, "fetch", async (request, init) => {
    seen.push(init.headers["Vagus-Challenge"] ?? init.headers["Content-Type"]);
    return new Response("f".repeat(32), { status: statuses.shift() });
  });
  assert.equal(await ticket("https://relay.example", url, { pass: new Uint8Array(8), signAdmission: sign, getChallenge: async () => "token" }), "f".repeat(32));
  assert.deepEqual(seen, ["application/vnd.vagus.admission+msgpack", "token"]);
  // Past the allowance, the same; and a refusal after a refused pass says so.
  mock.mock.mockImplementation(async (request, init) => new Response(null, { status: init.body ? 429 : 403 }));
  await assert.rejects(ticket("https://relay.example", url, { pass: new Uint8Array(8), signAdmission: sign }), /refused the pass \(HTTP 429\).*HTTP 403/);
  // Other failures of the pass's request don't fall back.
  mock.mock.mockImplementation(async () => new Response(null, { status: 404 }));
  await assert.rejects(ticket("https://relay.example", url, { pass: new Uint8Array(8), signAdmission: sign, getChallenge: async () => assert.fail("challenged") }), /HTTP 404/);
  await assert.rejects(ticket("https://relay.example", url, { pass: new Uint8Array(8) }), TypeError);
  await assert.rejects(ticket("https://relay.example", url, { pass: new Uint8Array(8), signAdmission: async () => new Uint8Array(3) }), TypeError);
});

test("a ticket from ticket() dials without asking again", async t => {
  const label = "d".repeat(32);
  const url = "https://" + good.route + ".relay.example/echo";
  t.mock.method(globalThis, "fetch", async () => { assert.fail("unexpected fetch"); });
  transport(t, Recording);
  const session = await dial(url, { ticket: label, certificateHashes: [new Uint8Array(32).fill(1)] });
  assert.equal(session.url, url.replace(good.route, label + "." + good.route));
  for (const bad of [{ ticket: "x" }, { ticket: label, admission: true, relayURL: "https://relay.example" }]) {
    await assert.rejects(dial(url, { ...bad, certificateHashes: [new Uint8Array(32)] }), TypeError);
  }
});

test("admission takes the statement the relay sends with the ticket, else fetches it", async t => {
  const url = "https://" + good.route + ".relay.example/echo";
  const label = "9".repeat(32);
  const b64 = btoa(String.fromCharCode(...hex(good.statement)));
  const fetched = [];
  const mock = t.mock.method(globalThis, "fetch", async request => {
    fetched.push(new URL(request.href).pathname.split("/")[2]);
    if (request.href.includes("/v1/routes/")) {
      return new Response(label, { status: 201, headers: { "Vagus-Statement": b64 } });
    }
    return new Response(hex(good.statement), { status: 200 });
  });
  transport(t, Recording);
  const options = { relayURL: "https://relay.example", admission: true, now: new Date(good.now) };
  const session = await dial(url, options);
  assert.deepEqual(fetched, ["routes"]);
  assert.deepEqual(session.options.serverCertificateHashes.map(h => toHex(h.value)), good.hashes);
  // A relay that sends no statement: the page fetches it.
  mock.mock.mockImplementation(async request => {
    fetched.push(new URL(request.href).pathname.split("/")[2]);
    return request.href.includes("/v1/routes/")
      ? new Response(label, { status: 201 })
      : new Response(hex(good.statement), { status: 200 });
  });
  fetched.length = 0;
  await dial(url, options);
  assert.deepEqual(fetched, ["routes", "statements"]);
});

test("a passed challenge with a key brings a clearance", async t => {
  const url = "https://" + good.route + ".relay.example/echo";
  const key = new Uint8Array(32).fill(7);
  const clearance = new Uint8Array([1, 2, 3, 250]);
  let sentKey;
  t.mock.method(globalThis, "fetch", async (request, init) => {
    sentKey = init.headers["Vagus-Clearance-Key"];
    return new Response("b".repeat(32), { status: 201, headers: { "Vagus-Clearance": btoa(String.fromCharCode(...clearance)) } });
  });
  const got = [];
  await ticket("https://relay.example", url, { getChallenge: async () => "token", clearanceKey: key, onClearance: c => got.push(c) });
  assert.equal(sentKey, btoa(String.fromCharCode(...key)));
  assert.deepEqual(got, [clearance]);
  await assert.rejects(ticket("https://relay.example", url, { getChallenge: async () => "token", clearanceKey: new Uint8Array(3) }), TypeError);
});

test("an aborted signal stops ticket and fetchStatement before any request", async t => {
  const fetched = t.mock.method(globalThis, "fetch", async () => new Response(null, { status: 500 }));
  const aborted = AbortSignal.abort();
  const url = "https://" + good.route + ".relay.example/echo";
  let challenged = false;
  await assert.rejects(ticket("https://relay.example", url, { getChallenge: async () => { challenged = true; return "t"; }, signal: aborted }), { name: "AbortError" });
  await assert.rejects(fetchStatement("https://relay.example", good.route, { signal: aborted }), { name: "AbortError" });
  assert.equal(fetched.mock.callCount(), 0);
  assert.equal(challenged, false);
});

test("a direct dial takes routeID and any HTTPS URL, pinned the same way", async t => {
  transport(t, Recording);
  t.mock.method(globalThis, "fetch", async () => assert.fail("unexpected fetch"));
  for (const url of ["https://192.168.1.20:8733/plx", "https://[fd12::5]:8733/plx", "https://box.lan/"]) {
    const session = await dial(url, { routeID: good.route, statement: hex(good.statement), now: new Date(good.now) });
    assert.equal(session.url, new URL(url).href);
    assert.deepEqual(session.options.serverCertificateHashes, [{ algorithm: "sha-256", value: hex(good.hashes[0]) }]);
  }
  const pin = new Uint8Array(32).fill(7);
  const session = await dial("https://10.0.0.2:8733/", { routeID: good.route, certificateHashes: [pin] });
  assert.deepEqual(session.options.serverCertificateHashes, [{ algorithm: "sha-256", value: pin }]);
});

test("a direct dial refuses the relay's options, a bad route and no pin", async t => {
  transport(t, class { constructor() { assert.fail("unexpected dial"); } });
  t.mock.method(globalThis, "fetch", async () => assert.fail("unexpected fetch"));
  const url = "https://192.168.1.20:8733/plx";
  const pinned = { routeID: good.route, certificateHashes: [new Uint8Array(32)] };
  for (const extra of [
    { relayURL: "https://relay.example" }, { admission: true }, { ticket: "b".repeat(32) }, { trustRelayOperator: true },
  ]) {
    await assert.rejects(dial(url, { ...pinned, ...extra }), TypeError);
  }
  for (const bad of ["", "abc", good.route.toUpperCase(), 7]) {
    await assert.rejects(dial(url, { ...pinned, routeID: bad }), TypeError);
  }
  await assert.rejects(dial("http://192.168.1.20:8733/", pinned), TypeError);
  await assert.rejects(dial(url, { routeID: good.route }), e => e instanceof VagusError && e.code === "no-statement");
  const other = vectors.find(v => v.want === "wrong-route");
  await assert.rejects(dial(url, { routeID: good.route, statement: hex(other.statement), now: new Date(other.now) }),
    e => e instanceof VagusError && e.code === "wrong-route");
});

test("getChallenge without admission is unused, relay or none", async t => {
  transport(t, Recording);
  t.mock.method(globalThis, "fetch", async () => assert.fail("unexpected fetch"));
  const getChallenge = async () => assert.fail("unexpected challenge");
  const pin = new Uint8Array(32).fill(3);
  const session = await dial("https://" + good.route + ".localhost:8733/plx", { getChallenge, certificateHashes: [pin] });
  assert.equal(session.options.serverCertificateHashes.length, 1);
  await assert.rejects(dial("https://" + good.route + ".localhost/", { admission: true, certificateHashes: [pin] }), /requires relayURL/);
});

test("install's relay options apply to relay dials, never to a direct one", async t => {
  transport(t, Recording);
  t.mock.method(globalThis, "fetch", async () => assert.fail("unexpected fetch"));
  const saved = { dial: globalThis.vagusDial, fetch: globalThis.vagusFetchStatement, ticket: globalThis.vagusTicket };
  t.after(() => {
    globalThis.vagusDial = saved.dial;
    globalThis.vagusFetchStatement = saved.fetch;
    globalThis.vagusTicket = saved.ticket;
  });
  install({ relayURL: "https://relay.example", admission: true, trustRelayOperator: true, getChallenge: async () => "token" });
  const pin = new Uint8Array(32).fill(5);
  const session = await globalThis.vagusDial("https://192.168.1.20:8733/plx", { routeID: good.route, certificateHashes: [pin] });
  assert.equal(session.url, "https://192.168.1.20:8733/plx");
  await assert.rejects(globalThis.vagusDial("https://" + good.route + ".relay.example/", { certificateHashes: [pin] }),
    /unexpected fetch/);
});
