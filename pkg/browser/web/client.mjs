const ROUTE = /^[a-z2-7]{52}$/;
const TICKET = /^[0-9a-f]{32}$/;
const MAX_STATEMENT = 4096;
const MAX_LIFETIME = 14 * 24 * 3600 * 1000;
const STATEMENT_CONTEXT = new TextEncoder().encode("vagus statement v1\0");

export class VagusError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "VagusError";
    this.code = code;
  }
}

let hashPinning;
function hashPinningSupported() {
  if (hashPinning !== undefined) return hashPinning;
  const probe = new Error("probe");
  let read = false;
  try {
    const session = new WebTransport("https://hash-pinning-probe.invalid/", {
      get serverCertificateHashes() { read = true; throw probe; },
    });
    session.closed?.catch(() => {});
    session.ready?.catch(() => {});
    session.close?.();
  } catch (e) {
    if (e !== probe) read = false;
  }
  hashPinning = read;
  return read;
}

function relayOrigin(relayURL) {
  const api = new URL(relayURL);
  if (api.protocol !== "https:" || api.username || api.password) {
    throw new TypeError("relayURL must be an HTTPS URL");
  }
  return api;
}

function routeOf(url) {
  const target = new URL(url);
  const id = target.hostname.split(".")[0];
  if (target.protocol !== "https:" || !ROUTE.test(id)) {
    throw new TypeError("expected an HTTPS URL whose first label is a route ID");
  }
  return { target, id };
}

function directRoute(url, route) {
  const target = new URL(url);
  if (target.protocol !== "https:") throw new TypeError("expected an HTTPS URL");
  if (typeof route !== "string" || !ROUTE.test(route)) throw new TypeError("routeID must be a route ID");
  return { target, id: route };
}

function withTicket(target, label) {
  const admitted = new URL(target);
  admitted.hostname = label + "." + admitted.hostname;
  return admitted.href;
}

const ADMISSION_CONTEXT = new TextEncoder().encode("vagus admission v1\0");
const ADMISSION_TYPE = "application/vnd.vagus.admission+msgpack";

function admissionMessage(host, at) {
  const name = new TextEncoder().encode(host.toLowerCase());
  const m = new Uint8Array(ADMISSION_CONTEXT.length + name.length + 9);
  m.set(ADMISSION_CONTEXT);
  m.set(name, ADMISSION_CONTEXT.length);
  new DataView(m.buffer).setBigUint64(m.length - 8, BigInt(at));
  return m;
}

function encodeAdmission(pass, at, signature) {
  const out = [0x83];
  const str = s => out.push(0xa0 | s.length, ...new TextEncoder().encode(s));
  const bin = b => {
    if (b.length < 256) out.push(0xc4, b.length);
    else out.push(0xc5, b.length >> 8, b.length & 0xff);
    out.push(...b);
  };
  const sec = Math.floor(at / 1000), nsec = (at % 1000) * 1e6;
  str("pass"); bin(pass);
  str("at");
  const t = new DataView(new ArrayBuffer(8));
  if (nsec === 0 && sec < 2 ** 32) {
    t.setUint32(0, sec);
    out.push(0xd6, 0xff, ...new Uint8Array(t.buffer, 0, 4));
  } else {
    t.setUint32(0, nsec * 4 + Math.floor(sec / 2 ** 32));
    t.setUint32(4, sec % 2 ** 32);
    out.push(0xd7, 0xff, ...new Uint8Array(t.buffer));
  }
  str("signature"); bin(signature);
  return new Uint8Array(out);
}

async function untilAborted(promise, signal) {
  if (!signal) return promise;
  signal.throwIfAborted();
  let abort;
  const canceled = new Promise((_, reject) => {
    abort = () => reject(signal.reason);
    signal.addEventListener("abort", abort, { once: true });
  });
  try {
    return await Promise.race([promise, canceled]);
  } finally {
    signal.removeEventListener("abort", abort);
  }
}

async function post(api, id, headers, body, signal) {
  return fetch(new URL("/v1/routes/" + id, api), {
    method: "POST", mode: "cors", credentials: "omit", cache: "no-store",
    redirect: "error", referrerPolicy: "no-referrer", headers, body, signal,
  });
}

async function admitted(response, onClearance) {
  if (response.status !== 201) throw new Error("route admission failed (HTTP " + response.status + ")");
  const label = await response.text();
  if (!TICKET.test(label)) throw new Error("invalid admission response");
  const encoded = response.headers.get("Vagus-Statement");
  let statement = null;
  if (encoded && encoded.length <= Math.ceil(MAX_STATEMENT / 3) * 4) {
    try {
      statement = Uint8Array.from(atob(encoded), c => c.charCodeAt(0));
    } catch {
      statement = null;
    }
  }
  const encodedClearance = response.headers.get("Vagus-Clearance");
  let clearance = null;
  if (encodedClearance && onClearance && encodedClearance.length <= 512) {
    try {
      clearance = Uint8Array.from(atob(encodedClearance), c => c.charCodeAt(0));
    } catch {
      clearance = null;
    }
  }
  if (clearance) onClearance(clearance);
  return { ticket: label, statement };
}

export async function ticket(relayURL, url, options = {}) {
  return (await admit(relayURL, url, options)).ticket;
}

async function admit(relayURL, url, { pass, signAdmission, getChallenge, clearanceKey, onClearance, signal } = {}) {
  signal?.throwIfAborted();
  const api = relayOrigin(relayURL);
  const { target, id } = routeOf(url);
  let refused = "";
  if (pass !== undefined) {
    if (!(pass instanceof Uint8Array) || pass.length === 0 || pass.length > 256 || typeof signAdmission !== "function") {
      throw new TypeError("a pass is at most 256 bytes, with a signAdmission function");
    }
    const withPass = async at => {
      const signature = await untilAborted(signAdmission(admissionMessage(target.hostname, at)), signal);
      if (!(signature instanceof Uint8Array) || signature.length !== 64) {
        throw new TypeError("signAdmission must resolve to a 64-byte Ed25519 signature");
      }
      return post(api, id, { "Content-Type": ADMISSION_TYPE }, encodeAdmission(pass, at, signature), signal);
    };
    let response = await withPass(Date.now());
    const relayNow = Date.parse(response.headers.get("Date") ?? "");
    if (response.status === 401 && Math.abs(relayNow - Date.now()) > 60_000) {
      response = await withPass(relayNow);
    }
    if (response.status !== 401 && response.status !== 429) return admitted(response);
    refused = "the relay refused the pass (HTTP " + response.status + "); ";
  }
  const headers = {};
  if (getChallenge) {
    const token = await untilAborted(getChallenge(id, signal), signal);
    if (typeof token !== "string" || token.length === 0 || token.length > 2048) {
      throw new TypeError("getChallenge must resolve to a non-empty challenge token");
    }
    headers["Vagus-Challenge"] = token;
  }
  if (clearanceKey !== undefined) {
    if (!(clearanceKey instanceof Uint8Array) || clearanceKey.length !== 32) {
      throw new TypeError("clearanceKey must be a 32-byte Ed25519 public key");
    }
    headers["Vagus-Clearance-Key"] = btoa(String.fromCharCode(...clearanceKey));
  }
  try {
    return await admitted(await post(api, id, headers, undefined, signal), onClearance);
  } catch (e) {
    if (refused && e instanceof Error && !(e instanceof TypeError)) e.message = refused + e.message;
    throw e;
  }
}

export async function dial(url, {
  routeID: route, relayURL, admission = false, getChallenge, pass, signAdmission, clearanceKey, onClearance, ticket: label, statement,
  certificateHashes, trustRelayOperator = false, signal, now = new Date(),
} = {}) {
  signal?.throwIfAborted();
  if (typeof globalThis.WebTransport !== "function") {
    throw new VagusError("no-webtransport", "this browser has no WebTransport");
  }
  if (route !== undefined && (relayURL !== undefined || admission || label !== undefined || trustRelayOperator)) {
    throw new TypeError("routeID is for direct dials: drop relayURL, admission, ticket and trustRelayOperator");
  }
  const { target, id } = route === undefined ? routeOf(url) : directRoute(url, route);
  const api = relayURL === undefined ? undefined : relayOrigin(relayURL);
  if (admission && !api) throw new TypeError("admission requires relayURL");
  if (label !== undefined && (admission || !TICKET.test(label))) {
    throw new TypeError("ticket must be a label from ticket(), without admission");
  }

  const granted = admission
    ? await admit(api.href, target.href, { pass, signAdmission, getChallenge, clearanceKey, onClearance, signal })
    : undefined;
  let hashes = certificateHashes;
  if (hashes !== undefined) {
    if (!Array.isArray(hashes) || hashes.length === 0 ||
      hashes.some(h => !(h instanceof Uint8Array) || h.length !== 32)) {
      throw new TypeError("certificateHashes must hold one or more 32-byte SHA-256 digests");
    }
  } else if (statement !== undefined || api) {
    let bytes = statement ?? granted?.statement ?? undefined;
    if (bytes === undefined) {
      bytes = await fetchStatement(api.href, id, { signal });
      if (bytes === null) throw new VagusError("no-statement", "the relay holds no statement for this route");
    }
    hashes = (await verifyStatement(bytes, id, now)).leaves.map(l => l.sha256);
  } else if (!trustRelayOperator) {
    throw new VagusError("no-statement", route === undefined
      ? "nothing to pin: pass relayURL, statement or certificateHashes, or trustRelayOperator"
      : "nothing to pin: pass statement or certificateHashes");
  }

  const options = {};
  if (hashes && !hashPinningSupported()) {
    throw new VagusError("no-hash-pinning", "this browser's WebTransport can't pin a certificate");
  }
  if (hashes) {
    options.serverCertificateHashes = hashes.map(value => ({ algorithm: "sha-256", value }));
    options.allowPooling = false;
  }
  const dialURL = label !== undefined ? withTicket(target, label)
    : granted ? withTicket(target, granted.ticket) : target.href;
  signal?.throwIfAborted();
  const session = new WebTransport(dialURL, options);
  session.closed.catch(() => {});
  const close = () => session.close();
  signal?.addEventListener("abort", close, { once: true });
  try {
    await session.ready;
    signal?.throwIfAborted();
    return session;
  } finally {
    signal?.removeEventListener("abort", close);
  }
}

export async function fetchStatement(relayURL, id, { signal } = {}) {
  signal?.throwIfAborted();
  const api = relayOrigin(relayURL);
  if (!ROUTE.test(id)) throw new TypeError("expected a route ID");
  const response = await fetch(new URL("/v1/statements/" + id, api), {
    method: "GET", mode: "cors", credentials: "omit", cache: "no-store",
    redirect: "error", referrerPolicy: "no-referrer", signal,
  });
  if (response.status === 404) return null;
  if (response.status !== 200) throw new Error("statement lookup failed (HTTP " + response.status + ")");
  const body = new Uint8Array(await response.arrayBuffer());
  if (body.length === 0 || body.length > MAX_STATEMENT) {
    throw new VagusError("malformed", "the relay's statement is not one");
  }
  return body;
}

export async function statement(relayURL, id, { signal, now = new Date() } = {}) {
  const bytes = await fetchStatement(relayURL, id, { signal });
  if (bytes === null) throw new VagusError("no-statement", "the relay holds no statement for this route");
  return verifyStatement(bytes, id, now);
}

export async function verifyStatement(bytes, id, now = new Date()) {
  if (!(bytes instanceof Uint8Array) || bytes.length > MAX_STATEMENT) {
    throw new VagusError("malformed", "a statement is at most 4096 bytes");
  }
  let signed, body;
  try {
    signed = decodeSigned(bytes);
    body = decodeStatement(signed.statement);
  } catch (e) {
    throw new VagusError("malformed", "not a statement: " + e.message);
  }
  if (await routeID(body.key) !== id) throw new VagusError("wrong-route", "the statement is another route's");
  if (!await verifyEd25519(body.key, signed.signature, concat(STATEMENT_CONTEXT, signed.statement))) {
    throw new VagusError("wrong-route", "the statement's signature doesn't match the route's key");
  }
  const at = now.getTime();
  const valid = l => l.notBefore.getTime() <= at && at < l.notAfter.getTime() &&
    l.notAfter.getTime() - l.notBefore.getTime() < MAX_LIFETIME;
  const leaves = body.leaves.filter(valid);
  if (leaves.length === 0) throw new VagusError("no-valid-leaf", "no certificate the statement lists is valid now");
  return { bytes, key: body.key, leaves, noiseKeys: body.noise.filter(valid), data: body.data };
}

export async function routeID(key) {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", key));
  const alphabet = "abcdefghijklmnopqrstuvwxyz234567";
  let out = "", bits = 0, value = 0;
  for (const b of digest) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += alphabet[(value << (5 - bits)) & 31];
  return out;
}

async function verifyEd25519(key, signature, message) {
  let k;
  try {
    k = await crypto.subtle.importKey("raw", key, { name: "Ed25519" }, false, ["verify"]);
  } catch (e) {
    if (e?.name === "NotSupportedError") throw new VagusError("no-ed25519", "this browser can't check Ed25519 signatures");
    throw new VagusError("malformed", "not an Ed25519 key");
  }
  return crypto.subtle.verify("Ed25519", k, signature, message);
}

function concat(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a);
  out.set(b, a.length);
  return out;
}

function reader(b) {
  let i = 0;
  const need = n => { if (i + n > b.length) throw new Error("truncated"); };
  const u8 = () => { need(1); return b[i++]; };
  const u16 = () => { need(2); const v = (b[i] << 8) | b[i + 1]; i += 2; return v; };
  const u32 = () => { need(4); const v = ((b[i] << 24) >>> 0) + (b[i + 1] << 16) + (b[i + 2] << 8) + b[i + 3]; i += 4; return v; };
  const take = n => { need(n); const v = b.subarray(i, i + n); i += n; return v; };
  const r = {
    map() {
      const t = u8();
      const n = t >= 0x80 && t <= 0x8f ? t & 0x0f : t === 0xde ? u16() : -1;
      if (n < 0) throw new Error("expected a map");
      if (n > 8) throw new Error("map over its limit");
      return n;
    },
    array(max) {
      const t = u8();
      const n = t >= 0x90 && t <= 0x9f ? t & 0x0f : t === 0xdc ? u16() : -1;
      if (n < 0) throw new Error("expected an array");
      if (n > max) throw new Error("array over its limit");
      return n;
    },
    key() {
      const t = u8();
      const n = t >= 0xa0 && t <= 0xbf ? t & 0x1f : t === 0xd9 ? u8() : -1;
      if (n < 0 || n > 16) throw new Error("expected a short key");
      return new TextDecoder().decode(take(n));
    },
    bin(max) {
      const t = u8();
      if (t === 0xc0) return new Uint8Array(0);
      const n = t === 0xc4 ? u8() : t === 0xc5 ? u16() : -1;
      if (n < 0) throw new Error("expected bytes");
      if (n > max) throw new Error("bytes over their limit");
      return take(n).slice();
    },
    time() {
      const t = u8();
      let seconds, nanos = 0;
      if (t === 0xd6 && u8() === 0xff) seconds = u32();
      else if (t === 0xd7 && b[i] === 0xff) {
        i++;
        const hi = u32(), lo = u32();
        nanos = hi >>> 2;
        seconds = (hi & 3) * 2 ** 32 + lo;
      } else if (t === 0xc7 && u8() === 12 && u8() === 0xff) {
        nanos = u32();
        const hi = u32(), lo = u32();
        seconds = (hi | 0) * 2 ** 32 + lo;
      } else throw new Error("expected a timestamp");
      return new Date(seconds * 1000 + Math.floor(nanos / 1e6));
    },
    skip(depth = 0) {
      if (depth > 4) throw new Error("nested too deep");
      const t = u8();
      const each = n => { for (; n > 0; n--) r.skip(depth + 1); };
      if (t <= 0x7f || t >= 0xe0 || t === 0xc0 || t === 0xc2 || t === 0xc3) return;
      if (t >= 0xa0 && t <= 0xbf) return void take(t & 0x1f);
      if (t >= 0x80 && t <= 0x8f) return each((t & 0x0f) * 2);
      if (t >= 0x90 && t <= 0x9f) return each(t & 0x0f);
      const fixed = { 0xcc: 1, 0xcd: 2, 0xce: 4, 0xcf: 8, 0xd0: 1, 0xd1: 2, 0xd2: 4, 0xd3: 8, 0xca: 4, 0xcb: 8, 0xd4: 2, 0xd5: 3, 0xd6: 5, 0xd7: 9, 0xd8: 17 }[t];
      if (fixed) return void take(fixed);
      if (t === 0xc4 || t === 0xd9) return void take(u8());
      if (t === 0xc5 || t === 0xda) return void take(u16());
      if (t === 0xc6 || t === 0xdb) return void take(u32());
      if (t === 0xc7) return void take(u8() + 1);
      if (t === 0xc8) return void take(u16() + 1);
      if (t === 0xc9) return void take(u32() + 1);
      if (t === 0xdc) return each(u16());
      if (t === 0xdd) return each(u32());
      if (t === 0xde) return each(u16() * 2);
      if (t === 0xdf) return each(u32() * 2);
      throw new Error("unexpected msgpack type");
    },
    end() { if (i !== b.length) throw new Error("trailing bytes"); },
  };
  return r;
}

function decodeSigned(b) {
  const r = reader(b);
  const out = { statement: new Uint8Array(0), signature: new Uint8Array(0) };
  for (let n = r.map(); n > 0; n--) {
    const k = r.key();
    if (k === "statement") out.statement = r.bin(3584);
    else if (k === "signature") out.signature = r.bin(64);
    else r.skip();
  }
  r.end();
  if (out.signature.length !== 64) throw new Error("no signature");
  return out;
}

function decodeStatement(b) {
  const r = reader(b);
  const out = { key: new Uint8Array(0), leaves: [], noise: [], data: new Uint8Array(0) };
  for (let n = r.map(); n > 0; n--) {
    const k = r.key();
    if (k === "key") out.key = r.bin(32);
    else if (k === "data") out.data = r.bin(2048);
    else if (k === "leaves") {
      for (let m = r.array(4); m > 0; m--) {
        const leaf = {};
        for (let f = r.map(); f > 0; f--) {
          const lk = r.key();
          if (lk === "sha256") leaf.sha256 = r.bin(32);
          else if (lk === "not_before") leaf.notBefore = r.time();
          else if (lk === "not_after") leaf.notAfter = r.time();
          else r.skip();
        }
        if (leaf.sha256?.length !== 32 || !leaf.notBefore || !leaf.notAfter) throw new Error("incomplete leaf");
        out.leaves.push(leaf);
      }
    } else if (k === "noise") {
      for (let m = r.array(4); m > 0; m--) {
        const nk = {};
        for (let f = r.map(); f > 0; f--) {
          const fk = r.key();
          if (fk === "key") nk.key = r.bin(32);
          else if (fk === "not_before") nk.notBefore = r.time();
          else if (fk === "not_after") nk.notAfter = r.time();
          else r.skip();
        }
        if (nk.key?.length !== 32 || !nk.notBefore || !nk.notAfter) throw new Error("incomplete Noise key");
        out.noise.push(nk);
      }
    } else r.skip();
  }
  r.end();
  if (out.key.length !== 32 || out.leaves.length === 0) throw new Error("no key or no leaves");
  return out;
}

export function install(options = {}) {
  globalThis.vagusDial = (url, opts) => dial(url, opts?.routeID !== undefined ? opts : { ...options, ...opts });
  globalThis.vagusFetchStatement = (relayURL, id, opts) => fetchStatement(relayURL, id, opts);
  globalThis.vagusTicket = (relayURL, url, opts) =>
    admit(relayURL, url, { getChallenge: options.getChallenge, ...opts });
}
