async function admittedURL(url, admissionURL, getChallenge, signal) {
  const target = new URL(url);
  const api = new URL(admissionURL);
  const id = target.hostname.split(".")[0];
  if (target.protocol !== "https:" || !/^[a-z2-7]{52}$/.test(id) || api.protocol !== "https:" || api.username || api.password) {
    throw new TypeError("expected an HTTPS admission URL and a stable HTTPS endpoint URL");
  }
  const headers = {};
  if (getChallenge) {
    // A canceled Wasm dial must also settle if the widget is awaiting user input.
    let abort;
    const canceled = new Promise((_, reject) => {
      abort = () => reject(signal.reason);
      signal?.addEventListener("abort", abort, { once: true });
    });
    try {
      const token = await Promise.race([getChallenge(id, signal), canceled]);
      if (typeof token !== "string" || token.length === 0 || token.length > 2048) {
        throw new TypeError("getChallenge must resolve to a non-empty challenge token");
      }
      headers["Web-Derp-Challenge"] = token;
    } finally {
      signal?.removeEventListener("abort", abort);
    }
  }
  const response = await fetch(new URL("/v1/routes/" + id, api), {
    method: "POST", mode: "cors", credentials: "omit", cache: "no-store",
    redirect: "error", referrerPolicy: "no-referrer", headers, signal,
  });
  if (response.status !== 201) throw new Error("route admission failed (HTTP " + response.status + ")");
  const label = await response.text();
  if (!/^[0-9a-f]{32}$/.test(label) || label.length !== 32) throw new Error("invalid admission response");
  target.hostname = label + "." + target.hostname;
  return target.href;
}

// The URL names the backend's public route. The optional pins authenticate
// the backend leaf certificate, including when a relay forwards the traffic:
// any one of them may match, so a backend can rotate its certificate.
export async function dial(url, { certificateHashes, signal, admissionURL, getChallenge } = {}) {
  signal?.throwIfAborted();
  const options = {};
  if (certificateHashes !== undefined) {
    if (!Array.isArray(certificateHashes) || certificateHashes.length === 0 ||
      certificateHashes.some(h => !(h instanceof Uint8Array) || h.length !== 32)) {
      throw new TypeError("certificateHashes must hold one or more 32-byte SHA-256 digests");
    }
    options.serverCertificateHashes = certificateHashes.map(value => ({ algorithm: "sha-256", value }));
  }
  if (getChallenge && !admissionURL) throw new TypeError("getChallenge requires admissionURL");
  if (admissionURL) url = await admittedURL(url, admissionURL, getChallenge, signal);
  signal?.throwIfAborted();
  const session = new WebTransport(url, options);
  // A handshake failure rejects both ready and closed. Callers await ready here.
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

// The details an endpoint last published at the relay whose admission
// origin is admissionURL: opaque bytes the endpoint signed, or null when the
// relay holds none for it. The caller verifies them before trusting them.
export async function details(admissionURL, id, { signal } = {}) {
  const api = new URL(admissionURL);
  if (api.protocol !== "https:" || api.username || api.password || !/^[a-z2-7]{52}$/.test(id)) {
    throw new TypeError("expected an HTTPS admission URL and an endpoint ID");
  }
  const response = await fetch(new URL("/v1/details/" + id, api), {
    method: "GET", mode: "cors", credentials: "omit", cache: "no-store",
    redirect: "error", referrerPolicy: "no-referrer", signal,
  });
  if (response.status === 404) return null;
  if (response.status !== 200) throw new Error("details lookup failed (HTTP " + response.status + ")");
  const body = new Uint8Array(await response.arrayBuffer());
  if (body.length === 0 || body.length > 4096) throw new Error("invalid details response");
  return body;
}

// Call once before running a Go or TinyGo Wasm module that imports pkg/browser.
export function install(options = {}) {
  globalThis.webDerpDial = (url, opts) => dial(url, { ...options, ...opts });
  globalThis.webDerpDetails = (admissionURL, id, opts) => details(admissionURL, id, opts);
}
