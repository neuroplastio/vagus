---
group: Guides
order: 20
nav: Browser admission
description: let only your own web pages open routes
---

# Browser route admission

Use protected mode when the relay should issue routes only to pages on an operator-controlled list of origins. It applies to every connector on that relay. With admission disabled, the relay routes by stable endpoint ID. Connectors and their outbound protocol work with either mode.

**Admission makes routing ticket-only, for every client.** With `-allow-origins` set, the relay opens a route only for an HTTP/3 client that dials `<ticket>.<route-id>.<domain>` from the address the ticket was issued to. A dial to `<route-id>.<domain>`, including from a native client such as `quic-echo` or your own Go program, is dropped without an answer and looks like a timeout. Run native clients against a relay without `-allow-origins`. The relay reports these drops only at debug level (`vagus relay -debug`), as one line every ten seconds with a count.

## Run the relay

In the [Compose example](../examples/compose/docker-compose.yaml), the relay already publishes HTTPS on TCP 443. Set `ADMISSION_ORIGINS` to enable ticket-only routing, then start the relay.

```sh
export RELAY_DOMAIN=relay.example.com
export ADMISSION_ORIGINS=https://app.example.com,https://admin.example.com
docker compose up -d relay
```

Set `CONTROL_CERT` and `CONTROL_KEY` as described in the [operations guide](operations.md#docker-compose). The relay presents this certificate on the HTTPS admission listener as well as the connector control listener. For example, use `control.relay.example.com` for both. Browsers must trust the admission HTTPS certificate through normal PKI. Expose TCP 443 to browsers alongside the public UDP port. Forward both directly to the same relay instance and preserve the client source IP. The relay uses the socket peer address and ignores forwarded IP headers. A CDN terminating admission HTTPS or different IPv4/IPv6 paths can break IP binding.

Configure DNS to resolve `<ticket>.<endpoint-id>.<domain>` to the relay. Verify a two-label hostname with your DNS provider. A wildcard DNS record under the endpoint ID works. Application TLS still terminates at the backend, which must accept that SNI and HTTP authority. A pinned leaf (`vagus connect -leaf-dir`) needs nothing more, since a pin doesn't depend on the name; a client that opts out of pinning needs a trusted certificate for `*.<endpoint-id>.<domain>`. Keep the admission HTTPS private key at the relay.

CLI deployments add `-admission=:19453 -allow-origins=https://app.example.com`. Optional `-admission-rate=N` controls attempts per minute per IPv4 address or IPv6 /64. Use exact serialized origins (scheme, hostname and non-default port), with no paths, trailing slash or wildcards. HTTP loopback origins are supported for development. Embedders can pass a TCP listener and `relay.Admission` to `relay.ServeAdmitted`.

## Connect a page

Pass the stable backend URL as before. The client preserves its path, port and query, obtains a fresh ticket for each dial, and opens WebTransport using the issued hostname.

```js
import { dial } from "./client.mjs";

const session = await dial(backendURL, {
  relayURL: "https://control.relay.example.com",
  admission: true,
  signal,
});
```

`dial` fetches the route's statement from the same origin, checks it, and pins the service's leaf, as without admission ([Browser client](browser.md#pinning)). For TinyGo, call `browser.Dial(ctx, backendURL, browser.Options{RelayURL: relayURL, Admission: true})`, or configure every dial at startup with `install({ relayURL, admission: true })`. If the page uses a Content Security Policy, its `connect-src` must allow the relay's HTTPS origin and the routed WebTransport destinations, and `'unsafe-webtransport-hashes'` for the pin.

## Statements

The relay serves each route's statement at `GET /v1/statements/<route-id>` on every HTTPS listener, with or without admission, to any origin (`Access-Control-Allow-Origin: *`) and under a limit of its own of 120 reads a minute per IPv4 address or IPv6 /64. A statement proves itself, so the relay checks no origin for it. See [Security](security.md#pinning-the-route-id-authenticates-the-service).

## How a ticket works

1. The browser sends a CORS POST to `/v1/routes/<endpoint-id>` on the HTTPS listener. The relay compares the browser's Origin to its configured list and requires Fetch Metadata for a programmatic CORS request. A CORS preflight can grant permission to send the POST and never issues a ticket.
2. For an attached endpoint, the relay returns HTTP 201 and a random 128-bit hex label. The response is non-cacheable. Each ticket is bound to the exact source IP and the current connector attachment. It expires in 30 seconds or when that connector disconnects.
3. On UDP, an unknown source IP without an outstanding ticket is dropped before Initial decryption. For a new route, the relay checks that the ClientHello offers HTTP/3 and that the SNI matches the ticket and endpoint. The first accepted opening consumes the ticket under lock. A stable hostname alone cannot open a protected route.
4. The resulting route carries encrypted traffic for the admitted UDP tuple. Idle routes expire after two minutes. The ticket timeout only limits opening the route. An active session can continue beyond it.

The relay allows eight outstanding tickets per IP, 4,096 outstanding tickets and 4,096 rate-limit buckets in total. The default issuance rate is 30 attempts per minute per source bucket. A 429 indicates temporary capacity or rate pressure. Users sharing a NAT share its IPv4 allowance. Mobile address changes require a fresh dial. Fetch Metadata and the HTTP/3 offer filter ordinary clients but can be supplied by native software. A valid admission authorizes a UDP route to one backend. The backend remains responsible for checking the WebTransport Origin and authenticating application users. [Fetch Metadata](https://www.w3.org/TR/fetch-metadata/)

## Optional Turnstile verification

Operators wanting a stronger barrier to automated clients can provision a Cloudflare Turnstile widget for the allowed page hostnames. Mount the widget secret read-only and add `-turnstile-secret-file=/run/secrets/turnstile` to the relay command. Keep the public site key in the page. A configured verifier must succeed on every issuance. Cloudflare receives the challenge token and client IP. The default setup makes no verification requests.

Render or execute a widget in the page for each dial. Use `action: "vagus_route"` and set `cData` to the requested endpoint ID. Return its fresh token from the browser client's `getChallenge(endpointID, signal)` callback. For example, if the page provides an element named `challenge`, has loaded Turnstile in explicit-render mode, and opens one session at a time:

```js
async function getChallenge(endpointID, signal) {
  signal?.throwIfAborted();
  let widget;
  let abort;
  try {
    return await new Promise((resolve, reject) => {
      abort = () => reject(signal.reason);
      signal?.addEventListener("abort", abort, { once: true });
      widget = turnstile.render("#challenge", {
        sitekey: PUBLIC_SITE_KEY,
        action: "vagus_route",
        cData: endpointID,
        callback: resolve,
        "error-callback": () => reject(new Error("Challenge failed")),
        "expired-callback": () => reject(new Error("Challenge expired")),
      });
    });
  } finally {
    signal?.removeEventListener("abort", abort);
    if (widget !== undefined) turnstile.remove(widget);
  }
}
```

Pass `{ relayURL, admission: true, getChallenge }` to `install` for TinyGo or include them in a JavaScript `dial`. The relay calls Siteverify with a four-second timeout and checks success, page hostname, action and endpoint ID. Timeouts and invalid responses deny admission. There is a 32-call concurrency limit. This raises the cost of non-web use; someone operating an allowed browser may still obtain a route. [Cloudflare server-side verification](https://developers.cloudflare.com/turnstile/get-started/server-side-validation/)
