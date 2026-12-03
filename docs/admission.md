---
group: Guides
order: 20
nav: Browser admission
description: Restrict relay routing to allowed web origins using single-use HTTPS tickets and optional Turnstile verification
---

# Browser admission

Enable browser admission when a relay must issue routes only to pages served from an operator-controlled list of origins. Browser admission applies to every connector on that relay. With admission disabled, the relay routes directly by `<route-id>.<domain>`. Connectors and the control link work unchanged in either mode.

**Enabling `-allow-origins` makes routing ticket-only for every client.** The relay opens a route only for an HTTP/3 client dialing `<ticket>.<route-id>.<domain>` from the IP address that received the ticket. Any dial directly to `<route-id>.<domain>`, including from native clients such as `quic-echo` or Go programs, is dropped without a response and times out. Run native clients against a relay without `-allow-origins`. With `-debug`, the relay logs a count of dropped unticketed Initials at most once every 10 seconds.

## Relay configuration

In the [Compose example](../examples/compose/docker-compose.yaml), the relay already exposes HTTPS on TCP port `443`. Set `ADMISSION_ORIGINS` to enable ticket-only routing:

```sh
export RELAY_DOMAIN=relay.example.com
export ADMISSION_ORIGINS=https://app.example.com,https://admin.example.com
docker compose up -d relay
```

Configure `CONTROL_CERT` and `CONTROL_KEY` as shown in [Docker Compose](operations.md#docker-compose). The relay uses this certificate on both the HTTPS listener and the connector control listener (for example `control.relay.example.com`). Browsers must trust the relay certificate through normal Web PKI.

Expose TCP `443` alongside the public UDP port, forward both directly to the same relay process, and preserve the client's source IP address. The relay binds tickets to the TCP socket peer address and ignores forwarded IP headers. Terminating HTTPS behind a CDN or routing TCP and UDP over different IPv4/IPv6 paths breaks IP binding.

Configure DNS so `<ticket>.<route-id>.<domain>` resolves to the relay. Verify two-label wildcard resolution with your DNS provider. A wildcard record under `<route-id>.<domain>` also works. Application TLS still terminates at the service, which must accept the ticketed SNI and HTTP authority. A pinned leaf (`vagus connect -leaf-dir`) needs no hostname match. A client that opts out of pinning requires a CA-trusted certificate covering `*.<route-id>.<domain>`. Keep the relay's HTTPS private key on the relay host.

For CLI deployments, pass `-admission=:19453 -allow-origins=https://app.example.com` (or combine `-https` with `-allow-origins`). Set `-admission-rate=N` to override the default limit of 30 attempts per minute per IPv4 address or IPv6 `/64`. Origins must be exact serialized origins (scheme, hostname, and non-default port) with no paths, trailing slashes, or wildcards. HTTP loopback origins (`http://localhost`, `http://127.0.0.1`, `http://[::1]`) are allowed for local development. Embedded Go relays set `relay.Options.HTTPS` to a TCP listener and `relay.Options.Admission`.

## Browser client usage

Pass the service's stable URL (`https://<route-id>.<domain>/...`) to `dial`. The browser client preserves the path, port, and query string, fetches a fresh ticket for each dial, and opens WebTransport to `<ticket>.<route-id>.<domain>`:

```js
import { dial } from "./client.mjs";

const session = await dial(backendURL, {
  relayURL: "https://control.relay.example.com",
  admission: true,
  signal,
});
```

`dial` fetches the route's statement from `relayURL`, verifies it, and pins the service's leaf certificate as described in [Pinning](browser.md#pinning). In TinyGo, call `browser.Dial(ctx, backendURL, browser.Options{RelayURL: relayURL, Admission: true})`, or set defaults at startup with `install({ relayURL, admission: true })`. If the page sends a Content Security Policy, include the relay's HTTPS origin, the WebTransport destinations, and `'unsafe-webtransport-hashes'` in `connect-src`.

## Statements

Every relay HTTPS listener serves each route's statement at `GET /v1/statements/<route-id>`, whether or not browser admission is enabled. Statement responses set `Access-Control-Allow-Origin: *` and enforce a separate rate limit of 120 reads per minute per IPv4 address or IPv6 `/64`. Because statements are self-authenticating, the relay does not check the `Origin` header for them. See [Certificate pinning](security.md#certificate-pinning).

## Ticket lifecycle

1. The browser sends a CORS `POST` to `/v1/routes/<route-id>` on the relay's HTTPS listener. The relay checks `Origin` against `-allow-origins` and requires [Fetch Metadata](https://www.w3.org/TR/fetch-metadata/) (`Sec-Fetch-Mode: cors` and `Sec-Fetch-Dest: empty`). CORS `OPTIONS` preflight requests authorize the `POST` and never issue a ticket.
2. If the connector is attached, the relay responds with HTTP `201` (`Cache-Control: no-store`) and a random 128-bit hex label, with the route's statement in standard base64 in a `Vagus-Statement` header when the connector has published one. The browser client pins from that statement and fetches `/v1/statements/<route-id>` only when the header is missing. The ticket is bound to the client's source IP address and the current connector attachment. It expires after 30 seconds or when that connector disconnects.
3. On the public UDP socket, packets from an unknown source IP with no outstanding ticket are dropped before QUIC Initial decryption. For a new route, the relay verifies that the `ClientHello` offers HTTP/3 (`h3`) and that the SNI matches `<ticket>.<route-id>.<domain>`. The first valid opening consumes the ticket under lock. Dialing `<route-id>.<domain>` without a ticket never opens a route.
4. Once opened, the route forwards encrypted traffic for that client UDP tuple. Idle routes expire after 2 minutes. The 30-second ticket lifetime applies only to opening the route. Active sessions continue past it.

Limits: 8 outstanding tickets per IP, 4,096 outstanding tickets total, and 4,096 rate-limit buckets total. The default issuance rate is 30 attempts per minute per IPv4 address or IPv6 `/64`. HTTP `429` indicates rate or capacity pressure, and `503` with `Retry-After: 60` a relay short of memory. Clients behind a shared NAT share one IPv4 allowance, and mobile IP changes require a new dial. Fetch Metadata and the `h3` ALPN filter casual non-browser clients but can be forged by custom native clients. Admission authorizes a UDP route to one service. The service remains responsible for checking WebTransport `Origin` headers and authenticating application users.

## Passes for known clients

A route can vouch for its own clients, such as paired devices, so they skip the challenge. The service signs a pass with its identity key, `pin.SignPass(identity, clientKey, notBefore, notAfter)`, for a client's Ed25519 public key, and hands it to the client over its own channel. The client keeps its private key to itself, in a browser as a non-extractable WebCrypto key.

The client asks for a ticket with a `POST` whose body (`Content-Type: application/vnd.vagus.admission+msgpack`, at most 512 bytes) holds the pass, the time, and the client key's signature over that time and the host it dials, `<route-id>.<domain>` ([format](protocol.md#passes)). The relay issues a ticket without a challenge if:

- the route's identity key signed the pass, and the pass is valid now;
- the client key signed the request for this relay's domain, within 2 minutes of the relay's clock;
- the relay hasn't taken a request with that client key and time before; and
- the client key has made fewer than 10 such requests in the past minute.

A refused pass gets HTTP `401`, or `429` past the client key's allowance or the table's (4,096 client keys, at most 1,024 for one route), and the browser client asks again with the challenge. After a `401`, a client whose clock is more than a minute off the relay's `Date` signs once more on the relay's time. The `Origin` check, Fetch Metadata, the per-address rate, and the ticket limits apply as without a pass.

```js
const session = await dial(backendURL, {
  relayURL: "https://control.relay.example.com",
  admission: true,
  pass,                                  // from the service
  signAdmission: m => crypto.subtle.sign("Ed25519", clientKey.privateKey, m).then(s => new Uint8Array(s)),
  getChallenge,                          // if the pass is refused
});
```

In TinyGo, set `browser.Options.Pass` and `SignAdmission`. A pass only skips the challenge: the service still decides what the client may do once connected, so revoking a client means refusing it there and issuing it no new pass. A pass shows the relay a client key that stays the same across the client's requests, so the relay can link them across addresses and networks.

## Clearances after a challenge

A relay that asks a challenge also remembers a page that passed one. With the challenge, the page may send an Ed25519 public key of its own in a `Vagus-Clearance-Key` header (standard base64). The relay answers the ticket with a clearance for that key in a `Vagus-Clearance` header. A clearance is the key, a validity window, and the relay's HMAC over them and the page's `Origin`. The page presents it exactly as it would a route's pass, signing each request with its key, and skips the challenge:

- for any route at that relay, from the same origin;
- for 12 hours (`relay.Admission.ClearanceLifetime`);
- until the relay restarts, since the HMAC key lives only in its memory.

The same per-key allowance, replay check and table apply as for passes, with one origin's clearances held to 1,024 client keys, as one route's passes are.

```js
const session = await dial(backendURL, {
  relayURL, admission: true, getChallenge,
  clearanceKey: publicKeyBytes,          // 32 bytes, from a non-extractable key pair
  onClearance: c => store(c),            // present it as `pass` next time
  signAdmission,
});
```

In TinyGo, set `browser.Options.ClearanceKey`, `OnClearance` and `SignAdmission`. With `SignAdmission` set, a dial that falls back to the WebSocket presents the clearance it just received there, so a dial asks at most one challenge. A clearance, like a pass, shows the relay a key that stays the same across the page's requests while it lasts.

## Turnstile verification

To raise the cost of automated clients, configure a Cloudflare Turnstile widget for your allowed page hostnames. Mount the widget secret file read-only on the relay host and pass `-turnstile-secret-file=/run/secrets/turnstile`. Place the public site key in your web page. When configured, every ticket request must pass Turnstile verification. Cloudflare receives the challenge token and client IP. When unconfigured, the relay makes no outbound verification requests.

Render or execute the widget in the page for each dial with `action: "vagus_route"` and `cData` set to the route ID. Return the token from the `getChallenge(endpointID, signal)` callback. For a page with a `#challenge` container, Turnstile loaded in explicit-render mode, and one dial at a time:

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

Pass `{ relayURL, admission: true, getChallenge }` to `install` for TinyGo or to `dial` in JavaScript. The relay calls Cloudflare [Siteverify](https://developers.cloudflare.com/turnstile/get-started/server-side-validation/) with a 4-second timeout and checks `success`, page hostname, `action`, and `cData` (the route ID). Timeouts and mismatches deny admission. Concurrent verification calls are capped at 32. Turnstile increases the cost of non-browser automation, though an attacker driving an allowed browser can still request a route.
