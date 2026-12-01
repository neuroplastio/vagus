# Native tailcat handoff

Native peers exchange a short-lived invitation over HTTPS, then connect
through tailcat. Enable this optional feature on the relay process with
`-native-handoff`. For an existing browser admission deployment, adding
that flag shares its HTTPS listener, certificate and renewal lifecycle.

```sh
web-derp relay -public=:443 -control=:19451 -domain=relay.example.com \
  -https=:443 -allow-origins=https://app.example.com -native-handoff \
  -cert=control.pem -key=control.key -turnstile-secret-file=turnstile.secret
```

Browser tickets use `/v1/routes/<id>`; native offers and redemptions use
`POST /v1/handoffs/tailcat`. Browser origins and Turnstile still apply to
browser admission. The native handler rejects requests with an Origin header.
For an open QUIC relay with native handoff only, use `-https=:443 -native-handoff`
and omit the browser admission flags. This leaves public QUIC routing open.
The existing `-admission` flag continues to require `-allow-origins`.

In Compose, set `NATIVE_HANDOFF=true` and enable the existing HTTPS TCP
port mapping. When enabling handoff alone, set `RELAY_HTTPS_LISTEN=:19453`.
For a dedicated listener or an existing installation, the standalone command
`web-derp handoff serve -listen :19451 -cert control.pem -key control.key`
continues to serve the same protocol.

With a native listener already running, send its `tailnet:tc…` route to
`web-derp handoff offer -relay https://control.example` on stdin.
Privately deliver the resulting URL. On the other machine, feed that URL to
`web-derp handoff resolve -relay https://control.example` on stdin.
Give the returned route to the native application's existing connector.
Stdout from both commands contains a connection capability. Keep it private.
The existing native application owns identity verification and trust.

The issuer requests a random 256-bit offer key over TLS. The service returns
the key and an authenticated ticket containing that key and a five-minute
expiry, sealed with a random per-process key. The issuer encrypts the route
locally using AES-GCM with the ticket as associated data. Ticket and ciphertext
travel together in the URL fragment. On redemption, the recipient posts only
the fixed-size ticket to the configured HTTPS origin. It decrypts locally.
Neither HTTP request contains the native route. Redirects are refused.

An invitation can be resolved again until expiry or a service restart. An
already recovered route follows the native transport's lifetime. Expiry is
not revocation or pairing approval. After the handoff the peers dial through
their native tailcat transport, which can upgrade its initial DERP path to
direct UDP. The handoff service can go offline with an established link running.

## Embed in a native client

The standalone module `neuroplast.io/web-derp/pkg/handoff` provides
`handoff.Offer(ctx, client, origin, route)` and
`handoff.Resolve(ctx, client, origin, invitation)`. Both return
`(string, error)`. Set a context deadline; a nil client uses
`http.DefaultClient`. Obtain the expected origin from local configuration.
Pass a resolved route to the native application's existing authenticated
transport. For Go applications embedding the relay, enable
`relay.HTTPSOptions.NativeHandoff` when calling `relay.ServeHTTPS`.

Tickets belong to the issuing process. During a restart or a move to a new
origin, issue a fresh invitation for any unredeemed offer. Behind a load
balancer, redemption must reach the process that issued the ticket.
