# Native tailcat handoff (opt-in spike)

A separate HTTPS service introduces native peers. Start it explicitly with
`web-derp handoff serve -listen :19451 -cert fullchain.pem -key privkey.pem`.
This uses TCP. The browser relay and its connector keep their existing UDP
listeners and browser admission policy. The native service has no UDP sockets,
forwarding backend, route directory, accounts or Turnstile credential.

With a native listener already running, send its `tailnet:tc…` route to
`web-derp handoff offer -relay https://control.example:19451` on stdin.
Privately deliver the resulting URL. On the other machine, feed that URL to
`web-derp handoff resolve -relay https://control.example:19451` on stdin.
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
