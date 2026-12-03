---
group: Guides
order: 40
nav: Native handoff
description: Exchange peer-to-peer WireGuard routes and connection credentials through 5-minute encrypted invitations without exposing them to the relay
---

# Native handoff

Outside a browser, two native programs do not need to send application traffic through the vagus QUIC relay. They can talk over a peer-to-peer WireGuard tailnet (direct UDP where reachable, or through Tailscale's free DERP relays behind NAT), and vagus only negotiates the start: native handoff seals one machine's tailnet route into a 5-minute encrypted invitation URL that the other machine redeems without revealing the route to the relay.

## Bootstrapping a peer-to-peer tailnet

The main reason to use native handoff is linking two machines behind NAT over a peer-to-peer WireGuard tailnet when the only channel between operators retains history (team chat, email, issue trackers, cloud-synced clipboards, or photographed QR codes).

In `plx`, every machine carries a peer-to-peer WireGuard route written `derp:tc…` (tailcat). Traffic goes direct when both machines can reach each other and falls back to Tailscale's free DERP relays when NAT blocks direct UDP, with no Tailscale account required. The route contains that machine's WireGuard public key, the tunnel's pre-shared key, and its DERP region. Because it includes a pre-shared key, the route is a live credential that must neither remain in chat history nor be readable by a public relay.

1. On machine A, `plx machine invite` calls `pkg/handoff` against a vagus relay to seal the `derp:tc…` route for 5 minutes and prints an invitation URL and a QR code.
2. You paste the link into chat or scan the QR code on machine B.
3. On machine B, `plx machine join '<link>'` resolves the invitation through the relay, decrypts the route locally, and dials the WireGuard tunnel.
4. Each machine approves the other before establishing the link.

The relay never sees the `derp:tc…` route or its pre-shared key. Once the tunnel is up, traffic flows over the tailnet without the vagus relay, and the link left in chat stops working after 5 minutes.

## Other uses

Native handoff works for any short-lived credential exchange between native programs over a channel that keeps history:

- **Pairing a phone:** A desktop program shows the invitation URL as a QR code. The phone app scans it to retrieve the service address and pairing token. A photo of the screen stops working after 5 minutes.
- **Passing a connection string:** An operator sends a database URL with credentials or an SSH host with its key fingerprint in team chat. The recipient's tool resolves the link immediately, while chat history keeps only an expired URL.

A route is 1 to 1,024 printable ASCII characters with no spaces. vagus treats it as opaque data. The participating programs define its format, and the recipient validates that the resolved route is safe to dial.

Native handoff is not authentication. Anyone holding the full invitation URL can redeem it repeatedly until it expires. The route should not grant access by itself. Programs must still authenticate each other when connecting, as `plx` does by requiring mutual approval before linking.

## Run the handoff service

Enable native handoff on a relay with `-native-handoff`. It shares the relay's HTTPS listener, certificate, and lifecycle with [browser admission](admission.md) when both are enabled:

```sh
vagus relay -public=:443 -control=:19451 -domain=relay.example.com \
  -https=:443 -allow-origins=https://app.example.com -native-handoff \
  -cert=control.pem -key=control.key
```

To enable native handoff without browser admission, pass `-https=:443 -native-handoff` and omit `-allow-origins`. Public QUIC routing remains open by route ID.

Browser admission uses `/v1/routes/<route-id>`. Native handoff offers and redemptions use `POST /v1/handoffs`. The handoff handler rejects any request containing an `Origin` header, blocking web pages from using it.

In Docker Compose, set `NATIVE_HANDOFF=true`: the HTTPS listener (`RELAY_HTTPS_LISTEN`, default `:19453`) is already on and published.

To run native handoff standalone without a relay:

```sh
vagus handoff serve -listen :8443 -cert service.pem -key service.key
```

## Offer and resolve a route

On the offering machine, pipe the route into `vagus handoff offer`:

```sh
printf '%s\n' "$route" | vagus handoff offer -relay https://handoff.example.com
```

The command prints an invitation URL. Deliver it over a private channel. On the receiving machine, pipe the invitation into `vagus handoff resolve`:

```sh
printf '%s\n' "$invitation" | vagus handoff resolve -relay https://handoff.example.com
```

The command prints the original route. Both commands output a connection capability to stdout. Keep the output private. `-relay` specifies the expected HTTPS origin, and `resolve` rejects invitations pointing to any other origin before sending a network request.

## Protocol flow

1. The issuer sends an empty `POST /v1/handoffs` over TLS (`Content-Type: application/octet-stream`).
2. The service returns a random 256-bit key and a ticket containing that key plus a 5-minute expiry, sealed under a random in-memory wrapping key held by the service process.
3. The issuer encrypts the route locally with AES-GCM using the returned key and binds the ticket as associated data. The ticket and ciphertext are encoded into the invitation URL's fragment.
4. The recipient posts only the fixed-size ticket to `/v1/handoffs`. The service unseals it, checks the expiry, and returns the key. The recipient decrypts the route locally.

Neither HTTP request carries the route, and HTTP redirects are rejected.

An invitation can be redeemed multiple times until it expires or the service restarts. Expiry does not revoke access or authenticate peers: anyone holding the invitation URL can recover the route before expiry, so peers must authenticate each other when connecting. Once the route is resolved, the handoff service is no longer involved.

Tickets are bound to the process that issued them. After a service restart or origin change, reissue any unredeemed invitations. Behind a load balancer, redemption requests must reach the same process that issued the ticket.

## Embed the Go package

Module `neuroplast.io/vagus/pkg/handoff` depends only on the Go standard library:

```go
invitation, err := handoff.Offer(ctx, client, origin, route)
route, err := handoff.Resolve(ctx, client, origin, invitation)
```

Set a deadline on `ctx`. Passing a `nil` client uses `http.DefaultClient`. Read `origin` from trusted configuration, never from the invitation URL. To mount handoff inside your own HTTPS server, register `handoff.NewServer()` at `handoff.Path`. Embedded relays enable it via `relay.Options.NativeHandoff`, with `relay.Options.HTTPS` set.
