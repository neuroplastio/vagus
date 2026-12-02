---
group: Guides
order: 40
nav: Native handoff
description: give another program an address or connection string through a link that expires in five minutes, without the service seeing it
---

# Native handoff

Two native programs (not browsers) often need to pass each other a route: an
address, a connection string, a peer-to-peer token. Handoff lets one program
turn its route into a short-lived invitation URL and lets the other redeem it,
while the service in the middle never sees the route.

A route is 1 to 1,024 printable ASCII characters without spaces. vagus does
not read it: the programs decide what it means, and the recipient checks that
it is a route it knows how to dial.

## When to use it

Use handoff when one program has to tell another how to reach it, and the
only channel between the people running them keeps what it carries: a team
chat, an email, a ticket, a QR code someone photographs, a clipboard synced
to the cloud. Paste the route there and it stays readable for as long as the
channel keeps it. Send an invitation instead, and the channel keeps a link
that stopped working five minutes after it was made.

A pastebin with an expiry would do that too, but the pastebin reads what you
paste. The handoff service never sees the route, so you can use a service
run by someone you don't trust with it, such as a public relay.

- **Linking a machine ssh can't reach.** A program on one machine offers its
  peer-to-peer endpoint (an address and a public key) and prints the
  invitation; you paste it into the same program on the other machine, which
  resolves it and dials. plx works this way: `plx machine invite` on one
  machine, `plx machine join <link>` on the other.
- **Pairing a phone.** A desktop app shows the invitation as a QR code. The
  phone app scans it and gets the service's address and a pairing token. A
  photo of the screen is useless five minutes later.
- **Passing a connection string.** An operator gives a colleague a database
  URL with its password, or an SSH host with its key fingerprint, through the
  team's chat. The colleague's tool resolves the link at once. The chat's
  history keeps only the expired link.

Handoff isn't authentication. Anyone who holds the whole invitation can
redeem it, as many times as they like, until it expires. So the route
shouldn't be the only thing that lets someone in: the programs still
authenticate each other when they connect. In plx, each machine has to
approve the other before they link.

## Run the service

Enable handoff on a relay with `-native-handoff`. It shares the relay's HTTPS
listener, certificate and lifecycle with [browser admission](admission.md) when
both are on:

```sh
vagus relay -public=:443 -control=:19451 -domain=relay.example.com \
  -https=:443 -allow-origins=https://app.example.com -native-handoff \
  -cert=control.pem -key=control.key
```

For handoff alone, use `-https=:443 -native-handoff` and leave out the browser
admission flags. Public QUIC routing then stays open, as it is without
admission.

Browser tickets use `/v1/routes/<id>`. Offers and redemptions use
`POST /v1/handoffs`. The handoff handler refuses requests that carry an
Origin header, so a web page cannot use it.

In Compose, set `NATIVE_HANDOFF=true`; the HTTPS port is already published.
For handoff alone, also set `RELAY_HTTPS_LISTEN=:19453`.

To run handoff without a relay, on a listener of its own:

```sh
vagus handoff serve -listen :8443 -cert service.pem -key service.key
```

## Hand a route over

On the first machine, send the route to `vagus handoff offer` on stdin:

```sh
printf '%s\n' "$route" | vagus handoff offer -relay https://handoff.example.com
```

It prints an invitation URL. Deliver it privately, then on the other machine:

```sh
printf '%s\n' "$invitation" | vagus handoff resolve -relay https://handoff.example.com
```

It prints the route. Both commands write a connection capability to stdout:
keep it private. `-relay` is the origin the recipient expects; `resolve`
refuses an invitation from any other origin before it sends a request.

## How it works

1. The issuer asks the service for a key, over TLS, with an empty POST.
2. The service returns a random 256-bit key and a ticket: that key and a
   five-minute expiry, sealed with a random key the service holds in memory.
3. The issuer encrypts the route locally with AES-GCM, using the ticket as
   associated data. Ticket and ciphertext travel together in the
   invitation's URL fragment.
4. The recipient posts only the fixed-size ticket. The service opens it,
   checks the expiry and returns the key. The recipient decrypts locally.

Neither request carries the route. Redirects are refused.

An invitation can be redeemed again until it expires or the service restarts.
Expiry is not revocation or approval: anyone who holds the whole invitation
can recover the route until then, so the programs authenticate each other
when they connect. The service can go away once the route is handed over.

Tickets belong to the process that issued them. After a restart or a move to
a new origin, issue a fresh invitation for any that wasn't redeemed. Behind a
load balancer, a redemption must reach the process that issued its ticket.

## Embed it

The module `neuroplast.io/vagus/pkg/handoff` uses only the standard library:

```go
invitation, err := handoff.Offer(ctx, client, origin, route)
route, err := handoff.Resolve(ctx, client, origin, invitation)
```

Set a deadline on `ctx`. A nil client uses `http.DefaultClient`. Take `origin`
from your own configuration, never from the invitation. To serve handoff
inside your own HTTPS server, mount `handoff.NewServer()` at `handoff.Path`;
a Go program embedding the relay sets `relay.HTTPSOptions.NativeHandoff`.
