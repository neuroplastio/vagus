# Self-hosting a relay

This guide runs a vagus relay on a server of your own and puts a service
behind it. It uses `relay.example.com` as the relay's domain: replace it with
yours everywhere.

You need:

- **A server** with a public IP address, Linux with systemd 250 or newer, and
  UDP open to it. Any small VPS does: the relay forwards packets and keeps
  little state.
- **A domain** where you can add DNS records.
- **Go 1.27** to build vagus, on the server or anywhere you can copy a binary
  from.

The relay needs no database and keeps nothing on disk but its certificate.

## 1. DNS

Add two records, both pointing to the server's address (an `A` record, and an
`AAAA` record if it has IPv6):

| Name | Purpose |
| --- | --- |
| `control.relay.example.com` | Connectors dial it, and its certificate authenticates the relay |
| `*.relay.example.com` | Clients reach each service at `<route-id>.relay.example.com` |

The route ID is 52 characters derived from a connector's key, so every
service has its own name under the wildcard.

## 2. Install vagus

Each release is a signed build on `pkg.neuroplast.io` for Linux and macOS,
amd64 and arm64. Its installer checks the signature with nothing but `curl`
and `ssh-keygen`, against a key you give it from your own copy, never from the
server:

```sh
curl -fsSO https://pkg.neuroplast.io/engram/install.sh
ENGRAM_PROJECT=vagus \
ENGRAM_SIGNERS='release@neuroplast.io namespaces="engram" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDCsEZcn1tiubvKQzEVs5pJ4QVXoFmSDtO+k6SdetUdf' \
  sh install.sh vagus ./bin
sudo install -m 0755 ./bin/vagus /usr/local/bin/vagus
```

The key above is the release key; the repository's release workflow pins the
same one. Or build from source with Go 1.27:

```sh
go install neuroplast.io/vagus/cmd/vagus@latest
sudo install -m 0755 "$(go env GOPATH)/bin/vagus" /usr/local/bin/vagus
```

The container image is `ghcr.io/neuroplastio/vagus`, with build provenance;
see [Docker Compose](operations.md#docker-compose).

## 3. The relay's certificate

Connectors check the relay's certificate against their system roots, so a
public certificate for `control.relay.example.com` means they need no extra
configuration. With [certbot](https://certbot.eff.org), and TCP port 80 open
while it runs:

```sh
sudo certbot certonly --standalone -d control.relay.example.com
```

The relay reads its certificate only when it starts. Restart it after each
renewal with a deploy hook:

```sh
sudo tee /etc/letsencrypt/renewal-hooks/deploy/vagus-relay <<'EOF'
#!/bin/sh
systemctl try-restart vagus-relay.service
EOF
sudo chmod 0755 /etc/letsencrypt/renewal-hooks/deploy/vagus-relay
```

A restart drops every connector's link. Connectors under a supervisor (step
6) reconnect within seconds, and clients' QUIC connections through the relay
end and must be opened again.

If you'd rather not use a public certificate, issue one from your own CA and
pass that CA to each connector with `-ca`.

## 4. Firewall

Open these to the server:

| Port | Protocol | Who | Purpose |
| --- | --- | --- | --- |
| 443 | UDP | everyone | Clients' QUIC (`-public`) |
| 19451 | UDP | your connectors | Connectors' links (`-control`) |
| 80 | TCP | everyone, during renewal | certbot's HTTP challenge |
| 443 | TCP | everyone | Only with [browser admission](admission.md) or [native handoff](native-handoff.md) |

With `ufw`:

```sh
sudo ufw allow 443/udp
sudo ufw allow 19451/udp
sudo ufw allow 80/tcp
```

**The relay admits any connector that can reach its control port.** A
connector can only claim the name its own key derives, so it can't take over
your services, but it can use your relay's bandwidth. For a relay only your
services use, allow 19451 from their addresses alone:

```sh
sudo ufw allow from 203.0.113.7 to any port 19451 proto udp
```

## 5. Run the relay

Write the unit to `/etc/systemd/system/vagus-relay.service`:

```ini
[Unit]
Description=vagus relay
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/vagus relay \
  -public 0.0.0.0:443 \
  -control 0.0.0.0:19451 \
  -domain relay.example.com \
  -cert %d/control.pem \
  -key %d/control.key
LoadCredential=control.pem:/etc/letsencrypt/live/control.relay.example.com/fullchain.pem
LoadCredential=control.key:/etc/letsencrypt/live/control.relay.example.com/privkey.pem
DynamicUser=yes
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
Restart=on-failure
RestartSec=2s

[Install]
WantedBy=multi-user.target
```

`LoadCredential` hands the relay a copy of the root-only certificate files,
at `%d`, so it runs as an unprivileged user that systemd makes for it. Port 443 needs
`CAP_NET_BIND_SERVICE` and nothing more. Start it:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now vagus-relay.service
journalctl -u vagus-relay -f
```

## 6. Put a service behind it

On the machine that runs your service, which needs no inbound ports at all,
make the connector's identity once:

```sh
sudo install -d -m 0700 /etc/vagus
id=$(sudo vagus keygen -out /etc/vagus/endpoint.pem)
echo "$id.relay.example.com"
```

The key is the name: back it up, and keep it secret. Whoever holds it can
claim the name whenever your connector is offline.

Then run the connector beside a QUIC service listening on `127.0.0.1:4443`, as
`/etc/systemd/system/vagus-connect.service`:

```ini
[Unit]
Description=vagus connector
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/vagus connect \
  -relay control.relay.example.com:19451 \
  -identity %d/endpoint.pem \
  -backend 127.0.0.1:4443
LoadCredential=endpoint.pem:/etc/vagus/endpoint.pem
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
Restart=always
RestartSec=2s

[Install]
WantedBy=multi-user.target
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now vagus-connect.service
journalctl -u vagus-connect
```

It logs `admitted <route-id>` once the relay holds its name. A connector exits
when its link drops; systemd restarts it, and it claims the same name again.
A Go service can embed the connector instead: see
[Go integration](go-integration.md).

## 7. The service's own certificate

Clients check your service's certificate against
`<route-id>.relay.example.com`. The relay never sees it, so it comes from you,
not from the relay. Since the relay forwards only UDP, an HTTP challenge on
TCP can't reach your service. Pick one of:

- **A DNS challenge.** Request a certificate for
  `<route-id>.relay.example.com` from Let's Encrypt with a DNS-01 challenge,
  through your DNS provider's certbot or lego plugin. Browsers and ordinary
  clients then trust it with no configuration.
- **Pinning.** A self-signed certificate whose SHA-256 hash the client knows
  in advance. Browsers accept it for WebTransport when it is ECDSA and valid
  for 14 days or less, so rotate it at least that often and deliver new hashes
  over a channel you trust. See [Browser client](browser.md).
- **Your own CA,** for clients you configure yourself.

Don't use a wildcard certificate for `*.relay.example.com` on a service if
others' services share the relay: it would let your service answer for theirs.

## 8. Check it

The [echo example](../examples/quic-echo) works across the internet as it does on
one machine. Install it where you need it:

```sh
go install neuroplast.io/vagus/examples/quic-echo@latest
```

On the service's machine, in place of your own service:

```sh
quic-echo serve -listen 127.0.0.1:4443 -domain relay.example.com -cert-out echo.pem
```

Copy `echo.pem` to any other machine and dial through the relay:

```sh
quic-echo dial -via relay.example.com:443 -name "$id.relay.example.com" -ca echo.pem hello
```

It prints `hello`. If it times out, check in this order: the connector logged
`admitted`, UDP 443 reaches the relay, `$id.relay.example.com` resolves to it,
and the client sends that name (without Encrypted ClientHello). The
[local setup guide](local-setup.md#troubleshooting) has more.

## 9. Keep it running

- **Upgrades.** Before 1.0, a minor version may change the wire. Upgrade the
  relay and its connectors to the same version together.
- **Limits.** A relay holds up to 1,024 connectors and 1,024 client routes,
  and drops a route after two minutes without traffic. The
  [operations guide](operations.md#built-in-limits-and-operational-constraints)
  lists every limit.
- **Floods.** Spoofed QUIC Initials can fill the relay's tables. Rate-limit
  UDP at your provider's edge if your relay is a target.
- **Logs.** The relay logs to stderr through Go's `log/slog`: failed
  admissions at debug level, oversize datagrams once per link as a warning.

## Next

- [Browser admission](admission.md) lets only pages from your own origins open
  routes, with optional Cloudflare Turnstile.
- [Native handoff](native-handoff.md) passes routes between programs through
  the relay's HTTPS listener.
- [Security and threat model](security.md) says what the relay, the network
  and the other connectors can and can't do.
