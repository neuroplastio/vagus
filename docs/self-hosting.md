---
group: Start
order: 20
nav: Self-hosting
description: Deploy a vagus relay with Docker Compose on a public Linux server and attach a service behind it
---

# Self-hosting

Deploy a vagus relay with Docker Compose on a Linux server and attach a private service behind it. Replace `relay.example.com` with your own domain throughout.

Requirements: a Linux server with a public IP, Docker with Compose, open UDP and HTTPS ports, and a DNS zone where you can create `A`, `AAAA`, and `CAA` records. The relay needs no database and stores nothing on disk besides its TLS certificate and key.

For a bare-metal binary and systemd setup, see [Operations](operations.md#binary-and-systemd). For a full cloud VM walkthrough, see [AWS Lightsail](aws-lightsail.md).

## 1. DNS

Create two records for the relay's IPv4 address (`A`) and, if available, IPv6 address (`AAAA`):

| Name | Purpose |
| --- | --- |
| `control.relay.example.com` | Connectors and browsers connect here; the relay's TLS certificate covers this name |
| `*.relay.example.com` | Clients reach each service at `<route-id>.relay.example.com` |

Each service gets a unique route ID derived from its connector's identity key.

## 2. Get the relay certificate

Connectors verify the relay certificate against the system root store by default, so a publicly trusted certificate for `control.relay.example.com` avoids distributing a custom CA. With [certbot](https://certbot.eff.org) and TCP port 80 open:

```sh
sudo certbot certonly --standalone -d control.relay.example.com
```

The relay reads its certificate at startup only. Add a certbot deploy hook to restart the relay container after renewal (replace `/srv/vagus` with the directory containing your `docker-compose.yaml`):

```sh
sudo tee /etc/letsencrypt/renewal-hooks/deploy/vagus-relay <<'EOF'
#!/bin/sh
docker compose -f /srv/vagus/docker-compose.yaml restart relay
EOF
sudo chmod 0755 /etc/letsencrypt/renewal-hooks/deploy/vagus-relay
```

Restarting drops active control links and client sessions; connectors reconnect within a few seconds.

Never use a wildcard certificate on the relay. The relay certificate must cover only the relay's own hostname; a `*.relay.example.com` certificate would let anyone who steals the relay key impersonate services to clients that opt out of pinning.

Pin issuance for `control.relay.example.com` to your ACME account with a CAA record (`certbot show_account` prints the account URI):

```text
control.relay.example.com. CAA 0 issue "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/123456789"
```

Put this CAA record on `control.relay.example.com`, not on `relay.example.com`, so it does not restrict service hostnames under the zone.

## 3. Open firewall ports

| Port | Protocol | Source | Purpose |
| --- | --- | --- | --- |
| 443 | UDP | Any | Public client QUIC (`-public`) |
| 19451 | UDP | Connectors | Connector control links (`-control`) |
| 80 | TCP | Any (during renewal) | certbot HTTP-01 challenge |
| 443 | TCP | Any | HTTPS (`-https`): route statements, plus admission and handoff if enabled |

With `ufw`:

```sh
sudo ufw allow 443/udp
sudo ufw allow 19451/udp
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
```

Any connector reaching `-control` can register its own route ID. It cannot hijack your route without your identity key, but it can consume relay slots and bandwidth. For a private relay, restrict UDP 19451 to your connectors' IPs:

```sh
sudo ufw allow from 203.0.113.7 to any port 19451 proto udp
```

## 4. Start the relay with Docker Compose

Release images are published to `ghcr.io/neuroplastio/vagus` for Linux `amd64` and `arm64` (static binary on distroless, UID/GID `65532`) with build provenance attestations:

```sh
gh attestation verify oci://ghcr.io/neuroplastio/vagus:latest --repo neuroplastio/vagus
```

Copy [`examples/compose/docker-compose.yaml`](../examples/compose/docker-compose.yaml) to your relay host, ensure UID `65532` can read the certificate and key files (mounted read-only), and start the relay:

```sh
export RELAY_DOMAIN=relay.example.com
export CONTROL_CERT=/etc/letsencrypt/live/control.relay.example.com/fullchain.pem
export CONTROL_KEY=/etc/letsencrypt/live/control.relay.example.com/privkey.pem
docker compose up -d relay
```

Set `VAGUS_IMAGE` to pin a specific release tag, or run `docker compose build` from a checkout. The Compose file maps host UDP `443`, UDP `19451`, and TCP `443` to the relay's public, control, and HTTPS listeners. Set `ADMISSION_ORIGINS` for [browser admission](admission.md) or `NATIVE_HANDOFF=true` for [native handoff](native-handoff.md). On Linux, also raise kernel UDP buffer caps (`net.core.rmem_max` and `net.core.wmem_max`, see [Operations](operations.md#kernel-udp-buffers)).

## 5. Attach a service

On the service host (no open inbound ports required), generate an Ed25519 identity key once using the container image:

```sh
sudo install -d -m 0700 /etc/vagus
id=$(docker run --rm -v /etc/vagus:/etc/vagus ghcr.io/neuroplastio/vagus keygen -out /etc/vagus/endpoint.pem)
echo "$id.relay.example.com"
```

Back up `/etc/vagus/endpoint.pem` and keep it private. This key defines the route ID and signs the service's leaf certificates and statements. If it leaks, generate a new key and switch to the new route ID.

Start the connector container on the same Compose network as your service (or set `BACKEND_ADDRESS` to a reachable UDP address):

```sh
export CONTROL_ADDRESS=control.relay.example.com:19451
export BACKEND_ADDRESS=app:4443
export ENDPOINT_KEY=/etc/vagus/endpoint.pem
docker compose up -d connector
```

Check `docker compose logs connector` for `admitted <route-id>`. The connector writes the active leaf certificate and key (`cert.pem`, `key.pem`) into the `leaves` volume, rotating them automatically. Mount `leaves` read-only into your service container (running in group `65532`), serve `cert.pem` and `key.pem`, and reload them when `cert.pem` changes. The relay never sees these keys.

To embed the connector directly inside a Go service instead of running a sidecar, see [Go integration](go-integration.md).

## 6. Verify

Check that the relay serves the route's statement over HTTPS:

```sh
curl -fsS "https://control.relay.example.com/v1/statements/$id" | wc -c
```

To test end-to-end QUIC routing with the echo example from a checkout, run `quic-echo serve` on the service host with the `leaves` volume mounted at `/leaves`, then dial from another machine:

```sh
docker run --rm -v "$PWD:/src:ro" -w /src \
  golang:1.27 go run ./examples/quic-echo dial \
    -via "$id.relay.example.com:443" \
    -name "$id.relay.example.com" hello
```

It prints `hello` after verifying the service's leaf certificate against `$id`. If dialing times out, verify that the connector logged `admitted`, UDP 443 reaches the relay, `$id.relay.example.com` resolves to the relay, and the client sends that SNI without ECH.

## Next steps

- [AWS Lightsail](aws-lightsail.md): provision a small dual-stack VM with OpenTofu, static IP, firewall rules, and first-boot setup.
- [Operations](operations.md): bare-metal binary and systemd units, limits, `GOMEMLIMIT`, failover, and incident recovery.
- [Browser admission](admission.md): restrict routing to allowed web origins with single-use tickets and optional Turnstile verification.
- [Security and threat model](security.md): trust boundaries, key roles, and threat analysis.
