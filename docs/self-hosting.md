---
group: Start
order: 20
nav: Self-hosting
description: Deploy a vagus relay on a public Linux server from DNS to systemd, including AWS Lightsail and incident recovery
---

# Self-hosting

This guide deploys a vagus relay on a Linux server and attaches a service behind it. Replace `relay.example.com` with your own domain throughout.

Requirements:

- **Server:** A Linux host with a public IP address, systemd 250 or newer, and open UDP ports. Any small VPS has enough CPU and memory because the relay forwards packets with bounded in-memory state. See [AWS Lightsail](#aws-lightsail) for a complete VM walkthrough.
- **Domain:** A DNS zone where you can add `A`, `AAAA`, and `CAA` records.
- **Go 1.27:** Required only if building from source instead of installing a signed binary.

The relay uses no database and stores nothing on disk except its TLS certificate and private key.

## 1. DNS

Create two DNS records pointing to the relay server's IPv4 address (`A`) and, if available, IPv6 address (`AAAA`):

| Name | Purpose |
| --- | --- |
| `control.relay.example.com` | Connectors dial this hostname, and its certificate authenticates the relay |
| `*.relay.example.com` | Clients reach each service at `<route-id>.relay.example.com` |

Each route ID is 52 lowercase base32 characters derived from a connector's Ed25519 identity key, giving every service a distinct name under the wildcard.

## 2. Install vagus

Each release publishes signed binaries on `pkg.neuroplast.io` for Linux and macOS (`amd64` and `arm64`). The installer verifies signatures using `curl` and `ssh-keygen` against the public release key you supply:

```sh
curl -fsSO https://pkg.neuroplast.io/engram/install.sh
ENGRAM_PROJECT=vagus \
ENGRAM_SIGNERS='release@neuroplast.io namespaces="engram" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDCsEZcn1tiubvKQzEVs5pJ4QVXoFmSDtO+k6SdetUdf' \
  sh install.sh vagus ./bin
sudo install -m 0755 ./bin/vagus /usr/local/bin/vagus
```

The key above matches the release key pinned in `.github/workflows/release.yml`.

Alternatively, build from source with Go 1.27:

```sh
git clone https://github.com/neuroplastio/vagus && cd vagus
go build -o vagus ./cmd/vagus
sudo install -m 0755 vagus /usr/local/bin/vagus
```

For container deployments using `ghcr.io/neuroplastio/vagus` with build provenance attestations, see [Docker Compose](operations.md#docker-compose).

## 3. Obtain the relay certificate

Connectors verify the relay certificate against their system root store by default. A publicly trusted certificate for `control.relay.example.com` avoids distributing a custom CA. Using [certbot](https://certbot.eff.org) with TCP port 80 open:

```sh
sudo certbot certonly --standalone -d control.relay.example.com
```

The relay reads its certificate only at startup. Configure a certbot deploy hook to restart the relay after each renewal:

```sh
sudo tee /etc/letsencrypt/renewal-hooks/deploy/vagus-relay <<'EOF'
#!/bin/sh
systemctl try-restart vagus-relay.service
EOF
sudo chmod 0755 /etc/letsencrypt/renewal-hooks/deploy/vagus-relay
```

Restarting the relay drops all active control links and client QUIC connections. Supervised connectors (step 6) reconnect within seconds, and clients reopen their sessions.

To use a private CA instead of a public certificate, issue a certificate for `control.relay.example.com` and pass the CA PEM file to each connector with `-ca`.

**Never issue a wildcard certificate for the relay.** The relay certificate must cover only the relay's own hostnames. A wildcard certificate for `*.relay.example.com` would allow anyone who steals the relay key to impersonate any service to clients that opt out of pinning.

To restrict certificate issuance for the relay hostname to your ACME account, add a CAA record on `control.relay.example.com` (`certbot show_account` prints the account URL):

```text
control.relay.example.com. CAA 0 issue "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/123456789"
```

Place this CAA record on `control.relay.example.com`, not on `relay.example.com`, so it does not restrict service hostnames under the domain. Update the record whenever you replace the ACME account.

## 4. Configure the firewall

Allow inbound traffic to these ports on the relay host:

| Port | Protocol | Source | Purpose |
| --- | --- | --- | --- |
| 443 | UDP | Any | Public client QUIC (`-public`) |
| 19451 | UDP | Connectors | Connector control links (`-control`) |
| 80 | TCP | Any (during renewal) | certbot HTTP-01 challenge |
| 443 | TCP | Any | HTTPS (`-https`): route statements for browsers, plus [browser admission](admission.md) and [native handoff](native-handoff.md) when enabled |

With `ufw`:

```sh
sudo ufw allow 443/udp
sudo ufw allow 19451/udp
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
```

The relay admits any connector that reaches `-control`. Because a connector can claim only the route ID derived from its own key, an unauthorized connector cannot hijack your service, but it can consume relay slots and bandwidth. For a private relay, restrict UDP port 19451 to your connectors' IP addresses:

```sh
sudo ufw allow from 203.0.113.7 to any port 19451 proto udp
```

## 5. Run the relay

Create `/etc/systemd/system/vagus-relay.service`:

```ini
[Unit]
Description=vagus relay
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/vagus relay \
  -public 0.0.0.0:443 \
  -control 0.0.0.0:19451 \
  -https 0.0.0.0:443 \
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

`LoadCredential` copies the root-owned certificate files into `%d` for the unprivileged dynamic user. `CAP_NET_BIND_SERVICE` is the only capability required to bind port 443. `-https` serves each route's statement at `https://control.relay.example.com/v1/statements/<route-id>`.

Enable and start the unit:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now vagus-relay.service
journalctl -u vagus-relay -f
```

## 6. Attach a service

On the service host (which needs no open inbound ports), generate the connector's Ed25519 identity key once:

```sh
sudo install -d -m 0700 /etc/vagus
id=$(sudo vagus keygen -out /etc/vagus/endpoint.pem)
echo "$id.relay.example.com"
```

Back up `/etc/vagus/endpoint.pem` and keep it secret. This key defines the route ID and signs the service's leaf certificates and statements. Anyone holding it can take over the route and sign certificates that clients accept. If it leaks, generate a new key, which creates a new route ID.

Create a system user for the connector and add your service's user to its group so the service can read the generated leaf files:

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin vagus
sudo usermod -aG vagus your-service-user
```

Create `/etc/systemd/system/vagus-connect.service` to forward traffic to a local QUIC service on `127.0.0.1:4443`:

```ini
[Unit]
Description=vagus connector
After=network-online.target
Wants=network-online.target
# Keep retrying while the relay is away.
StartLimitIntervalSec=0

[Service]
ExecStart=/usr/local/bin/vagus connect \
  -relay control.relay.example.com:19451 \
  -identity %d/endpoint.pem \
  -backend 127.0.0.1:4443 \
  -leaf-dir ${STATE_DIRECTORY}
LoadCredential=endpoint.pem:/etc/vagus/endpoint.pem
User=vagus
Group=vagus
StateDirectory=vagus
StateDirectoryMode=0750
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
Restart=always
RestartSec=2s
# Another connector with this identity took the route over: stay stopped.
RestartPreventExitStatus=3

[Install]
WantedBy=multi-user.target
```

Enable and start the connector:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now vagus-connect.service
journalctl -u vagus-connect
```

Once admitted, the connector logs `admitted <route-id>` and publishes its statement to the relay. `/var/lib/vagus` holds `cert.pem` and `key.pem` (the active leaf certificate and private key for the service) and `keyring.msgp` (all leaves retained by the connector).

When its control link drops, `vagus connect` exits and systemd restarts it. On reconnect, it immediately takes the route back from its dead control link. If a different connector with the same identity key takes over the route, this process exits with status `3` and `RestartPreventExitStatus=3` keeps it stopped. To embed the connector and keyring directly in a Go service, see [Go integration](go-integration.md).

## 7. Configure the service certificate

Configure your service to present `/var/lib/vagus/cert.pem` and `/var/lib/vagus/key.pem`. The connector generates a new leaf every week and switches to it 24 hours before the old leaf expires. Your service should reload the pair when `cert.pem` changes, for example by checking its modification time on each handshake as [the echo example](../examples/quic-echo/main.go) does. The relay never receives these keys.

Clients verify the leaf against the route ID without extra configuration:

- **Browsers:** Dial with the [browser client](browser.md) and `relayURL: "https://control.relay.example.com"`. The client fetches the statement, verifies it against the route ID, and pins the listed hashes.
- **Go clients:** Use `pintls.ClientConfig(routeID, cfg)` from `neuroplast.io/vagus/pkg/pin/pintls` to verify the leaf's extension signature during the TLS handshake.

Alternatively, a client can validate a CA-issued certificate for `<route-id>.relay.example.com` (obtained via DNS-01 because the relay forwards only UDP, or from a private CA). Clients that opt out of pinning trust whoever controls DNS for `relay.example.com`. See [Opting out of pinning](security.md#opting-out-of-pinning).

Do not install a wildcard certificate for `*.relay.example.com` on a service if other services share the relay, because it would allow that service to impersonate the others.

## 8. Verify the deployment

Build the [echo example](../examples/quic-echo) from a checkout:

```sh
go build -o quic-echo ./examples/quic-echo
```

On the service host, run `quic-echo serve` as a user in the `vagus` group instead of your own service:

```sh
quic-echo serve -listen 127.0.0.1:4443 -leaf-dir /var/lib/vagus
```

From another machine, dial through the relay using the route hostname:

```sh
quic-echo dial -via "$id.relay.example.com:443" -name "$id.relay.example.com" hello
```

The command prints `hello` after verifying that the service's leaf certificate was signed by the key for `$id`.

Verify that the relay serves the route's statement over HTTPS:

```sh
curl -fsS "https://control.relay.example.com/v1/statements/$id" | wc -c
```

If the dial times out, check these items in order: the connector logged `admitted`, UDP 443 reaches the relay, `$id.relay.example.com` resolves to the relay, and the client sends that SNI without Encrypted ClientHello (ECH). See [Local setup troubleshooting](local-setup.md#troubleshooting) for more checks.

## 9. Operate the relay

- **Upgrades:** Before 1.0, minor versions may change the wire protocol. Upgrade the relay and its connectors to the same version together.
- **Limits:** One relay holds up to 1,024 connectors and 1,024 active client routes, expiring idle routes after 2 minutes. See [Limits and routing constraints](operations.md#limits-and-routing-constraints).
- **Floods:** Spoofed QUIC Initial packets can fill the pending and route tables. Apply UDP rate limits at your network provider's edge on public relays.
- **Logs:** By default, the relay logs nothing about clients. With `-debug`, it logs to stderr via `log/slog`: counts of Initials dropped for missing admission tickets (at most one line every 10 seconds), failed connector admissions, and undeliverable return datagrams. Log lines omit client IP addresses.

## One name per relay

Each relay instance must have its own domain, DNS records, and host-specific certificate without wildcards.

- **Do not place multiple relays behind one hostname** using DNS round robin or a load balancer. Routes, admission tickets, statements, and native handoff invitations exist only in process memory. A client routed to a different instance will not find its route or ticket, and DNS caching prolongs the failure.
- **Run a second site for failover.** Deploy a second relay under a separate domain such as `relay-b.example.com` and run a second connector unit using the same identity key. Both sites share the same route ID and pin. Clients configured with both domains fail over when one site is unreachable. vagus does not migrate connectors between sites automatically.
- **No relay mesh.** Instances do not forward traffic between one another.

## Recovering from a lost relay host

The relay stores no persistent state required by services or clients. If the host or disk is lost, provision a replacement with steps 2 through 5 and point DNS (or a static IP) to it:

- Reinstall the binary from `pkg.neuroplast.io`, obtain a new TLS certificate from your CA, and restore any Turnstile secret from your secret store.
- In-memory routes, statements, admission tickets, and pending native handoff invitations are lost when the process stops. Connectors reconnect using their existing identity keys, reclaim the same route IDs, and republish their statements. Hostnames, pins, and client pairings remain valid.
- Active relayed connections drop during the outage. Supervised `vagus connect` units retry automatically, and embedded Go connectors redial when `Endpoint.Done` closes.
- Pending native handoff invitations must be reissued. Direct peer connections already established outside the relay continue unaffected.

To minimize downtime, use an unattended launch script with a reassignable static IP (see [AWS Lightsail](#aws-lightsail)) and run a second relay site under its own domain (see [One name per relay](#one-name-per-relay)).

## Recovering from leaked relay credentials

The relay host holds its TLS private key and certificate, its ACME account key (`/etc/letsencrypt`), and any Turnstile secret. It holds no connector identity keys, leaf keys, or application traffic.

If relay credentials leak:

- An attacker with network interception or DNS control can impersonate the relay to gain metadata visibility and drop or delay packets. Pinned clients remain protected because the attacker lacks the service's identity and leaf keys. Connector admission proofs are bound to each control TLS session and cannot be replayed to the real relay.
- Clients that opt out of pinning remain safe from the leaked key alone provided the relay certificate has no wildcard (step 3).
- A leaked ACME account key allows revoking the relay certificate, causing downtime.

Recovery steps:

1. Revoke the relay certificate and issue a replacement with a new key:
   `sudo certbot revoke --cert-name control.relay.example.com`, then
   `sudo certbot certonly --standalone -d control.relay.example.com`.
2. Deactivate the compromised ACME account (`certbot unregister`), register a new account, and update the CAA record's `accounturi`.
3. Rotate the Turnstile secret in Cloudflare and update the relay's secret file.
4. Restart `vagus-relay.service`.

Clients and connectors require no changes.

## AWS Lightsail

[AWS Lightsail](https://aws.amazon.com/lightsail/) provides a small VM, a reassignable static IPv4 address, and an external firewall. This section replaces the server requirement and `ufw` (step 4). Run steps 2, 3, 5, and onward over SSH.

### Create the instance

In the [Lightsail console](https://lightsail.aws.amazon.com):

1. Select **Create instance**, pick a region near your users, choose **Linux/Unix**, **OS Only**, and **Debian 12** or **Ubuntu 24.04 LTS** (both ship systemd newer than 250). Enable **Dual-stack** networking for IPv6.
2. Choose a plan based on monthly data transfer allowance rather than CPU or memory. The relay transmits every proxied byte in both directions, and transfer above the bundle allowance incurs overage charges.
3. Name the instance `vagus-relay` and create it.
4. On the **Networking** tab, select **Attach static IP**. A static IP persists across instance replacements without DNS updates.
5. On the **Networking** tab, configure the **IPv4 firewall**:

   | Application | Protocol | Port | Source |
   | --- | --- | --- | --- |
   | SSH | TCP | 22 | Your IP address |
   | HTTP | TCP | 80 | Any |
   | HTTPS | TCP | 443 | Any |
   | Custom | UDP | 443 | Any |
   | Custom | UDP | 19451 | Any, or your connectors' IP addresses |

   Apply the same rules to the **IPv6 firewall**, omitting SSH.

To provision the same instance with the AWS CLI, first list current blueprint and bundle IDs:

```sh
aws lightsail get-blueprints --query 'blueprints[?type==`os`].[blueprintId,name]' --output table
aws lightsail get-bundles --query 'bundles[].[bundleId,price,transferPerMonthInGb]' --output table
```

Then create the instance, attach a static IP, and set firewall rules using your region, zone, bundle, and SSH CIDR:

```sh
aws lightsail create-instances --instance-names vagus-relay \
  --availability-zone eu-central-1a --blueprint-id debian_12 \
  --bundle-id nano_3_0 --ip-address-type dualstack \
  --user-data file://relay-launch.sh
aws lightsail allocate-static-ip --static-ip-name vagus-relay
aws lightsail attach-static-ip --static-ip-name vagus-relay --instance-name vagus-relay
aws lightsail put-instance-public-ports --instance-name vagus-relay --port-infos '[
  {"fromPort":22,"toPort":22,"protocol":"tcp","cidrs":["203.0.113.7/32"]},
  {"fromPort":80,"toPort":80,"protocol":"tcp","cidrs":["0.0.0.0/0"],"ipv6Cidrs":["::/0"]},
  {"fromPort":443,"toPort":443,"protocol":"tcp","cidrs":["0.0.0.0/0"],"ipv6Cidrs":["::/0"]},
  {"fromPort":443,"toPort":443,"protocol":"udp","cidrs":["0.0.0.0/0"],"ipv6Cidrs":["::/0"]},
  {"fromPort":19451,"toPort":19451,"protocol":"udp","cidrs":["0.0.0.0/0"],"ipv6Cidrs":["::/0"]}
]'
aws lightsail get-instance --instance-name vagus-relay \
  --query 'instance.[publicIpAddress,ipv6Addresses]'
```

`put-instance-public-ports` replaces all existing firewall rules, so include SSH in the JSON array. `--user-data` is optional and points to the launch script below.

### Configure DNS

Point the `A` records from step 1 to the static IPv4 address and the `AAAA` records to the instance's IPv6 address. Lightsail static IPs are IPv4-only. Update the `AAAA` records whenever you replace the instance.

### Connect over SSH

Download the region's default key from **Account > SSH keys** and connect:

```sh
ssh -i LightsailDefaultKey.pem admin@203.0.113.10    # ubuntu@ on Ubuntu
```

Continue from step 2. Lightsail's external firewall replaces `ufw`.

### Unattended rebuild script

Lightsail executes a launch script as root on first boot. This script automates steps 2, 3, and 5 so a replacement instance starts serving once the static IP is attached. Save it as `relay-launch.sh`, set `domain` and `email`, and pass it via `--user-data` or **Add launch script** in the console:

```sh
#!/bin/sh
set -eu
domain=relay.example.com
email=you@example.com

apt-get update
apt-get install -y certbot curl openssh-client

# Step 2: vagus, checked against the release key.
curl -fsS https://pkg.neuroplast.io/engram/install.sh -o /tmp/engram-install.sh
ENGRAM_PROJECT=vagus \
ENGRAM_SIGNERS='release@neuroplast.io namespaces="engram" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDCsEZcn1tiubvKQzEVs5pJ4QVXoFmSDtO+k6SdetUdf' \
  sh /tmp/engram-install.sh vagus /usr/local/bin

# Step 3: the HTTP challenge succeeds once control.$domain points here, so
# retry until the static IP is attached.
until certbot certonly --standalone --non-interactive --agree-tos \
  -m "$email" -d "control.$domain"; do
  sleep 60
done
printf '#!/bin/sh\nsystemctl try-restart vagus-relay.service\n' \
  > /etc/letsencrypt/renewal-hooks/deploy/vagus-relay
chmod 0755 /etc/letsencrypt/renewal-hooks/deploy/vagus-relay

# Step 5.
cat > /etc/systemd/system/vagus-relay.service <<EOF
[Unit]
Description=vagus relay
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/vagus relay -public 0.0.0.0:443 -control 0.0.0.0:19451 -https 0.0.0.0:443 -domain $domain -cert %d/control.pem -key %d/control.key
LoadCredential=control.pem:/etc/letsencrypt/live/control.$domain/fullchain.pem
LoadCredential=control.key:/etc/letsencrypt/live/control.$domain/privkey.pem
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
EOF
systemctl daemon-reload
systemctl enable --now vagus-relay.service
```

Each rebuild registers a new ACME account. If your CAA record pins an `accounturi` (step 3), restore `/etc/letsencrypt/accounts` from your secret store before the `until` loop, or update the CAA record after registration. Restore any Turnstile secret file before starting the relay.

## Next steps

- [Browser admission](admission.md): restrict routing to pages from allowed origins with single-use tickets and optional Cloudflare Turnstile verification. Enabling `-allow-origins` makes routing ticket-only for all clients, which stops step 8's `quic-echo dial` on that relay.
- [Native handoff](native-handoff.md): pass encrypted route invitations between native programs over the relay's HTTPS listener.
- [Security and threat model](security.md): review trust boundaries, key roles, and mitigations.
