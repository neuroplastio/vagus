---
group: Start
order: 20
nav: Self-hosting
description: your own relay on a public server, from DNS to systemd, with AWS Lightsail and what to do when a relay is lost or leaks
---

# Self-hosting a relay

This guide runs a vagus relay on a server of your own and puts a service
behind it. It uses `relay.example.com` as the relay's domain: replace it with
yours everywhere.

You need:

- **A server** with a public IP address, Linux with systemd 250 or newer, and
  UDP open to it. Any small VPS does: the relay forwards packets and keeps
  little state. [On AWS Lightsail](#on-aws-lightsail) walks through one.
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
same one. Or build from a checkout with Go 1.27:

```sh
git clone https://github.com/neuroplastio/vagus && cd vagus
go build -o vagus ./cmd/vagus
sudo install -m 0755 vagus /usr/local/bin/vagus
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

**Never use a wildcard certificate for the relay.** Its certificate should
name the relay's own hostnames and nothing else: a wildcard for
`*.relay.example.com` would let whoever steals the relay's key answer for
every service under it, to clients that don't pin. To stop anyone else
getting a certificate for the relay's name, add a CAA record that allows only
your CA, bound to the relay's ACME account (`certbot show_account` prints its
URL):

```text
control.relay.example.com. CAA 0 issue "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/123456789"
```

Put it on `control.relay.example.com` itself, not on `relay.example.com`,
where it would also bind the services' names under it. When you replace the
account, update the record.

## 4. Firewall

Open these to the server:

| Port | Protocol | Who | Purpose |
| --- | --- | --- | --- |
| 443 | UDP | everyone | Clients' QUIC (`-public`) |
| 19451 | UDP | your connectors | Connectors' links (`-control`) |
| 80 | TCP | everyone, during renewal | certbot's HTTP challenge |
| 443 | TCP | everyone | HTTPS (`-https`): each route's statement for browsers, and [browser admission](admission.md) or [native handoff](native-handoff.md) when enabled |

With `ufw`:

```sh
sudo ufw allow 443/udp
sudo ufw allow 19451/udp
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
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

`LoadCredential` hands the relay a copy of the root-only certificate files,
at `%d`, so it runs as an unprivileged user that systemd makes for it. Port 443 needs
`CAP_NET_BIND_SERVICE` and nothing more. `-https` serves each route's
statement at `https://control.relay.example.com/v1/statements/<route-id>`,
which browsers check the service's certificate against. Start it:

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

The key is the name and the pin: back it up, and keep it secret. Whoever
holds it can claim the name whenever your connector is offline, and sign
certificates every client accepts. If it leaks, the only remedy is a new key,
which is a new name.

The connector keeps your service's TLS leaves, signed by that key, in a
directory its group can read. Make a system user for it, and add your
service's user to its group:

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin vagus
sudo usermod -aG vagus your-service-user
```

Then run the connector beside a QUIC service listening on `127.0.0.1:4443`, as
`/etc/systemd/system/vagus-connect.service`:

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

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now vagus-connect.service
journalctl -u vagus-connect
```

It logs `admitted <route-id>` once the relay holds its name, and publishes
the statement for its leaves. `/var/lib/vagus` then holds `cert.pem` and
`key.pem`, the leaf your service presents, and `keyring.msgp`, every leaf the
connector keeps. A connector exits when its link drops; systemd restarts it,
and it claims the same name again at once, taking the route over from its
own dead link. If another connector with the same identity takes the route
over, this one exits with status 3 and stays stopped. A Go service can embed the connector and
the keyring instead: see [Go integration](go-integration.md).

## 7. The service's certificate

Your service presents the leaf in `/var/lib/vagus`: `cert.pem` and `key.pem`.
The connector makes a new one every week and switches to it a day before the
old one expires, so the service reads the pair again when `cert.pem` changes,
such as on each handshake when its modification time has moved (the
[echo example](../examples/quic-echo/main.go) does this). The relay never
sees these keys.

Clients pin the leaf to the route ID, so they need nothing but the name:

- **Browsers** dial with the [browser client](browser.md) and
  `relayURL: "https://control.relay.example.com"`. It fetches the statement,
  checks it against the route ID, and pins the hashes it lists.
- **Go clients** use `pintls.ClientConfig(routeID, cfg)` from
  `neuroplast.io/vagus/pkg/pin/pintls`, which checks the leaf's signature
  during the handshake.

A client can also check a certificate from a CA instead: one from Let's
Encrypt for `<route-id>.relay.example.com` with a DNS-01 challenge (the relay
forwards only UDP, so an HTTP challenge can't reach your service), or from
your own CA. Such a client trusts whoever controls DNS for
`relay.example.com`, the relay's operator: fine when that is you. See
[Opting out](security.md#opting-out-trusting-the-relays-operator).

Don't use a wildcard certificate for `*.relay.example.com` on a service if
others' services share the relay: it would let your service answer for theirs.

## 8. Check it

The [echo example](../examples/quic-echo) works across the internet as it does on
one machine. Build it from a checkout where you need it:

```sh
go build -o quic-echo ./examples/quic-echo
```

On the service's machine, in place of your own service, as a user in the
`vagus` group:

```sh
quic-echo serve -listen 127.0.0.1:4443 -leaf-dir /var/lib/vagus
```

From any other machine, dial through the relay with nothing but the name:

```sh
quic-echo dial -via relay.example.com:443 -name "$id.relay.example.com" hello
```

It prints `hello`, having checked that the route's key signed the echo
service's certificate. The relay serves the statement browsers will check:

```sh
curl -fsS "https://control.relay.example.com/v1/statements/$id" | wc -c
```

If it times out, check in this order: the connector logged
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
- **Logs.** The relay logs nothing about clients by default. With `-debug`
  it logs to stderr through Go's `log/slog`: a count of Initials dropped for
  want of a ticket (one line every ten seconds), failed connector admissions,
  and return datagrams it couldn't send. These lines carry no addresses.

## One name per relay

Each relay is a site of its own: its own domain, its own DNS records and its
own certificate, with no wildcard.

- **Never put several relays behind one name,** by DNS round robin or a load
  balancer. A relay keeps its routes, admission tickets, statements and
  handoff invitations in its own process. A client that reaches another
  instance finds none of them: a browser whose ticket name
  `<ticket>.<route-id>.relay.example.com` resolves to the other relay fails,
  and DNS caching makes the failure stick.
- **For failover, run a second site,** such as `relay-b.example.com`, and a
  connector to each from the same identity, as two units. The route ID, and
  so the pin, is the same at both; a client that knows both names tries the
  other when one fails. vagus doesn't move a connector between sites itself.
- **A relay mesh,** instances forwarding to each other so that any of them
  reaches any route, as Tailscale's DERP servers do, would let one name span
  several machines. vagus doesn't do that today.

## When the relay's host is lost

The relay keeps nothing your services or their clients depend on. If its VM,
disk or state is lost, build a new one with steps 2 to 5 and point DNS at it:

- The binary comes from `pkg.neuroplast.io` again, the certificate from your
  CA again, and the Turnstile secret, if you use one, from wherever you keep
  it.
- The routes, statements, admission tickets and handoff invitations were in
  memory only. Connectors claim the same route IDs, which come from their own
  keys, and publish their statements again, so names, pins and pairings stay
  as they were. Nobody pairs again.
- While the relay is gone, every connection through it is down, browser
  sessions included. `vagus connect` keeps retrying under systemd (step 6). A
  Go service that embeds the connector redials when `Endpoint.Done` closes.
- Native handoff invitations that were pending must be issued again. Links
  that native peers made directly, not through the relay, carry on.

Two things shorten the outage:

- **A rebuild that runs without you:** a launch script that installs and
  starts the relay on a fresh instance, as in
  [On AWS Lightsail](#on-aws-lightsail), with a static address that moves to
  the new instance so DNS needn't change.
- **A second relay on another site,** under its own domain, as in
  [One name per relay](#one-name-per-relay).

## When the relay's credentials leak

The relay's host holds its TLS key and certificate, the ACME account key
(certbot's `/etc/letsencrypt`) and the Turnstile secret. It holds no
connector's key, no service's key and no user data. If they leak:

- Someone with network position or control of your DNS can pose as the relay.
  That gives them what you as the operator have: who connects where and when,
  and the power to drop or delay traffic. It doesn't give them your services'
  traffic: clients that pin check certificates the relay never had, and a
  connector's proof of its name is bound to its own TLS session, so it can't
  be replayed to the real relay.
- Clients that don't pin are safe from the key alone, as long as the relay's
  certificate has no wildcard (step 3).
- The ACME account key can revoke your certificates, which stops the relay.

To recover:

1. Revoke the certificate and issue a new one with a new key:
   `sudo certbot revoke --cert-name control.relay.example.com`, then
   `sudo certbot certonly --standalone -d control.relay.example.com`.
2. Replace the ACME account: deactivate it (`certbot unregister`), register a
   new one, and update the CAA record's `accounturi`.
3. Rotate the Turnstile secret in Cloudflare's dashboard and replace the
   relay's secret file.
4. Restart the relay.

Nothing changes for clients or connectors.

## On AWS Lightsail

[Lightsail](https://aws.amazon.com/lightsail/) gives you a small VM with a
static IPv4 address and a firewall in front of it, which is all a relay
needs. This replaces "a server" in the list at the top and step 4's `ufw`;
steps 2, 3, 5 and onward are unchanged, run over SSH.

### Create the instance

In the [Lightsail console](https://lightsail.aws.amazon.com):

1. **Create instance.** Pick a region near your users, **Linux/Unix**,
   **OS Only**, and **Debian 12** or **Ubuntu 24.04 LTS** (both ship systemd
   newer than 250). Choose **Dual-stack** networking so it has IPv6 too.
2. **Pick a plan.** The smallest is enough for CPU and memory. What matters is
   the plan's monthly data transfer allowance: a relay sends on every byte its
   clients send, in both directions, and transfer above the allowance is
   billed.
3. Name it `vagus-relay` and create it.
4. On the instance's **Networking** tab, **Attach static IP**. A static IP
   outlives the instance: attach it to a replacement and DNS needs no change.
5. On the same tab, edit the **IPv4 firewall** to:

   | Application | Protocol | Port | Source |
   | --- | --- | --- | --- |
   | SSH | TCP | 22 | your own address |
   | HTTP | TCP | 80 | any |
   | HTTPS | TCP | 443 | any |
   | Custom | UDP | 443 | any |
   | Custom | UDP | 19451 | any, or your connectors' addresses |

   and give the **IPv6 firewall** the same rules, without SSH.

Or with the AWS CLI. List the current blueprint and bundle IDs, since they
change over time:

```sh
aws lightsail get-blueprints --query 'blueprints[?type==`os`].[blueprintId,name]' --output table
aws lightsail get-bundles --query 'bundles[].[bundleId,price,transferPerMonthInGb]' --output table
```

Then, with your own region, zone, bundle and address:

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

`put-instance-public-ports` replaces every rule, so its list includes SSH.
`--user-data` is optional: it is the launch script below.

### DNS

Point step 1's records at the instance: the `A` records at the static IP,
the `AAAA` records at the instance's IPv6 address. Lightsail's static IPs are
IPv4 only, so the IPv6 address changes when you replace the instance: update
the `AAAA` records then.

### Log in and continue

Download the region's default key from **Account > SSH keys**, then:

```sh
ssh -i LightsailDefaultKey.pem admin@203.0.113.10    # ubuntu@ on Ubuntu
```

and continue with step 2. Lightsail's firewall is already open as step 4
asks; you don't need `ufw` as well.

### A rebuild that runs without you

Lightsail runs a launch script as root on an instance's first boot. This one
does steps 2, 3 and 5, so a replacement instance comes up as a relay once
you attach the static IP to it. Save it as `relay-launch.sh`, set your domain
and email, and pass it with `--user-data` (or paste it under **Add launch
script** in the console):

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

Each rebuild registers a new ACME account. If your CAA record binds an
account (step 3), keep that account in your secret store and restore
certbot's `/etc/letsencrypt/accounts` before the `until` loop, or the new
account can't get a certificate until you update the record. A Turnstile
secret is restored the same way, before the relay starts.

## Next

- [Browser admission](admission.md) lets only pages from your own origins open
  routes, with optional Cloudflare Turnstile. It makes routing ticket-only for
  every client, so step 8's `quic-echo dial` stops working on that relay.
- [Native handoff](native-handoff.md) passes routes between programs through
  the relay's HTTPS listener.
- [Security and threat model](security.md) says what the relay, the network
  and the other connectors can and can't do.
