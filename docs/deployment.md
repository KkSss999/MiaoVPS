# VPS Deployment Guide

MiaoVPS deploys WireGuard and a persistent WSS relay service over SSH.

## Prerequisites

The target host should provide:

- A supported Linux VPS with WireGuard;
- SSH access as root or a user that can run the required `sudo` commands;
- a reachable public IPv4 address;
- an inbound TCP 443 rule in the cloud and host firewalls for WSS; and
- permission to enable IP forwarding, NAT, and a systemd service.

Verify the VPS SSH host key through a trusted channel such as the provider
console, then add the verified key to `~/.ssh/known_hosts`. MiaoVPS will not
send credentials to an unknown host or accept a changed key automatically.

## Deploy

```bash
miaovps add-server "my-vps" 203.0.113.10 22 ubuntu --key ~/.ssh/id_ed25519
miaovps inspect <server-id>
miaovps deploy <server-id> --port 52181
miaovps add-device <server-id> "My Mac" mac
miaovps wss deploy <server-id> <device-id>
miaovps connect <server-id> --device <device-id> --full
```

`deploy` installs and configures the WireGuard server. `add-device` creates and
registers a peer; selecting it for the first connection prepares the local profile.
The default UDP port is 51820. Keep each device's private key separate.

Password authentication is supported, but do not place a password in a shell
script, command history, issue, or commit. Prefer key-based SSH access.

## Firewall rules

| Protocol | Port | Direction | Purpose |
| --- | ---: | --- | --- |
| TCP | 443 | Inbound | WSS tunnel |
| UDP | Same as `deploy --port` | Localhost | Relay to WireGuard; public exposure is not needed for WSS |
| TCP | SSH port, commonly 22 | Inbound | Deployment and diagnostics |

ICMP is optional. A blocked `ping` does not by itself prove that the VPN
data plane is unavailable.

## Port migration

Stop your local tunnel, then open the new UDP port in both firewalls:

```bash
miaovps deploy <server-id> --port 52182
```

The candidate replaces the current listen port temporarily. A successful
client handshake commits the change. Otherwise the old listener is restored,
with a server-side timer as a fallback if SSH is lost. Other devices on that
interface can be interrupted during the test. Keys and peers are unchanged.
Before a manual change, coordinate with all devices. The WSS relay stores the WG
port at deployment; automated migration of the relay port is not implemented.
Changing it while WSS is in use interrupts WSS clients until the relay is updated.

## Multiple devices

WireGuard supports multiple devices on one interface and port.
Create one peer per physical device:

```bash
miaovps add-device <server-id> "MacBook" mac
miaovps add-device <server-id> "iPhone" iphone
miaovps list-devices <server-id>
miaovps export-config <device-id>
```

Do not reuse a client private key, public key, or VPN address across physical
devices. WireGuard would treat them as one peer and repeatedly move the remote
endpoint between devices.

`deploy --port` migrates `wg0` and therefore affects all devices using that
interface, including the WSS relay.

## Verification and troubleshooting

```bash
miaovps inspect <server-id>
miaovps status <server-id>
sudo miaovps connect --full
curl -4 https://ifconfig.me
bash scripts/test-tunnel-health.sh --vps 203.0.113.10
```

For handshake timeouts, verify TCP 443, the WSS certificate and device identity,
the local WG port, and the server peer public key.

## Rollback

```bash
sudo miaovps disconnect
```

The deployer keeps backups of relevant remote network configuration. If remote
deployment fails, preserve the CLI output and `inspect` result, then recover
through SSH or the provider console instead of overwriting production network
state blindly.
