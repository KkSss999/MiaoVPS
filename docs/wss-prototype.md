# WSS relay deployment

MiaoVPS can deploy an IP-only TLS 1.3 WebSocket relay to an existing WireGuard
VPS. Each WSS session uses a separate local UDP socket to reach `wg0`. The relay
does not change WireGuard keys, peers, routes, DNS or firewall rules.

The CLI runs the bridge by default inside `miaovps connect`. It verifies WSS and
an authenticated WireGuard handshake before changing routes. Full Tunnel
keeps the VPS IP on the physical gateway and requires DNS takeover; on an
extended outage it restores direct routing and DNS until the tunnel recovers.

## Build and package

Release archives contain the CLI, the local `miaovps-wss` program and
`miaovps-wss-linux-x86_64`, the statically linked VPS program. Development
builds can provide the Linux x86_64 relay path explicitly:

```bash
cargo build -p miaovps-cli -p miaovps-wss
# Build the server binary for x86_64-unknown-linux-musl using a musl toolchain.
miaovps wss deploy <server-id> <device-id> <linux-relay-path>
```

## Deploy and enroll a device

Before deploying, independently verify the VPS SSH host key and add it to
`~/.ssh/known_hosts`. The node must already have a registered WireGuard peer.
TCP 443 must be available on the VPS and allowed by the VPS and cloud
firewalls. MiaoVPS does not modify firewall rules.

```bash
# As the local desktop user, with the packaged Linux relay next to miaovps:
miaovps wss deploy <server-id> <device-id>
# Repeat for each registered device; existing relay sessions are not restarted.
miaovps wss deploy <server-id> <another-device-id>
```

The deployment verifies the SSH host key, the VPS's WireGuard server key and
the selected registered peer. It uploads a Linux relay and the device's public
TLS certificate, generates a self-signed P-256 server certificate for the VPS
IP, and installs a systemd service. The client verifies its server certificate
and SHA-256 fingerprint over the authenticated SSH connection and then tests
TLS, device authentication and the WSS token before committing. This probe does
not send a WireGuard handshake or move an existing peer endpoint.

Each device gets an independently generated self-signed client certificate and
private key. The private key remains on the machine running the command; it is
not sent to the VPS. To use the identity on another machine, transfer it over a
trusted channel with private permissions; automatic identity distribution is
not yet implemented. The relay records each certificate
under the corresponding device ID and checks that the selected WG peer exists
at enrollment. Because the relay forwards opaque WireGuard packets, it does
**not** cryptographically bind that TLS certificate to the WG key inside a
packet; WireGuard independently authenticates the packet.

For a new machine with its own server and device records, the existing node
token is retrieved over verified SSH; a locally stored token that differs from
the server is never overwritten. The node token, server certificate and pin,
and device identities are stored in
`~/.miaovps/wss/<server-id>/` with private permissions. The VPS stores its own
TLS private key and the public device certificates in `/etc/miaovps-wss/`.
Repeated deployment reuses keys and certificates. A changed IP, server pin,
device certificate or token is rejected instead of silently rotating it. A new
relay build can enroll a device against the running service without replacing
or restarting it; relay upgrades are separate. Existing services or an occupied
TCP 443 are not overwritten.

If a new service or enrollment fails before verification and commit, the
operation rolls back. A server-side timer also rolls it back after 120 seconds
if the client disappears. The server certificate and node token are retained so
a retry does not rotate identities. A rollback does not remove existing
WireGuard peers or configurations. If another administrator changes a managed
file during the transaction, rollback refuses to remove it and requires manual
inspection. Confirm provider-console access before working on a critical VPS.

The server accepts only registered client certificates and validates their TLS
proof of private-key possession on every new connection. TLS session resumption
is disabled to prevent a revoked device from reconnecting without revalidation.

To revoke a device's WSS access and terminate existing WSS sessions:

```bash
miaovps wss revoke <server-id> <device-id>
```

Revocation removes its public certificate from the server and restarts the relay;
other devices briefly disconnect and reconnect. A server-side timer retries an
interrupted revocation after 120 seconds. If the restart fails, the result is
reported as incomplete and the service may require manual attention. The device's
local certificate and its WireGuard peer remain: revoke the WG peer separately to
prevent direct UDP access. A later authenticated deployment can enroll the same
certificate again.

## Connect through WSS

```bash
miaovps connect <server-id> --device <device-id> --full
```

The node and device must already be enrolled. If the current profile uniquely
matches an enabled device on the selected node, `--device` may be omitted;
otherwise it must be specified explicitly. The CLI requests privileges for
the tunnel, starts a private local UDP socket pair, and owns the bridge until
disconnect. WSS always uses TCP 443; `connect --port` and `--skip-validate`
are not supported. Each TCP connection binds to the default route's current
interface; gateway changes reconnect WSS after the direct route is repaired.
WSS outages never trigger WG UDP port migration.

The integrated connection still needs real-client Full Tunnel and network-change
acceptance on each supported platform. TCP-over-TCP can increase latency under
packet loss, and TCP 443 is not guaranteed to bypass a particular network.

## Start a standalone bridge

```bash
miaovps wss client <server-id> <device-id>
```

The `miaovps-wss` executable must be beside the CLI. This separate bridge listens on
`127.0.0.1:51821`, reconnects WSS when it drops, and discards UDP packets while
disconnected. It tracks the most recent local UDP sender and is intended for a
single local client; other processes on the same machine can interfere. The
integrated `connect` uses a connected socket pair instead. WSS
Ping/Pong checks the outer connection only; WireGuard traffic must be validated
separately.

## Tests

```bash
cargo test -p miaovps-wss -p miaovps-provisioner -p miaovps-cli
```

The tests cover IP certificates, stable identities and mismatch rejection,
per-device mTLS, certificate and token rejection, connection isolation,
reconnection, and deployment transaction rollback. Real deployment and
full-tunnel routing must also be verified on the target VPS and client.
