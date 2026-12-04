# Core Architecture

MiaoVPS contains the Rust core, CLI, protocols, provisioner, storage, and
tunnel data plane.

## Data flow

```text
miaovps CLI / compatible clients
        │
        ├─ Control plane: SSH
        │  inspection, deployment, peer registration, status
        │
        └─ Data plane: WireGuard → WSS/TLS 1.3 → TCP 443
                         │
                         ▼
        VPS: WSS relay → localhost UDP → wg0 + forwarding + NAT
```

The control and data planes are independent. SSH is used for administration;
VPN traffic is never tunneled through SSH. The VPS stores the WG peer public keys,
WSS device certificates and its own TLS private key.
When an administrator enrolls another device, its private key is generated on
the administrator's machine and delivered to that device in its private profile.
SSH host keys are checked against `~/.ssh/known_hosts`; an unknown or changed key aborts the
connection before credentials are sent.

The server uses `wg0`; the local connection profile is `profile.json`.

## Crate boundaries

| Crate | Responsibility |
| --- | --- |
| `miaovps-core` | Domain models for servers, devices, and tunnels |
| `miaovps-wireguard-config` | Key and WireGuard configuration parsing and generation |
| `miaovps-ssh` | SSH authentication and remote command execution |
| `miaovps-provisioner` | Environment detection, installation, configuration, startup, and rollback |
| `miaovps-storage` | Local SQLite state and operating-system credential storage |
| `miaovps-connect` | TUN, routes, DNS, handshake validation, framing, and reconnect logic |
| `miaovps-wss` | Device TLS identities, pinned server certificate and WSS relay |
| `miaovps-app` | Application-service boundary reusable by the CLI and other clients |
| `miaovps-cli` | User-facing command-line entry point |
| `miaovps-tunnel-api` | Platform-neutral tunnel contracts |
| `miaovps-telemetry` | Local status-observation client |

## Connection safety boundary

Administrative SSH verifies the host key. Tunnel setup validates pinned TLS,
device mTLS, relay authorization and an authenticated WireGuard handshake before
creating the tunnel and applying routes. A critical validation failure does not
switch global routes. The relay forwards opaque WG packets and does not bind a
TLS certificate cryptographically to an individual WG peer key.

Full tunnel mode uses `0.0.0.0/1` and `128.0.0.0/1` while preserving a direct
route to the VPS, preventing the WireGuard transport from routing into its own
tunnel. Because the current data plane carries IPv4 only, MiaoVPS also installs
a reject route for public IPv6 (`2000::/3`) to prevent bypass. Ownership markers
allow fallback and disconnect to remove only MiaoVPS-managed state.

## Build boundary

```bash
cargo build
cargo test --workspace
cargo clippy --workspace --all-targets --all-features
```

Workspace artifacts are written under the repository-level `target/`
directory.
