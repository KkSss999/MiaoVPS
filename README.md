# MiaoVPS

**Turn a VPS you already own into a private WireGuard network — from one local-first Rust CLI.**

[![License: MIT](https://img.shields.io/badge/license-MIT-0f766e.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2021-000000.svg?logo=rust)](https://www.rust-lang.org/)
[![Status](https://img.shields.io/badge/status-pre--1.0-f59e0b.svg)](#project-status)

[English](README.md) · [Chinese](README.zh-CN.md) · [CLI guide](docs/CLI.md) · [Deployment](docs/deployment.md) · [Architecture](docs/architecture.md) · [WSS prototype](docs/wss-prototype.md) · [Security](SECURITY.md)

MiaoVPS provisions WireGuard on a remote VPS over SSH, manages servers and
device peers locally, and creates split or full tunnels on the client. It does
not sell public nodes, require an account, or depend on a hosted control plane.

## Why MiaoVPS?

- **Own the infrastructure.** Bring any compatible VPS and keep control of the
  server, peer configuration, and network path.
- **Local-first by design.** Server metadata stays in local SQLite storage;
  connection identities and keys remain in private local files or the OS credential store.
- **One operational workflow.** Inspect, deploy, manage peers, validate, connect,
  observe, and disconnect from one CLI.
- **Preflight validation.** MiaoVPS checks the WireGuard handshake before taking
  over routes. Failed validation does not switch global traffic.
- **Recoverable networking.** Full-tunnel setup preserves the direct route to
  the VPS and restores routes and DNS on disconnect or connection fallback.
- **Explicit IPv6 policy.** The current data plane is IPv4-only. Full-tunnel
  mode blocks public IPv6 instead of silently allowing traffic to bypass the
  tunnel.

## How it works

```text
                         SSH control plane
┌──────────────┐  inspect / deploy / peers / status  ┌──────────────┐
│ MiaoVPS CLI  │ ───────────────────────────────────▶ │ Your VPS     │
│ local state  │                                      │ WireGuard wg0│
│ + key store  │ ◀════ WireGuard over WSS/TCP ═════▶ │ NAT + routing│
└──────────────┘             data plane               └──────────────┘
```

SSH is used for server administration only; VPN traffic uses WireGuard over
TLS 1.3 WebSocket on TCP 443. Client private keys are retained on the client.

## Quick start

Download and extract the archive for your platform from [Releases](https://github.com/KkSss999/MiaoVPS/releases).
On macOS, open `install.command`; on macOS or Linux, it can also be run with
`sh ./install.command` inside the extracted directory. It installs the binaries
in `~/.miaovps/bin`, preserves existing configuration, and adds that directory
to the PATH for zsh or bash. Open a new terminal after installation.

For commands requiring root, use `sudo "$HOME/.miaovps/bin/miaovps" ...`:
some `sudo` configurations do not search the user's PATH.

```bash
# Install the CLI; obtain the Linux relay from a release or build it as documented.
cargo install --path crates/miaovps-cli

# Register and inspect a VPS.
miaovps add-server "my-vps" 203.0.113.10 22 ubuntu --key ~/.ssh/id_ed25519
miaovps inspect <server-id>

# Deploy WireGuard, register a device, and allow TCP 443 in the firewalls.
miaovps deploy <server-id> --port 52181
miaovps add-device <server-id> "My Mac" mac
miaovps wss deploy <server-id> <device-id>

# Split tunnel: route only the private VPN network.
miaovps connect <server-id> --device <device-id>
# Full tunnel: route IPv4 through the VPS and block public IPv6 bypass.
sudo "$(command -v miaovps)" connect --full

# Restore MiaoVPS-owned routes and DNS state.
sudo "$(command -v miaovps)" disconnect
```

Before `inspect` or `deploy`, independently verify the VPS SSH host key and add
it to your `~/.ssh/known_hosts`. The first connection selects a registered device
and saves its profile; later connections can use the saved profile.
`miaovps wss deploy` requires the Linux x86_64 relay binary beside the CLI or an
explicit binary path; see [WSS deployment](docs/wss-prototype.md). The exported
WireGuard configuration alone does not enable WSS in ordinary WireGuard apps.

### Connect another device

On the management machine, register a separate peer and its WSS certificate,
then export its connection package:

```bash
miaovps add-device <server-id> "Mac mini" mac
miaovps wss deploy <server-id> <device-id>
miaovps export-config <device-id>
```

The command writes a JSON file to `~/Downloads`. Transfer it securely to the
other macOS or Linux device, install the matching MiaoVPS CLI there, and run:

```bash
miaovps import ~/Downloads/<exported-file>.json
miaovps validate
sudo "$(command -v miaovps)" connect --full
```

The JSON contains the device's WireGuard and TLS private keys and a relay token;
it does not contain SSH credentials. Protect the file and remove transferred
copies when no longer needed. Reusing a device identity on multiple machines
causes WireGuard endpoint roaming; register a separate peer for each machine.

Run `miaovps <command> --help` and read the [CLI guide](docs/CLI.md) before
using MiaoVPS on important infrastructure.

## Core capabilities

| Area | Capabilities |
| --- | --- |
| VPS lifecycle | Local server records, environment inspection, verified SSH deployment and port migration |
| Device lifecycle | Multiple WireGuard peers; device configuration export |
| Connection | Preflight validation, split tunnel, IPv4 full tunnel, daemon mode, disconnect cleanup |
| Resilience | Endpoint rebinding, handshake monitoring, reconnect backoff, route and DNS restoration |
| Security | OS credential storage, log masking, client-side private keys, no hosted control plane |

## Workspace

```text
crates/
├── miaovps-core              # Domain models
├── miaovps-wireguard-config # Keys and WireGuard configuration
├── miaovps-ssh              # SSH transport and authentication
├── miaovps-provisioner      # Detection, deployment and rollback
├── miaovps-storage          # SQLite and OS credential storage
├── miaovps-connect          # TUN, routes, DNS, handshake and reconnect
├── miaovps-wss              # TLS identities and WebSocket relay
├── miaovps-app              # Reusable application-service boundary
├── miaovps-cli              # Command-line entry point
├── miaovps-tunnel-api       # Platform-neutral tunnel contracts
└── miaovps-telemetry        # Local status-observation client
```

## Development

```bash
cargo build
cargo test --workspace
cargo clippy --workspace --all-targets --all-features
```

On Windows x64, extract the release archive and keep `wintun.dll` beside
`miaovps.exe`. Import an exported device file, then connect from PowerShell:

```powershell
.\miaovps.exe import 'C:\path\to\device.json'
.\miaovps.exe validate
.\miaovps.exe connect --full
```

Approve the administrator prompt. Press Ctrl+C to disconnect, or use `--bg`
for Windows background mode. See the [Windows client guide](docs/windows-client.md)
for background disconnect, security, and recovery details.

Contributions are welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md), and
do not include real infrastructure addresses, credentials, private keys,
exported WireGuard configurations, or local MiaoVPS data in issues or commits.

## Releases

Pull requests run the workspace tests on macOS, Linux, and Windows. A push to `main` runs
the same checks, then builds macOS Apple Silicon, macOS Intel, Linux x86_64, and Windows x64
archives and publishes a GitHub Release for the workspace version in `Cargo.toml`.
An existing release is not replaced. Release archives contain program binaries,
not device keys or personal connection profiles. macOS binaries are not notarized.

## Project status

MiaoVPS is **pre-1.0**. WSS client connections have been exercised on Windows,
macOS, and Linux. Full-tunnel behavior and network-change recovery still need
validation in each environment, especially when other VPNs or proxies are active.

Use a non-critical VPS first and retain provider-console access. Review the
[security policy](SECURITY.md) and [deployment guide](docs/deployment.md) before
deployment.

## License

MiaoVPS is available under the [MIT License](LICENSE). Copyright © 2026 Wentao Ge.
