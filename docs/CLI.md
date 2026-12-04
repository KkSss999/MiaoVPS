# MiaoVPS CLI

`miaovps` is the command-line entry point for local server records, SSH-based
deployment, device-key management, and WireGuard tunnel connections.

## Install

Requires Rust 1.97 or newer.

```bash
cargo install --locked --path crates/miaovps-cli
miaovps --help
```

Re-run `cargo install` to upgrade a locally installed build. Workspace build
artifacts stay under the repository-level `target/` directory.

## Client requirements

`miaovps connect` and `miaovps disconnect` need elevated privileges because
they create a TUN interface and change the routing table.

| Platform | Requirements |
| --- | --- |
| macOS | built-in utun device. Full Tunnel takeover changes the active network service's DNS through `networksetup` and restores it on exit. |
| Linux | `/dev/net/tun` available (`modprobe tun`) and iproute2 (`ip`). Full Tunnel takes DNS over through systemd-resolved (`resolvectl`) when it runs; otherwise it rewrites `/etc/resolv.conf` only when that file is a regular file. It refuses Full Tunnel if DNS cannot be backed up and managed. |
| Windows x64 | Official `wintun.dll` beside `miaovps.exe`; UAC authorization for connections. See [Windows client](windows-client.md) for foreground and background usage. |

The desktop app launches the tunnel through `pkexec` on Linux, which needs a
polkit authentication agent in the session.

## Typical workflow

Release archives include `install.command`. Open it on macOS or run
`sh ./install.command` from the extracted directory on macOS or Linux. It
installs the binaries under `~/.miaovps/bin` and configures zsh or bash PATH;
open a new terminal to use `miaovps`. When sudo uses a restricted PATH, invoke
root commands with `sudo "$HOME/.miaovps/bin/miaovps" ...`.

```bash
# 1. Register a VPS. Use either --key or --password authentication.
miaovps add-server "my-vps" 203.0.113.10 22 ubuntu --key ~/.ssh/id_ed25519

# 2. Verify the SSH host key independently and add it to ~/.ssh/known_hosts, then inspect.
miaovps inspect <server-id>

# 3. Deploy WireGuard, register a device and expose TCP 443 for WSS.
miaovps deploy <server-id> --port 52181
miaovps add-device <server-id> "My Mac" mac
miaovps wss deploy <server-id> <device-id>

# 4. Select the registered device; this saves its local profile.
miaovps connect <server-id> --device <device-id> --full

# 5. Stop the tunnel and restore MiaoVPS-owned route and DNS changes.
sudo "$(command -v miaovps)" disconnect
```

`<server-id>` and `<device-id>` accept a full UUID or a unique prefix. Full
tunnel mode routes IPv4 and DNS through the VPS. The current data plane does
not provide an IPv6 tunnel, so MiaoVPS installs an explicit public-IPv6 reject
route to prevent silent bypass. Disconnect and fallback remove only rules owned
by MiaoVPS.

## Connection profile

Select a registered device with `miaovps connect <server-id> --device <device-id>`;
the CLI prepares `profile.json` using its local key. Later connections can use
`sudo "$(command -v miaovps)" connect --full`. Omit `--full` for the private VPN subnet only.
Use `miaovps profile init` to create a profile manually and `miaovps validate` to
check its authenticated handshake without changing routes.

Connections use WSS by default. For an enrolled device, use `miaovps connect <server-id> --device <device-id> --full`.
See [WSS relay deployment](wss-prototype.md) for enrollment and current limitations.

For a separate macOS or Linux client, register its WireGuard peer with
`add-device`, enroll its certificate with `wss deploy`, then run
`miaovps export-config <device-id>` on the management machine. The JSON package
is written to `~/Downloads` with mode `0600`. Transfer it securely, then run
`miaovps import <json-path>`, `miaovps validate`, and
`sudo "$(command -v miaovps)" connect --full` on the client. The package contains WireGuard and
TLS private keys and a relay token, but no SSH credentials. Import changes the
selected profile and refuses to run while a tunnel is active. An identical
package can be imported again; a different package for the same device is not
overwritten automatically.

## Continuous diagnostics

```bash
sudo "$(command -v miaovps)" connect --full --dev
# Native WireGuard, with explicit device selection and background mode:
sudo "$(command -v miaovps)" connect <server-id> --device <device-id> --full --daemon --dev
```

`--dev` appends application and protocol engine debug events to
`~/.miaovps/tunnel-dev.log`, or the directory selected by `MIAOVPS_DATA_DIR`.
Restarting the tunnel preserves previous entries. Logs rotate at approximately
16 MiB per file, keeping the active file and three backups (`.1` is newest).
Files use mode `0600` and are owned by the data directory's owner, including
when the tunnel runs under `sudo`. Logs do not include command arguments, private keys,
passwords, or packet payloads. `RUST_LOG` still controls console verbosity;
detailed file logging has its own filter. Background mode also retains the
existing `tunnel.log` console-output file.

Diagnostics include session start time and process ID, handshake retries,
protocol rejection types, socket rebindings, fallback/recovery events, and
five-second snapshots of traffic, confirmed receive times, peer handshake request
counts, and errors.
Keep the entire rotated file set when investigating an incident.

Link health requires recent bidirectional confirmation: decrypted transport
packets (including empty keepalives), or a verified response to our own handshake.
Incoming handshake requests and locally generated responses do not refresh health;
repeated peer requests cannot indefinitely defer recovery. After 30 seconds without
confirmation, a rate-limited socket rebind and non-forced handshake probe check the
path without replacing an in-flight handshake. At 45 seconds of silence the
link is marked unavailable. Full tunnel mode falls back to direct routing
only after roughly another 30 seconds of continuous unavailability; fresh
bidirectional confirmation and a usable session permit recovery. Session/replay
rejections are no longer assumed to be harmless rekey loss.

## Automatic reconnection

WSS connections reconnect over TCP 443 and never change the server's WireGuard
UDP port.

A connection is fully torn down and rebuilt after about 45 seconds of continuous
**unavailable** link state (on top of the initial freshness window). Protocol
rejections alone never trigger a rebuild: a rebuilt tunnel always sees leftovers
of the peer's previous session first, and those surface as `WrongIndex` or
`InvalidAeadTag` for a moment. Each cold-start validation that exhausts
all authenticated handshake attempts also counts toward recovery. Local UDP
errors, invalid config and route errors do not authorize a remote port change.
The old TUN, routes and DNS are cleaned up before the next attempt.

A retry must receive actual tunnel traffic within 45 seconds; handshake responses
alone are insufficient. An ICMP probe to the VPN gateway generates traffic even
when idle. After at least 30 seconds with traffic and a healthy session the retry
is considered established. A later incident starts a new retry sequence.

Ctrl+C, SIGTERM and daemon stop requests stop recovery.
Full tunnel recovery can temporarily route traffic directly; it is not a kill switch.

## Command reference

| Command | Purpose |
| --- | --- |
| `add-server` / `remove-server` | Add or remove a local VPS record |
| `list-servers` | List known servers |
| `inspect` | Run read-only deployment prerequisite checks |
| `deploy` | Deploy WireGuard or verify a port change |
| `add-device` / `list-devices` | Register or list WireGuard devices |
| `status` | Read remote WireGuard status |
| `export-config <device-id>` | Export a registered WSS device package to Downloads |
| `import <json-path>` | Import and select a device connection package |
| `generate-keypair` | Generate a WireGuard keypair |
| `validate` | Verify WSS TLS and authorization without changing routes or the WG peer endpoint |
| `profile show` / `profile init` | Inspect or create a local profile |
| `connect` / `disconnect` | Start or stop the local tunnel |

Use `miaovps --help` and command-specific help as the source of truth for the
current argument surface.

## Security notes

- Private keys belong in the local credential store. Never commit terminal
  output, exported `.conf` files, passwords, or real infrastructure details.
- `connect` and `disconnect` require elevated privileges because they manage a
  TUN device, routes, and DNS.
- `inspect` is read-only. Before `deploy`, verify that the target is not a
  critical production host and retain provider-console access.
- SSH refuses unknown or changed host keys. Add the independently verified key
  to the credential owner's `~/.ssh/known_hosts` before inspecting or deploying.
- Stop your local tunnel before manually changing a server listen port with
  `deploy --port`. Allow it in both firewalls first. If commit acknowledgement
  is lost, verify with `status` and repeat `deploy --port <live-port>`
  to revalidate and sync the local profile.
