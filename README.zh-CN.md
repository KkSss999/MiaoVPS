# MiaoVPS

**把你已有的一台 VPS 变成自己的 WireGuard 私人网络。**

[English](README.md) · [CLI 指南](docs/CLI.md) · [部署指南](docs/deployment.md) · [核心架构](docs/architecture.md) · [安全策略](SECURITY.md)

MiaoVPS 是一个本地优先的 Rust 核心与 CLI。它通过 SSH 检查和配置远程
VPS，在本地管理节点与设备 Peer，并建立 Split Tunnel 或 Full Tunnel。
它不出售公共节点、不要求注册账户，也不依赖托管式云端控制面。

## 核心特点

- **基础设施归用户所有**：使用自己的 VPS，节点、Peer 和网络路径均由用户控制。
- **本地优先**：节点信息保存在本地 SQLite，连接身份与私钥保存在本机私有文件或系统凭据存储中。
- **统一工作流**：通过一个 CLI 完成检查、部署、Peer 管理、验证、连接、状态查看和断开。
- **验证失败不切路由**：在接管流量前检查 WSS 身份和 WireGuard 认证握手。
- **网络状态可恢复**：Full Tunnel 保留 VPS 直连路由，断开或回落时恢复路由与 DNS。
- **IPv6 策略明确**：当前数据面仅承载 IPv4；Full Tunnel 会阻止公网 IPv6 绕过隧道。

## 工作原理

```text
                         SSH 控制面
┌──────────────┐  检查 / 部署 / Peer / 状态   ┌──────────────┐
│ MiaoVPS CLI  │ ────────────────────────────▶ │ 用户的 VPS   │
│ 本地数据库   │                                │ WireGuard wg0 │
│ 系统凭据存储 │ ◀══ WireGuard over WSS/TCP ══▶ │ NAT 与转发   │
└──────────────┘             数据面             └──────────────┘
```

SSH 只承担服务器管理，VPN 流量默认通过 TCP 443 上的 WSS 承载 WireGuard。客户端私钥保存在本地。

## 快速开始

从 [Releases](https://github.com/KkSss999/MiaoVPS/releases) 下载对应平台的压缩包并解压。macOS 可双击 `install.command`；macOS 和 Linux 也可在解压目录运行 `sh ./install.command`。脚本将程序安装到 `~/.miaovps/bin`，保留已有配置，并为 zsh 或 bash 添加 PATH。完成后重新打开终端。

需要 root 的命令可使用 `sudo "$HOME/.miaovps/bin/miaovps" ...`，因为部分系统的 sudo 不使用用户的 PATH。

```bash
# 从源码安装的另一种方式：cargo install --locked --path crates/miaovps-cli

miaovps add-server "我的 VPS" 203.0.113.10 22 ubuntu --key ~/.ssh/id_ed25519
miaovps inspect <server-id>
# 部署 WireGuard、创建设备，并在防火墙放行 TCP 443
miaovps deploy <server-id> --port 52181
miaovps add-device <server-id> "我的 Mac" mac
miaovps wss deploy <server-id> <device-id>

# 仅 VPN 网段 / IPv4 全局
miaovps connect <server-id> --device <device-id>
sudo "$(command -v miaovps)" connect --full

# 断开并恢复 MiaoVPS 创建的路由与 DNS 状态
sudo "$(command -v miaovps)" disconnect
```

首次检测或部署前，先通过可信渠道核对 VPS 的 SSH 指纹，再将对应密钥加入
`~/.ssh/known_hosts`。首次连接时选择已注册的设备，后续可使用保存的配置。
`miaovps wss deploy` 还需要 Linux x86_64 中继程序，参见 [WSS 部署说明](docs/wss-prototype.md)。
导出的普通 WireGuard 配置不能直接让标准 WireGuard 客户端使用 WSS。

完整参数与安全边界请阅读 [CLI 指南](docs/CLI.md) 和
[部署指南](docs/deployment.md)。

## 其他设备连接

在管理设备上为每台机器登记独立 peer 和 WSS 证书，并导出连接配置：

```bash
miaovps add-device <server-id> "Mac mini" mac
miaovps wss deploy <server-id> <device-id>
miaovps export-config <device-id>
```

JSON 文件写入 `~/Downloads`。安全传送到另一台 macOS 或 Linux 设备，安装对应的 MiaoVPS CLI 后执行：

```bash
miaovps import ~/Downloads/<导出的文件>.json
miaovps validate
sudo "$(command -v miaovps)" connect --full
```

文件包含该设备的 WireGuard 和 TLS 私钥及中继令牌，不包含 SSH 凭据。请保护并及时删除传输副本。每台设备应使用独立 peer。

## 自动发布

Pull Request 会在 macOS、Linux 和 Windows 上运行工作区测试。推送到 `main` 后，
同样的测试通过才会构建 macOS Apple Silicon、macOS Intel、Linux x86_64 和 Windows x64
程序包，并按 `Cargo.toml` 中的工作区版本发布 GitHub Release。已有版本不会
覆盖。公开 Release 只包含程序，不包含设备密钥或个人连接配置；macOS 程序
尚未经过 Apple 公证。

## 开发

```bash
cargo build
cargo test --workspace
cargo clippy --workspace --all-targets --all-features
```

Windows x64 解压发行包后，让 `wintun.dll` 与 `miaovps.exe` 保持在同一目录，
然后在 PowerShell 中导入设备配置并连接：

```powershell
.\miaovps.exe import 'C:\path\to\device.json'
.\miaovps.exe validate
.\miaovps.exe connect --full
```

确认 Windows 管理员授权后，前台连接会显示状态，按 Ctrl+C 断开；使用 `--bg`
可在 Windows 后台运行。后台断开和恢复行为见 [Windows 客户端说明](docs/windows-client.md)。

MiaoVPS 当前处于 **pre-1.0** 阶段。Windows、macOS 和 Linux 的 WSS 客户端连接
已实际使用；全局接管和换网恢复仍需在各环境验收，尤其是与其他 VPN 或代理并用时。

首次使用请选择非关键 VPS，并保留云厂商控制台访问能力。不要在 Issue、日志
或提交中公开真实节点地址、密码、私钥、导出的 WireGuard 配置或本地数据目录。

## License

[MIT](LICENSE) © 2026 Wentao Ge
