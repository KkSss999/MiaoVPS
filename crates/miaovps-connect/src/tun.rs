//! TUN 接口管理 — 创建虚拟网卡、分配 IP、设置 MTU
//!
//! macOS 用 utun 字符设备，Linux 用 `/dev/net/tun`，Windows 11 用 Wintun；
//! 差异只在"框架"和"读写句柄"上：
//!
//! - **macOS**：每个包前有 4 字节地址族头 (AF_INET = 2, AF_INET6 = 30)。
//!   读取时跳过，写入时必须附加。而且 utun 是字符设备，每次 `write()`
//!   就是一个独立数据包 —— AF 头和 IP 包必须拼接到同一个缓冲区一次写出，
//!   分两次 `write_all` 会被内核当成两个畸形包丢弃。
//! - **Linux**：包是裸 IP，没有任何头（tun crate 默认 `IFF_NO_PI`）。
//! - **Windows**：Wintun 也是裸 IP，但句柄不是 fd —— `Session` 可跨线程共享，
//!   读写两半各持一个 `Arc<Session>`，没有 `poll(2)` 可用，靠
//!   `try_receive` 加退避模拟超时读。
//!
//! 地址、对端、MTU 三个平台都在 `create` 里一次配好。
//!
//! ## macOS POINTOPOINT 语义
//!
//! utun 是点对点接口。`set_alias(addr, dst, mask)` 的第二个参数在 BSD
//! `SIOCAIFADDR` 语义下是**对端地址**（不是广播地址）。必须传 VPN 网关
//! (如 10.66.66.1)，传 255.255.255.255 会导致内核无法为对端建立路由，
//! 表现为 ping 网关不通。

use std::io;
use std::net::Ipv4Addr;
use std::time::Duration;

#[cfg(unix)]
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::fd::{AsRawFd, RawFd};
#[cfg(unix)]
use tun::platform::posix::{Reader, Writer};
#[cfg(unix)]
use tun::platform::Device;
#[cfg(unix)]
use tun::Device as _;

#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use std::sync::Arc;
#[cfg(windows)]
use wintun::Session;

use crate::error::ConnectError;

/// macOS utun 的地址族头长度
///
/// Linux 也要用到它：`strip_af_header` 在两个 unix 平台共用
/// （macOS 需要剥离，Linux 上找不到 AF 头就原样返回）。
#[cfg(unix)]
const AF_HEADER_LEN: usize = 4;

/// 创建 TUN 失败时最常见的前提缺失
#[cfg(target_os = "macos")]
const TUN_HINT: &str = "需要 root";
#[cfg(target_os = "linux")]
const TUN_HINT: &str = "需要 root，且 /dev/net/tun 可用（modprobe tun）";

/// Wintun 网卡名 —— 路由和 DNS 也按这个名字寻址
#[cfg(windows)]
const WINTUN_ADAPTER: &str = "MiaoVPS";

/// 单个包缓冲区大小（MTU 1380 + AF 头 + 余量）
#[cfg(unix)]
const PKT_BUF: usize = 2048;

/// `wait_readable` 没有 `poll(2)` 时的轮询间隔
#[cfg(windows)]
const POLL_INTERVAL: Duration = Duration::from_millis(5);

#[cfg(windows)]
fn system_program(relative: &str) -> io::Result<std::path::PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
    let mut buffer = vec![0u16; 32768];
    let size = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if size == 0 || size >= buffer.len() {
        return Err(io::Error::last_os_error());
    }
    Ok(std::path::PathBuf::from(std::ffi::OsString::from_wide(&buffer[..size])).join(relative))
}

/// TUN 接口配置
#[derive(Debug, Clone)]
pub struct TunConfig {
    /// 本地 VPN 地址 (如 10.66.66.2)
    pub address: Ipv4Addr,
    /// 对端 VPN 地址 / 网关 (如 10.66.66.1)
    pub peer: Ipv4Addr,
    /// 子网掩码 (如 255.255.255.0)
    pub netmask: Ipv4Addr,
    /// MTU — 必须与服务端 wg0 MTU 一致，否则大包被静默丢弃
    pub mtu: u16,
}

impl TunConfig {
    /// 从字符串构造，mtu 默认 1380（与 provisioner 默认值一致）
    pub fn parse(address: &str, peer: &str, netmask: &str, mtu: u16) -> Result<Self, ConnectError> {
        Ok(Self {
            address: address
                .parse()
                .map_err(|e| ConnectError::TunError(format!("无效本地 IP '{address}': {e}")))?,
            peer: peer
                .parse()
                .map_err(|e| ConnectError::TunError(format!("无效对端 IP '{peer}': {e}")))?,
            netmask: netmask
                .parse()
                .map_err(|e| ConnectError::TunError(format!("无效掩码 '{netmask}': {e}")))?,
            mtu,
        })
    }
}

/// 虚拟网卡
pub struct TunInterface {
    #[cfg(unix)]
    reader: Reader,
    #[cfg(unix)]
    writer: Writer,
    #[cfg(unix)]
    raw_fd: RawFd,
    #[cfg(windows)]
    session: Arc<Session>,
    name: String,
    mtu: u16,
}

impl TunInterface {
    /// 创建 TUN 接口、分配 IP、设置对端地址和 MTU
    ///
    /// 需要 root 权限。接口保持**阻塞**模式 — 数据平面使用双线程
    /// (见 `native::NativeTunnel`)，阻塞读避免忙轮询。
    #[cfg(unix)]
    pub fn create(config: &TunConfig) -> Result<Self, ConnectError> {
        // 地址必须通过 Configuration 传入。`Device::new` 内部会调用一次
        // `set_alias`，缺省值是 10.0.0.1 → 10.0.0.255；事后再调 set_alias
        // 是**追加**第二个地址，会在接口上留下一个多余的 10.0.0.1 和一条
        // 10.0.0.255 主机路由（局域网用 10.0.0.x 时会劫走广播地址）。
        let mut cfg = tun::configure();
        cfg.layer(tun::Layer::L3)
            .address(config.address)
            // destination 对 POINTOPOINT 接口是对端地址 — 见模块文档
            .destination(config.peer)
            .netmask(config.netmask)
            .mtu(config.mtu as i32)
            .up();

        let device = Device::new(&cfg)
            .map_err(|e| ConnectError::TunError(format!("无法创建 TUN 接口 ({TUN_HINT}): {e}")))?;

        let name = device
            .name()
            .map_err(|e| ConnectError::TunError(format!("获取接口名失败: {e}")))?;

        // 确认 MTU 真的生效 — 与服务端不一致会让大包被静默丢弃，
        // 这种故障很难从现象反推，宁可在这里直接失败
        let actual_mtu = device
            .mtu()
            .map_err(|e| ConnectError::TunError(format!("读取 MTU 失败: {e}")))?;
        if actual_mtu != config.mtu as i32 {
            return Err(ConnectError::TunError(format!(
                "{name} MTU 未生效: 期望 {}, 实际 {actual_mtu}",
                config.mtu
            )));
        }

        let raw_fd = device.as_raw_fd();
        let (reader, writer) = device.split();

        tracing::info!(
            "[TUN] {} 就绪 — {} → {} mask {} mtu {}",
            name,
            config.address,
            config.peer,
            config.netmask,
            config.mtu
        );

        Ok(Self {
            reader,
            writer,
            name,
            raw_fd,
            mtu: config.mtu,
        })
    }

    /// Windows 用 Wintun 创建 L3 网卡。Wintun 直接读写 IP 包，没有 AF 头。
    #[cfg(windows)]
    pub fn create(config: &TunConfig) -> Result<Self, ConnectError> {
        // 不从当前工作目录搜索提权进程加载的 DLL。
        let dll = std::env::current_exe()
            .map_err(|e| ConnectError::TunError(format!("无法定位程序: {e}")))?
            .with_file_name("wintun.dll");
        let wintun = unsafe { wintun::load_from_path(&dll) }
            .map_err(|e| ConnectError::TunError(format!("无法加载 wintun.dll: {e}")))?;
        let adapter = match wintun::Adapter::open(&wintun, WINTUN_ADAPTER) {
            Ok(adapter) => adapter,
            Err(_) => wintun::Adapter::create(&wintun, WINTUN_ADAPTER, WINTUN_ADAPTER, None)
                .map_err(|e| ConnectError::TunError(format!("无法创建 Wintun 网卡: {e}")))?,
        };

        // 只配地址和掩码：把 peer 当网关会让 Windows 在 Wintun 网卡上
        // 自动生成一条默认路由，而路由计划紧接着要读真实默认网关 ——
        // 读到 10.66.66.1 就会把 VPS 直连路由指进隧道，形成死环。
        let output = std::process::Command::new(system_program("netsh.exe")?)
            .args([
                "interface",
                "ipv4",
                "set",
                "address",
                "name=MiaoVPS",
                "source=static",
                &format!("address={}", config.address),
                &format!("mask={}", config.netmask),
                "gateway=none",
            ])
            .creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW)
            .output()
            .map_err(|e| ConnectError::TunError(format!("无法配置 Wintun 地址: {e}")))?;
        if !output.status.success() {
            return Err(ConnectError::TunError(format!(
                "无法配置 Wintun 地址: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }

        // Wintun 网卡的默认 MTU 远大于 WireGuard 的 MTU，不设置会让大包
        // 在隧道里被静默丢弃 —— 和 macOS 一样，在这里确认它真的生效
        set_wintun_mtu(config.mtu)?;

        let session = Arc::new(
            adapter
                .start_session(wintun::MAX_RING_CAPACITY)
                .map_err(|e| ConnectError::TunError(format!("无法启动 Wintun 会话: {e}")))?,
        );

        tracing::info!(
            "[TUN] {} 就绪 — {} → {} mask {} mtu {}",
            WINTUN_ADAPTER,
            config.address,
            config.peer,
            config.netmask,
            config.mtu
        );

        Ok(Self {
            session,
            name: WINTUN_ADAPTER.to_string(),
            mtu: config.mtu,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    #[cfg(unix)]
    pub fn raw_fd(&self) -> RawFd {
        self.raw_fd
    }

    pub fn mtu(&self) -> u16 {
        self.mtu
    }

    /// 拆分为独立的读写半边，供数据平面双线程使用
    #[cfg(unix)]
    pub fn into_split(self) -> (TunReader, TunWriter) {
        (
            TunReader {
                reader: self.reader,
                raw_fd: self.raw_fd,
            },
            TunWriter {
                writer: self.writer,
            },
        )
    }

    /// Wintun 的会话可安全地在两个线程之间共享，不需要复制底层网卡。
    #[cfg(windows)]
    pub fn into_split(self) -> (TunReader, TunWriter) {
        (
            TunReader {
                session: self.session.clone(),
                pending: None,
            },
            TunWriter {
                session: self.session,
            },
        )
    }
}

/// Wintun 网卡的 MTU 只能经 netsh 写入驱动配置
#[cfg(windows)]
fn set_wintun_mtu(mtu: u16) -> Result<(), ConnectError> {
    let output = std::process::Command::new(system_program("netsh.exe")?)
        .args([
            "interface",
            "ipv4",
            "set",
            "subinterface",
            &format!("interface={WINTUN_ADAPTER}"),
            &format!("mtu={mtu}"),
            "store=active",
        ])
        .creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW)
        .output()
        .map_err(|e| ConnectError::TunError(format!("无法执行 netsh 设置 MTU: {e}")))?;

    if !output.status.success() {
        return Err(ConnectError::TunError(format!(
            "设置 Wintun MTU 失败: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    // 接口层 MTU 和网卡报告的链路 MTU 是不同的值。
    let output = std::process::Command::new(system_program("WindowsPowerShell\\v1.0\\powershell.exe")?)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "(Get-NetIPInterface -InterfaceAlias 'MiaoVPS' -AddressFamily IPv4 -ErrorAction Stop).NlMtu",
        ])
        .creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW)
        .output()
        .map_err(|e| ConnectError::TunError(format!("无法读取 Wintun MTU: {e}")))?;
    let actual = String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse::<u16>();
    if !output.status.success() || actual.ok() != Some(mtu) {
        return Err(ConnectError::TunError(format!(
            "{WINTUN_ADAPTER} IPv4 MTU 未生效: 期望 {mtu}, 读取结果 {}，错误 {}",
            String::from_utf8_lossy(&output.stdout).trim(),
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

/// TUN 读半边 — 移动到「TUN → UDP」线程
pub struct TunReader {
    #[cfg(unix)]
    reader: Reader,
    #[cfg(unix)]
    raw_fd: RawFd,
    #[cfg(windows)]
    session: Arc<Session>,
    /// `wait_readable` 已经取出的包，等 `read_packet` 消费
    #[cfg(windows)]
    pending: Option<Vec<u8>>,
}

impl TunReader {
    /// 等待数据可读，最多 `timeout`。返回 `false` 表示超时无数据。
    ///
    /// 关闭隧道时必须能中断读取。直接 `read()` 会一直阻塞到有包进来，
    /// 而 fd 由本结构持有、要等线程退出才关闭 —— 空闲隧道上
    /// `join()` 会和 `read()` 互等，死锁。先 poll 再读避免这个环。
    #[cfg(unix)]
    pub fn wait_readable(&self, timeout: Duration) -> io::Result<bool> {
        let mut pfd = libc::pollfd {
            fd: self.raw_fd,
            events: libc::POLLIN,
            revents: 0,
        };

        // Safety: pfd 是本地有效的 pollfd，nfds=1 与之匹配
        let rc =
            unsafe { libc::poll(&mut pfd as *mut libc::pollfd, 1, timeout.as_millis() as i32) };

        match rc {
            -1 => {
                let err = io::Error::last_os_error();
                // 信号打断不是故障，让调用方重试
                if err.kind() == io::ErrorKind::Interrupted {
                    Ok(false)
                } else {
                    Err(err)
                }
            }
            0 => Ok(false), // 超时
            _ => Ok(pfd.revents & libc::POLLIN != 0),
        }
    }

    /// Wintun 没有可 poll 的 fd，用「轮询 + 退避」等价实现：
    /// 关闭隧道时同样只需要等一个 `timeout`，不会卡在阻塞读上。
    #[cfg(windows)]
    pub fn wait_readable(&mut self, timeout: Duration) -> io::Result<bool> {
        if self.pending.is_some() {
            return Ok(true);
        }
        let deadline = std::time::Instant::now() + timeout;
        loop {
            match self.session.try_receive() {
                Ok(Some(packet)) => {
                    self.pending = Some(packet.bytes().to_vec());
                    return Ok(true);
                }
                Ok(None) if std::time::Instant::now() >= deadline => return Ok(false),
                Ok(None) => std::thread::sleep(
                    POLL_INTERVAL
                        .min(deadline.saturating_duration_since(std::time::Instant::now())),
                ),
                Err(e) => return Err(io::Error::other(e)),
            }
        }
    }

    /// 读取一个 IP 包，跳过 macOS 的 4 字节 AF 头（Linux / Windows 上是裸包）
    ///
    /// 调用前应先用 `wait_readable` 确认有数据，否则会阻塞。
    pub fn read_packet(&mut self) -> io::Result<Vec<u8>> {
        #[cfg(unix)]
        {
            let mut buf = [0u8; PKT_BUF];
            let n = self.reader.read(&mut buf)?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "TUN 已关闭"));
            }
            Ok(strip_af_header(&buf[..n]).to_vec())
        }

        #[cfg(windows)]
        {
            if let Some(packet) = self.pending.take() {
                return Ok(packet);
            }
            match self.session.try_receive() {
                Ok(Some(packet)) => Ok(packet.bytes().to_vec()),
                Ok(None) => Err(io::Error::new(io::ErrorKind::WouldBlock, "TUN 暂无数据")),
                Err(e) => Err(io::Error::new(io::ErrorKind::ConnectionAborted, e)),
            }
        }
    }
}

/// TUN 写半边 — 移动到「UDP → TUN」线程
pub struct TunWriter {
    #[cfg(unix)]
    writer: Writer,
    #[cfg(windows)]
    session: Arc<Session>,
}

impl TunWriter {
    /// 写入一个 IP 包 —— 组帧差异见 `frame_packet` / Wintun 发送区
    pub fn write_packet(&mut self, packet: &[u8]) -> io::Result<()> {
        if packet.is_empty() {
            return Ok(());
        }

        #[cfg(unix)]
        {
            self.writer.write_all(&frame_packet(packet))
        }

        #[cfg(windows)]
        {
            let size = u16::try_from(packet.len()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "TUN 包超过 Wintun 限制")
            })?;
            let mut framed = self
                .session
                .allocate_send_packet(size)
                .map_err(io::Error::other)?;
            framed.bytes_mut().copy_from_slice(packet);
            self.session.send_packet(framed);
            Ok(())
        }
    }
}

/// 写入前的组帧
///
/// macOS 必须附加 AF 头，且头和包体要在同一次 write 里写出（见模块文档）；
/// Linux 的 TUN 是裸 IP，多写 4 字节会在对端被当成畸形包丢弃。
#[cfg(target_os = "macos")]
fn frame_packet(packet: &[u8]) -> Vec<u8> {
    let mut framed = Vec::with_capacity(AF_HEADER_LEN + packet.len());
    framed.extend_from_slice(&af_for(packet).to_be_bytes());
    framed.extend_from_slice(packet);
    framed
}

#[cfg(target_os = "linux")]
fn frame_packet(packet: &[u8]) -> Vec<u8> {
    packet.to_vec()
}

/// 根据 IP 版本返回地址族常量
#[cfg(target_os = "macos")]
fn af_for(packet: &[u8]) -> u32 {
    match packet.first().map(|b| b >> 4) {
        Some(6) => libc::AF_INET6 as u32,
        _ => libc::AF_INET as u32,
    }
}

/// 剥离 macOS utun 的 4 字节地址族头
///
/// 真实 IPv4 包首字节是 0x45，作为 BE u32 读出来是 0x45000000+，
/// 不会与 AF_INET(2)/AF_INET6(30) 混淆，所以这个判断是安全的。
#[cfg(unix)]
fn strip_af_header(buf: &[u8]) -> &[u8] {
    if buf.len() < AF_HEADER_LEN {
        return buf;
    }
    let af = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if af == libc::AF_INET as u32 || af == libc::AF_INET6 as u32 {
        &buf[AF_HEADER_LEN..]
    } else {
        buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[test]
    fn strips_af_inet_header() {
        // AF_INET(2) + IPv4 包头起始
        let framed = [0, 0, 0, 2, 0x45, 0x00, 0x00, 0x54];
        assert_eq!(strip_af_header(&framed), &[0x45, 0x00, 0x00, 0x54]);
    }

    #[cfg(unix)]
    #[test]
    fn leaves_headerless_packet_untouched() {
        // 裸 IPv4 包 — 不应被误剥离
        let raw = [0x45, 0x00, 0x00, 0x54, 0x01, 0x02];
        assert_eq!(strip_af_header(&raw), &raw);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn detects_address_family_from_version() {
        assert_eq!(af_for(&[0x45]), libc::AF_INET as u32);
        assert_eq!(af_for(&[0x60]), libc::AF_INET6 as u32);
    }

    /// Linux 多写 4 字节头就会被对端丢弃，macOS 不写头则同样不通
    #[cfg(unix)]
    #[test]
    fn frames_packet_per_platform() {
        let packet = [0x45u8, 0x00, 0x00, 0x14];
        let framed = frame_packet(&packet);

        #[cfg(target_os = "macos")]
        assert_eq!(framed, [0, 0, 0, 2, 0x45, 0x00, 0x00, 0x14]);
        #[cfg(target_os = "linux")]
        assert_eq!(framed, packet);
    }

    #[test]
    fn parse_rejects_bad_address() {
        assert!(TunConfig::parse("nope", "10.66.66.1", "255.255.255.0", 1380).is_err());
        assert!(TunConfig::parse("10.66.66.2", "10.66.66.1", "255.255.255.0", 1380).is_ok());
    }
}
