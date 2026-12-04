//! WSS 自动部署及本地设备身份。
use anyhow::{bail, ensure, Context, Result};
use miaovps_app::session::open_provisioner;
use miaovps_provisioner::WssDeployment;
use miaovps_wss::security;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::{
    io::{Read, Write},
    net::Ipv4Addr,
    path::{Path, PathBuf},
    time::Duration,
};

#[cfg(unix)]
pub(crate) fn private_dir(path: &Path) -> Result<()> {
    match std::fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    check_private_dir(path)
}

#[cfg(unix)]
pub(crate) fn check_private_dir(path: &Path) -> Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    ensure!(
        meta.is_dir() && meta.mode() & 0o077 == 0 && meta.uid() == identity_owner()?,
        "WSS 配置目录权限或所有者无效: {}",
        path.display()
    );
    Ok(())
}

#[cfg(unix)]
fn identity_owner() -> Result<u32> {
    if super::is_root() {
        if let Some(uid) = std::env::var_os("SUDO_UID") {
            return uid.to_string_lossy().parse().context("SUDO_UID 无效");
        }
        return Ok(std::fs::metadata(super::data_dir())?.uid());
    }
    Ok(unsafe { libc::geteuid() })
}

#[cfg(unix)]
pub(crate) fn read_private(path: &Path) -> Result<Vec<u8>> {
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file()
            && meta.mode() & 0o077 == 0
            && meta.uid() == identity_owner()?
            && meta.len() <= 65536,
        "WSS 文件权限或所有者无效"
    );
    let mut data = Vec::new();
    file.read_to_end(&mut data)?;
    Ok(data)
}

#[cfg(windows)]
pub(crate) fn private_dir(path: &Path) -> Result<()> {
    match std::fs::create_dir(path) {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e.into()),
    }
    check_private_dir(path)
}

#[cfg(windows)]
pub(crate) fn check_private_dir(path: &Path) -> Result<()> {
    use std::os::windows::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(path)?;
    ensure!(
        meta.is_dir() && meta.file_attributes() & 0x400 == 0,
        "WSS 配置目录不是安全的真实目录"
    );
    Ok(())
}

#[cfg(windows)]
pub(crate) fn read_private(path: &Path) -> Result<Vec<u8>> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(0x0020_0000)
        .open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.file_attributes() & 0x400 == 0 && meta.len() <= 131072,
        "WSS 文件无效"
    );
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    let plain = miaovps_app::secure_storage::unprotect(&bytes)?;
    ensure!(plain.len() <= 65536, "WSS 文件过大");
    Ok(plain)
}

pub(crate) fn client_tls(
    server: &Path,
    pin: [u8; 32],
    cert: &Path,
    key: &Path,
) -> Result<std::sync::Arc<rustls::ClientConfig>> {
    security::client_config_from_pem(
        &read_private(server)?,
        pin,
        &read_private(cert)?,
        &read_private(key)?,
    )
}

#[cfg(unix)]
fn ensure_identity(path: &Path, label: &str) -> Result<()> {
    security::ensure_identity(path, None, label)?;
    Ok(())
}

#[cfg(windows)]
fn ensure_identity(path: &Path, label: &str) -> Result<()> {
    let created = match std::fs::create_dir(path) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
        Err(e) => return Err(e.into()),
    };
    let result = (|| -> Result<()> {
        check_private_dir(path)?;
        if created {
            let (cert, key) = security::generate(None, label)?;
            write_new(&path.join("key.pem"), key.as_bytes())?;
            write_new(&path.join("cert.pem"), cert.as_bytes())?;
        }
        let cert = read_private(&path.join("cert.pem"))?;
        let key = read_private(&path.join("key.pem"))?;
        security::client_config_from_pem(&cert, security::fingerprint_pem(&cert)?, &cert, &key)?;
        Ok(())
    })();
    if created && result.is_err() {
        let _ = std::fs::remove_file(path.join("key.pem"));
        let _ = std::fs::remove_file(path.join("cert.pem"));
        let _ = std::fs::remove_dir(path);
    }
    result
}

pub struct TunnelBridge {
    start: Box<dyn Fn() -> tokio::task::JoinHandle<Result<()>>>,
    task: tokio::task::JoinHandle<Result<()>>,
}

fn device_for_profile(devices: &[miaovps_core::Device], public_key: &str) -> Result<String> {
    let matches: Vec<_> = devices
        .iter()
        .filter(|device| device.enabled && device.public_key == public_key)
        .collect();
    let [device] = matches.as_slice() else {
        bail!("当前 profile 无法唯一匹配已启用的设备，请指定 --device <device-id>");
    };
    Ok(device.id.clone())
}

pub async fn infer_device(server_prefix: &str) -> Result<String> {
    let profile = super::ConnectionProfile::load(&super::data_dir())?;
    let svc = super::open_service().await?;
    let id = super::resolve_server_id(&svc, server_prefix).await?;
    let server = svc.db.get_server(&id).await?.context("节点不存在")?;
    let node = svc
        .db
        .get_wg_node(&id)
        .await?
        .context("节点尚未部署 WireGuard")?;
    ensure!(
        server.host == profile.server_ip()? && node.server_public_key == profile.server_public_key,
        "当前 profile 与所选节点不匹配，请指定 --device <device-id>"
    );
    device_for_profile(&svc.list_devices(id).await?, &profile.client_public_key)
}

pub async fn infer_target(profile: &super::ConnectionProfile) -> Result<(String, String)> {
    if let Some(target) = super::transfer::find(profile)? {
        return Ok(target);
    }
    let svc = super::open_service().await?;
    target_for_profile(&svc, profile).await
}

/// 只验证 WSS，不发送 WireGuard 数据以免改变正在使用的 peer 端点。
pub async fn probe_profile(profile: &super::ConnectionProfile) -> Result<()> {
    let (server, device) = infer_target(profile).await?;
    let node = if let Some(path) = super::transfer::node(&server, &device, profile)? {
        path
    } else {
        let root = super::data_dir().join("wss");
        check_private_dir(&root).context("请先部署该节点的 WSS 配置")?;
        root.join(server)
    };
    check_private_dir(&node)?;
    check_private_dir(&node.join("devices"))?;
    let identity = node.join("devices").join(device);
    check_private_dir(&identity)?;
    let pin = saved_pin(&node)?.context("请先部署该节点的 WSS 配置")?;
    let token = token(&node, false)?;
    let tls = client_tls(
        &node.join("server/cert.pem"),
        security::parse_fingerprint(&pin)?,
        &identity.join("cert.pem"),
        &identity.join("key.pem"),
    )?;
    security::probe_with_tls(profile.server_addr()?.ip(), 443, tls, &token).await
}

async fn target_for_profile(
    svc: &super::AppService,
    profile: &super::ConnectionProfile,
) -> Result<(String, String)> {
    let mut matches = Vec::new();
    let host = profile.server_ip()?;
    for server in svc
        .list_servers()
        .await?
        .into_iter()
        .filter(|server| server.host == host)
    {
        if svc
            .db
            .get_wg_node(&server.id)
            .await?
            .is_some_and(|node| node.server_public_key == profile.server_public_key)
        {
            let devices = svc.list_devices(server.id.clone()).await?;
            if let Ok(device) = device_for_profile(&devices, &profile.client_public_key) {
                matches.push((server.id, device));
            }
        }
    }
    let [target] = matches.as_slice() else {
        bail!("当前 profile 无法唯一匹配 WSS 节点和设备，请显式指定节点及 --device");
    };
    Ok(target.clone())
}

impl TunnelBridge {
    pub fn reconnect(&mut self) {
        self.task.abort();
        self.task = (self.start)();
    }

    pub fn failed(&self) -> bool {
        self.task.is_finished()
    }
}

impl Drop for TunnelBridge {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// 准备隔离的本地 socket 对，验证和运行阶段共用同一 WG 源端口。
pub async fn start_tunnel(
    server_prefix: &str,
    device_prefix: &str,
    profile: &super::ConnectionProfile,
) -> Result<(TunnelBridge, std::net::UdpSocket, tokio::net::UdpSocket)> {
    if let Some(path) = super::transfer::node(server_prefix, device_prefix, profile)? {
        return start_with_node(path, device_prefix, profile).await;
    }
    let svc = super::open_service().await?;
    let server_id = super::resolve_server_id(&svc, server_prefix).await?;
    let host = svc.db.get_server(&server_id).await?.context("节点不存在")?;
    let node = svc
        .db
        .get_wg_node(&server_id)
        .await?
        .context("节点尚未部署 WireGuard")?;
    ensure!(
        host.host == profile.server_ip()? && node.server_public_key == profile.server_public_key,
        "WSS 节点与连接配置不匹配"
    );
    let devices = svc.list_devices(server_id.clone()).await?;
    let matches: Vec<_> = devices
        .iter()
        .filter(|d| d.id.starts_with(device_prefix))
        .collect();
    let [device] = matches.as_slice() else {
        bail!("设备 ID 不存在或不唯一");
    };
    ensure!(
        device.public_key == profile.client_public_key,
        "WSS 设备与 WireGuard 连接配置不匹配"
    );
    uuid::Uuid::parse_str(&server_id)?;
    let root = super::data_dir().join("wss");
    check_private_dir(&root).context("请先部署该节点的 WSS 配置")?;
    let path = root.join(&server_id);
    check_private_dir(&path)?;
    check_private_dir(&path.join("devices"))?;
    start_with_node(path, &device.id, profile).await
}

async fn start_with_node(
    path: PathBuf,
    device_id: &str,
    profile: &super::ConnectionProfile,
) -> Result<(TunnelBridge, std::net::UdpSocket, tokio::net::UdpSocket)> {
    let ip: Ipv4Addr = profile
        .server_ip()?
        .parse()
        .context("WSS 仅支持 VPS IPv4 地址")?;
    check_private_dir(&path)?;
    check_private_dir(&path.join("devices"))?;
    let device_path = path.join("devices").join(device_id);
    check_private_dir(&device_path).context("请先登记该设备的 WSS 证书")?;
    let pin = saved_pin(&path)?.context("请先部署该节点的 WSS 配置")?;
    let token = token(&path, false)?;
    let tls = client_tls(
        &path.join("server/cert.pem"),
        security::parse_fingerprint(&pin)?,
        &device_path.join("cert.pem"),
        &device_path.join("key.pem"),
    )?;
    let native = std::net::UdpSocket::bind("127.0.0.1:0")?;
    native.set_nonblocking(true)?;
    let udp = std::sync::Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await?);
    udp.connect(native.local_addr()?).await?;
    native.connect(udp.local_addr()?)?;
    let validation = tokio::net::UdpSocket::from_std(native.try_clone()?)?;
    let url = format!("wss://{ip}:443/ws-tunnel");
    let start = Box::new(move || {
        tokio::spawn(miaovps_wss::client::bridge(
            udp.clone(),
            url.clone(),
            token.clone(),
            tls.clone(),
            Some(std::sync::Arc::new(super::net::default_interface)),
        ))
    });
    let task = start();
    Ok((TunnelBridge { start, task }, native, validation))
}

#[cfg(unix)]
pub(crate) fn write_new(path: &Path, data: &[u8]) -> Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    file.write_all(data)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(windows)]
pub(crate) fn write_new(path: &Path, data: &[u8]) -> Result<()> {
    let protected = miaovps_app::secure_storage::protect(data)?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    file.write_all(&protected)?;
    file.sync_all()?;
    Ok(())
}

fn node_dir(id: &str) -> Result<PathBuf> {
    uuid::Uuid::parse_str(id)?;
    let root = super::data_dir().join("wss");
    private_dir(&root)?;
    let node = root.join(id);
    private_dir(&node)?;
    Ok(node)
}

pub(crate) fn token(node: &Path, create: bool) -> Result<String> {
    let path = node.join("token");
    let value = match read_private(&path) {
        Ok(data) => String::from_utf8(data)?,
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
        {
            ensure!(create, "WSS 令牌不存在，请先完成部署或恢复凭据");
            let token = format!(
                "{}{}",
                uuid::Uuid::new_v4().simple(),
                uuid::Uuid::new_v4().simple()
            );
            write_new(&path, token.as_bytes())?;
            token
        }
        Err(e) => return Err(e),
    };
    ensure!(
        value.len() == 64
            && value
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        "WSS 令牌文件无效"
    );
    Ok(value)
}

pub(crate) fn saved_pin(node: &Path) -> Result<Option<String>> {
    let server = node.join("server");
    if !server.exists() {
        return Ok(None);
    }
    private_dir(&server)?;
    let pin = String::from_utf8(read_private(&server.join("pin"))?)?;
    let parsed = security::parse_fingerprint(&pin)?;
    ensure!(
        security::fingerprint_pem(&read_private(&server.join("cert.pem"))?)? == parsed,
        "保存的服务端证书与指纹不符"
    );
    Ok(Some(pin))
}

fn save_server(node: &Path, cert: &[u8], pin: &str) -> Result<()> {
    if let Some(saved) = saved_pin(node)? {
        ensure!(
            saved == pin && read_private(&node.join("server/cert.pem"))? == cert,
            "服务端证书已变更，拒绝自动替换"
        );
        return Ok(());
    }
    let temp = node.join(format!(".server-{}", uuid::Uuid::new_v4().simple()));
    private_dir(&temp)?;
    let result = (|| -> Result<()> {
        write_new(&temp.join("cert.pem"), cert)?;
        write_new(&temp.join("pin"), pin.as_bytes())?;
        std::fs::rename(&temp, node.join("server"))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_dir_all(&temp);
    }
    result
}

fn default_relay() -> Result<PathBuf> {
    let sibling = std::env::current_exe()?
        .parent()
        .context("无法定位程序目录")?
        .join("miaovps-wss-linux-x86_64");
    if sibling.is_file() {
        return Ok(sibling);
    }
    let development =
        std::env::current_dir()?.join("target/x86_64-unknown-linux-musl/release/miaovps-wss");
    if development.is_file() {
        return Ok(development);
    }
    bail!("未找到 Linux 中继程序，请将 miaovps-wss-linux-x86_64 放在 CLI 同目录或手动指定路径")
}

fn linux_binary(path: &Path) -> Result<Vec<u8>> {
    let data = std::fs::read(path).context("无法读取 Linux 中继程序")?;
    ensure!(
        data.len() >= 20
            && data.len() <= 32 * 1024 * 1024
            && &data[..4] == b"\x7fELF"
            && data[4] == 2
            && data[5] == 1
            && data[18..20] == [62, 0],
        "中继程序必须是 Linux x86_64 ELF"
    );
    Ok(data)
}

pub async fn command(args: &[String]) -> Result<()> {
    let [action, server, device, rest @ ..] = &args[2..] else {
        bail!("用法: miaovps wss deploy|client|revoke <server-id> <device-id> [linux-relay]");
    };
    if super::is_root() {
        bail!("WSS 部署与客户端桥接请以普通用户运行");
    }
    let svc = super::open_service().await?;
    let server_id = super::resolve_server_id(&svc, server).await?;
    let node = svc
        .db
        .get_wg_node(&server_id)
        .await?
        .context("节点尚未部署 WireGuard")?;
    let host = svc.db.get_server(&server_id).await?.context("节点不存在")?;
    let ip: Ipv4Addr = host.host.parse().context("WSS 仅支持 VPS IPv4 地址")?;
    let devices = svc.list_devices(server_id.clone()).await?;
    let matches: Vec<_> = devices
        .iter()
        .filter(|d| d.id.starts_with(device))
        .collect();
    let [device] = matches.as_slice() else {
        bail!("设备 ID 不存在或不唯一");
    };
    if action == "revoke" {
        ensure!(
            rest.is_empty(),
            "用法: miaovps wss revoke <server-id> <device-id>"
        );
        let _lock = svc.deployment_lock()?;
        let ssh = open_provisioner(&host, &svc.cred_dir, None).await?;
        let transaction = uuid::Uuid::new_v4().simple().to_string();
        let result = tokio::time::timeout(
            Duration::from_secs(30),
            ssh.revoke_wss(&device.id, &transaction),
        )
        .await
        .context("WSS 撤销结果未知；服务端定时任务会继续尝试，请核对状态")?;
        let _ = ssh.disconnect().await;
        result?;
        println!("✓ 已撤销设备 WSS 证书；中继已重启以终止已有连接，其他设备会自动重连。");
        println!("  WireGuard peer 和本机证书未删除；如需禁止裸 UDP，请另外撤销 WireGuard peer。");
        return Ok(());
    }
    let node_path = node_dir(&server_id)?;
    let devices_path = node_path.join("devices");
    private_dir(&devices_path)?;
    let device_path = devices_path.join(&device.id);
    match action.as_str() {
        "deploy" => {
            let path = match rest {
                [] => default_relay()?,
                [binary] => PathBuf::from(binary),
                _ => bail!("用法: miaovps wss deploy <server-id> <device-id> [linux-relay]"),
            };
            let binary = linux_binary(&path)?;
            let _lock = svc.deployment_lock()?;
            ensure_identity(&device_path, &format!("MiaoVPS {}", device.id))?;
            let certificate = read_private(&device_path.join("cert.pem"))?;
            let expected = saved_pin(&node_path)?.unwrap_or_default();
            let transaction = uuid::Uuid::new_v4().simple().to_string();
            let ssh = open_provisioner(&host, &svc.cred_dir, None).await?;
            let token_path = node_path.join("token");
            let token = if token_path.try_exists()? {
                token(&node_path, false)?
            } else if let Some(existing) = ssh.wss_existing_token().await? {
                write_new(&token_path, existing.as_bytes())?;
                token(&node_path, false)?
            } else {
                token(&node_path, true)?
            };
            let request = WssDeployment {
                binary: &binary,
                device_certificate: &certificate,
                device_id: &device.id,
                peer: &device.public_key,
                server_key: &node.server_public_key,
                server_ip: ip,
                token: &token,
                expected_pin: &expected,
                transaction: &transaction,
            };
            let result = async {
                let response =
                    tokio::time::timeout(Duration::from_secs(100), ssh.prepare_wss(&request))
                        .await
                        .context("WSS 部署超时；服务端会自动回滚")??;
                let (pin, cert) = response.split_once('\n').context("服务端证书响应无效")?;
                let parsed = security::parse_fingerprint(pin)?;
                ensure!(
                    expected.is_empty() || expected == pin,
                    "服务端证书指纹已变更"
                );
                ensure!(
                    security::fingerprint_pem(cert.as_bytes())? == parsed,
                    "服务端证书指纹不匹配"
                );
                save_server(&node_path, cert.as_bytes(), pin)?;
                let saved_cert = node_path.join("server/cert.pem");
                ensure!(
                    security::fingerprint_pem(&read_private(&saved_cert)?)? == parsed,
                    "服务端证书指纹不匹配"
                );
                let tls = client_tls(
                    &saved_cert,
                    parsed,
                    &device_path.join("cert.pem"),
                    &device_path.join("key.pem"),
                )?;
                security::probe_with_tls(ip.into(), 443, tls, &token)
                    .await
                    .context("WSS 双向 TLS 或鉴权验证失败")?;
                tokio::time::timeout(Duration::from_secs(15), ssh.finish_wss(&transaction, true))
                    .await
                    .context("WSS 提交结果未知")??;
                Ok::<_, anyhow::Error>(())
            }
            .await;
            if result.is_err() {
                let abort = tokio::time::timeout(
                    Duration::from_secs(10),
                    ssh.finish_wss(&transaction, false),
                )
                .await;
                if !matches!(abort, Ok(Ok(()))) {
                    tracing::warn!("WSS 回滚尚未确认；请核对服务端定时器和服务状态");
                }
            }
            let _ = ssh.disconnect().await;
            result?;
            println!("✓ WSS 中继已部署，IP 证书锁定和设备双向 TLS 已验证。");
            println!("  服务器配置与私钥保留在 VPS，设备 TLS 私钥只保存在本机。");
            println!("  此验证未修改 WireGuard peer endpoint，也未验证完整隧道流量。");
        }
        "client" => {
            ensure!(
                rest.is_empty(),
                "用法: miaovps wss client <server-id> <device-id>"
            );
            let pin = saved_pin(&node_path)?.context("请先部署该节点的 WSS 配置")?;
            let token = token(&node_path, false)?;
            let exe = std::env::current_exe()?
                .parent()
                .context("无法定位中继程序")?
                .join("miaovps-wss");
            ensure!(exe.is_file(), "未找到同目录下的 miaovps-wss 程序");
            let status = std::process::Command::new(exe)
                .arg("client")
                .env("MIAOVPS_WSS_TOKEN", token)
                .env("MIAOVPS_WSS_URL", format!("wss://{ip}:443/ws-tunnel"))
                .env("MIAOVPS_WSS_SERVER_CERT", node_path.join("server/cert.pem"))
                .env("MIAOVPS_WSS_SERVER_PIN", pin)
                .env("MIAOVPS_WSS_CLIENT_CERT", device_path.join("cert.pem"))
                .env("MIAOVPS_WSS_CLIENT_KEY", device_path.join("key.pem"))
                .status()
                .context("无法启动本地中继")?;
            ensure!(status.success(), "本地中继已退出");
        }
        _ => bail!("未知 WSS 操作"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[tokio::test]
    #[ignore = "requires an explicitly imported real device and changes its server peer endpoint"]
    async fn live_wss_wireguard_handshake() {
        let profile = super::super::ConnectionProfile::load(&super::super::data_dir()).unwrap();
        let (server, device) = infer_target(&profile).await.unwrap();
        let (_bridge, _native, validation) =
            start_tunnel(&server, &device, &profile).await.unwrap();
        let handshaker = miaovps_connect::tunnel::WireGuardHandshaker::new(
            profile.client_private_bytes().unwrap(),
            profile.server_public_bytes().unwrap(),
            validation.peer_addr().unwrap(),
        );
        let mut success = false;
        for _ in 0..3 {
            if handshaker.try_handshake_on(&validation).await.is_ok() {
                success = true;
                break;
            }
        }
        assert!(success, "WSS WireGuard handshake failed");
    }

    #[cfg(windows)]
    #[tokio::test]
    #[ignore = "requires an explicitly imported real device and sends a DNS query through it"]
    async fn live_wss_dns_packet() {
        use boringtun::noise::{Tunn, TunnResult};
        use std::time::Duration;
        let profile = super::super::ConnectionProfile::load(&super::super::data_dir()).unwrap();
        let (server, device) = infer_target(&profile).await.unwrap();
        let (_bridge, _native, socket) = start_tunnel(&server, &device, &profile).await.unwrap();
        let mut tunnel = Tunn::new(
            profile.client_private_bytes().unwrap().into(),
            profile.server_public_bytes().unwrap().into(),
            None,
            Some(25),
            0x00ab1234,
            None,
        );
        let mut buffer = [0u8; 2048];
        let init = match tunnel.format_handshake_initiation(&mut buffer, true) {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            other => panic!("init failed: {other:?}"),
        };
        let mut encrypted = [0u8; 2048];
        let mut received = None;
        for _ in 0..8 {
            socket.send(&init).await.unwrap();
            if let Ok(Ok(n)) =
                tokio::time::timeout(Duration::from_secs(2), socket.recv(&mut encrypted)).await
            {
                received = Some(n);
                break;
            }
        }
        let n = received.expect("no handshake response");
        let reply = match tunnel.decapsulate(None, &encrypted[..n], &mut buffer) {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            other => panic!("handshake failed: {other:?}"),
        };
        socket.send(&reply).await.unwrap();
        let source: std::net::Ipv4Addr = profile.client_ip.parse().unwrap();
        let target: std::net::Ipv4Addr = profile.dns[0].parse().unwrap();
        let dns: &[u8] = &[
            0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 101, 120, 97, 109, 112, 108, 101, 3, 99,
            111, 109, 0, 0, 1, 0, 1,
        ];
        let mut packet = vec![0u8; 28 + dns.len()];
        packet[0] = 0x45;
        let length = packet.len() as u16;
        packet[2..4].copy_from_slice(&length.to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&source.octets());
        packet[16..20].copy_from_slice(&target.octets());
        packet[20..22].copy_from_slice(&55123u16.to_be_bytes());
        packet[22..24].copy_from_slice(&53u16.to_be_bytes());
        packet[24..26].copy_from_slice(&((8 + dns.len()) as u16).to_be_bytes());
        packet[28..].copy_from_slice(dns);
        let mut sum = packet[..20]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]) as u32)
            .sum::<u32>();
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        let data = match tunnel.encapsulate(&packet, &mut buffer) {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            other => panic!("encapsulation failed: {other:?}"),
        };
        socket.send(&data).await.unwrap();
        let found = tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                let n = socket.recv(&mut encrypted).await.unwrap();
                if let TunnResult::WriteToTunnelV4(p, _) =
                    tunnel.decapsulate(None, &encrypted[..n], &mut buffer)
                {
                    if p.len() >= 40
                        && p[9] == 17
                        && p[20..22] == 53u16.to_be_bytes()
                        && p[28..30] == [0x12, 0x34]
                    {
                        break;
                    }
                }
            }
        })
        .await;
        assert!(found.is_ok(), "no DNS reply returned through WireGuard");
    }

    #[test]
    fn profile_only_selects_one_enabled_matching_device() {
        let first = miaovps_core::Device::new(
            "node".into(),
            "mac".into(),
            miaovps_core::DeviceType::Mac,
            "key".into(),
            "10.0.0.2".into(),
        );
        assert_eq!(
            device_for_profile(std::slice::from_ref(&first), "key").unwrap(),
            first.id
        );
        assert!(device_for_profile(std::slice::from_ref(&first), "other").is_err());
        let mut duplicate = first.clone();
        duplicate.id = uuid::Uuid::new_v4().to_string();
        assert!(device_for_profile(&[first.clone(), duplicate.clone()], "key").is_err());
        duplicate.enabled = false;
        assert_eq!(
            device_for_profile(&[first.clone(), duplicate], "key").unwrap(),
            first.id
        );
    }

    #[tokio::test]
    async fn saved_profile_resolves_to_one_node_and_device() {
        use miaovps_core::{Device, DeviceType, Server, SshAuthType, WireGuardNode};
        let db = miaovps_storage::Database::open_in_memory().await.unwrap();
        let svc = super::super::AppService::new(db, std::env::temp_dir());
        let server = Server::new(
            "test".into(),
            "203.0.113.10".into(),
            22,
            "root".into(),
            SshAuthType::Password,
        );
        svc.db.insert_server(&server).await.unwrap();
        svc.db
            .upsert_wg_node(&WireGuardNode::new(
                server.id.clone(),
                51820,
                "10.66.66.0/24".into(),
                "server-key".into(),
                vec!["1.1.1.1".into()],
            ))
            .await
            .unwrap();
        let device = Device::new(
            server.id.clone(),
            "mini".into(),
            DeviceType::Mac,
            "client-key".into(),
            "10.66.66.2/32".into(),
        );
        svc.db.insert_device(&device).await.unwrap();
        let profile = super::super::ConnectionProfile {
            client_private_key: String::new(),
            client_public_key: "client-key".into(),
            server_public_key: "server-key".into(),
            server_endpoint: "203.0.113.10:51820".into(),
            client_ip: "10.66.66.2".into(),
            peer_ip: "10.66.66.1".into(),
            netmask: "255.255.255.0".into(),
            mtu: 1380,
            dns: vec![],
        };
        assert_eq!(
            target_for_profile(&svc, &profile).await.unwrap(),
            (server.id.clone(), device.id)
        );
        let duplicate = Device::new(
            server.id,
            "duplicate".into(),
            DeviceType::Mac,
            "client-key".into(),
            "10.66.66.3/32".into(),
        );
        svc.db.insert_device(&duplicate).await.unwrap();
        assert!(target_for_profile(&svc, &profile).await.is_err());
    }
    #[test]
    fn token_and_server_identity_are_stable_and_private() {
        let dir = std::env::temp_dir().join(format!("miaovps-wss-cli-{}", uuid::Uuid::new_v4()));
        private_dir(&dir).unwrap();
        assert!(token(&dir, false).is_err());
        let first = token(&dir, true).unwrap();
        assert_eq!(token(&dir, false).unwrap(), first);
        let identity = dir.join("identity");
        let ip = "203.0.113.10".parse().unwrap();
        private_dir(&identity).unwrap();
        let (generated, key) = security::generate(Some(ip), "server").unwrap();
        write_new(&identity.join("cert.pem"), generated.as_bytes()).unwrap();
        write_new(&identity.join("key.pem"), key.as_bytes()).unwrap();
        let pin = security::fingerprint_pem(generated.as_bytes())
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let cert = read_private(&identity.join("cert.pem")).unwrap();
        save_server(&dir, &cert, &pin).unwrap();
        assert_eq!(saved_pin(&dir).unwrap(), Some(pin.clone()));
        assert!(save_server(&dir, &cert, &"0".repeat(64)).is_err());
        assert_eq!(saved_pin(&dir).unwrap(), Some(pin));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
