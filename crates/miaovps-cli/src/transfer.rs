//! 设备连接配置的导出和导入，不包含服务器管理凭据。
use anyhow::{bail, ensure, Context, Result};
use miaovps_app::{tunnel::TunnelState, AppService};
use miaovps_core::Device;
use miaovps_wss::security;
use serde::{Deserialize, Serialize};
use std::{io::Read, os::unix::fs::OpenOptionsExt, path::PathBuf};

use crate::{profile::ConnectionProfile, wss};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Bundle {
    version: u32,
    server_id: String,
    device_id: String,
    profile: ConnectionProfile,
    server_certificate: String,
    server_fingerprint: String,
    client_certificate: String,
    client_private_key: String,
    token: String,
}

impl Bundle {
    fn validate(&self) -> Result<()> {
        ensure!(self.version == 1, "不支持的设备配置版本");
        for id in [&self.server_id, &self.device_id] {
            ensure!(
                uuid::Uuid::parse_str(id)?.to_string() == *id,
                "设备配置 ID 无效"
            );
        }
        self.profile.validate()?;
        ensure!(
            self.profile.server_addr()?.is_ipv4() && self.profile.server_addr()?.port() != 0,
            "服务器端点无效"
        );
        ensure!(
            crate::derive_public_key(&self.profile.client_private_bytes()?)
                == self.profile.client_public_key,
            "WireGuard 密钥不匹配"
        );
        let pin = security::parse_fingerprint(&self.server_fingerprint)?;
        ensure!(
            security::fingerprint_pem(self.server_certificate.as_bytes())? == pin,
            "服务端证书指纹不匹配"
        );
        ensure!(
            self.token.len() == 64
                && self
                    .token
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "WSS 令牌无效"
        );
        Ok(())
    }
}

pub async fn export(svc: &AppService, device: &Device) -> Result<()> {
    ensure!(!crate::is_root(), "请以普通用户导出设备配置");
    ensure!(device.enabled, "设备已停用");
    let profile = crate::device_profile(svc, &device.server_id, device).await?;
    ensure!(
        profile.client_public_key == device.public_key,
        "设备私钥与已登记的公钥不匹配"
    );
    let root = crate::data_dir().join("wss");
    wss::check_private_dir(&root).context("请先使用 wss deploy 登记设备")?;
    let node = root.join(&device.server_id);
    wss::check_private_dir(&node)?;
    wss::check_private_dir(&node.join("devices"))?;
    let identity = node.join("devices").join(&device.id);
    wss::check_private_dir(&identity).context("请先使用 wss deploy 登记设备")?;
    let pin = wss::saved_pin(&node)?.context("请先部署 WSS")?;
    let token = wss::token(&node, false)?;
    security::client_config(
        &node.join("server/cert.pem"),
        security::parse_fingerprint(&pin)?,
        &identity.join("cert.pem"),
        &identity.join("key.pem"),
    )?;
    let bundle = Bundle {
        version: 1,
        server_id: device.server_id.clone(),
        device_id: device.id.clone(),
        profile,
        server_certificate: String::from_utf8(wss::read_private(&node.join("server/cert.pem"))?)?,
        server_fingerprint: pin,
        client_certificate: String::from_utf8(wss::read_private(&identity.join("cert.pem"))?)?,
        client_private_key: String::from_utf8(wss::read_private(&identity.join("key.pem"))?)?,
        token,
    };
    bundle.validate()?;
    let downloads = crate::real_home().join("Downloads");
    ensure!(
        downloads.is_dir(),
        "Downloads 文件夹不存在: {}",
        downloads.display()
    );
    let path = downloads.join(format!(
        "MiaoVPS-{}-{}.json",
        &device.id[..8],
        uuid::Uuid::new_v4().simple()
    ));
    wss::write_new(&path, &serde_json::to_vec_pretty(&bundle)?)?;
    println!("✓ 已导出设备连接配置: {}", path.display());
    println!("  文件包含设备私钥和访问令牌，请通过可信方式传输，导入后妥善删除。\n  目标设备运行: miaovps import <文件路径>");
    Ok(())
}

pub async fn import(args: &[String]) -> Result<()> {
    let [source] = &args[2..] else {
        bail!("用法: miaovps import <json-path>");
    };
    ensure!(!crate::is_root(), "请以普通用户导入配置");
    ensure!(
        !TunnelState::load(&crate::data_dir()).occupies_tunnel(),
        "请先断开运行中的 MiaoVPS 隧道"
    );
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(source)
        .context("无法打开设备配置")?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file() && metadata.len() <= 65536,
        "设备配置必须是小于 64 KiB 的普通文件"
    );
    let mut bytes = Vec::new();
    file.take(65537).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 65536, "设备配置文件过大");
    let bundle: Bundle = serde_json::from_slice(&bytes).context("设备配置格式错误")?;
    bundle.validate()?;
    let root = crate::data_dir().join("imports");
    wss::private_dir(&root)?;
    let target = root.join(&bundle.device_id);
    if target.try_exists()? {
        wss::check_private_dir(&target)?;
        let existing: Bundle =
            serde_json::from_slice(&wss::read_private(&target.join("bundle.json"))?)?;
        ensure!(
            serde_json::to_value(&existing)? == serde_json::to_value(&bundle)?,
            "该设备已导入不同的配置，拒绝覆盖"
        );
    } else {
        let temp = root.join(format!(".import-{}", uuid::Uuid::new_v4()));
        wss::private_dir(&temp)?;
        let result = (|| -> Result<()> {
            let server = temp.join("server");
            let devices = temp.join("devices");
            let identity = devices.join(&bundle.device_id);
            wss::private_dir(&server)?;
            wss::private_dir(&devices)?;
            wss::private_dir(&identity)?;
            wss::write_new(
                &server.join("cert.pem"),
                bundle.server_certificate.as_bytes(),
            )?;
            wss::write_new(&server.join("pin"), bundle.server_fingerprint.as_bytes())?;
            wss::write_new(
                &identity.join("cert.pem"),
                bundle.client_certificate.as_bytes(),
            )?;
            wss::write_new(
                &identity.join("key.pem"),
                bundle.client_private_key.as_bytes(),
            )?;
            wss::write_new(&temp.join("token"), bundle.token.as_bytes())?;
            wss::write_new(&temp.join("bundle.json"), &serde_json::to_vec(&bundle)?)?;
            security::client_config(
                &server.join("cert.pem"),
                security::parse_fingerprint(&bundle.server_fingerprint)?,
                &identity.join("cert.pem"),
                &identity.join("key.pem"),
            )?;
            std::fs::rename(&temp, &target)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_dir_all(&temp);
        }
        result?;
    }
    bundle.profile.save(&crate::data_dir())?;
    println!("✓ 已导入设备配置。先运行 miaovps validate，再运行 sudo miaovps connect --full");
    Ok(())
}

fn matches(bundle: &Bundle, profile: &ConnectionProfile) -> Result<bool> {
    Ok(serde_json::to_value(&bundle.profile)? == serde_json::to_value(profile)?)
}

pub fn find(profile: &ConnectionProfile) -> Result<Option<(String, String)>> {
    let root = crate::data_dir().join("imports");
    if !root.try_exists()? {
        return Ok(None);
    }
    wss::check_private_dir(&root)?;
    let mut found = None;
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if uuid::Uuid::parse_str(&name).is_err() {
            continue;
        }
        wss::check_private_dir(&entry.path())?;
        let bundle: Bundle =
            serde_json::from_slice(&wss::read_private(&entry.path().join("bundle.json"))?)?;
        bundle.validate()?;
        ensure!(bundle.device_id == name, "导入设备目录不匹配");
        if matches(&bundle, profile)? {
            ensure!(found.is_none(), "当前配置匹配多个已导入设备");
            found = Some((bundle.server_id, bundle.device_id));
        }
    }
    Ok(found)
}

pub fn node(server: &str, device: &str, profile: &ConnectionProfile) -> Result<Option<PathBuf>> {
    if uuid::Uuid::parse_str(device).is_err() {
        return Ok(None);
    }
    let root = crate::data_dir().join("imports");
    if !root.try_exists()? {
        return Ok(None);
    }
    wss::check_private_dir(&root)?;
    let path = root.join(device);
    if !path.try_exists()? {
        return Ok(None);
    }
    wss::check_private_dir(&path)?;
    let bundle: Bundle = serde_json::from_slice(&wss::read_private(&path.join("bundle.json"))?)?;
    bundle.validate()?;
    ensure!(bundle.device_id == device, "导入设备目录不匹配");
    if bundle.server_id == server && matches(&bundle, profile)? {
        Ok(Some(path))
    } else {
        Ok(None)
    }
}
