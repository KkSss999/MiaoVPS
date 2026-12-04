//! IP 证书及设备 TLS 身份。
use anyhow::{bail, Context, Result};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
#[cfg(unix)]
use rustls::pki_types::PrivateKeyDer;
use rustls::{
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        WebPkiServerVerifier,
    },
    pki_types::{CertificateDer, ServerName, UnixTime},
    ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
#[cfg(unix)]
use rustls::{
    server::{
        danger::{ClientCertVerified, ClientCertVerifier},
        WebPkiClientVerifier,
    },
    ServerConfig,
};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::{
    io::Write,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::Path,
};
use std::{net::IpAddr, sync::Arc};
use subtle::ConstantTimeEq;

pub fn generate(ip: Option<IpAddr>, label: &str) -> Result<(String, String)> {
    let mut params =
        CertificateParams::new(ip.into_iter().map(|v| v.to_string()).collect::<Vec<_>>())?;
    params.distinguished_name = DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, label);
    params.not_before = time::OffsetDateTime::now_utc() - time::Duration::minutes(5);
    params.not_after = params.not_before + time::Duration::days(3650);
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![if ip.is_some() {
        ExtendedKeyUsagePurpose::ServerAuth
    } else {
        ExtendedKeyUsagePurpose::ClientAuth
    }];
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let cert = params.self_signed(&key)?;
    Ok((cert.pem(), key.serialize_pem()))
}

#[cfg(unix)]
fn open_file(path: &Path) -> Result<std::fs::File> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > 1024 * 1024 {
        bail!("证书文件无效或过大");
    }
    Ok(file)
}

#[cfg(unix)]
fn write_private(path: &Path, data: &[u8]) -> Result<()> {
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

/// 新建身份只写一次；重试校验已有证书，绝不自动换钥。
#[cfg(unix)]
pub fn ensure_identity(dir: &Path, ip: Option<IpAddr>, label: &str) -> Result<String> {
    let created = match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
        Err(e) => return Err(e.into()),
    };
    let result = (|| -> Result<String> {
        let meta = std::fs::symlink_metadata(dir)?;
        if !meta.is_dir() || meta.mode() & 0o077 != 0 {
            bail!("身份目录必须是权限 0700 的真实目录");
        }
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        if created {
            let (cert, key) = generate(ip, label)?;
            write_private(&key_path, key.as_bytes())?;
            write_private(&cert_path, cert.as_bytes())?;
        }
        let certs = certificates(&cert_path)?;
        if certs.len() != 1 {
            bail!("身份证书必须只有一张");
        }
        let key_file = open_file(&key_path)?;
        if key_file.metadata()?.mode() & 0o077 != 0 {
            bail!("TLS 私钥权限必须为 0600");
        }
        let mut key_reader = std::io::BufReader::new(key_file);
        let key = rustls_pemfile::private_key(&mut key_reader)?.context("缺少 TLS 私钥")?;
        rustls::sign::CertifiedKey::from_der(
            certs.clone(),
            key,
            &rustls::crypto::ring::default_provider(),
        )?
        .keys_match()?;
        let mut roots = RootCertStore::empty();
        roots.add(certs[0].clone())?;
        if let Some(ip) = ip {
            let verifier = WebPkiServerVerifier::builder_with_provider(
                roots.into(),
                Arc::new(rustls::crypto::ring::default_provider()),
            )
            .build()?;
            verifier.verify_server_cert(
                &certs[0],
                &[],
                &ServerName::IpAddress(ip.into()),
                &[],
                UnixTime::now(),
            )?;
        } else {
            let verifier = WebPkiClientVerifier::builder_with_provider(
                roots.into(),
                Arc::new(rustls::crypto::ring::default_provider()),
            )
            .build()?;
            verifier.verify_client_cert(&certs[0], &[], UnixTime::now())?;
        }
        Ok(fingerprint_hex(&certs[0]))
    })();
    if created && result.is_err() {
        let _ = std::fs::remove_dir_all(dir);
    }
    result
}

#[cfg(unix)]
pub fn certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let certs = registered_certificates(path)?;
    if certs.is_empty() {
        bail!("证书文件为空");
    }
    Ok(certs)
}

#[cfg(unix)]
fn registered_certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let mut file = std::io::BufReader::new(open_file(path)?);
    Ok(rustls_pemfile::certs(&mut file).collect::<std::result::Result<Vec<_>, _>>()?)
}

#[cfg(unix)]
fn private_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    let file = open_file(path)?;
    if file.metadata()?.mode() & 0o077 != 0 {
        bail!("TLS 私钥权限必须为 0600");
    }
    let mut file = std::io::BufReader::new(file);
    rustls_pemfile::private_key(&mut file)?.context("未找到 TLS 私钥")
}

pub fn fingerprint_pem(pem: &[u8]) -> Result<[u8; 32]> {
    let certs = rustls_pemfile::certs(&mut std::io::Cursor::new(pem))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    if certs.len() != 1 {
        bail!("服务端证书必须只有一张");
    }
    Ok(fingerprint(&certs[0]))
}
pub fn fingerprint(cert: &CertificateDer<'_>) -> [u8; 32] {
    Sha256::digest(cert.as_ref()).into()
}
pub fn fingerprint_hex(cert: &CertificateDer<'_>) -> String {
    fingerprint(cert)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
pub fn parse_fingerprint(hex: &str) -> Result<[u8; 32]> {
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("证书指纹须为 64 位 SHA-256 十六进制");
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)?;
    }
    Ok(out)
}

#[derive(Debug)]
struct PinVerifier {
    inner: Arc<WebPkiServerVerifier>,
    pin: [u8; 32],
}
impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if !bool::from(fingerprint(end).ct_eq(&self.pin)) {
            return Err(rustls::Error::General("服务端证书指纹不匹配".into()));
        }
        self.inner.verify_server_cert(end, chain, name, ocsp, now)
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

#[cfg(unix)]
#[derive(Debug)]
struct DeviceVerifier {
    clients: std::path::PathBuf,
}
#[cfg(unix)]
impl ClientCertVerifier for DeviceVerifier {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        end: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, rustls::Error> {
        let certs = registered_certificates(&self.clients)
            .map_err(|_| rustls::Error::General("无法读取设备证书列表".into()))?;
        let pin = fingerprint(end);
        let Some(registered) = certs
            .into_iter()
            .find(|cert| bool::from(fingerprint(cert).ct_eq(&pin)))
        else {
            return Err(rustls::Error::General("未注册的设备证书".into()));
        };
        let mut roots = RootCertStore::empty();
        roots.add(registered)?;
        let inner = WebPkiClientVerifier::builder(roots.into())
            .build()
            .map_err(|_| rustls::Error::General("设备证书无效".into()))?;
        inner.verify_client_cert(end, chain, now)
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(unix)]
pub fn server_config(cert: &Path, key: &Path, clients: &Path) -> Result<Arc<ServerConfig>> {
    registered_certificates(clients)?;
    let verifier = Arc::new(DeviceVerifier {
        clients: clients.to_path_buf(),
    });
    let mut config = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_client_cert_verifier(verifier)
        .with_single_cert(certificates(cert)?, private_key(key)?)?;
    // 每次连接都重查设备证书，撤销不能被 TLS 会话恢复绕过。
    config.send_tls13_tickets = 0;
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    Ok(Arc::new(config))
}

#[cfg(unix)]
pub fn client_config(
    server: &Path,
    pin: [u8; 32],
    cert: &Path,
    key: &Path,
) -> Result<Arc<ClientConfig>> {
    let certs = certificates(server)?;
    if certs.len() != 1 || !bool::from(fingerprint(&certs[0]).ct_eq(&pin)) {
        bail!("本地服务端证书与已保存指纹不符");
    }
    let mut roots = RootCertStore::empty();
    roots.add(certs[0].clone())?;
    let inner = WebPkiServerVerifier::builder(roots.into()).build()?;
    Ok(Arc::new(
        ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinVerifier { inner, pin }))
            .with_client_auth_cert(certificates(cert)?, private_key(key)?)?,
    ))
}

/// Builds client TLS from credentials held by the caller's secure storage.
pub fn client_config_from_pem(
    server: &[u8],
    pin: [u8; 32],
    cert: &[u8],
    key: &[u8],
) -> Result<Arc<ClientConfig>> {
    let server_certs = rustls_pemfile::certs(&mut std::io::Cursor::new(server))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    if server_certs.len() != 1 || !bool::from(fingerprint(&server_certs[0]).ct_eq(&pin)) {
        bail!("本地服务端证书与已保存指纹不符");
    }
    let client_certs = rustls_pemfile::certs(&mut std::io::Cursor::new(cert))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    if client_certs.len() != 1 {
        bail!("身份证书必须只有一张");
    }
    let key =
        rustls_pemfile::private_key(&mut std::io::Cursor::new(key))?.context("未找到 TLS 私钥")?;
    let mut roots = RootCertStore::empty();
    roots.add(server_certs[0].clone())?;
    let inner = WebPkiServerVerifier::builder(roots.into()).build()?;
    Ok(Arc::new(
        ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinVerifier { inner, pin }))
            .with_client_auth_cert(client_certs, key)?,
    ))
}

#[cfg(test)]
mod memory_tests {
    use super::*;

    #[test]
    fn client_credentials_require_the_server_pin_and_matching_key() {
        let (server, _) = generate(Some("127.0.0.1".parse().unwrap()), "server").unwrap();
        let (client, key) = generate(None, "client").unwrap();
        let (_, other_key) = generate(None, "other").unwrap();
        let pin = fingerprint_pem(server.as_bytes()).unwrap();
        assert!(
            client_config_from_pem(server.as_bytes(), pin, client.as_bytes(), key.as_bytes())
                .is_ok()
        );
        assert!(client_config_from_pem(
            server.as_bytes(),
            [0; 32],
            client.as_bytes(),
            key.as_bytes()
        )
        .is_err());
        assert!(client_config_from_pem(
            server.as_bytes(),
            pin,
            client.as_bytes(),
            other_key.as_bytes()
        )
        .is_err());
    }
}

/// 仅验证 TLS、设备身份和中继鉴权，不改变 WireGuard peer endpoint。
#[cfg(unix)]
pub async fn probe(
    ip: IpAddr,
    port: u16,
    server: &Path,
    pin: [u8; 32],
    client: &Path,
    key: &Path,
    token: &str,
) -> Result<()> {
    let tls = client_config(server, pin, client, key)?;
    probe_with_tls(ip, port, tls, token).await
}

/// Verify the relay using caller-owned credentials without changing the peer endpoint.
pub async fn probe_with_tls(
    ip: IpAddr,
    port: u16,
    tls: Arc<ClientConfig>,
    token: &str,
) -> Result<()> {
    use tokio_tungstenite::{
        connect_async_tls_with_config, tungstenite::client::IntoClientRequest, Connector,
    };
    if !ip.is_ipv4()
        || port == 0
        || token.len() < 32
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        bail!("中继地址或令牌无效");
    }
    let mut request = format!("wss://{ip}:{port}/ws-tunnel").into_client_request()?;
    request
        .headers_mut()
        .insert("authorization", format!("Bearer {token}").parse()?);
    let (mut socket, _) = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        connect_async_tls_with_config(request, None, true, Some(Connector::Rustls(tls))),
    )
    .await??;
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), socket.close(None)).await;
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    #[test]
    fn identity_is_stable_and_rejects_changed_ip_or_key() {
        let dir = std::env::temp_dir().join(format!(
            "miaovps-cert-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let ip = "203.0.113.10".parse().unwrap();
        let first = ensure_identity(&dir, Some(ip), "server").unwrap();
        assert_eq!(first.len(), 64);
        assert_eq!(first, ensure_identity(&dir, Some(ip), "server").unwrap());
        assert!(ensure_identity(&dir, Some("203.0.113.11".parse().unwrap()), "server").is_err());
        let (_, other_key) = generate(Some(ip), "other").unwrap();
        std::fs::write(dir.join("key.pem"), other_key).unwrap();
        assert!(ensure_identity(&dir, Some(ip), "server").is_err());
        assert!(dir.join("cert.pem").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn empty_device_list_starts_server_and_rejects_clients_until_enrolled() {
        let dir =
            std::env::temp_dir().join(format!("miaovps-empty-certs-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let server = dir.join("server");
        let device = dir.join("device");
        ensure_identity(&server, Some("127.0.0.1".parse().unwrap()), "server").unwrap();
        ensure_identity(&device, None, "device").unwrap();
        let clients = dir.join("clients.pem");
        std::fs::write(&clients, []).unwrap();
        server_config(&server.join("cert.pem"), &server.join("key.pem"), &clients).unwrap();
        let verifier = DeviceVerifier {
            clients: clients.clone(),
        };
        let cert = certificates(&device.join("cert.pem")).unwrap().remove(0);
        assert!(verifier
            .verify_client_cert(&cert, &[], UnixTime::now())
            .is_err());
        std::fs::copy(device.join("cert.pem"), &clients).unwrap();
        assert!(verifier
            .verify_client_cert(&cert, &[], UnixTime::now())
            .is_ok());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
