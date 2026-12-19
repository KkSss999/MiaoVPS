use miaovps_wireguard_config::generate_keypair;
use miaovps_wss::security;
use serde_json::json;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

#[test]
fn imports_device_and_rejects_tampered_fingerprint() {
    let dir = std::env::temp_dir().join(format!("miaovps-import-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    let data = dir.join("data");
    let source = dir.join("device.json");
    let device_id = uuid::Uuid::new_v4().to_string();
    let wg = generate_keypair();
    let server_wg = generate_keypair();
    let (server_cert, _) =
        security::generate(Some("203.0.113.10".parse().unwrap()), "server").unwrap();
    let (client_cert, client_key) = security::generate(None, "client").unwrap();
    let fingerprint: String = security::fingerprint_pem(server_cert.as_bytes())
        .unwrap()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut bundle = json!({
        "version": 1,
        "server_id": uuid::Uuid::new_v4().to_string(),
        "device_id": device_id,
        "profile": {
            "client_private_key": wg.private_key,
            "client_public_key": wg.public_key,
            "server_public_key": server_wg.public_key,
            "server_endpoint": "203.0.113.10:51820",
            "client_ip": "10.66.66.2",
            "peer_ip": "10.66.66.1",
            "netmask": "255.255.255.0",
            "mtu": 1380,
            "dns": ["1.1.1.1"]
        },
        "server_certificate": server_cert,
        "server_fingerprint": fingerprint,
        "client_certificate": client_cert,
        "client_private_key": client_key,
        "token": "a".repeat(64)
    });
    std::fs::write(&source, serde_json::to_vec(&bundle).unwrap()).unwrap();
    std::fs::create_dir(&data).unwrap();
    let run = || super::import_file(&source, &data);
    run().unwrap();
    let profile = std::fs::read(data.join("profile.json")).unwrap();
    #[cfg(windows)]
    let profile = miaovps_app::secure_storage::unprotect(&profile).unwrap();
    let private_key = data
        .join("imports")
        .join(&device_id)
        .join("devices")
        .join(&device_id)
        .join("key.pem");
    #[cfg(unix)]
    assert_eq!(
        std::fs::metadata(private_key).unwrap().permissions().mode() & 0o777,
        0o600
    );
    #[cfg(windows)]
    {
        let encrypted = std::fs::read(private_key).unwrap();
        assert!(!encrypted
            .windows(b"PRIVATE KEY".len())
            .any(|p| p == b"PRIVATE KEY"));
    }
    run().unwrap();
    bundle["server_fingerprint"] = json!("00".repeat(32));
    std::fs::write(&source, serde_json::to_vec(&bundle).unwrap()).unwrap();
    assert_eq!(run().unwrap_err().to_string(), "服务端证书指纹不匹配");
    let after = std::fs::read(data.join("profile.json")).unwrap();
    #[cfg(windows)]
    let after = miaovps_app::secure_storage::unprotect(&after).unwrap();
    assert_eq!(after, profile);
    std::fs::remove_dir_all(dir).unwrap();
}
