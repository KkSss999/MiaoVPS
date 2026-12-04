//! 系统 Keychain 安全存储
//!
//! 封装 keyring crate，用于存储 SSH 私钥、WireGuard 私钥等敏感凭据。
//! macOS: Keychain Services
//! Windows: Credential Manager
//! Linux: 私有文件（无需桌面凭据服务）

use keyring::Entry;

#[cfg(not(target_os = "linux"))]
const SERVICE_NAME: &str = "miaovps";

/// 安全存储条目
pub struct SecureStore {
    entry: Entry,
}

impl SecureStore {
    /// 创建新的安全存储条目
    /// `key` 为标识符（如 server_id、device_id）
    pub fn new(key: &str) -> Result<Self, KeychainError> {
        #[cfg(target_os = "linux")]
        {
            let _ = key;
            return Err(KeychainError::UnsupportedStore);
        }
        #[cfg(not(target_os = "linux"))]
        Ok(Self {
            entry: Entry::new(SERVICE_NAME, key)?,
        })
    }

    /// 存储凭据
    pub fn set(&self, value: &str) -> Result<(), KeychainError> {
        self.entry.set_secret(value.as_bytes())?;
        Ok(())
    }

    /// 读取凭据
    pub fn get(&self) -> Result<String, KeychainError> {
        let secret = self.entry.get_secret()?;
        Ok(String::from_utf8_lossy(&secret).to_string())
    }

    /// 删除凭据
    pub fn delete(&self) -> Result<(), KeychainError> {
        self.entry.delete_credential()?;
        Ok(())
    }
}

/// SSH 凭据类型
pub enum SshCredential {
    Password(String),
    PrivateKey {
        key_content: String,
        passphrase: Option<String>,
    },
}

impl SshCredential {
    /// 存储到 Keychain，返回引用标识
    pub fn store(&self, key: &str) -> Result<String, KeychainError> {
        let store = SecureStore::new(key)?;
        let json = serde_json::to_string(&self.serialize())?;
        store.set(&json)?;
        Ok(key.to_string())
    }

    /// 从 Keychain 读取
    pub fn load(key: &str) -> Result<Self, KeychainError> {
        let store = SecureStore::new(key)?;
        let json = store.get()?;
        Self::deserialize(&json)
    }

    fn serialize(&self) -> serde_json::Value {
        match self {
            SshCredential::Password(pwd) => serde_json::json!({
                "type": "password",
                "password": pwd
            }),
            SshCredential::PrivateKey {
                key_content,
                passphrase,
            } => serde_json::json!({
                "type": "private_key",
                "key_content": key_content,
                "passphrase": passphrase
            }),
        }
    }

    fn deserialize(json: &str) -> Result<Self, KeychainError> {
        let v: serde_json::Value = serde_json::from_str(json)?;
        match v["type"].as_str().unwrap_or("") {
            "password" => Ok(SshCredential::Password(
                v["password"].as_str().unwrap_or("").into(),
            )),
            "private_key" => Ok(SshCredential::PrivateKey {
                key_content: v["key_content"].as_str().unwrap_or("").into(),
                passphrase: v["passphrase"].as_str().map(|s| s.into()),
            }),
            _ => Err(KeychainError::InvalidFormat),
        }
    }
}

/// WireGuard 私钥存储
pub struct WgKeyStore;

impl WgKeyStore {
    /// 存储 WireGuard 私钥，返回引用标识
    pub fn store(
        device_id: &str,
        private_key: &str,
        cred_dir: &std::path::Path,
    ) -> Result<String, KeychainError> {
        let key = format!("wg-key-{}", device_id);
        #[cfg(target_os = "linux")]
        linux_wg::store(cred_dir, &key, private_key)?;
        #[cfg(not(target_os = "linux"))]
        {
            let _ = cred_dir;
            let store = SecureStore::new(&key)?;
            store.set(private_key)?;
        }
        Ok(key)
    }

    /// 读取 WireGuard 私钥
    pub fn load(key_ref: &str, cred_dir: &std::path::Path) -> Result<String, KeychainError> {
        #[cfg(target_os = "linux")]
        {
            linux_wg::load(cred_dir, key_ref)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = cred_dir;
            SecureStore::new(key_ref)?.get()
        }
    }

    /// 删除 WireGuard 私钥
    pub fn delete(key_ref: &str, cred_dir: &std::path::Path) -> Result<(), KeychainError> {
        #[cfg(target_os = "linux")]
        {
            linux_wg::delete(cred_dir, key_ref)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = cred_dir;
            SecureStore::new(key_ref)?.delete()
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_wg {
    use super::KeychainError;
    use std::{
        io::{Read, Write},
        os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
        path::{Path, PathBuf},
    };

    fn path(cred_dir: &Path, key_ref: &str) -> Result<PathBuf, KeychainError> {
        let id = key_ref
            .strip_prefix("wg-key-")
            .ok_or(KeychainError::InvalidFormat)?;
        let parsed = uuid::Uuid::parse_str(id).map_err(|_| KeychainError::InvalidFormat)?;
        if parsed.to_string() != id {
            return Err(KeychainError::InvalidFormat);
        }
        Ok(cred_dir.join("wg-keys").join(key_ref))
    }

    fn directory(cred_dir: &Path, create: bool) -> Result<(), KeychainError> {
        if create {
            std::fs::create_dir_all(cred_dir)?;
        }
        let dir = cred_dir.join("wg-keys");
        if create {
            match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
        }
        let meta = std::fs::symlink_metadata(&dir)?;
        if !meta.is_dir() || meta.mode() & 0o077 != 0 || meta.uid() != unsafe { libc::geteuid() } {
            return Err(KeychainError::InvalidFormat);
        }
        Ok(())
    }

    pub fn store(cred_dir: &Path, key_ref: &str, private_key: &str) -> Result<(), KeychainError> {
        let path = path(cred_dir, key_ref)?;
        directory(cred_dir, true)?;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)?;
        if let Err(error) = file
            .write_all(private_key.as_bytes())
            .and_then(|_| file.sync_all())
        {
            let _ = std::fs::remove_file(&path);
            return Err(error.into());
        }
        Ok(())
    }

    pub fn load(cred_dir: &Path, key_ref: &str) -> Result<String, KeychainError> {
        let path = path(cred_dir, key_ref)?;
        directory(cred_dir, false)?;
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file()
            || meta.nlink() != 1
            || meta.mode() & 0o077 != 0
            || meta.uid() != unsafe { libc::geteuid() }
            || meta.len() > 128
        {
            return Err(KeychainError::InvalidFormat);
        }
        let mut data = String::new();
        file.read_to_string(&mut data)?;
        Ok(data)
    }

    pub fn delete(cred_dir: &Path, key_ref: &str) -> Result<(), KeychainError> {
        let path = path(cred_dir, key_ref)?;
        directory(cred_dir, false)?;
        std::fs::remove_file(path)?;
        Ok(())
    }
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
//  错误
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

#[derive(Debug, thiserror::Error)]
pub enum KeychainError {
    #[error("密钥文件错误: {0}")]
    Io(#[from] std::io::Error),

    #[error("当前平台没有启用可持久化的系统钥匙串")]
    UnsupportedStore,
    #[error("Keychain error: {0}")]
    Keyring(#[from] keyring::Error),

    #[error("Serialization error: {0}")]
    Serde(#[from] serde_json::Error),

    #[error("Invalid credential format")]
    InvalidFormat,
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    const DEVICE: &str = "11111111-1111-4111-8111-111111111111";
    const VALUE: &str = "test-wireguard-private-key";

    #[test]
    fn linux_key_is_private_persistent_and_never_overwritten() {
        assert!(matches!(
            SecureStore::new("test"),
            Err(KeychainError::UnsupportedStore)
        ));
        let dir = std::env::temp_dir().join(format!("miaovps-linux-key-{}", uuid::Uuid::new_v4()));
        let key_ref = WgKeyStore::store(DEVICE, VALUE, &dir).unwrap();
        let path = dir.join("wg-keys").join(&key_ref);
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(WgKeyStore::store(DEVICE, "replacement", &dir).is_err());
        assert_eq!(WgKeyStore::load(&key_ref, &dir).unwrap(), VALUE);
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "keychain::tests::linux_key_can_be_read_by_another_process",
            ])
            .env("MIAOVPS_TEST_WG_KEY_DIR", &dir)
            .output()
            .unwrap();
        assert!(child.status.success());
        assert!(!String::from_utf8_lossy(&child.stdout).contains(VALUE));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(WgKeyStore::load(&key_ref, &dir).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        WgKeyStore::delete(&key_ref, &dir).unwrap();
        symlink("/etc/passwd", &path).unwrap();
        assert!(WgKeyStore::load(&key_ref, &dir).is_err());
        assert!(WgKeyStore::load("wg-key-../../etc/passwd", &dir).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn linux_key_can_be_read_by_another_process() {
        if let Some(dir) = std::env::var_os("MIAOVPS_TEST_WG_KEY_DIR") {
            let key_ref = format!("wg-key-{DEVICE}");
            assert_eq!(
                WgKeyStore::load(&key_ref, std::path::Path::new(&dir)).unwrap(),
                VALUE
            );
        }
    }
}
