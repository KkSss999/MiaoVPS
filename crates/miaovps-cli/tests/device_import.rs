use std::process::Command;

#[test]
fn import_checks_privileges_before_opening_file() {
    let dir = std::env::temp_dir().join(format!("miaovps-cli-{}", uuid::Uuid::new_v4()));
    let output = Command::new(env!("CARGO_BIN_EXE_miaovps"))
        .arg("import")
        .arg(dir.join("missing.json"))
        .env("MIAOVPS_DATA_DIR", &dir)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    if dir.exists() {
        std::fs::remove_dir_all(dir).unwrap();
        assert!(stderr.contains("无法打开设备配置"), "{stderr}");
    } else {
        assert!(stderr.contains("请以普通用户导入配置"), "{stderr}");
    }
}
