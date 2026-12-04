#[cfg(unix)]
mod unix_main;

#[cfg(unix)]
fn main() -> anyhow::Result<()> {
    unix_main::run()
}

#[cfg(windows)]
fn main() {
    eprintln!("Windows 客户端请使用 miaovps；独立中继程序仅用于 Unix");
    std::process::exit(1);
}
