//! 路由与网关操作 —— macOS / Linux / Windows 的平台实现
//!
//! 上层只认 [`RouteSpec`] 和几个语义化函数，命令差异全部留在这里：
//! macOS 用 BSD 的 `route(8)`，Linux 用 iproute2 的 `ip(8)`，
//! Windows 用 `route.exe` + PowerShell 的网络 cmdlet。
//!
//! 三者都假设进程已经是 root / 管理员 —— CLI 在流程最前面就检查过权限。

use anyhow::Result;

/// 一条待应用的路由
#[derive(Debug, Clone)]
pub struct RouteSpec {
    /// 目标网段 CIDR
    pub destination: String,
    /// 下一跳 —— 网关 IP 或接口名
    pub via: RouteVia,
}

#[derive(Debug, Clone)]
pub enum RouteVia {
    Gateway(String),
    Interface(String),
}

impl RouteSpec {
    pub fn gateway(destination: String, gw: &str) -> Self {
        Self {
            destination,
            via: RouteVia::Gateway(gw.to_string()),
        }
    }

    pub fn interface(destination: String, iface: &str) -> Self {
        Self {
            destination,
            via: RouteVia::Interface(iface.to_string()),
        }
    }

    pub fn add(&self) -> Result<()> {
        imp::add_route(&self.destination, &self.via)
    }

    #[cfg(not(windows))]
    fn delete(&self) {
        delete_route(&self.destination);
    }
}

/// 按顺序应用路由，任一条失败则回滚已应用的部分
///
/// 半套路由比没有路由更危险 — 用户可能只剩部分流量可达，
/// 且不知道该删哪几条才能恢复。
#[cfg(windows)]
pub use imp::apply_routes;

#[cfg(not(windows))]
pub fn apply_routes(plan: &[RouteSpec]) -> Result<()> {
    let mut applied: Vec<&RouteSpec> = Vec::with_capacity(plan.len());

    for spec in plan {
        if let Err(e) = spec.add() {
            for done in applied.iter().rev() {
                done.delete();
            }
            return Err(e.context(format!(
                "应用路由 {} 失败，已回滚 {} 条先前路由",
                spec.destination,
                applied.len()
            )));
        }
        applied.push(spec);
    }
    Ok(())
}

/// 删除一条路由，逐条静默 —— 清理路径上任何一条失败都不该中断其余清理
pub fn delete_route(destination: &str) {
    imp::delete_route(destination)
}

pub fn delete_routes(targets: &[&str]) {
    #[cfg(windows)]
    imp::delete_routes(targets);
    #[cfg(not(windows))]
    for destination in targets {
        delete_route(destination);
    }
}

/// 当前默认网关 IP
pub fn default_gateway() -> Result<String> {
    imp::default_gateway()
}

/// 当前默认路由使用的出口网卡。
pub fn default_interface() -> Result<String> {
    imp::default_interface()
}

/// 公网 IPv6 前缀拦截的安装结果
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ipv6Block {
    /// 本次新安装
    Added,
    /// 已存在（上一轮异常退出或别的程序装的），调用方需自行核验类型
    AlreadyPresent,
    /// 本机没有 IPv6 栈 —— 没有可泄漏的面，无需拦截
    ///
    /// Windows 用防火墙规则拦截，IPv6 栈关掉时规则也能装上，
    /// 所以这个分支只出现在 macOS / Linux 上。
    #[cfg_attr(windows, allow(dead_code))]
    Unsupported,
}

/// 安装一条拦截公网 IPv6 的路由
pub fn add_ipv6_block(prefix: &str) -> Result<Ipv6Block> {
    imp::add_ipv6_block(prefix)
}

/// 核验前缀确实命中「拒绝」类型，而不是一条普通路由
pub fn verify_ipv6_block(prefix: &str) -> Result<()> {
    imp::verify_ipv6_block(prefix)
}

/// 删除拦截路由；不存在视为成功
pub fn delete_ipv6_block(prefix: &str) -> Result<()> {
    imp::delete_ipv6_block(prefix)
}

/// 从 BSD `route -n get default` 的输出里取 `gateway:`
///
/// 只有 macOS 调用它，但解析逻辑在这里统一测试。
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn parse_bsd_gateway(stdout: &str) -> Option<String> {
    stdout
        .lines()
        .find_map(|l| l.trim().strip_prefix("gateway:"))
        .map(|g| g.trim().to_string())
        .filter(|g| !g.is_empty())
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn parse_bsd_interface(stdout: &str) -> Option<String> {
    stdout
        .lines()
        .find_map(|l| l.trim().strip_prefix("interface:"))
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// 从 `ip route show default` 的输出里取 `via`
///
/// 输出形如 `default via 192.168.1.1 dev wlan0 proto dhcp metric 600`；
/// `default dev ppp0` 这类没有网关的默认路由返回 None。
///
/// 只有 Linux 调用它，但解析逻辑在这里统一测试。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn parse_default_via(stdout: &str) -> Option<String> {
    stdout
        .lines()
        .find(|l| l.split_whitespace().next() == Some("default"))
        .and_then(|line| {
            let mut words = line.split_whitespace();
            while let Some(w) = words.next() {
                if w == "via" {
                    return words.next().map(|g| g.to_string());
                }
            }
            None
        })
        .filter(|g| !g.is_empty())
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn parse_default_interface(stdout: &str) -> Option<String> {
    let mut words = stdout
        .lines()
        .find(|l| l.split_whitespace().next() == Some("default"))?
        .split_whitespace();
    while let Some(word) = words.next() {
        if word == "dev" {
            return words.next().map(str::to_string);
        }
    }
    None
}

/// 从 `route print -4` 的输出里取默认网关
///
/// 输出形如：
/// ```text
///           0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.100     25
/// ```
/// 直连路由的网关列是 `On-link`（本地化后会变成别的字），所以只接受
/// 能解析成 IPv4 的那一行；多条时取 metric 最小的。
///
/// 只被 Windows 调用，但解析逻辑在这里统一测试 —— 它每 5s 跑一次，
/// 不能像其它查询那样靠 PowerShell。
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn parse_route_print_gateway(stdout: &str) -> Option<String> {
    let mut best: Option<(u32, String)> = None;
    for line in stdout.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 5 || fields[0] != "0.0.0.0" || fields[1] != "0.0.0.0" {
            continue;
        }
        let Ok(gateway) = fields[2].parse::<std::net::Ipv4Addr>() else {
            continue; // On-link 或本地化后的直连标记
        };
        let Ok(metric) = fields[4].parse::<u32>() else {
            continue;
        };
        if best.as_ref().is_none_or(|(m, _)| metric < *m) {
            best = Some((metric, gateway.to_string()));
        }
    }
    best.map(|(_, gateway)| gateway)
}

/// 用 PowerShell 执行一条网络命令
///
/// 只在低频路径上使用（安装/查询/还原时各一次）；高频轮询走
/// `route.exe`，不要用 PowerShell —— 它的启动开销会吃掉一个核。
#[cfg(windows)]
pub(crate) fn powershell(script: &str) -> Result<std::process::Output> {
    use std::os::windows::process::CommandExt;
    std::process::Command::new(miaovps_app::secure_storage::system_program(
        "WindowsPowerShell\\v1.0\\powershell.exe",
    )?)
    .args(["-NoProfile", "-NonInteractive", "-Command", script])
    .creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW)
    .output()
    .map_err(|e| anyhow::anyhow!("无法执行 PowerShell: {e}"))
}

/// 单引号字符串转义 —— PowerShell 里单引号内没有变量展开
#[cfg(windows)]
pub(crate) fn ps_quote(value: &str) -> String {
    value.replace('\'', "''")
}

#[cfg(target_os = "macos")]
mod imp {
    use super::{Ipv6Block, RouteVia};
    use anyhow::{Context, Result};
    use std::process::Command;

    /// 仅用于确认路由查找实际命中 reject；不是媒体或服务商特判。
    const VERIFY_ADDRESS: &str = "2001:4860:4860::8888";

    /// 执行 route 命令。已经 root 了，不再套 sudo。
    ///
    /// 「路由已存在」不算失败 — 上次异常退出可能留下同名路由，
    /// 目标状态（该网段走隧道）已经满足。
    fn run_route(args: &[&str]) -> Result<()> {
        let output = Command::new("route")
            .arg("-n")
            .args(args)
            .output()
            .context("无法执行 route 命令")?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stderr.contains("File exists") {
                return Ok(());
            }
            anyhow::bail!("route {} 失败: {}", args.join(" "), stderr.trim());
        }
        Ok(())
    }

    pub fn add_route(destination: &str, via: &RouteVia) -> Result<()> {
        let (flag, target) = match via {
            RouteVia::Gateway(gw) => ("-gateway", gw.as_str()),
            RouteVia::Interface(i) => ("-interface", i.as_str()),
        };
        run_route(&["add", "-inet", destination, flag, target])
    }

    pub fn delete_route(destination: &str) {
        let _ = Command::new("route")
            .args(["-q", "-n", "delete", "-inet", destination])
            .output();
    }

    pub fn default_gateway() -> Result<String> {
        let output = Command::new("route")
            .args(["-n", "get", "default"])
            .output()
            .context("无法执行 route 命令")?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        super::parse_bsd_gateway(&stdout)
            .ok_or_else(|| anyhow::anyhow!("无法获取默认网关 — 当前可能没有可用网络连接"))
    }

    pub fn default_interface() -> Result<String> {
        let output = Command::new("route")
            .args(["-n", "get", "default"])
            .output()
            .context("无法读取默认路由")?;
        if !output.status.success() {
            anyhow::bail!("无法读取默认路由出口网卡");
        }
        super::parse_bsd_interface(&String::from_utf8_lossy(&output.stdout))
            .ok_or_else(|| anyhow::anyhow!("默认路由没有关联网卡"))
    }

    pub fn add_ipv6_block(prefix: &str) -> Result<Ipv6Block> {
        let output = Command::new("route")
            // macOS 的 RTF_REJECT 路由必须提供 loopback gateway；只给
            // destination 和 -reject 会出现命令成功但没有安装 reject 路由的假象。
            .args(["-n", "add", "-inet6", prefix, "::1", "-reject"])
            .output()
            .context("无法添加 IPv6 防泄漏路由")?;

        if output.status.success() {
            return Ok(Ipv6Block::Added);
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("File exists") {
            return Ok(Ipv6Block::AlreadyPresent);
        }
        // 系统关掉 IPv6 时没有可泄漏的地址族，不该因此拒绝建立隧道
        if stderr.contains("not supported") || stderr.contains("Address family") {
            return Ok(Ipv6Block::Unsupported);
        }
        anyhow::bail!(
            "route add -inet6 {prefix} ::1 -reject 失败: {}",
            stderr.trim()
        );
    }

    pub fn verify_ipv6_block(_prefix: &str) -> Result<()> {
        let output = Command::new("route")
            .args(["-n", "get", "-inet6", VERIFY_ADDRESS])
            .output()
            .context("无法核验 IPv6 防泄漏路由")?;
        if !output.status.success() {
            anyhow::bail!(
                "IPv6 路由查找失败: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        if stdout
            .lines()
            .any(|line| line.trim_start().starts_with("flags:") && line.contains("REJECT"))
        {
            return Ok(());
        }
        anyhow::bail!(
            "IPv6 路由未命中 REJECT（仍可能经本地网络直连）: {}",
            stdout
                .lines()
                .find(|line| line.trim_start().starts_with("flags:"))
                .unwrap_or("未返回 flags")
                .trim()
        );
    }

    pub fn delete_ipv6_block(prefix: &str) -> Result<()> {
        let output = Command::new("route")
            .args(["-q", "-n", "delete", "-inet6", prefix, "::1"])
            .output()
            .context("无法删除 IPv6 防泄漏路由")?;
        if output.status.success() {
            return Ok(());
        }

        let stderr = String::from_utf8_lossy(&output.stderr);
        // 路由已被系统或用户删除，目标状态同样成立。
        if stderr.contains("not in table") || stderr.contains("not found") {
            return Ok(());
        }
        anyhow::bail!("route delete -inet6 {prefix} ::1 失败: {}", stderr.trim());
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::{Ipv6Block, RouteVia};
    use anyhow::{Context, Result};
    use std::process::Command;

    fn run_ip(args: &[&str]) -> Result<()> {
        let output = Command::new("ip")
            .args(args)
            .output()
            .context("无法执行 ip 命令 — 需要 iproute2")?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            // 与 macOS 路径一致：路由已存在时目标状态已经满足
            if stderr.contains("File exists") {
                return Ok(());
            }
            anyhow::bail!("ip {} 失败: {}", args.join(" "), stderr.trim());
        }
        Ok(())
    }

    pub fn add_route(destination: &str, via: &RouteVia) -> Result<()> {
        match via {
            RouteVia::Gateway(gw) => run_ip(&["route", "add", destination, "via", gw]),
            RouteVia::Interface(iface) => run_ip(&["route", "add", destination, "dev", iface]),
        }
    }

    pub fn delete_route(destination: &str) {
        let _ = Command::new("ip")
            .args(["route", "del", destination])
            .output();
    }

    pub fn default_gateway() -> Result<String> {
        let output = Command::new("ip")
            .args(["route", "show", "default"])
            .output()
            .context("无法执行 ip 命令 — 需要 iproute2")?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        super::parse_default_via(&stdout)
            .ok_or_else(|| anyhow::anyhow!("无法获取默认网关 — 当前可能没有可用网络连接"))
    }

    pub fn default_interface() -> Result<String> {
        let output = Command::new("ip")
            .args(["route", "show", "default"])
            .output()
            .context("无法读取默认路由")?;
        if !output.status.success() {
            anyhow::bail!("无法读取默认路由出口网卡");
        }
        super::parse_default_interface(&String::from_utf8_lossy(&output.stdout))
            .ok_or_else(|| anyhow::anyhow!("默认路由没有关联网卡"))
    }

    pub fn add_ipv6_block(prefix: &str) -> Result<Ipv6Block> {
        // prohibit 返回 ICMP admin prohibited，与 macOS 的 -reject 语义一致：
        // 应用立即失败而不是静默挂起。
        let output = Command::new("ip")
            .args(["-6", "route", "add", "prohibit", prefix])
            .output()
            .context("无法添加 IPv6 防泄漏路由")?;

        if output.status.success() {
            return Ok(Ipv6Block::Added);
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("File exists") {
            return Ok(Ipv6Block::AlreadyPresent);
        }
        // IPv6 被内核参数关掉时没有可泄漏的地址族，不该因此拒绝建立隧道
        if stderr.contains("not supported") || stderr.contains("disabled") {
            return Ok(Ipv6Block::Unsupported);
        }
        anyhow::bail!("ip -6 route add prohibit {prefix} 失败: {}", stderr.trim());
    }

    pub fn verify_ipv6_block(prefix: &str) -> Result<()> {
        let output = Command::new("ip")
            .args(["-6", "route", "show"])
            .output()
            .context("无法核验 IPv6 防泄漏路由")?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        // 只看类型和前缀，不依赖 iproute2 的展示细节
        if stdout.lines().any(|line| {
            let mut words = line.split_whitespace();
            words.next() == Some("prohibit") && words.next() == Some(prefix)
        }) {
            return Ok(());
        }
        anyhow::bail!(
            "IPv6 路由 {prefix} 未命中 prohibit（仍可能经本地网络直连）: {}",
            stdout.trim()
        );
    }

    pub fn delete_ipv6_block(prefix: &str) -> Result<()> {
        let output = Command::new("ip")
            .args(["-6", "route", "del", prefix])
            .output()
            .context("无法删除 IPv6 防泄漏路由")?;
        if output.status.success() {
            return Ok(());
        }

        let stderr = String::from_utf8_lossy(&output.stderr);
        // 路由已被系统或用户删除，目标状态同样成立。
        if stderr.contains("No such process") || stderr.contains("not found") {
            return Ok(());
        }
        anyhow::bail!("ip -6 route del {prefix} 失败: {}", stderr.trim());
    }
}

#[cfg(windows)]
mod imp {
    use super::{Ipv6Block, RouteVia};
    use anyhow::{Context, Result};
    use std::process::Command;

    /// 只属于本程序的防泄漏防火墙规则名
    const IPV6_RULE: &str = "MiaoVPS IPv6 leak block";
    const ROUTE_METRIC: u32 = 42421;

    pub fn add_route(destination: &str, via: &RouteVia) -> Result<()> {
        apply_routes(&[super::RouteSpec {
            destination: destination.to_owned(),
            via: via.clone(),
        }])
    }

    pub fn apply_routes(plan: &[super::RouteSpec]) -> Result<()> {
        let output = super::powershell(&plan_script(plan))?;
        anyhow::ensure!(
            output.status.success(),
            "Windows 路由添加失败: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
        Ok(())
    }

    fn plan_script(plan: &[super::RouteSpec]) -> String {
        let mut script = String::from("$ErrorActionPreference='Stop'\n$added=@()\ntry {\n");
        for spec in plan {
            script.push_str(&route_script(&spec.destination, &spec.via));
        }
        script.push_str(
            r#"
} catch {
    $failure = $_
    [array]::Reverse($added)
    foreach ($route in $added) {
        $route | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
    }
    throw $failure
}"#,
        );
        script
    }

    #[test]
    fn batch_skips_connected_subnet_and_rolls_back_only_created_routes() {
        let plan = ["10.0.0.0/24", "0.0.0.0/1", "128.0.0.0/1"]
            .map(|prefix| super::RouteSpec::interface(prefix.into(), "MiaoVPS"));
        let mocks = r#"
function Get-NetRoute {
    param($DestinationPrefix, $PolicyStore, $ErrorAction)
    if ($DestinationPrefix -eq '10.0.0.0/24') {
        [pscustomobject]@{ InterfaceAlias='MiaoVPS'; NextHop='0.0.0.0' }
    }
}
function New-NetRoute {
    param($DestinationPrefix, $InterfaceAlias, $NextHop, $PolicyStore, $RouteMetric)
    if ($DestinationPrefix -eq '128.0.0.0/1') { throw 'test failure' }
    $DestinationPrefix
}
function Remove-NetRoute { process { Write-Output $_ } }
try {
"#;
        let script = format!(
            "{mocks}{}\n}} catch {{ $_.Exception.Message }}",
            plan_script(&plan)
        );
        let output = super::powershell(&script).unwrap();
        assert_eq!(
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .collect::<Vec<_>>(),
            ["0.0.0.0/1", "test failure"]
        );
    }

    fn route_script(destination: &str, via: &RouteVia) -> String {
        let connected_route = match via {
            RouteVia::Interface(name) if destination != "0.0.0.0/1" && destination != "128.0.0.0/1" => format!(
                "if (@($existing).Count -eq 1 -and $existing.InterfaceAlias -eq '{}' -and $existing.NextHop -eq '0.0.0.0') {{ return }}",
                super::ps_quote(name)
            ),
            _ => String::new(),
        };
        let destination = super::ps_quote(destination);
        // 接口用**别名**指定（"MiaoVPS"）：路由表里的接口名是本地化的
        // （"以太网 2"），按名字比对在不同语言系统上都会失败。
        // 网关路由让 Find-NetRoute 根据下一跳现找出口，不靠接口名。
        let create = match via {
            RouteVia::Gateway(gateway) => {
                let gateway = super::ps_quote(gateway);
                format!(
                    "$idx = (Find-NetRoute -RemoteIPAddress '{gateway}' | \
                     Select-Object -First 1).InterfaceIndex\n\
                     [array]$added += New-NetRoute -DestinationPrefix '{destination}' -InterfaceIndex $idx \
                     -NextHop '{gateway}' -PolicyStore ActiveStore -RouteMetric {ROUTE_METRIC}"
                )
            }
            RouteVia::Interface(name) => format!(
                "[array]$added += New-NetRoute -DestinationPrefix '{destination}' -InterfaceAlias '{}' \
                 -NextHop '0.0.0.0' -PolicyStore ActiveStore -RouteMetric {ROUTE_METRIC}",
                super::ps_quote(name)
            ),
        };

        // 已存在的同前缀路由不能当作本程序创建，避免清理其他 VPN 的路由。
        format!(
            r#"
. {{
    $existing = Get-NetRoute -DestinationPrefix '{destination}' -PolicyStore ActiveStore -ErrorAction SilentlyContinue
    if ($existing) {{ {connected_route}; throw '路由前缀已存在' }}
    {create}
}}
"#
        )
    }

    pub fn delete_route(destination: &str) {
        delete_routes(&[destination]);
    }

    pub fn delete_routes(targets: &[&str]) {
        let prefixes = targets
            .iter()
            .map(|target| format!("'{}'", super::ps_quote(target)))
            .collect::<Vec<_>>()
            .join(",");
        let script = format!(
            "Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore | Where-Object {{ $_.RouteMetric -eq {ROUTE_METRIC} -and $_.DestinationPrefix -in @({prefixes}) }} | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue"
        );
        let _ = super::powershell(&script);
    }

    pub fn default_gateway() -> Result<String> {
        use std::os::windows::process::CommandExt;
        // route.exe 比 PowerShell 快一个数量级，而网关看护每 5s 就要查一次
        let output = Command::new(miaovps_app::secure_storage::system_program("route.exe")?)
            .args(["print", "-4"])
            .creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW)
            .output()
            .context("无法执行 route print")?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        super::parse_route_print_gateway(&stdout)
            .ok_or_else(|| anyhow::anyhow!("无法获取默认网关 — 当前可能没有可用网络连接"))
    }

    pub fn default_interface() -> Result<String> {
        let script = "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -PolicyStore ActiveStore | Where-Object { $_.NextHop -ne '0.0.0.0' } | Sort-Object @{Expression={$_.RouteMetric + $_.InterfaceMetric}} | Select-Object -First 1).InterfaceIndex";
        let output = super::powershell(script)?;
        let value = String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse::<u32>()?;
        anyhow::ensure!(
            output.status.success() && value != 0,
            "无法获取物理出口接口"
        );
        Ok(value.to_string())
    }

    /// 公网 IPv6 用出站防火墙规则拦截
    ///
    /// Windows 没有 reject 路由类型，防火墙的 block 规则同样让应用立即
    /// 失败，而且不会像把流量送进 IPv4-only 隧道那样静默挂起。
    pub fn add_ipv6_block(prefix: &str) -> Result<Ipv6Block> {
        let script = format!(
            "$ErrorActionPreference='Stop';\n\
             if (Get-NetFirewallRule -DisplayName '{rule}' -ErrorAction SilentlyContinue) {{ exit 2 }}\n\
             New-NetFirewallRule -DisplayName '{rule}' -Direction Outbound -Action Block \
             -RemoteAddress '{prefix}' -Profile Any | Out-Null",
            rule = super::ps_quote(IPV6_RULE),
            prefix = super::ps_quote(prefix)
        );
        let output = super::powershell(&script)?;
        match output.status.code() {
            Some(0) => Ok(Ipv6Block::Added),
            Some(2) => Ok(Ipv6Block::AlreadyPresent),
            _ => anyhow::bail!(
                "新增 IPv6 防泄漏规则失败: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        }
    }

    pub fn verify_ipv6_block(prefix: &str) -> Result<()> {
        let script = format!(
            "$ErrorActionPreference='Stop'\n\
             $rule = @(Get-NetFirewallRule -DisplayName '{rule}' -PolicyStore ActiveStore -ErrorAction SilentlyContinue)\n\
             if ($rule.Count -ne 1 -or $rule[0].Enabled -ne 'True' -or $rule[0].Direction -ne 'Outbound' -or $rule[0].Action -ne 'Block' -or $rule[0].Profile -ne 'Any') {{ exit 1 }}\n\
             $filter = $rule[0] | Get-NetFirewallAddressFilter\n\
             if ($filter.RemoteAddress -notcontains '{prefix}' -or $filter.LocalAddress -ne 'Any') {{ exit 1 }}\n\
             if (@(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object {{ $_.Enabled -ne 'True' }}).Count -ne 0) {{ exit 1 }}\n\
             if ((Get-Service MpsSvc).Status -ne 'Running') {{ exit 1 }}",
            rule = super::ps_quote(IPV6_RULE),
            prefix = super::ps_quote(prefix)
        );
        let output = super::powershell(&script)?;
        if output.status.success() {
            return Ok(());
        }
        anyhow::bail!("IPv6 规则 {prefix} 未命中 Block（仍可能经本地网络直连）")
    }

    pub fn delete_ipv6_block(_prefix: &str) -> Result<()> {
        let script = format!(
            "Get-NetFirewallRule -DisplayName '{}' -ErrorAction SilentlyContinue | \
             Remove-NetFirewallRule -Confirm:$false -ErrorAction SilentlyContinue",
            super::ps_quote(IPV6_RULE)
        );
        super::powershell(&script)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn powershell_runs_without_a_console_and_captures_output() {
        let output = powershell(
            "Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public static class ConsoleProbe { [DllImport(\"kernel32.dll\")] public static extern IntPtr GetConsoleWindow(); }'; [ConsoleProbe]::GetConsoleWindow() -eq [IntPtr]::Zero",
        )
        .unwrap();
        assert!(output.status.success());
        assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "True");
    }

    #[test]
    fn parses_windows_default_gateway() {
        let out = "\
===========================================================================\n\
IPv4 Route Table\n\
===========================================================================\n\
Active Routes:\n\
Network Destination        Netmask          Gateway       Interface  Metric\n\
          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.100     25\n\
        127.0.0.0        255.0.0.0         On-link         127.0.0.1    331\n";
        assert_eq!(
            parse_route_print_gateway(out).as_deref(),
            Some("192.168.1.1")
        );
    }

    #[test]
    fn windows_gateway_parsing_skips_localized_on_link() {
        // 直连路由的网关列被本地化成「在链路上」，不能当成网关
        let out = "          0.0.0.0          0.0.0.0         在链路上      192.168.1.100     25\n";
        assert_eq!(parse_route_print_gateway(out), None);
        assert_eq!(parse_route_print_gateway(""), None);
    }

    #[test]
    fn windows_gateway_parsing_prefers_lowest_metric() {
        let out = "          0.0.0.0          0.0.0.0      10.0.0.1    10.0.0.10     50\n\
          0.0.0.0          0.0.0.0     192.168.1.1  192.168.1.100     25\n";
        assert_eq!(
            parse_route_print_gateway(out).as_deref(),
            Some("192.168.1.1")
        );
    }

    #[test]
    fn parses_bsd_default_gateway() {
        let out = "   route to: default\n    gateway: 192.168.1.1\n  interface: en0\n";
        assert_eq!(parse_bsd_gateway(out).as_deref(), Some("192.168.1.1"));
        assert_eq!(parse_bsd_interface(out).as_deref(), Some("en0"));
        assert_eq!(parse_bsd_interface("interface: \n"), None);
        assert_eq!(parse_bsd_gateway("no gateway here"), None);
        assert_eq!(parse_bsd_gateway("    gateway:    \n"), None);
    }

    #[test]
    fn parses_linux_default_via() {
        let out = "default via 192.168.1.1 dev wlan0 proto dhcp metric 600\n";
        assert_eq!(parse_default_via(out).as_deref(), Some("192.168.1.1"));
        assert_eq!(parse_default_interface(out).as_deref(), Some("wlan0"));
        assert_eq!(
            parse_default_interface("default dev ppp0 scope link\n").as_deref(),
            Some("ppp0")
        );
        assert_eq!(parse_default_interface("default via 192.0.2.1\n"), None);

        // 多条默认路由取第一条；没有 via 的（PPP/直连）返回 None
        let multi = "default via 10.0.0.1 dev eth0 metric 100\ndefault dev ppp0 metric 700\n";
        assert_eq!(parse_default_via(multi).as_deref(), Some("10.0.0.1"));
        assert_eq!(parse_default_via("default dev ppp0 scope link\n"), None);
        assert_eq!(parse_default_via(""), None);
    }

    #[test]
    fn route_spec_carries_correct_next_hop() {
        let gw = RouteSpec::gateway("203.0.113.10/32".into(), "192.168.1.1");
        assert!(matches!(gw.via, RouteVia::Gateway(ref g) if g == "192.168.1.1"));

        let iface = RouteSpec::interface("0.0.0.0/1".into(), "tun5");
        assert!(matches!(iface.via, RouteVia::Interface(ref i) if i == "tun5"));
        assert_eq!(iface.destination, "0.0.0.0/1");
    }
}
