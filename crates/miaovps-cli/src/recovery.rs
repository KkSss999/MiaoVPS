//! Recovery policy shared by the real connection supervisor and deterministic tests.
use std::time::Duration;

pub const RETRY_STABLE_FOR: Duration = Duration::from_secs(30);
pub const RETRY_CONFIRM_TIMEOUT: Duration = Duration::from_secs(45);
pub const OUTAGE_TICKS_BEFORE_RESTART: u32 = 9;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionExit {
    Stopped,
    Restart,
    RetryFailed,
}

#[derive(Debug, Default)]
pub struct RecoveryPolicy {
    pub retrying: bool,
    failures: u8,
    tried_port: bool,
}
impl RecoveryPolicy {
    /// True requests a port migration. A successful transport session starts a
    /// new incident; a handshake response alone never resets failed retries.
    pub fn ended(&mut self, outcome: SessionExit) -> bool {
        match outcome {
            SessionExit::Stopped => false,
            SessionExit::Restart => {
                self.retrying = true;
                self.failures = 0;
                self.tried_port = false;
                false
            }
            SessionExit::RetryFailed => {
                self.retrying = true;
                self.failures = self.failures.saturating_add(1);
                self.failures >= 2
            }
        }
    }
    pub fn migrated(&mut self) {
        self.failures = 0;
        self.tried_port = true;
    }

    pub fn tried_port(&self) -> bool {
        self.tried_port
    }
}

/// 重建的 Tunn 必然会先看到对端旧会话的残留包，它们以 `WrongIndex`/
/// `InvalidAeadTag` 出现，不代表失步 —— 因此重连只由链路新鲜度
/// （`OUTAGE_TICKS_BEFORE_RESTART`）和下面这条重试期限决定。
pub fn session_exit(
    retrying: bool,
    transport_received: bool,
    uptime: Duration,
) -> Option<SessionExit> {
    (retrying && !transport_received && uptime >= RETRY_CONFIRM_TIMEOUT)
        .then_some(SessionExit::RetryFailed)
}

pub fn next_port(port: u16) -> anyhow::Result<u16> {
    port.checked_add(1)
        .filter(|p| *p != 0)
        .ok_or_else(|| anyhow::anyhow!("端口已达 65535，无法继续自动增加"))
}

pub fn with_port(args: &[String], port: u16) -> Vec<String> {
    let mut updated = args.to_vec();
    if let Some(i) = updated.iter().position(|a| a == "--port") {
        updated[i + 1] = port.to_string();
    } else {
        updated.extend(["--port".to_string(), port.to_string()]);
    }
    updated
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn protocol_rejections_never_request_a_restart() {
        // 旧会话残留包在重建后总会出现，不能当成失步。
        assert_eq!(session_exit(false, true, Duration::from_secs(700)), None);
        assert_eq!(session_exit(false, false, Duration::from_secs(700)), None);
    }
    #[test]
    fn only_two_failed_retries_migrate_and_a_working_session_resets_failures() {
        let mut p = RecoveryPolicy::default();
        assert!(!p.ended(SessionExit::Restart));
        assert!(p.retrying);
        assert!(!p.ended(SessionExit::RetryFailed));
        assert!(p.ended(SessionExit::RetryFailed));
        p.migrated();
        assert!(p.tried_port());
        assert!(!p.ended(SessionExit::RetryFailed));
        assert!(!p.ended(SessionExit::Restart));
        assert!(!p.tried_port());
        assert!(!p.ended(SessionExit::RetryFailed));
        assert!(p.ended(SessionExit::RetryFailed));
    }
    #[test]
    fn handshake_without_transport_does_not_pass_retry_deadline() {
        assert_eq!(session_exit(true, false, Duration::from_secs(44)), None);
        assert_eq!(
            session_exit(true, false, Duration::from_secs(45)),
            Some(SessionExit::RetryFailed)
        );
        assert_eq!(session_exit(true, true, Duration::from_secs(45)), None);
    }
    #[test]
    fn port_increment_preserves_connect_flags_and_never_wraps() {
        let args: Vec<String> = [
            "miaovps", "connect", "server", "--device", "device", "--dev", "--port", "168",
            "--daemon",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let updated = with_port(&args, next_port(168).unwrap());
        assert_eq!(updated[7], "169");
        assert!(updated.contains(&"--dev".into()));
        assert!(updated.contains(&"--daemon".into()));
        assert!(next_port(65535).is_err());
        let minimal = vec!["miaovps".into(), "connect".into()];
        assert_eq!(&with_port(&minimal, 169)[2..], &["--port", "169"]);
    }
    #[test]
    fn cold_timeout_enters_recovery_and_escalates_after_two_failures() {
        let mut policy = RecoveryPolicy::default();
        assert!(!policy.ended(SessionExit::RetryFailed));
        assert!(policy.retrying);
        assert!(policy.ended(SessionExit::RetryFailed));
    }
}
