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
}
impl RecoveryPolicy {
    pub fn ended(&mut self, outcome: SessionExit) {
        if outcome != SessionExit::Stopped {
            self.retrying = true;
        }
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
    fn handshake_without_transport_does_not_pass_retry_deadline() {
        assert_eq!(session_exit(true, false, Duration::from_secs(44)), None);
        assert_eq!(
            session_exit(true, false, Duration::from_secs(45)),
            Some(SessionExit::RetryFailed)
        );
        assert_eq!(session_exit(true, true, Duration::from_secs(45)), None);
    }
    #[test]
    fn failed_session_enters_retry_without_port_migration() {
        let mut policy = RecoveryPolicy::default();
        policy.ended(SessionExit::RetryFailed);
        assert!(policy.retrying);
        policy.ended(SessionExit::Restart);
        assert!(policy.retrying);
    }
}
