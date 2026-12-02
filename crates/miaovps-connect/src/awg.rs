//! Framing shared by validation, data plane, and every handshake retry.
use awgtun::amnezia::{Amnezia2Config, HeaderConfig, HeaderRange, JunkConfig, PaddingConfig};
use awgtun::noise::{Packet, Tunn, TunnResult};

use crate::ConnectError;
use std::sync::atomic::{AtomicU32, Ordering};

/// 每个 `Tunn` 独占一个 256 宽的本地索引块（awgtun 内部按 `index << 8` 落位）。
///
/// 对端按索引找会话：索引相同、密钥不同就是解不开。两个 `Tunn` 都从 1 开始时
/// （验证器 + 真实隧道 + 每次完整重连），旧会话的残留包会落进新会话的号段，
/// 实测表现为握手成功、rx 恒为 0、满屏 `InvalidAeadTag`/`WrongIndex`。
/// 计数器用完 1677 万块后回绕，届时可能重新撞号。
static NEXT_INDEX_BLOCK: AtomicU32 = AtomicU32::new(1);

#[derive(Clone, Copy, Default)]
pub struct Framing {
    headers: HeaderConfig,
    padding: PaddingConfig,
    junk: JunkConfig,
}

impl Framing {
    // shortcut: accept the MiaoVPS H/S/J profile subset; add other AWG options when provisioning supports them.
    pub fn amnezia(
        headers: [u32; 4],
        padding: [u16; 2],
        junk: [u16; 3],
    ) -> Result<Self, ConnectError> {
        let invalid = |e: awgtun::amnezia::ConfigError| ConnectError::WireGuardError(e.to_string());
        if headers.contains(&0)
            || padding.iter().any(|n| *n > 108)
            || junk[0] > 16
            || junk[2] > 1400
            || (junk[0] > 0 && (junk[1] == 0 || junk[1] >= junk[2]))
        {
            return Err(ConnectError::WireGuardError(
                "AWG framing exceeds MiaoVPS limits".into(),
            ));
        }
        let [h1, h2, h3, h4] = headers.map(HeaderRange::single);
        // 实测 CGNAT 链路上，握手前连发 3 个以上垃圾包后整条流的出向会被吞掉：
        // 握手仍成功、数据全丢。导入来的配置不能安静地踩这个坑。
        if junk[0] > 2 {
            tracing::warn!(
                jc = junk[0],
                "握手前垃圾包数超过 2 —— 已知会触发部分链路吞掉整条流"
            );
        }
        Ok(Self {
            headers: HeaderConfig::new(h1, h2, h3, h4).map_err(invalid)?,
            padding: PaddingConfig::new(padding[0], padding[1], 0, 0).map_err(invalid)?,
            junk: JunkConfig::new(junk[0], junk[1], junk[2]).map_err(invalid)?,
        })
    }

    pub(crate) fn tunnel(
        self,
        private: [u8; 32],
        public: [u8; 32],
        keepalive: Option<u16>,
    ) -> Tunn {
        let mut config = Amnezia2Config::default();
        config.headers = self.headers;
        config.paddings = self.padding;
        config.junk = self.junk;
        let block = NEXT_INDEX_BLOCK.fetch_add(1, Ordering::Relaxed) & 0x00ff_ffff;
        Tunn::new_with_amnezia(
            private.into(),
            public.into(),
            None,
            keepalive,
            block,
            None,
            config,
        )
        .expect("validated framing")
    }

    pub(crate) fn packet_type(self, packet: &[u8]) -> u8 {
        for (pad, kind) in [(self.padding.s1, 1), (self.padding.s2, 2), (0, 4)] {
            let Some(packet) = packet.get(usize::from(pad)..) else {
                continue;
            };
            let parsed = Tunn::parse_incoming_packet_config(packet, &self.headers);
            if matches!(
                (kind, parsed),
                (1, Ok(Packet::HandshakeInit(_)))
                    | (2, Ok(Packet::HandshakeResponse(_)))
                    | (4, Ok(Packet::PacketData(_)))
            ) {
                return kind;
            }
        }
        0
    }
}

/// Drain junk eagerly under the same tunnel lock, so retries and concurrent sends
/// never pick up another handshake's prefix. The caller sends outside that lock.
pub(crate) fn outgoing(tunn: &mut Tunn, result: TunnResult<'_>) -> Vec<Vec<u8>> {
    let mut packets = Vec::new();
    while let Some(packet) = tunn.poll_outgoing_packet() {
        packets.push(packet);
    }
    if let TunnResult::WriteToNetwork(packet) = result {
        packets.push(packet.to_vec());
    }
    packets
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sender_index(framing: Framing, buf: &mut [u8]) -> u32 {
        let mut tunn = framing.tunnel([7u8; 32], [9u8; 32], None);
        match tunn.format_handshake_initiation(buf, true) {
            TunnResult::WriteToNetwork(p) => u32::from_le_bytes(p[4..8].try_into().unwrap()),
            other => panic!("未生成握手发起包: {other:?}"),
        }
    }

    /// 两个 Tunn 必须落在不同的 256 宽索引块（同块内会和对端旧会话撞号）。
    #[test]
    fn tunnels_use_disjoint_index_blocks() {
        let framing = Framing::default();
        let mut buf = [0u8; 2048];
        let first = sender_index(framing, &mut buf);
        let second = sender_index(framing, &mut buf);
        assert!(first > 0, "index 0 不参与分配");
        assert_ne!(first >> 8, second >> 8, "{first} 与 {second} 同一块");
    }
}
