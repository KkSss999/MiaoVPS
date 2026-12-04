//! Standard WireGuard helpers shared by validation and the data plane.
use boringtun::noise::{Packet, Tunn, TunnResult};
use std::sync::atomic::{AtomicU32, Ordering};

// Independent index blocks keep stale packets from colliding with a rebuilt tunnel.
// shortcut: wraps after 2^24 tunnels; randomize allocation if process lifetimes reach that limit.
static NEXT_INDEX_BLOCK: AtomicU32 = AtomicU32::new(1);

pub(crate) fn tunnel(private: [u8; 32], public: [u8; 32], keepalive: Option<u16>) -> Tunn {
    let block = NEXT_INDEX_BLOCK.fetch_add(1, Ordering::Relaxed) & 0x00ff_ffff;
    Tunn::new(private.into(), public.into(), None, keepalive, block, None)
}

pub(crate) fn packet_type(packet: &[u8]) -> u8 {
    match Tunn::parse_incoming_packet(packet) {
        Ok(Packet::HandshakeInit(_)) => 1,
        Ok(Packet::HandshakeResponse(_)) => 2,
        Ok(Packet::PacketData(_)) => 4,
        _ => 0,
    }
}

pub(crate) fn outgoing(result: TunnResult<'_>) -> Vec<Vec<u8>> {
    match result {
        TunnResult::WriteToNetwork(packet) => vec![packet.to_vec()],
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tunnels_use_disjoint_index_blocks() {
        let mut buf = [0u8; 2048];
        let mut index = || {
            let mut t = tunnel([7; 32], [9; 32], None);
            match t.format_handshake_initiation(&mut buf, true) {
                TunnResult::WriteToNetwork(p) => u32::from_le_bytes(p[4..8].try_into().unwrap()),
                other => panic!("未生成握手发起包: {other:?}"),
            }
        };
        let (first, second) = (index(), index());
        assert!(first > 0);
        assert_ne!(first >> 8, second >> 8);
    }
}
