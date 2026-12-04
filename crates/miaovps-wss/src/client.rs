//! 本地 WireGuard UDP 与 WSS 之间的桥接。
use anyhow::{bail, Context, Result};
use axum::http::header::AUTHORIZATION;
use futures_util::{SinkExt, StreamExt};
use rustls::ClientConfig;
use std::{net::SocketAddr, os::fd::AsRawFd, sync::Arc, time::Duration};
use tokio::{
    net::{TcpSocket, UdpSocket},
    time::{Instant, MissedTickBehavior},
};
use tokio_tungstenite::{
    client_async_tls_with_config, connect_async_tls_with_config,
    tungstenite::{
        client::IntoClientRequest,
        protocol::{Message, WebSocketConfig},
    },
    Connector,
};

const MAX_PACKET: usize = 2048;
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const PING_INTERVAL: Duration = Duration::from_secs(15);
const PONG_TIMEOUT: Duration = Duration::from_secs(40);

pub type InterfaceSelector = Arc<dyn Fn() -> Result<String> + Send + Sync>;

fn bind_interface(socket: &TcpSocket, interface: &str) -> Result<()> {
    let name = std::ffi::CString::new(interface).context("出口网卡名称无效")?;
    #[cfg(target_os = "macos")]
    let result = {
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if index == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_BOUND_IF,
                &index as *const _ as *const libc::c_void,
                std::mem::size_of_val(&index) as libc::socklen_t,
            )
        }
    };
    #[cfg(target_os = "linux")]
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            name.as_ptr() as *const libc::c_void,
            name.as_bytes_with_nul().len() as libc::socklen_t,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error()).context("无法绑定物理出口网卡");
    }
    Ok(())
}

fn token_hash(token: &str) -> Result<()> {
    if token.len() < 32
        || token.len() > 256
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        bail!("中继令牌须为 32–256 位字母、数字、下划线或连字符");
    }
    Ok(())
}

pub async fn bridge(
    udp: Arc<UdpSocket>,
    url: String,
    token: String,
    tls: Arc<ClientConfig>,
    interface: Option<InterfaceSelector>,
) -> Result<()> {
    token_hash(&token)?;
    let mut template = url.into_client_request().context("WSS 地址无效")?;
    if template.uri().scheme_str() != Some("wss") {
        bail!("仅允许 wss:// 地址");
    }
    template
        .headers_mut()
        .insert(AUTHORIZATION, format!("Bearer {token}").parse()?);
    let mut buf = [0u8; MAX_PACKET + 1];
    let mut peer: Option<SocketAddr> = None;
    let mut retry = Duration::from_secs(1);
    loop {
        let config = WebSocketConfig {
            max_message_size: Some(MAX_PACKET),
            max_frame_size: Some(MAX_PACKET),
            ..Default::default()
        };
        let connection = tokio::time::timeout(CONNECT_TIMEOUT, async {
            if let Some(select) = &interface {
                let ip: std::net::Ipv4Addr = template
                    .uri()
                    .host()
                    .context("WSS 缺少 IP")?
                    .parse()
                    .context("绑定出口时 WSS 必须使用 IPv4")?;
                let port = template.uri().port_u16().unwrap_or(443);
                let socket = TcpSocket::new_v4()?;
                bind_interface(&socket, &select()?)?;
                let stream = socket.connect(SocketAddr::from((ip, port))).await?;
                stream.set_nodelay(true)?;
                Ok::<_, anyhow::Error>(
                    client_async_tls_with_config(
                        template.clone(),
                        stream,
                        Some(config),
                        Some(Connector::Rustls(tls.clone())),
                    )
                    .await?,
                )
            } else {
                Ok(connect_async_tls_with_config(
                    template.clone(),
                    Some(config),
                    true,
                    Some(Connector::Rustls(tls.clone())),
                )
                .await?)
            }
        });
        tokio::pin!(connection);
        let connected = loop {
            tokio::select! {
                result = &mut connection => break result,
                packet = udp.recv_from(&mut buf) => { let (n, addr) = packet?; if n > 0 && n <= MAX_PACKET { peer = Some(addr); } }
            }
        };
        match connected {
            Ok(Ok((mut ws, _))) => {
                tracing::info!("WSS 中继已连接");
                retry = Duration::from_secs(1);
                let mut ping = tokio::time::interval(PING_INTERVAL);
                ping.set_missed_tick_behavior(MissedTickBehavior::Delay);
                ping.tick().await;
                let mut last_pong = Instant::now();
                loop {
                    tokio::select! {
                        packet = udp.recv_from(&mut buf) => {
                            let (n, addr) = packet?;
                            if n == 0 || n > MAX_PACKET { continue; }
                            peer = Some(addr);
                            if !matches!(tokio::time::timeout(IO_TIMEOUT, ws.send(Message::Binary(buf[..n].to_vec()))).await, Ok(Ok(()))) { break; }
                        },
                        message = ws.next() => match message {
                            Some(Ok(Message::Binary(data))) if !data.is_empty() && data.len() <= MAX_PACKET => {
                                if let Some(addr) = peer {
                                    if udp.peer_addr().is_ok() { udp.send(&data).await?; } else { udp.send_to(&data, addr).await?; }
                                }
                            }
                            Some(Ok(Message::Pong(_))) => last_pong = Instant::now(),
                            Some(Ok(Message::Ping(_))) => { if !matches!(tokio::time::timeout(IO_TIMEOUT, ws.flush()).await, Ok(Ok(()))) { break; } },
                            Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                            _ => break,
                        },
                        _ = ping.tick() => {
                            if last_pong.elapsed() > PONG_TIMEOUT { break; }
                            if !matches!(tokio::time::timeout(IO_TIMEOUT, ws.send(Message::Ping(Vec::new()))).await, Ok(Ok(()))) { break; }
                        }
                    }
                }
                tracing::warn!("WSS 中继断开，准备重连");
            }
            _ => tracing::warn!("WSS 连接失败，准备重试"),
        }
        let wait = tokio::time::sleep(retry);
        tokio::pin!(wait);
        loop {
            tokio::select! {
                _ = &mut wait => break,
                packet = udp.recv_from(&mut buf) => { let (n, addr) = packet?; if n > 0 && n <= MAX_PACKET { peer = Some(addr); } }
            }
        }
        retry = (retry * 2).min(Duration::from_secs(30));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binds_only_to_an_existing_interface() {
        let socket = TcpSocket::new_v4().unwrap();
        assert!(bind_interface(&socket, "miaovps-no-such-interface").is_err());
        #[cfg(target_os = "macos")]
        bind_interface(&socket, "lo0").unwrap();
        #[cfg(target_os = "linux")]
        if let Err(error) = bind_interface(&socket, "lo") {
            assert!(error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied));
        }
    }
}
