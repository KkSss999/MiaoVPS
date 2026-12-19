//! 独立 WSS/UDP 中继原型：不修改 WireGuard 服务或系统路由。
use anyhow::{bail, Context, Result};
use axum::{
    extract::{
        ws::{Message as ServerMessage, WebSocket, WebSocketUpgrade},
        State,
    },
    http::{header::AUTHORIZATION, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
#[cfg(test)]
use futures_util::{SinkExt, StreamExt};
use miaovps_wss::client::bridge;
use miaovps_wss::security;
#[cfg(test)]
use rustls::ClientConfig;
use sha2::{Digest, Sha256};
use std::{
    env,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
    sync::Arc,
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{net::UdpSocket, sync::Semaphore};
#[cfg(test)]
use tokio_tungstenite::{
    connect_async_tls_with_config,
    tungstenite::{client::IntoClientRequest, protocol::Message},
    Connector,
};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, Layer};

const MAX_PACKET: usize = 2048;
const MAX_SESSIONS: usize = 32;
// 客户端每 15 秒发 Ping，连续四个周期无上行消息则回收半开连接。
const CLIENT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const IO_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
struct RelayState {
    token_hash: [u8; 32],
    wg_port: u16,
    slots: Arc<Semaphore>,
}

fn token_hash(token: &str) -> Result<[u8; 32]> {
    if token.len() < 32
        || token.len() > 256
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        bail!("中继令牌须为 32–256 位字母、数字、下划线或连字符");
    }
    Ok(Sha256::digest(token.as_bytes()).into())
}

fn server_router(token: &str, wg_port: u16) -> Result<Router> {
    if wg_port == 0 {
        bail!("WireGuard UDP 端口不能为 0");
    }
    Ok(Router::new()
        .route("/ws-tunnel", get(upgrade))
        .with_state(RelayState {
            token_hash: token_hash(token)?,
            wg_port,
            slots: Arc::new(Semaphore::new(MAX_SESSIONS)),
        }))
}

async fn upgrade(
    State(state): State<RelayState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let supplied = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    let hash = supplied
        .map(|s| Sha256::digest(s.as_bytes()))
        .unwrap_or_default();
    if !bool::from(hash.as_slice().ct_eq(&state.token_hash)) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Ok(permit) = state.slots.clone().try_acquire_owned() else {
        tracing::warn!(limit = MAX_SESSIONS, "WSS 中继会话已满");
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    ws.max_message_size(MAX_PACKET)
        .max_frame_size(MAX_PACKET)
        .on_upgrade(move |socket| async move {
            let _permit = permit;
            tracing::info!("WSS 中继会话已建立");
            if let Err(error) = relay_session(socket, state.wg_port).await {
                tracing::debug!(%error, "中继连接结束");
            }
        })
}

async fn relay_session(mut ws: WebSocket, wg_port: u16) -> Result<()> {
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    udp.connect((Ipv4Addr::LOCALHOST, wg_port)).await?;
    let mut buf = [0u8; MAX_PACKET + 1];
    let mut idle = std::pin::pin!(tokio::time::sleep(CLIENT_IDLE_TIMEOUT));
    loop {
        tokio::select! {
            _ = &mut idle => {
                tracing::warn!("WSS 客户端接收超时，回收会话");
                return Ok(());
            }
            msg = ws.recv() => {
                idle.as_mut().reset(tokio::time::Instant::now() + CLIENT_IDLE_TIMEOUT);
                match msg {
                    Some(Ok(ServerMessage::Binary(data))) if !data.is_empty() && data.len() <= MAX_PACKET => { udp.send(&data).await?; }
                    Some(Ok(ServerMessage::Ping(_) | ServerMessage::Pong(_))) => {},
                    Some(Ok(ServerMessage::Close(_))) | None => return Ok(()),
                    Some(Err(e)) => return Err(e.into()),
                    _ => bail!("无效 WebSocket 消息"),
                }
            },
            received = udp.recv(&mut buf) => {
                let n = received?;
                if n == 0 || n > MAX_PACKET { continue; }
                tokio::time::timeout(IO_TIMEOUT, ws.send(ServerMessage::Binary(buf[..n].to_vec().into()))).await??;
            }
        }
    }
}

fn server_tls(
    cert: &Path,
    key: &Path,
    clients: &Path,
) -> Result<axum_server::tls_rustls::RustlsConfig> {
    Ok(axum_server::tls_rustls::RustlsConfig::from_config(
        security::server_config(cert, key, clients)?,
    ))
}

// WebSocket 库的 trace 日志包含认证头，不能输出到日志。
fn safe_log_target(target: &str) -> bool {
    target == "miaovps_wss" || target.starts_with("miaovps_wss::")
}

fn required(name: &str) -> Result<String> {
    env::var(name).with_context(|| format!("缺少环境变量 {name}"))
}
fn loopback_addr(name: &str, default: &str) -> Result<SocketAddr> {
    let addr: SocketAddr = env::var(name)
        .unwrap_or_else(|_| default.into())
        .parse()
        .context("本地监听地址无效")?;
    if addr.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) {
        bail!("本地 UDP 桥接仅允许绑定 127.0.0.1");
    }
    Ok(addr)
}

#[tokio::main]
pub async fn run() -> Result<()> {
    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| anyhow::anyhow!("TLS 初始化失败"))?;
    let safe_logs = tracing_subscriber::filter::filter_fn(|meta| safe_log_target(meta.target()));
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_filter(
                    tracing_subscriber::EnvFilter::try_from_default_env()
                        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
                )
                .with_filter(safe_logs),
        )
        .init();
    match env::args().nth(1).as_deref() {
        Some("server") => {
            let token = required("MIAOVPS_WSS_TOKEN")?;
            let addr: SocketAddr = env::var("MIAOVPS_WSS_LISTEN")
                .unwrap_or_else(|_| "127.0.0.1:8443".into())
                .parse()?;
            let port = env::var("MIAOVPS_WSS_WG_PORT")
                .unwrap_or_else(|_| "51820".into())
                .parse()?;
            let app = server_router(&token, port)?;
            let tls = server_tls(
                Path::new(&required("MIAOVPS_WSS_CERT")?),
                Path::new(&required("MIAOVPS_WSS_KEY")?),
                Path::new(&required("MIAOVPS_WSS_CLIENT_CERTS")?),
            )?;
            tracing::info!(%addr, "WSS 中继启动");
            axum_server::bind_rustls(addr, tls)
                .serve(app.into_make_service())
                .await?;
        }
        Some("client") => {
            let token = required("MIAOVPS_WSS_TOKEN")?;
            let addr = loopback_addr("MIAOVPS_WSS_UDP_LISTEN", "127.0.0.1:51821")?;
            let tls = security::client_config(
                Path::new(&required("MIAOVPS_WSS_SERVER_CERT")?),
                security::parse_fingerprint(&required("MIAOVPS_WSS_SERVER_PIN")?)?,
                Path::new(&required("MIAOVPS_WSS_CLIENT_CERT")?),
                Path::new(&required("MIAOVPS_WSS_CLIENT_KEY")?),
            )?;
            let socket = UdpSocket::bind(addr).await?;
            tracing::info!(%addr, "本地 UDP 桥接启动");
            bridge(
                Arc::new(socket),
                required("MIAOVPS_WSS_URL")?,
                token,
                tls,
                None,
            )
            .await?;
        }
        Some("init-server") => {
            let mut args = env::args().skip(2);
            let dir = args.next().context("缺少身份目录")?;
            let ip: IpAddr = args.next().context("缺少 VPS 公网 IP")?.parse()?;
            if args.next().is_some() {
                bail!("用法: miaovps-wss init-server <新目录> <公网 IP>");
            }
            println!(
                "{}",
                security::ensure_identity(Path::new(&dir), Some(ip), "MiaoVPS server")?
            );
        }
        Some("init-client") => {
            let mut args = env::args().skip(2);
            let dir = args.next().context("缺少身份目录")?;
            let device = args.next().context("缺少设备 UUID")?;
            uuid::Uuid::parse_str(&device).context("设备 UUID 无效")?;
            if args.next().is_some() {
                bail!("用法: miaovps-wss init-client <新目录> <设备 UUID>");
            }
            println!(
                "{}",
                security::ensure_identity(Path::new(&dir), None, &format!("MiaoVPS {device}"))?
            );
        }
        _ => bail!("用法: miaovps-wss server | client | init-server | init-client"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use boringtun::{
        noise::{Tunn, TunnResult},
        x25519::{PublicKey, StaticSecret},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    const TOKEN: &str = "test_token_012345678901234567890123456789";

    #[test]
    fn logs_exclude_websocket_handshake_targets() {
        assert!(safe_log_target("miaovps_wss"));
        assert!(safe_log_target("miaovps_wss::relay"));
        assert!(!safe_log_target("tungstenite::handshake::client"));
        assert!(!safe_log_target("miaovps_wss_other"));
    }

    fn fixture() -> (
        std::path::PathBuf,
        axum_server::tls_rustls::RustlsConfig,
        Arc<ClientConfig>,
    ) {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = env::temp_dir().join(format!("miaovps-wss-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let (server_cert, server_key) =
            security::generate(Some("127.0.0.1".parse().unwrap()), "server").unwrap();
        let (client_cert, client_key) = security::generate(None, "device-a").unwrap();
        let (second_cert, second_key) = security::generate(None, "device-b").unwrap();
        let (unknown_cert, unknown_key) = security::generate(None, "unknown").unwrap();
        for (name, contents) in [
            ("server.pem", &server_cert),
            ("server.key", &server_key),
            ("client.pem", &client_cert),
            ("client.key", &client_key),
            ("second.pem", &second_cert),
            ("second.key", &second_key),
            ("unknown.pem", &unknown_cert),
            ("unknown.key", &unknown_key),
            ("clients.pem", &format!("{client_cert}{second_cert}")),
        ] {
            std::fs::write(dir.join(name), contents).unwrap();
        }
        use std::os::unix::fs::PermissionsExt;
        for name in ["server.key", "client.key", "second.key", "unknown.key"] {
            std::fs::set_permissions(dir.join(name), std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        let pin =
            security::fingerprint(&security::certificates(&dir.join("server.pem")).unwrap()[0]);
        let tls = server_tls(
            &dir.join("server.pem"),
            &dir.join("server.key"),
            &dir.join("clients.pem"),
        )
        .unwrap();
        let client = security::client_config(
            &dir.join("server.pem"),
            pin,
            &dir.join("client.pem"),
            &dir.join("client.key"),
        )
        .unwrap();
        (dir, tls, client)
    }

    async fn start_server(
        app: Router,
        tls: axum_server::tls_rustls::RustlsConfig,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            axum_server::from_tcp_rustls(listener, tls)
                .serve(app.into_make_service())
                .await
                .unwrap();
        });
        (addr, handle)
    }

    async fn connect(
        addr: SocketAddr,
        token: &str,
        tls: Arc<ClientConfig>,
    ) -> Result<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
    > {
        let mut request =
            format!("wss://127.0.0.1:{}/ws-tunnel", addr.port()).into_client_request()?;
        request
            .headers_mut()
            .insert(AUTHORIZATION, format!("Bearer {token}").parse()?);
        Ok(
            connect_async_tls_with_config(request, None, true, Some(Connector::Rustls(tls)))
                .await?
                .0,
        )
    }

    #[tokio::test]
    async fn ping_extends_session_but_silent_client_expires() {
        let (dir, tls, client_tls) = fixture();
        let wg = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (addr, server) = start_server(
            server_router(TOKEN, wg.local_addr().unwrap().port()).unwrap(),
            tls,
        )
        .await;
        let mut ws = connect(addr, TOKEN, client_tls).await.unwrap();
        for _ in 0..2 {
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(40)).await;
            tokio::time::resume();
            ws.send(Message::Ping(vec![])).await.unwrap();
            assert!(matches!(ws.next().await, Some(Ok(Message::Pong(_)))));
        }
        tokio::time::pause();
        tokio::time::advance(CLIENT_IDLE_TIMEOUT + Duration::from_secs(1)).await;
        tokio::time::resume();
        let end = tokio::time::timeout(Duration::from_secs(2), ws.next())
            .await
            .unwrap();
        assert!(matches!(
            end,
            None | Some(Err(_)) | Some(Ok(Message::Close(_)))
        ));
        server.abort();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn sessions_are_isolated_and_tls_and_token_are_checked() {
        let (dir, tls, client_tls) = fixture();
        let wg = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (addr, server) = start_server(
            server_router(TOKEN, wg.local_addr().unwrap().port()).unwrap(),
            tls,
        )
        .await;
        assert!(connect(
            addr,
            "wrong_token_012345678901234567890123456",
            client_tls.clone()
        )
        .await
        .is_err());
        let pin =
            security::fingerprint(&security::certificates(&dir.join("server.pem")).unwrap()[0]);
        assert!(security::client_config(
            &dir.join("server.pem"),
            [0; 32],
            &dir.join("client.pem"),
            &dir.join("client.key")
        )
        .is_err());
        assert!(security::client_config(
            &dir.join("server.pem"),
            pin,
            &dir.join("client.pem"),
            &dir.join("second.key")
        )
        .is_err());
        let (attacker_cert, attacker_key) =
            security::generate(Some("127.0.0.1".parse().unwrap()), "other-server").unwrap();
        std::fs::write(dir.join("attacker.pem"), attacker_cert).unwrap();
        std::fs::write(dir.join("attacker.key"), attacker_key).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            dir.join("attacker.key"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let attacker_tls = server_tls(
            &dir.join("attacker.pem"),
            &dir.join("attacker.key"),
            &dir.join("clients.pem"),
        )
        .unwrap();
        let (attacker_addr, attacker) = start_server(
            server_router(TOKEN, wg.local_addr().unwrap().port()).unwrap(),
            attacker_tls,
        )
        .await;
        assert!(connect(attacker_addr, TOKEN, client_tls.clone())
            .await
            .is_err());
        attacker.abort();
        let unknown = security::client_config(
            &dir.join("server.pem"),
            pin,
            &dir.join("unknown.pem"),
            &dir.join("unknown.key"),
        )
        .unwrap();
        assert!(connect(addr, TOKEN, unknown.clone()).await.is_err());
        let bundle = std::fs::read(dir.join("clients.pem")).unwrap();
        let mut expanded = bundle.clone();
        expanded.extend(std::fs::read(dir.join("unknown.pem")).unwrap());
        std::fs::write(dir.join("clients.pem"), expanded).unwrap();
        let mut enrolled = connect(addr, TOKEN, unknown.clone()).await.unwrap();
        std::fs::write(dir.join("clients.pem"), bundle).unwrap();
        assert!(connect(addr, TOKEN, unknown).await.is_err());
        enrolled.close(None).await.unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(security::certificates(&dir.join("server.pem")).unwrap()[0].clone())
            .unwrap();
        let without_certificate = Arc::new(
            ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        assert!(connect(addr, TOKEN, without_certificate).await.is_err());
        let mut wrong_name = format!("wss://localhost:{}/ws-tunnel", addr.port())
            .into_client_request()
            .unwrap();
        wrong_name
            .headers_mut()
            .insert(AUTHORIZATION, format!("Bearer {TOKEN}").parse().unwrap());
        assert!(connect_async_tls_with_config(
            wrong_name,
            None,
            true,
            Some(Connector::Rustls(client_tls.clone())),
        )
        .await
        .is_err());
        let mut a = connect(addr, TOKEN, client_tls.clone()).await.unwrap();
        let second = security::client_config(
            &dir.join("server.pem"),
            pin,
            &dir.join("second.pem"),
            &dir.join("second.key"),
        )
        .unwrap();
        let mut b = connect(addr, TOKEN, second).await.unwrap();
        a.send(Message::Ping(vec![1, 2, 3])).await.unwrap();
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(2), a.next()).await,
            Ok(Some(Ok(Message::Pong(payload)))) if payload == [1, 2, 3]
        ));
        a.send(Message::Binary(b"first".to_vec())).await.unwrap();
        b.send(Message::Binary(b"second".to_vec())).await.unwrap();
        let mut buf = [0; 128];
        let (n1, src1) = tokio::time::timeout(Duration::from_secs(2), wg.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let first = buf[..n1].to_vec();
        let (n2, src2) = tokio::time::timeout(Duration::from_secs(2), wg.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let second = buf[..n2].to_vec();
        assert_ne!(src1, src2);
        wg.send_to(&first, src1).await.unwrap();
        wg.send_to(&second, src2).await.unwrap();
        assert_eq!(a.next().await.unwrap().unwrap().into_data(), b"first");
        assert_eq!(b.next().await.unwrap().unwrap().into_data(), b"second");
        a.close(None).await.unwrap();
        b.close(None).await.unwrap();
        server.abort();
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn ip_packet() -> Vec<u8> {
        let mut packet = vec![0u8; 20];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&20u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 1;
        packet[12..16].copy_from_slice(&[10, 0, 0, 2]);
        packet[16..20].copy_from_slice(&[10, 0, 0, 1]);
        packet
    }

    async fn wireguard_exchange(client: &mut Tunn, udp: &UdpSocket) {
        let mut buf = [0u8; MAX_PACKET];
        let init = match client.format_handshake_initiation(&mut buf, true) {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            other => panic!("握手发起失败: {other:?}"),
        };
        for _ in 0..15 {
            udp.send(&init).await.unwrap();
            match tokio::time::timeout(Duration::from_millis(350), udp.recv(&mut buf)).await {
                Ok(Ok(n)) => {
                    let packet = buf[..n].to_vec();
                    if let TunnResult::WriteToNetwork(confirm) =
                        client.decapsulate(None, &packet, &mut buf)
                    {
                        udp.send(confirm).await.unwrap();
                        break;
                    }
                }
                _ => continue,
            }
        }
        let encrypted = match client.encapsulate(&ip_packet(), &mut buf) {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            other => panic!("加密失败: {other:?}"),
        };
        udp.send(&encrypted).await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(3), udp.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let ciphertext = buf[..n].to_vec();
        let clear = client.decapsulate(None, &ciphertext, &mut buf);
        assert!(matches!(clear, TunnResult::WriteToTunnelV4(p, _) if p == ip_packet()));
    }

    #[tokio::test]
    async fn wireguard_packets_cross_tls_and_recover_after_disconnect() {
        let (dir, tls, client_tls) = fixture();
        let wg = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let wg_port = wg.local_addr().unwrap().port();
        let client_key = StaticSecret::from([11u8; 32]);
        let server_key = StaticSecret::from([22u8; 32]);
        let mut client = Tunn::new(
            client_key.clone(),
            PublicKey::from(&server_key),
            None,
            None,
            1,
            None,
        );
        let mut server = Tunn::new(
            server_key,
            PublicKey::from(&client_key),
            None,
            None,
            2,
            None,
        );
        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; MAX_PACKET];
            let mut out = [0u8; MAX_PACKET];
            loop {
                let (n, src) = wg.recv_from(&mut buf).await.unwrap();
                match server.decapsulate(None, &buf[..n], &mut out) {
                    TunnResult::WriteToNetwork(reply) => {
                        wg.send_to(reply, src).await.unwrap();
                    }
                    TunnResult::WriteToTunnelV4(packet, _) => {
                        let packet = packet.to_vec();
                        if let TunnResult::WriteToNetwork(reply) =
                            server.encapsulate(&packet, &mut out)
                        {
                            wg.send_to(reply, src).await.unwrap();
                        }
                    }
                    _ => {}
                }
            }
        });
        let disconnect = Arc::new(Notify::new());
        let connections = Arc::new(AtomicUsize::new(0));
        let signal = disconnect.clone();
        let count = connections.clone();
        let app = Router::new().route("/ws-tunnel", get(move |ws: WebSocketUpgrade| {
            let signal = signal.clone(); let count = count.clone();
            async move { ws.on_upgrade(move |socket| async move {
                let first = count.fetch_add(1, Ordering::SeqCst) == 0;
                if first { tokio::select! { _ = relay_session(socket, wg_port) => {}, _ = signal.notified() => {} } }
                else { let _ = relay_session(socket, wg_port).await; }
            }) }
        }));
        let (addr, relay) = start_server(app, tls).await;
        let local_bridge = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client_udp
            .connect(local_bridge.local_addr().unwrap())
            .await
            .unwrap();
        local_bridge
            .connect(client_udp.local_addr().unwrap())
            .await
            .unwrap();
        let outsider = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        outsider
            .send_to(b"not the tunnel", local_bridge.local_addr().unwrap())
            .await
            .unwrap();
        let mut unexpected = [0u8; 64];
        assert!(tokio::time::timeout(
            Duration::from_millis(50),
            local_bridge.recv(&mut unexpected)
        )
        .await
        .is_err());
        let bridge_task = tokio::spawn(bridge(
            Arc::new(local_bridge),
            format!("wss://127.0.0.1:{}/ws-tunnel", addr.port()),
            TOKEN.into(),
            client_tls,
            #[cfg(target_os = "macos")]
            Some(Arc::new(|| Ok("lo0".into()))),
            #[cfg(target_os = "linux")]
            None,
        ));
        wireguard_exchange(&mut client, &client_udp).await;
        disconnect.notify_one();
        tokio::time::timeout(Duration::from_secs(5), async {
            while connections.load(Ordering::SeqCst) < 2 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        wireguard_exchange(&mut client, &client_udp).await;
        bridge_task.abort();
        relay.abort();
        server_task.abort();
        std::fs::remove_dir_all(dir).unwrap();
    }
}
