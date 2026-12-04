use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Endpoint, EndpointConfig, TokioRuntime, UdpPoller};
use rand::Rng;
use sing::{ArcPacketConn, AsyncPacketConn, AsyncStream, CancelToken, PacketBuf, Socksaddr};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

use crate::codec::PacketCodec;
use crate::error::{wrap_quic_io_error, wrap_quic_read_poll};

pub const DEFAULT_STREAM_RECEIVE_WINDOW: u64 = 8 * 1024 * 1024;
pub const DEFAULT_CONN_RECEIVE_WINDOW: u64 = 20 * 1024 * 1024;
pub const DEFAULT_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_KEEP_ALIVE_PERIOD: Duration = Duration::from_secs(10);

/// Common QUIC transport tuning options (`sing-quic.QUICOptions` parity).
#[derive(Clone, Debug, Default)]
pub struct QuicOptions {
    pub idle_timeout: Option<Duration>,
    pub keep_alive_period: Option<Duration>,
    pub stream_receive_window: Option<u64>,
    pub connection_receive_window: Option<u64>,
    pub max_concurrent_streams: Option<u64>,
    pub initial_packet_size: Option<u16>,
    pub disable_path_mtu_discovery: bool,
}

impl QuicOptions {
    pub fn apply_to(&self, cfg: &mut quinn::TransportConfig) {
        if let Some(idle) = self.idle_timeout
            && !idle.is_zero()
            && let Ok(t) = idle.try_into()
        {
            cfg.max_idle_timeout(Some(t));
        }
        if let Some(ka) = self.keep_alive_period
            && !ka.is_zero()
        {
            cfg.keep_alive_interval(Some(ka));
        }
        if let Some(srw) = self.stream_receive_window
            && srw > 0
            && let Ok(v) = quinn::VarInt::from_u64(srw)
        {
            cfg.stream_receive_window(v);
        }
        if let Some(crw) = self.connection_receive_window
            && crw > 0
            && let Ok(v) = quinn::VarInt::from_u64(crw)
        {
            cfg.receive_window(v);
        }
        if let Some(mcs) = self.max_concurrent_streams
            && mcs > 0
            && let Ok(v) = quinn::VarInt::from_u64(mcs)
        {
            cfg.max_concurrent_bidi_streams(v);
        }
        if let Some(ips) = self.initial_packet_size
            && ips >= 1200
        {
            cfg.initial_mtu(ips);
        }
        if self.disable_path_mtu_discovery {
            cfg.mtu_discovery_config(None);
        }
    }
}

// ============================================================================
// Port Hopping Wrapper (`hysteria` & `hysteria2` `ServerPorts` parity)
// ============================================================================

/// Parses port-hopping range strings such as `"20000-20010"`, `"20000:20010"`, or `"443,8443"`.
pub fn parse_port_ranges(specs: &[String]) -> io::Result<Vec<(u16, u16)>> {
    let mut ranges = Vec::new();
    for raw in specs {
        for part in raw.split(',') {
            let s = part.trim();
            if s.is_empty() {
                continue;
            }
            if let Some((a, b)) = s.split_once('-').or_else(|| s.split_once(':')) {
                let start: u16 = a.trim().parse().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, format!("invalid port: {a}"))
                })?;
                let end: u16 = b.trim().parse().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, format!("invalid port: {b}"))
                })?;
                if start == 0 || end == 0 || start > end {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid port range: {s}"),
                    ));
                }
                ranges.push((start, end));
            } else {
                let port: u16 = s.parse().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, format!("invalid port: {s}"))
                })?;
                if port == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "port cannot be 0",
                    ));
                }
                ranges.push((port, port));
            }
        }
    }
    Ok(ranges)
}

fn pick_random_port(ranges: &[(u16, u16)]) -> u16 {
    let total: u32 = ranges
        .iter()
        .map(|&(lo, hi)| u32::from(hi) - u32::from(lo) + 1)
        .sum();
    let mut pick = rand::thread_rng().gen_range(0..total);
    for &(lo, hi) in ranges {
        let span = u32::from(hi) - u32::from(lo) + 1;
        if pick < span {
            return lo + (pick as u16);
        }
        pick -= span;
    }
    ranges[0].0
}

/// Wraps an outbound [`ArcPacketConn`] with transparent UDP destination port hopping,
/// keeping `logical_port` constant to the upper QUIC endpoint so connection paths never reset!
pub struct PortHopPacketConn {
    inner: ArcPacketConn,
    server_host: Socksaddr,
    logical_port: u16,
    active_port: Arc<AtomicU16>,
    cancel: CancelToken,
}

impl PortHopPacketConn {
    pub fn new(
        parent_cancel: &CancelToken,
        inner: ArcPacketConn,
        server_base: Socksaddr,
        port_specs: &[String],
        hop_interval: Duration,
        hop_interval_max: Duration,
    ) -> io::Result<Arc<Self>> {
        let ranges = parse_port_ranges(port_specs)?;
        if ranges.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty port hop ranges",
            ));
        }
        let initial_port = pick_random_port(&ranges);
        let logical_port = if server_base.port != 0 {
            server_base.port
        } else {
            initial_port
        };
        let active_port = Arc::new(AtomicU16::new(initial_port));
        let cancel = parent_cancel.child();

        let min_int = if hop_interval.is_zero() {
            Duration::from_secs(30)
        } else {
            hop_interval
        };
        let max_int = hop_interval_max.max(min_int);

        let port_ref = Arc::clone(&active_port);
        let tok = cancel.child();
        tokio::spawn(async move {
            loop {
                let wait_ms = rand::thread_rng().gen_range(
                    min_int.as_millis() as u64..=(max_int.as_millis() as u64).max(1),
                );
                tokio::select! {
                    _ = tok.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_millis(wait_ms)) => {
                        port_ref.store(pick_random_port(&ranges), Ordering::Relaxed);
                    }
                }
            }
        });

        Ok(Arc::new(Self {
            inner,
            server_host: server_base,
            logical_port,
            active_port,
            cancel,
        }))
    }

    pub fn active_port(&self) -> u16 {
        self.active_port.load(Ordering::Relaxed)
    }

    pub fn logical_server_addr(&self) -> Socksaddr {
        let mut s = self.server_host.clone();
        s.port = self.logical_port;
        s
    }
}

#[async_trait]
impl AsyncPacketConn for PortHopPacketConn {
    async fn read_packet(&self, buf: &mut PacketBuf) -> io::Result<Socksaddr> {
        let mut from = self.inner.read_packet(buf).await?;
        from.port = self.logical_port;
        Ok(from)
    }

    async fn write_packet(&self, packet: PacketBuf, _destination: &Socksaddr) -> io::Result<()> {
        let mut target = self.server_host.clone();
        target.port = self.active_port.load(Ordering::Relaxed);
        self.inner.write_packet(packet, &target).await
    }

    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.local_addr()
    }

    async fn close(&self) -> io::Result<()> {
        self.cancel.cancel();
        self.inner.close().await
    }
}

// ============================================================================
// Safe `quinn::AsyncUdpSocket` Adapter over `sing::ArcPacketConn` + `PacketCodec`
// ============================================================================

pub type PacketInterceptor = Arc<dyn Fn(&[u8], SocketAddr) -> bool + Send + Sync + 'static>;

#[derive(Debug)]
struct ReadyPoller;

impl UdpPoller for ReadyPoller {
    fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Bridges any `sing::ArcPacketConn` (OS socket, Shadowsocks/SOCKS5/WireGuard detour,
/// `PortHopPacketConn`, or in-memory test socket) plus an optional [`PacketCodec`]
/// (`Salamander`, `Gecko`, `XPlus`) and `PacketInterceptor` into `quinn::AsyncUdpSocket`!
pub struct QuicPacketSocket {
    local_addr: SocketAddr,
    fixed_remote_domain: Option<Socksaddr>,
    codec: Option<Arc<dyn PacketCodec>>,
    tx: mpsc::UnboundedSender<(Vec<u8>, Socksaddr)>,
    rx: Mutex<mpsc::Receiver<(Vec<u8>, SocketAddr)>>,
    closed: Arc<AtomicBool>,
    cancel: CancelToken,
}

impl fmt::Debug for QuicPacketSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuicPacketSocket")
            .field("local_addr", &self.local_addr)
            .field("has_codec", &self.codec.is_some())
            .finish()
    }
}

impl QuicPacketSocket {
    /// Synthetic peer `SocketAddr` used when `quinn` dials a domain-addressed detour `ArcPacketConn`
    /// without pre-resolving DNS locally (so FQDN metadata passes intact to `fixed_remote_domain`!).
    pub const SYNTHETIC_REMOTE_ADDR: SocketAddr =
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)), 443);

    pub fn new(
        parent_cancel: &CancelToken,
        conn: ArcPacketConn,
        fixed_remote: Option<Socksaddr>,
        codec: Option<Arc<dyn PacketCodec>>,
        interceptor: Option<PacketInterceptor>,
    ) -> Arc<Self> {
        let local_addr = conn
            .local_addr()
            .ok()
            .and_then(|s| s.socket_addr())
            .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));

        let fixed_peer_sa = fixed_remote.as_ref().map(|r| {
            r.socket_addr().unwrap_or(Self::SYNTHETIC_REMOTE_ADDR)
        });

        let (tx, mut tx_rx) = mpsc::unbounded_channel::<(Vec<u8>, Socksaddr)>();
        let (rx_tx, rx) = mpsc::channel::<(Vec<u8>, SocketAddr)>(512);
        let closed = Arc::new(AtomicBool::new(false));
        let cancel = parent_cancel.child();

        // Outbound writer task
        {
            let conn_tx = Arc::clone(&conn);
            let tok = cancel.child();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = tok.cancelled() => break,
                        item = tx_rx.recv() => {
                            let Some((bytes, dst)) = item else { break };
                            let _ = conn_tx.write_packet(PacketBuf::from(bytes), &dst).await;
                        }
                    }
                }
            });
        }

        // Inbound reader task
        {
            let conn_rx = Arc::clone(&conn);
            let codec_rx = codec.clone();
            let tok = cancel.child();
            let closed_rx = Arc::clone(&closed);
            tokio::spawn(async move {
                loop {
                    let mut buf = PacketBuf::with_size(65535);
                    let src = tokio::select! {
                        _ = tok.cancelled() => break,
                        res = conn_rx.read_packet(&mut buf) => match res {
                            Ok(s) => s,
                            Err(_) => break,
                        }
                    };
                    let peer_sa = fixed_peer_sa
                        .or_else(|| src.socket_addr())
                        .unwrap_or(Self::SYNTHETIC_REMOTE_ADDR);
                    let wire = buf.bytes();
                    if let Some(ic) = &interceptor
                        && ic(wire, peer_sa)
                    {
                        continue;
                    }
                    let decoded = if let Some(c) = &codec_rx {
                        c.decode(wire, peer_sa)
                    } else {
                        Some(wire.to_vec())
                    };
                    if let Some(pkt) = decoded
                        && rx_tx.send((pkt, peer_sa)).await.is_err()
                    {
                        break;
                    }
                }
                closed_rx.store(true, Ordering::Release);
            });
        }

        Arc::new(Self {
            local_addr,
            fixed_remote_domain: fixed_remote,
            codec,
            tx,
            rx: Mutex::new(rx),
            closed,
            cancel,
        })
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.cancel.cancel();
    }

    pub fn remote_socket_addr_for(&self, server: &Socksaddr) -> SocketAddr {
        server.socket_addr().unwrap_or(Self::SYNTHETIC_REMOTE_ADDR)
    }

    pub fn into_endpoint(
        self: Arc<Self>,
        endpoint_cfg: EndpointConfig,
        server_cfg: Option<quinn::ServerConfig>,
    ) -> io::Result<Endpoint> {
        Endpoint::new_with_abstract_socket(
            endpoint_cfg,
            server_cfg,
            self,
            Arc::new(TokioRuntime),
        )
    }
}

impl AsyncUdpSocket for QuicPacketSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(ReadyPoller)
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "quic socket closed"));
        }
        let dst = self
            .fixed_remote_domain
            .clone()
            .unwrap_or_else(|| Socksaddr::from_socket_addr(transmit.destination));

        // Handle GSO multi-segment transmits if `segment_size` is present
        let seg_size = transmit.segment_size.unwrap_or(transmit.contents.len()).max(1);
        for chunk in transmit.contents.chunks(seg_size) {
            if let Some(codec) = &self.codec {
                for wire in codec.encode(chunk) {
                    self.tx
                        .send((wire, dst.clone()))
                        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "quic tx closed"))?;
                }
            } else {
                self.tx
                    .send((chunk.to_vec(), dst.clone()))
                    .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "quic tx closed"))?;
            }
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let max_batch = bufs.len().min(meta.len());
        if max_batch == 0 {
            return Poll::Ready(Ok(0));
        }

        let mut rx = self.rx.lock();
        let mut count = 0usize;
        while count < max_batch {
            match rx.poll_recv(cx) {
                Poll::Ready(Some((pkt, addr))) => {
                    let len = pkt.len().min(bufs[count].len());
                    bufs[count][..len].copy_from_slice(&pkt[..len]);
                    meta[count] = RecvMeta {
                        addr,
                        len,
                        stride: len,
                        ecn: None,
                        dst_ip: None,
                    };
                    count += 1;
                }
                Poll::Ready(None) => {
                    if count > 0 {
                        return Poll::Ready(Ok(count));
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "quic socket closed",
                    )));
                }
                Poll::Pending => {
                    if count > 0 {
                        return Poll::Ready(Ok(count));
                    }
                    return Poll::Pending;
                }
            }
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    fn may_fragment(&self) -> bool {
        false
    }
}

// ============================================================================
// Bidirectional QUIC Stream Wrapper (`sing::AsyncStream`)
// ============================================================================

/// Wraps `(quinn::SendStream, quinn::RecvStream)` into a full [`sing::AsyncStream`].
pub struct QuicBiStream {
    pub send: quinn::SendStream,
    pub recv: quinn::RecvStream,
    pub local: Socksaddr,
    pub remote: Socksaddr,
    on_close: Option<Box<dyn FnOnce() + Send + Sync>>,
}

impl QuicBiStream {
    pub fn new(
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        local: Socksaddr,
        remote: Socksaddr,
        on_close: Option<Box<dyn FnOnce() + Send + Sync>>,
    ) -> Self {
        Self {
            send,
            recv,
            local,
            remote,
            on_close,
        }
    }
}

impl Drop for QuicBiStream {
    fn drop(&mut self) {
        let _ = self.recv.stop(0u32.into());
        let _ = self.send.finish();
        if let Some(cb) = self.on_close.take() {
            cb();
        }
    }
}

impl AsyncRead for QuicBiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        wrap_quic_read_poll(Pin::new(&mut self.recv).poll_read(cx, buf))
    }
}

impl AsyncWrite for QuicBiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, data).map_err(wrap_quic_io_error)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx).map_err(wrap_quic_io_error)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx).map_err(wrap_quic_io_error)
    }
}

impl AsyncStream for QuicBiStream {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        Ok(self.local.clone())
    }

    fn remote_addr(&self) -> io::Result<Socksaddr> {
        Ok(self.remote.clone())
    }
}

/// Converts a `Arc<rustls::ClientConfig>` into `quinn::ClientConfig`.
pub fn quinn_client_config(
    mut tls: rustls::ClientConfig,
    default_alpn: &[u8],
    transport: Arc<quinn::TransportConfig>,
) -> io::Result<quinn::ClientConfig> {
    if tls.alpn_protocols.is_empty() && !default_alpn.is_empty() {
        tls.alpn_protocols.push(default_alpn.to_vec());
    }
    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(tls))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("quic client tls: {e}")))?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    cfg.transport_config(transport);
    Ok(cfg)
}

/// Converts a `Arc<rustls::ServerConfig>` into `quinn::ServerConfig`.
pub fn quinn_server_config(
    mut tls: rustls::ServerConfig,
    default_alpn: &[u8],
    transport: Arc<quinn::TransportConfig>,
) -> io::Result<quinn::ServerConfig> {
    if tls.alpn_protocols.is_empty() && !default_alpn.is_empty() {
        tls.alpn_protocols.push(default_alpn.to_vec());
    }
    tls.max_early_data_size = u32::MAX;
    let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("quic server tls: {e}")))?;
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    cfg.transport_config(transport);
    Ok(cfg)
}
