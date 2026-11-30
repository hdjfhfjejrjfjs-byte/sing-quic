use std::collections::HashMap;
use std::hash::Hash;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use parking_lot::{Mutex, RwLock};
use quinn::{EndpointConfig, VarInt};
use rand::Rng;
use sing::{
    ArcPacketConn, AsyncPacketConn, AsyncStream, BoxStream, CancelToken, Dialer, PacketBuf,
    Socksaddr,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

use crate::codec::{
    GeckoCodec, OBFS_TYPE_GECKO, OBFS_TYPE_SALAMANDER, PacketCodec, SalamanderCodec, append_varint,
    append_vstring, read_varint, read_varint_async, read_vstring, read_vstring_async, varint_len,
};
use crate::congestion::{BrutalRateHandle, SwitchableBrutalFactory};
use crate::h3_lite::{
    H3_FRAME_HEADERS, H3Request, H3Response, open_h3_control_stream,
    read_h3_request_after_headers_type, read_h3_response, spawn_h3_uni_drain, write_h3_request,
    write_h3_response,
};
use crate::realm::ServerPunchInterceptor;
use crate::socket::{
    DEFAULT_CONN_RECEIVE_WINDOW, DEFAULT_KEEP_ALIVE_PERIOD, DEFAULT_MAX_IDLE_TIMEOUT,
    DEFAULT_STREAM_RECEIVE_WINDOW, PortHopPacketConn, QuicOptions, QuicPacketSocket,
    quinn_client_config, quinn_server_config,
};

pub const FRAME_TYPE_TCP_REQUEST: u64 = 0x401;
pub const STATUS_AUTH_OK: u16 = 233;

const URL_HOST: &str = "hysteria";
const URL_PATH: &str = "/auth";
const HEADER_AUTH: &str = "hysteria-auth";
const HEADER_UDP: &str = "hysteria-udp";
const HEADER_CC_RX: &str = "hysteria-cc-rx";
const HEADER_PADDING: &str = "hysteria-padding";

const MAX_ADDRESS_LENGTH: usize = 2048;
const MAX_MESSAGE_LENGTH: usize = 2048;
const MAX_PADDING_LENGTH: usize = 4096;
pub const MAX_UDP_SIZE: usize = 4096;

/// Unified QUIC inbound handler for Hysteria v1, Hysteria v2, and TUIC v5.
#[async_trait]
pub trait QuicServerHandler<U: Clone + Send + Sync + 'static = ()>: Send + Sync + 'static {
    async fn on_tcp_stream(
        &self,
        cancel: CancelToken,
        stream: BoxStream,
        source: Socksaddr,
        destination: Socksaddr,
        user: Option<U>,
    ) -> io::Result<()>;

    async fn on_udp_session(
        &self,
        cancel: CancelToken,
        conn: ArcPacketConn,
        source: Socksaddr,
        destination: Socksaddr,
        user: Option<U>,
    );
}

#[derive(Clone, Debug)]
pub enum Hysteria2Obfs {
    Salamander {
        password: String,
    },
    Gecko {
        password: String,
        min_packet_size: usize,
        max_packet_size: usize,
    },
}

impl Hysteria2Obfs {
    pub fn from_type_and_password(
        obfs_type: &str,
        password: &str,
        gecko_min: usize,
        gecko_max: usize,
    ) -> io::Result<Self> {
        if password.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "missing hysteria2 obfs password",
            ));
        }
        match obfs_type {
            OBFS_TYPE_SALAMANDER => Ok(Self::Salamander {
                password: password.to_string(),
            }),
            OBFS_TYPE_GECKO => Ok(Self::Gecko {
                password: password.to_string(),
                min_packet_size: gecko_min,
                max_packet_size: gecko_max,
            }),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unknown hysteria2 obfs type: {other}"),
            )),
        }
    }

    fn build_codec(&self) -> io::Result<Arc<dyn PacketCodec>> {
        match self {
            Self::Salamander { password } => {
                Ok(Arc::new(SalamanderCodec::new(password.as_bytes())))
            }
            Self::Gecko {
                password,
                min_packet_size,
                max_packet_size,
            } => Ok(Arc::new(GeckoCodec::new(
                password.as_bytes(),
                *min_packet_size,
                *max_packet_size,
            )?)),
        }
    }
}

fn random_ascii_padding(min_len: usize, max_len: usize) -> String {
    let n = rand::thread_rng().gen_range(min_len..=max_len.max(min_len));
    (0..n)
        .map(|_| (b'a' + rand::thread_rng().gen_range(0..26)) as char)
        .collect()
}

// ============================================================================
// Hysteria2 TCP Request / Response Wire Helpers (`proxy.go` parity)
// ============================================================================

fn encode_hy2_tcp_request(addr: &str, initial_payload: &[u8]) -> io::Result<Vec<u8>> {
    let pad = random_ascii_padding(64, 512);
    let mut out =
        Vec::with_capacity(16 + addr.len() + pad.len() + initial_payload.len());
    append_varint(&mut out, FRAME_TYPE_TCP_REQUEST)?;
    append_vstring(&mut out, addr)?;
    append_vstring(&mut out, &pad)?;
    out.extend_from_slice(initial_payload);
    Ok(out)
}

async fn decode_hy2_tcp_request_after_type<R: AsyncRead + Unpin>(
    recv: &mut R,
) -> io::Result<String> {
    let addr = read_vstring_async(recv, MAX_ADDRESS_LENGTH).await?;
    if addr.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty hysteria2 tcp address",
        ));
    }
    let pad_len = read_varint_async(recv).await? as usize;
    if pad_len > MAX_PADDING_LENGTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "hysteria2 tcp padding too long",
        ));
    }
    if pad_len > 0 {
        let mut discard = vec![0u8; pad_len];
        recv.read_exact(&mut discard).await?;
    }
    Ok(addr)
}

fn encode_hy2_tcp_response(ok: bool, msg: &str, initial_payload: &[u8]) -> io::Result<Vec<u8>> {
    let pad = random_ascii_padding(64, 256);
    let msg_trunc = if msg.len() > MAX_MESSAGE_LENGTH {
        &msg[..MAX_MESSAGE_LENGTH]
    } else {
        msg
    };
    let mut out =
        Vec::with_capacity(16 + msg_trunc.len() + pad.len() + initial_payload.len());
    out.push(u8::from(!ok));
    append_vstring(&mut out, msg_trunc)?;
    append_vstring(&mut out, &pad)?;
    out.extend_from_slice(initial_payload);
    Ok(out)
}

// ============================================================================
// Hysteria2 UDP Datagram Framing & Fragmentation (`packet.go` parity)
// ============================================================================

#[derive(Clone, Debug)]
struct Hy2UdpMessage {
    session_id: u32,
    packet_id: u16,
    frag_id: u8,
    frag_total: u8,
    destination: String,
    data: Vec<u8>,
}

impl Hy2UdpMessage {
    fn header_size(&self) -> usize {
        8 + varint_len(self.destination.len() as u64) + self.destination.len()
    }

    fn pack(&self) -> io::Result<Bytes> {
        let mut out = Vec::with_capacity(self.header_size() + self.data.len());
        out.extend_from_slice(&self.session_id.to_be_bytes());
        out.extend_from_slice(&self.packet_id.to_be_bytes());
        out.push(self.frag_id);
        out.push(self.frag_total);
        append_vstring(&mut out, &self.destination)?;
        out.extend_from_slice(&self.data);
        Ok(Bytes::from(out))
    }

    fn decode(raw: &[u8]) -> io::Result<Self> {
        if raw.len() < 9 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "hy2 udp message too short",
            ));
        }
        let session_id = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let packet_id = u16::from_be_bytes([raw[4], raw[5]]);
        let frag_id = raw[6];
        let frag_total = raw[7];
        let mut cursor = io::Cursor::new(&raw[8..]);
        let destination = read_vstring(&mut cursor, MAX_ADDRESS_LENGTH)?;
        let pos = 8 + (cursor.position() as usize);
        Ok(Self {
            session_id,
            packet_id,
            frag_id,
            frag_total,
            destination,
            data: raw[pos..].to_vec(),
        })
    }
}

fn fragment_hy2_udp(msg: &Hy2UdpMessage, max_pkt_size: usize) -> Vec<Hy2UdpMessage> {
    let hdr_sz = msg.header_size();
    let mtu = max_pkt_size.saturating_sub(hdr_sz);
    if mtu == 0 || msg.data.len() <= mtu {
        return vec![msg.clone()];
    }
    let chunks: Vec<&[u8]> = msg.data.chunks(mtu).collect();
    let total = chunks.len().min(255) as u8;
    chunks
        .into_iter()
        .take(usize::from(total))
        .enumerate()
        .map(|(idx, slice)| Hy2UdpMessage {
            session_id: msg.session_id,
            packet_id: msg.packet_id,
            frag_id: idx as u8,
            frag_total: total,
            destination: msg.destination.clone(),
            data: slice.to_vec(),
        })
        .collect()
}

struct DefragEntry {
    chunks: Vec<Option<Vec<u8>>>,
    received: usize,
    destination: String,
    created: Instant,
}

#[derive(Default)]
struct Hy2UdpDefragger {
    items: Mutex<HashMap<u16, DefragEntry>>,
}

impl Hy2UdpDefragger {
    fn feed(&self, msg: Hy2UdpMessage) -> Option<(String, Vec<u8>)> {
        if msg.frag_total <= 1 {
            return Some((msg.destination, msg.data));
        }
        if msg.frag_id >= msg.frag_total {
            return None;
        }
        let mut map = self.items.lock();
        if map.len() > 512 {
            map.retain(|_, v| v.created.elapsed() <= Duration::from_secs(10));
        }
        let total = usize::from(msg.frag_total);
        let entry = map.entry(msg.packet_id).or_insert_with(|| DefragEntry {
            chunks: vec![None; total],
            received: 0,
            destination: String::new(),
            created: Instant::now(),
        });
        if entry.chunks.len() != total || entry.created.elapsed() > Duration::from_secs(10) {
            *entry = DefragEntry {
                chunks: vec![None; total],
                received: 0,
                destination: String::new(),
                created: Instant::now(),
            };
        }
        let idx = usize::from(msg.frag_id);
        if entry.chunks[idx].is_some() {
            return None;
        }
        if idx == 0 {
            entry.destination.clone_from(&msg.destination);
        }
        entry.chunks[idx] = Some(msg.data);
        entry.received += 1;
        if entry.received < total {
            return None;
        }
        let finished = map.remove(&msg.packet_id)?;
        let cap: usize = finished.chunks.iter().flatten().map(Vec::len).sum();
        let mut data = Vec::with_capacity(cap);
        for c in finished.chunks.into_iter().flatten() {
            data.extend_from_slice(&c);
        }
        Some((finished.destination, data))
    }
}

struct Hy2UdpSessionConn {
    session_id: u32,
    quic_conn: quinn::Connection,
    rx: tokio::sync::Mutex<mpsc::Receiver<(Socksaddr, Vec<u8>)>>,
    packet_id: AtomicU32,
    closed: AtomicBool,
    cancel: CancelToken,
    on_close: Mutex<Option<Box<dyn FnOnce() + Send + Sync>>>,
}

#[async_trait]
impl AsyncPacketConn for Hy2UdpSessionConn {
    async fn read_packet(&self, buf: &mut PacketBuf) -> io::Result<Socksaddr> {
        let mut rx = self.rx.lock().await;
        tokio::select! {
            _ = self.cancel.cancelled() => {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "hy2 udp session closed"))
            }
            item = rx.recv() => match item {
                Some((addr, data)) => {
                    if buf.free_len() < data.len() {
                        return Err(io::Error::new(io::ErrorKind::WriteZero, "short buffer"));
                    }
                    buf.extend(data.len()).copy_from_slice(&data);
                    Ok(addr)
                }
                None => Err(io::Error::new(io::ErrorKind::BrokenPipe, "hy2 udp session closed")),
            }
        }
    }

    async fn write_packet(&self, packet: PacketBuf, destination: &Socksaddr) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "hy2 udp closed"));
        }
        if packet.len() > MAX_UDP_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "hy2 datagram exceeds 4096 bytes",
            ));
        }
        let pid = (self.packet_id.fetch_add(1, Ordering::Relaxed) % 65535) as u16;
        let max_dgram = self
            .quic_conn
            .max_datagram_size()
            .unwrap_or(1197)
            .saturating_sub(3)
            .max(512);
        let base = Hy2UdpMessage {
            session_id: self.session_id,
            packet_id: pid,
            frag_id: 0,
            frag_total: 1,
            destination: destination.to_string(),
            data: packet.bytes().to_vec(),
        };
        for frag in fragment_hy2_udp(&base, max_dgram) {
            self.quic_conn
                .send_datagram(frag.pack()?)
                .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
        }
        Ok(())
    }

    fn local_addr(&self) -> io::Result<Socksaddr> {
        Ok(Socksaddr::from_socket_addr(self.quic_conn.remote_address()))
    }

    async fn close(&self) -> io::Result<()> {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.cancel.cancel();
            if let Some(cb) = self.on_close.lock().take() {
                cb();
            }
        }
        Ok(())
    }
}

// ============================================================================
// 1. Hysteria v2 Client (`hysteria2/client.go` parity)
// ============================================================================

pub struct Hysteria2ClientOptions {
    pub dialer: Arc<dyn Dialer>,
    pub server_address: Socksaddr,
    pub server_ports: Vec<String>,
    pub hop_interval: Duration,
    pub hop_interval_max: Duration,
    pub server_name: String,
    pub tls_config: rustls::ClientConfig,
    pub quic_options: QuicOptions,
    pub password: String,
    pub send_bps: u64,
    pub receive_bps: u64,
    pub obfs: Option<Hysteria2Obfs>,
    pub udp_disabled: bool,
}

type Hy2UdpSessionMap =
    Arc<RwLock<HashMap<u32, (mpsc::Sender<(Socksaddr, Vec<u8>)>, Hy2UdpDefragger)>>>;

struct Hy2ActiveClientSession {
    quic_conn: quinn::Connection,
    socket: Arc<QuicPacketSocket>,
    _h3_ctrl: quinn::SendStream,
    udp_enabled_by_server: bool,
    next_session_id: AtomicU32,
    udp_sessions: Hy2UdpSessionMap,
    cancel: CancelToken,
}

impl Hy2ActiveClientSession {
    fn is_alive(&self) -> bool {
        self.quic_conn.close_reason().is_none() && !self.cancel.is_cancelled()
    }
}

pub struct Hysteria2Client {
    opts: Hysteria2ClientOptions,
    codec: Option<Arc<dyn PacketCodec>>,
    session_lock: tokio::sync::Mutex<Option<Arc<Hy2ActiveClientSession>>>,
    parent_cancel: CancelToken,
}

impl Hysteria2Client {
    pub fn new(opts: Hysteria2ClientOptions) -> io::Result<Arc<Self>> {
        let codec = match &opts.obfs {
            Some(o) => Some(o.build_codec()?),
            None => None,
        };
        Ok(Arc::new(Self {
            opts,
            codec,
            session_lock: tokio::sync::Mutex::new(None),
            parent_cancel: CancelToken::new(),
        }))
    }

    async fn get_or_connect(
        &self,
        cancel: &CancelToken,
    ) -> io::Result<Arc<Hy2ActiveClientSession>> {
        let mut guard = self.session_lock.lock().await;
        if let Some(existing) = guard.as_ref()
            && existing.is_alive()
        {
            return Ok(Arc::clone(existing));
        }
        let created = self.connect_new(cancel).await?;
        *guard = Some(Arc::clone(&created));
        Ok(created)
    }

    async fn connect_new(&self, cancel: &CancelToken) -> io::Result<Arc<Hy2ActiveClientSession>> {
        let raw_pkt = self
            .opts
            .dialer
            .listen_packet(cancel, &self.opts.server_address)
            .await?;

        let (pkt_conn, target_addr): (ArcPacketConn, Socksaddr) =
            if !self.opts.server_ports.is_empty() {
                let hop = PortHopPacketConn::new(
                    &self.parent_cancel,
                    raw_pkt,
                    self.opts.server_address.clone(),
                    &self.opts.server_ports,
                    self.opts.hop_interval,
                    self.opts.hop_interval_max,
                )?;
                let logical = hop.logical_server_addr();
                (hop, logical)
            } else {
                (raw_pkt, self.opts.server_address.clone())
            };

        let rate_handle = BrutalRateHandle::new(0);
        let mut transport = quinn::TransportConfig::default();
        transport.stream_receive_window(VarInt::from_u64(DEFAULT_STREAM_RECEIVE_WINDOW).unwrap());
        transport.receive_window(VarInt::from_u64(DEFAULT_CONN_RECEIVE_WINDOW).unwrap());
        transport.max_idle_timeout(Some(DEFAULT_MAX_IDLE_TIMEOUT.try_into().unwrap()));
        transport.keep_alive_interval(Some(DEFAULT_KEEP_ALIVE_PERIOD));
        transport.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
        transport.congestion_controller_factory(SwitchableBrutalFactory::new(rate_handle.clone()));
        self.opts.quic_options.apply_to(&mut transport);

        let client_cfg = quinn_client_config(
            self.opts.tls_config.clone(),
            b"h3",
            Arc::new(transport),
        )?;

        let socket = QuicPacketSocket::new(
            &self.parent_cancel,
            pkt_conn,
            Some(target_addr.clone()),
            self.codec.clone(),
            None,
        );
        let remote_sa = socket.remote_socket_addr_for(&target_addr);
        let mut endpoint = Arc::clone(&socket).into_endpoint(EndpointConfig::default(), None)?;
        endpoint.set_default_client_config(client_cfg);

        let sni = if self.opts.server_name.is_empty() {
            let h = self.opts.server_address.host_str();
            if h.is_empty() {
                "localhost".to_string()
            } else {
                h
            }
        } else {
            self.opts.server_name.clone()
        };

        let connecting = endpoint
            .connect(remote_sa, &sni)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

        let quic_conn = tokio::select! {
            _ = cancel.cancelled() => {
                socket.close();
                return Err(io::Error::new(io::ErrorKind::Interrupted, "hy2 connect cancelled"));
            }
            res = connecting => res.map_err(|e| {
                socket.close();
                io::Error::new(io::ErrorKind::ConnectionRefused, format!("hy2 quic handshake: {e}"))
            })?,
        };

        let h3_ctrl = open_h3_control_stream(&quic_conn).await?;
        spawn_h3_uni_drain(quic_conn.clone());

        // Perform HTTP/3 `POST https://hysteria/auth`
        let (mut auth_send, mut auth_recv) = quic_conn
            .open_bi()
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::ConnectionAborted, e.to_string()))?;
        let auth_req = H3Request {
            method: "POST".to_string(),
            scheme: "https".to_string(),
            authority: URL_HOST.to_string(),
            path: URL_PATH.to_string(),
            headers: vec![
                (HEADER_AUTH.to_string(), self.opts.password.clone()),
                (HEADER_CC_RX.to_string(), self.opts.receive_bps.to_string()),
                (HEADER_PADDING.to_string(), random_ascii_padding(64, 512)),
            ],
            body: Vec::new(),
        };
        write_h3_request(&mut auth_send, &auth_req).await?;
        let auth_resp = read_h3_response(&mut auth_recv).await?;
        if auth_resp.status != STATUS_AUTH_OK {
            quic_conn.close(0u32.into(), b"");
            socket.close();
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("hysteria2 auth failed with HTTP status {}", auth_resp.status),
            ));
        }

        let udp_enabled = auth_resp
            .header(HEADER_UDP)
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        let cc_rx_str = auth_resp.header(HEADER_CC_RX).unwrap_or("0");
        if cc_rx_str != "auto" {
            let server_rx = cc_rx_str.parse::<u64>().unwrap_or(0);
            if server_rx > 0 && self.opts.send_bps > 0 {
                rate_handle.set_bps(server_rx.min(self.opts.send_bps));
            }
        }

        let sess_cancel = self.parent_cancel.child();
        let udp_sessions: Hy2UdpSessionMap = Arc::new(RwLock::new(HashMap::new()));

        if !self.opts.udp_disabled && udp_enabled {
            let qc = quic_conn.clone();
            let map_ref = Arc::clone(&udp_sessions);
            let tok = sess_cancel.child();
            tokio::spawn(async move {
                loop {
                    let dgram = tokio::select! {
                        _ = tok.cancelled() => break,
                        res = qc.read_datagram() => match res {
                            Ok(d) => d,
                            Err(_) => break,
                        }
                    };
                    let Ok(msg) = Hy2UdpMessage::decode(&dgram) else {
                        continue;
                    };
                    let ready = {
                        let guard = map_ref.read();
                        guard.get(&msg.session_id).and_then(|(tx, defrag)| {
                            defrag
                                .feed(msg)
                                .map(|(dst_str, bytes)| (tx.clone(), dst_str, bytes))
                        })
                    };
                    if let Some((tx, dst_str, bytes)) = ready {
                        let addr = Socksaddr::parse(&dst_str);
                        let _ = tx.try_send((addr, bytes));
                    }
                }
            });
        }

        Ok(Arc::new(Hy2ActiveClientSession {
            quic_conn,
            socket,
            _h3_ctrl: h3_ctrl,
            udp_enabled_by_server: udp_enabled,
            next_session_id: AtomicU32::new(1),
            udp_sessions,
            cancel: sess_cancel,
        }))
    }

    pub async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: Socksaddr,
    ) -> io::Result<BoxStream> {
        let sess = self.get_or_connect(cancel).await?;
        let (send, recv) = sess
            .quic_conn
            .open_bi()
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::ConnectionAborted, e.to_string()))?;
        Ok(Box::new(Hy2ClientStream {
            send,
            recv,
            destination,
            req_sent: false,
            tx_buf: Vec::new(),
            tx_pos: 0,
            resp_phase: Hy2ClientRespPhase::NeedStatus,
        }))
    }

    pub async fn listen_packet(&self, cancel: &CancelToken) -> io::Result<ArcPacketConn> {
        let sess = self.get_or_connect(cancel).await?;
        if self.opts.udp_disabled || !sess.udp_enabled_by_server {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "hysteria2 UDP disabled by server",
            ));
        }
        let sid = sess.next_session_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(64);
        sess.udp_sessions
            .write()
            .insert(sid, (tx, Hy2UdpDefragger::default()));

        let map_cleanup = Arc::clone(&sess.udp_sessions);
        Ok(Arc::new(Hy2UdpSessionConn {
            session_id: sid,
            quic_conn: sess.quic_conn.clone(),
            rx: tokio::sync::Mutex::new(rx),
            packet_id: AtomicU32::new(0),
            closed: AtomicBool::new(false),
            cancel: sess.cancel.child(),
            on_close: Mutex::new(Some(Box::new(move || {
                map_cleanup.write().remove(&sid);
            }))),
        }))
    }

    pub async fn close(&self) {
        self.parent_cancel.cancel();
        if let Some(sess) = self.session_lock.lock().await.take() {
            sess.cancel.cancel();
            sess.quic_conn.close(0u32.into(), b"");
            sess.socket.close();
        }
    }
}

enum Hy2ClientRespPhase {
    NeedStatus,
    NeedMsgLen {
        status: u8,
        scratch: [u8; 8],
        filled: usize,
        target: usize,
    },
    ReadingMsg {
        status: u8,
        buf: Vec<u8>,
        filled: usize,
    },
    NeedPadLen {
        status: u8,
        msg: String,
        scratch: [u8; 8],
        filled: usize,
        target: usize,
    },
    SkippingPad {
        status: u8,
        msg: String,
        rem: usize,
    },
    Ready,
}

struct Hy2ClientStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    destination: Socksaddr,
    req_sent: bool,
    tx_buf: Vec<u8>,
    tx_pos: usize,
    resp_phase: Hy2ClientRespPhase,
}

impl Hy2ClientStream {
    fn poll_read_varint_inline(
        recv: &mut quinn::RecvStream,
        cx: &mut Context<'_>,
        scratch: &mut [u8; 8],
        filled: &mut usize,
        target: &mut usize,
    ) -> Poll<io::Result<usize>> {
        if *target == 0 {
            let mut sub = ReadBuf::new(&mut scratch[..1]);
            match Pin::new(&mut *recv).poll_read(cx, &mut sub) {
                Poll::Ready(Ok(())) => {
                    if sub.filled().is_empty() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "hy2 response varint EOF",
                        )));
                    }
                    *filled = 1;
                    *target = 1usize << (scratch[0] >> 6);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        while *filled < *target {
            let mut sub = ReadBuf::new(&mut scratch[*filled..*target]);
            match Pin::new(&mut *recv).poll_read(cx, &mut sub) {
                Poll::Ready(Ok(())) => {
                    let n = sub.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "hy2 response varint truncated",
                        )));
                    }
                    *filled += n;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        let val = read_varint(&mut &scratch[..*target])? as usize;
        *filled = 0;
        *target = 0;
        Poll::Ready(Ok(val))
    }
}

impl AsyncRead for Hy2ClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            match &mut this.resp_phase {
                Hy2ClientRespPhase::NeedStatus => {
                    let mut st = [0u8; 1];
                    let mut sub = ReadBuf::new(&mut st);
                    match Pin::new(&mut this.recv).poll_read(cx, &mut sub) {
                        Poll::Ready(Ok(())) => {
                            if sub.filled().is_empty() {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "hy2 EOF before response status",
                                )));
                            }
                            this.resp_phase = Hy2ClientRespPhase::NeedMsgLen {
                                status: st[0],
                                scratch: [0u8; 8],
                                filled: 0,
                                target: 0,
                            };
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                Hy2ClientRespPhase::NeedMsgLen {
                    status,
                    scratch,
                    filled,
                    target,
                } => {
                    let st = *status;
                    match Self::poll_read_varint_inline(
                        &mut this.recv,
                        cx,
                        scratch,
                        filled,
                        target,
                    ) {
                        Poll::Ready(Ok(len)) => {
                            if len > MAX_MESSAGE_LENGTH {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "hy2 response message too long",
                                )));
                            }
                            this.resp_phase = Hy2ClientRespPhase::ReadingMsg {
                                status: st,
                                buf: vec![0u8; len],
                                filled: 0,
                            };
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                Hy2ClientRespPhase::ReadingMsg {
                    status,
                    buf,
                    filled,
                } => {
                    let st = *status;
                    while *filled < buf.len() {
                        let mut sub = ReadBuf::new(&mut buf[*filled..]);
                        match Pin::new(&mut this.recv).poll_read(cx, &mut sub) {
                            Poll::Ready(Ok(())) => {
                                let n = sub.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "hy2 response message EOF",
                                    )));
                                }
                                *filled += n;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    let msg = String::from_utf8_lossy(buf).into_owned();
                    this.resp_phase = Hy2ClientRespPhase::NeedPadLen {
                        status: st,
                        msg,
                        scratch: [0u8; 8],
                        filled: 0,
                        target: 0,
                    };
                }
                Hy2ClientRespPhase::NeedPadLen {
                    status,
                    msg,
                    scratch,
                    filled,
                    target,
                } => {
                    let st = *status;
                    match Self::poll_read_varint_inline(
                        &mut this.recv,
                        cx,
                        scratch,
                        filled,
                        target,
                    ) {
                        Poll::Ready(Ok(pad_len)) => {
                            if pad_len > MAX_PADDING_LENGTH {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "hy2 response padding too long",
                                )));
                            }
                            let taken_msg = std::mem::take(msg);
                            this.resp_phase = Hy2ClientRespPhase::SkippingPad {
                                status: st,
                                msg: taken_msg,
                                rem: pad_len,
                            };
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                Hy2ClientRespPhase::SkippingPad { status, msg, rem } => {
                    let mut sink = [0u8; 512];
                    while *rem > 0 {
                        let chunk = (*rem).min(sink.len());
                        let mut sub = ReadBuf::new(&mut sink[..chunk]);
                        match Pin::new(&mut this.recv).poll_read(cx, &mut sub) {
                            Poll::Ready(Ok(())) => {
                                let n = sub.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "hy2 response padding EOF",
                                    )));
                                }
                                *rem -= n;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    if *status != 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::ConnectionRefused,
                            format!("hysteria2 remote rejected stream: {msg}"),
                        )));
                    }
                    this.resp_phase = Hy2ClientRespPhase::Ready;
                }
                Hy2ClientRespPhase::Ready => {
                    return Pin::new(&mut this.recv).poll_read(cx, out);
                }
            }
        }
    }
}

impl AsyncWrite for Hy2ClientStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        while this.tx_pos < this.tx_buf.len() {
            match AsyncWrite::poll_write(Pin::new(&mut this.send), cx, &this.tx_buf[this.tx_pos..])
            {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::WriteZero, "write zero")));
                }
                Poll::Ready(Ok(n)) => this.tx_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        this.tx_buf.clear();
        this.tx_pos = 0;

        if !this.req_sent {
            let wire = encode_hy2_tcp_request(&this.destination.to_string(), data)?;
            this.req_sent = true;
            this.tx_buf = wire;
            this.tx_pos = 0;
            let _ = Pin::new(&mut *this).poll_flush(cx)?;
            return Poll::Ready(Ok(data.len()));
        }

        AsyncWrite::poll_write(Pin::new(&mut this.send), cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.req_sent {
            this.tx_buf = encode_hy2_tcp_request(&this.destination.to_string(), &[])?;
            this.req_sent = true;
        }
        while this.tx_pos < this.tx_buf.len() {
            match AsyncWrite::poll_write(Pin::new(&mut this.send), cx, &this.tx_buf[this.tx_pos..])
            {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::WriteZero, "flush zero")));
                }
                Poll::Ready(Ok(n)) => this.tx_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        this.tx_buf.clear();
        this.tx_pos = 0;
        AsyncWrite::poll_flush(Pin::new(&mut this.send), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx),
            other => other,
        }
    }
}

impl AsyncStream for Hy2ClientStream {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        Ok(Socksaddr::empty())
    }
    fn remote_addr(&self) -> io::Result<Socksaddr> {
        Ok(self.destination.clone())
    }
    fn need_handshake_for_write(&self) -> bool {
        !self.req_sent
    }
}

impl Drop for Hy2ClientStream {
    fn drop(&mut self) {
        let _ = self.recv.stop(0u32.into());
        let _ = self.send.finish();
    }
}

// ============================================================================
// 2. Hysteria v2 Server (`hysteria2/service.go` parity)
// ============================================================================

/// Pluggable HTTP/3 masquerade responder when unauthenticated or non-`/auth` HTTP/3 requests arrive.
#[async_trait]
pub trait MasqueradeHandler: Send + Sync + 'static {
    async fn handle(&self, req: H3Request) -> H3Response;
}

/// Static masquerade HTTP/3 response (`string` masquerade or default `404 Not Found`).
#[derive(Clone, Debug)]
pub struct StaticMasquerade {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Default for StaticMasquerade {
    fn default() -> Self {
        Self {
            status: 404,
            headers: vec![("content-type".to_string(), "text/plain".to_string())],
            body: b"404 page not found\n".to_vec(),
        }
    }
}

#[async_trait]
impl MasqueradeHandler for StaticMasquerade {
    async fn handle(&self, _req: H3Request) -> H3Response {
        H3Response {
            status: self.status,
            headers: self.headers.clone(),
            body: self.body.clone(),
        }
    }
}

pub struct Hysteria2ServiceOptions {
    pub tls_config: rustls::ServerConfig,
    pub quic_options: QuicOptions,
    pub send_bps: u64,
    pub receive_bps: u64,
    pub ignore_client_bandwidth: bool,
    pub obfs: Option<Hysteria2Obfs>,
    pub udp_disabled: bool,
    pub udp_timeout: Duration,
    pub masquerade: Option<Arc<dyn MasqueradeHandler>>,
    pub punch_interceptor: Option<Arc<ServerPunchInterceptor>>,
    pub parent_cancel: CancelToken,
}

pub struct Hysteria2Service<U: Clone + Eq + Hash + Send + Sync + 'static = ()> {
    opts: Hysteria2ServiceOptions,
    codec: Option<Arc<dyn PacketCodec>>,
    masquerade: Arc<dyn MasqueradeHandler>,
    users_by_password: RwLock<HashMap<String, U>>,
    handler: Arc<dyn QuicServerHandler<U>>,
    active_socket: Mutex<Option<Arc<QuicPacketSocket>>>,
    cancel: CancelToken,
}

impl<U: Clone + Eq + Hash + Send + Sync + 'static> Hysteria2Service<U> {
    pub fn new(
        mut opts: Hysteria2ServiceOptions,
        handler: Arc<dyn QuicServerHandler<U>>,
    ) -> io::Result<Arc<Self>> {
        let codec = match &opts.obfs {
            Some(o) => Some(o.build_codec()?),
            None => None,
        };
        if opts.udp_timeout.is_zero() {
            opts.udp_timeout = Duration::from_secs(300);
        }
        let masquerade = opts
            .masquerade
            .take()
            .unwrap_or_else(|| Arc::new(StaticMasquerade::default()));
        let cancel = opts.parent_cancel.child();
        Ok(Arc::new(Self {
            opts,
            codec,
            masquerade,
            users_by_password: RwLock::new(HashMap::new()),
            handler,
            active_socket: Mutex::new(None),
            cancel,
        }))
    }

    pub fn update_users(&self, users: &[U], passwords: &[String]) {
        let mut map = HashMap::with_capacity(users.len());
        for (u, pw) in users.iter().zip(passwords.iter()) {
            map.insert(pw.clone(), u.clone());
        }
        *self.users_by_password.write() = map;
    }

    pub fn start(self: &Arc<Self>, listener_conn: ArcPacketConn) -> io::Result<()> {
        let mut transport = quinn::TransportConfig::default();
        transport.stream_receive_window(VarInt::from_u64(DEFAULT_STREAM_RECEIVE_WINDOW).unwrap());
        transport.receive_window(VarInt::from_u64(DEFAULT_CONN_RECEIVE_WINDOW).unwrap());
        transport.max_idle_timeout(Some(DEFAULT_MAX_IDLE_TIMEOUT.try_into().unwrap()));
        transport.keep_alive_interval(Some(DEFAULT_KEEP_ALIVE_PERIOD));
        transport.max_concurrent_bidi_streams(VarInt::from_u32(1024));
        transport.max_concurrent_uni_streams(VarInt::from_u32(64));
        if !self.opts.udp_disabled {
            transport.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
        }
        self.opts.quic_options.apply_to(&mut transport);

        let srv_cfg = quinn_server_config(
            self.opts.tls_config.clone(),
            b"h3",
            Arc::new(transport),
        )?;

        let interceptor = self
            .opts
            .punch_interceptor
            .as_ref()
            .map(ServerPunchInterceptor::into_hook);
        let socket = QuicPacketSocket::new(
            &self.cancel,
            listener_conn,
            None,
            self.codec.clone(),
            interceptor,
        );
        *self.active_socket.lock() = Some(Arc::clone(&socket));
        let endpoint = socket.into_endpoint(EndpointConfig::default(), Some(srv_cfg))?;

        let this = Arc::clone(self);
        let tok = self.cancel.child();
        tokio::spawn(async move {
            loop {
                let incoming = tokio::select! {
                    _ = tok.cancelled() => break,
                    inc = endpoint.accept() => match inc {
                        Some(i) => i,
                        None => break,
                    }
                };
                let svc = Arc::clone(&this);
                tokio::spawn(async move {
                    if let Ok(conn) = incoming.await {
                        svc.serve_connection(conn).await;
                    }
                });
            }
            endpoint.close(0u32.into(), b"");
        });
        Ok(())
    }

    pub fn close(&self) {
        self.cancel.cancel();
        if let Some(sock) = self.active_socket.lock().take() {
            sock.close();
        }
    }

    async fn serve_connection(self: Arc<Self>, quic_conn: quinn::Connection) {
        let conn_cancel = self.cancel.child();
        let Ok(_h3_ctrl) = open_h3_control_stream(&quic_conn).await else {
            return;
        };
        spawn_h3_uni_drain(quic_conn.clone());

        let authenticated_user: Arc<Mutex<Option<U>>> = Arc::new(Mutex::new(None));
        let udp_loop_started = Arc::new(AtomicBool::new(false));
        let peer_source = Socksaddr::from_socket_addr(quic_conn.remote_address());

        loop {
            let (mut send, mut recv) = tokio::select! {
                _ = conn_cancel.cancelled() => break,
                res = quic_conn.accept_bi() => match res {
                    Ok(bi) => bi,
                    Err(_) => break,
                }
            };
            let svc = Arc::clone(&self);
            let qc = quic_conn.clone();
            let cc = conn_cancel.clone();
            let auth_slot = Arc::clone(&authenticated_user);
            let udp_started = Arc::clone(&udp_loop_started);
            let src = peer_source.clone();

            tokio::spawn(async move {
                let Ok(frame_type) = read_varint_async(&mut recv).await else {
                    return;
                };

                if frame_type == FRAME_TYPE_TCP_REQUEST {
                    let user = auth_slot.lock().clone();
                    let Some(u) = user else {
                        let _ = recv.stop(0u32.into());
                        let _ = send.finish();
                        return;
                    };
                    let Ok(dst_str) = decode_hy2_tcp_request_after_type(&mut recv).await else {
                        return;
                    };
                    let dst = Socksaddr::parse(&dst_str);
                    let unanswered_send: Arc<Mutex<Option<quinn::SendStream>>> =
                        Arc::new(Mutex::new(None));
                    let srv_stream: BoxStream = Box::new(Hy2ServerStream {
                        send: Some(send),
                        recv,
                        resp_written: false,
                        unanswered_send: Arc::clone(&unanswered_send),
                        tx_buf: Vec::new(),
                        tx_pos: 0,
                        source: src.clone(),
                        destination: dst.clone(),
                    });
                    if let Err(e) = svc
                        .handler
                        .on_tcp_stream(cc.child(), srv_stream, src, dst, Some(u))
                        .await
                    {
                        let send_opt = unanswered_send.lock().take();
                        if let Some(mut s) = send_opt
                            && let Ok(wire) = encode_hy2_tcp_response(false, &e.to_string(), &[])
                        {
                            let _ = s.write_all(&wire).await;
                            let _ = s.finish();
                        }
                    }
                    return;
                }

                if frame_type == H3_FRAME_HEADERS {
                    let Ok(req) = read_h3_request_after_headers_type(&mut recv).await else {
                        return;
                    };
                    if req.method == "POST"
                        && req.authority.eq_ignore_ascii_case(URL_HOST)
                        && req.path == URL_PATH
                    {
                        let already_authed = auth_slot.lock().is_some();
                        if already_authed {
                            let resp = svc.build_auth_ok_response(false);
                            let _ = write_h3_response(&mut send, &resp).await;
                            return;
                        }
                        let pw = req.header(HEADER_AUTH).unwrap_or("");
                        let client_rx = req
                            .header(HEADER_CC_RX)
                            .and_then(|s| s.parse::<u64>().ok())
                            .unwrap_or(0);

                        let user_opt = svc.users_by_password.read().get(pw).cloned();
                        let Some(user) = user_opt else {
                            let masq = svc.masquerade.handle(req).await;
                            let _ = write_h3_response(&mut send, &masq).await;
                            return;
                        };
                        if svc.opts.receive_bps > 0
                            && svc.opts.ignore_client_bandwidth
                            && client_rx == 0
                        {
                            let masq = svc.masquerade.handle(req).await;
                            let _ = write_h3_response(&mut send, &masq).await;
                            return;
                        }

                        *auth_slot.lock() = Some(user.clone());
                        let rx_auto = (svc.opts.receive_bps == 0
                            && svc.opts.ignore_client_bandwidth)
                            || client_rx == 0;
                        let resp = svc.build_auth_ok_response(rx_auto);
                        let _ = write_h3_response(&mut send, &resp).await;

                        if !svc.opts.udp_disabled
                            && !udp_started.swap(true, Ordering::AcqRel)
                        {
                            svc.spawn_server_udp_loop(qc, cc, src, user);
                        }
                    } else {
                        let masq = svc.masquerade.handle(req).await;
                        let _ = write_h3_response(&mut send, &masq).await;
                    }
                }
            });
        }
        conn_cancel.cancel();
    }

    fn build_auth_ok_response(&self, rx_auto: bool) -> H3Response {
        let cc_val = if rx_auto {
            "auto".to_string()
        } else {
            self.opts.receive_bps.to_string()
        };
        H3Response {
            status: STATUS_AUTH_OK,
            headers: vec![
                (
                    HEADER_UDP.to_string(),
                    (!self.opts.udp_disabled).to_string(),
                ),
                (HEADER_CC_RX.to_string(), cc_val),
                (HEADER_PADDING.to_string(), random_ascii_padding(64, 512)),
            ],
            body: Vec::new(),
        }
    }

    fn spawn_server_udp_loop(
        self: Arc<Self>,
        quic_conn: quinn::Connection,
        conn_cancel: CancelToken,
        peer_source: Socksaddr,
        user: U,
    ) {
        tokio::spawn(async move {
            let sessions: Hy2UdpSessionMap = Arc::new(RwLock::new(HashMap::new()));

            loop {
                let dgram = tokio::select! {
                    _ = conn_cancel.cancelled() => break,
                    res = quic_conn.read_datagram() => match res {
                        Ok(d) => d,
                        Err(_) => break,
                    }
                };
                let Ok(msg) = Hy2UdpMessage::decode(&dgram) else {
                    continue;
                };
                let sid = msg.session_id;

                let tx = {
                    let existing = sessions.read().get(&sid).map(|(tx, _)| tx.clone());
                    match existing {
                        Some(t) => t,
                        None => {
                            let (tx, rx) = mpsc::channel(64);
                            sessions
                                .write()
                                .insert(sid, (tx.clone(), Hy2UdpDefragger::default()));
                            let sess_cancel = conn_cancel.child();
                            let map_cleanup = Arc::clone(&sessions);
                            let conn: ArcPacketConn = Arc::new(Hy2UdpSessionConn {
                                session_id: sid,
                                quic_conn: quic_conn.clone(),
                                rx: tokio::sync::Mutex::new(rx),
                                packet_id: AtomicU32::new(0),
                                closed: AtomicBool::new(false),
                                cancel: sess_cancel.clone(),
                                on_close: Mutex::new(Some(Box::new(move || {
                                    map_cleanup.write().remove(&sid);
                                }))),
                            });
                            let handler = Arc::clone(&self.handler);
                            let src = peer_source.clone();
                            let init_dst = Socksaddr::parse(&msg.destination);
                            let u_clone = user.clone();
                            tokio::spawn(async move {
                                handler
                                    .on_udp_session(sess_cancel, conn, src, init_dst, Some(u_clone))
                                    .await;
                            });
                            tx
                        }
                    }
                };

                let ready = {
                    let guard = sessions.read();
                    guard.get(&sid).and_then(|(_, defrag)| defrag.feed(msg))
                };
                if let Some((dst_str, bytes)) = ready {
                    let _ = tx.try_send((Socksaddr::parse(&dst_str), bytes));
                }
            }
        });
    }
}

struct Hy2ServerStream {
    send: Option<quinn::SendStream>,
    recv: quinn::RecvStream,
    resp_written: bool,
    unanswered_send: Arc<Mutex<Option<quinn::SendStream>>>,
    tx_buf: Vec<u8>,
    tx_pos: usize,
    source: Socksaddr,
    destination: Socksaddr,
}

impl AsyncRead for Hy2ServerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for Hy2ServerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        while this.tx_pos < this.tx_buf.len() {
            let Some(send) = this.send.as_mut() else {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed")));
            };
            match AsyncWrite::poll_write(Pin::new(send), cx, &this.tx_buf[this.tx_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::WriteZero, "write zero")));
                }
                Poll::Ready(Ok(n)) => this.tx_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        this.tx_buf.clear();
        this.tx_pos = 0;

        if !this.resp_written {
            let wire = encode_hy2_tcp_response(true, "", data)?;
            this.resp_written = true;
            this.tx_buf = wire;
            this.tx_pos = 0;
            let _ = Pin::new(&mut *this).poll_flush(cx)?;
            return Poll::Ready(Ok(data.len()));
        }

        let Some(send) = this.send.as_mut() else {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed")));
        };
        AsyncWrite::poll_write(Pin::new(send), cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.resp_written {
            this.tx_buf = encode_hy2_tcp_response(true, "", &[])?;
            this.resp_written = true;
        }
        while this.tx_pos < this.tx_buf.len() {
            let Some(send) = this.send.as_mut() else {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed")));
            };
            match AsyncWrite::poll_write(Pin::new(send), cx, &this.tx_buf[this.tx_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::WriteZero, "flush zero")));
                }
                Poll::Ready(Ok(n)) => this.tx_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        this.tx_buf.clear();
        this.tx_pos = 0;
        let Some(send) = this.send.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        AsyncWrite::poll_flush(Pin::new(send), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => {
                let Some(send) = self.send.as_mut() else {
                    return Poll::Ready(Ok(()));
                };
                AsyncWrite::poll_shutdown(Pin::new(send), cx)
            }
            other => other,
        }
    }
}

impl AsyncStream for Hy2ServerStream {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        Ok(self.destination.clone())
    }
    fn remote_addr(&self) -> io::Result<Socksaddr> {
        Ok(self.source.clone())
    }
}

impl Drop for Hy2ServerStream {
    fn drop(&mut self) {
        let _ = self.recv.stop(0u32.into());
        if !self.resp_written {
            if let Some(send) = self.send.take() {
                *self.unanswered_send.lock() = Some(send);
            }
        } else if let Some(mut send) = self.send.take() {
            let _ = send.finish();
        }
    }
}
