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
use sing::{
    ArcPacketConn, AsyncPacketConn, AsyncStream, BoxStream, CancelToken, Dialer, PacketBuf,
    Socksaddr,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;

use crate::codec::{PacketCodec, XPlusCodec};
use crate::congestion::{BrutalRateHandle, MIN_SPEED_BPS, SwitchableBrutalFactory};
use crate::hysteria2::QuicServerHandler;
use crate::socket::{
    DEFAULT_CONN_RECEIVE_WINDOW, DEFAULT_KEEP_ALIVE_PERIOD, DEFAULT_MAX_IDLE_TIMEOUT,
    DEFAULT_STREAM_RECEIVE_WINDOW, PortHopPacketConn, QuicOptions, QuicPacketSocket,
    quinn_client_config, quinn_server_config,
};

pub const HYSTERIA_DEFAULT_ALPN: &[u8] = b"hysteria";
const PROTOCOL_VERSION: u8 = 3;

// ============================================================================
// Hysteria v1 Wire Frames (`hysteria/protocol.go` & `packet.go` parity)
// ============================================================================

async fn write_client_hello<W: AsyncWrite + Unpin>(
    w: &mut W,
    send_bps: u64,
    recv_bps: u64,
    auth: &str,
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(19 + auth.len());
    buf.push(PROTOCOL_VERSION);
    buf.extend_from_slice(&send_bps.to_be_bytes());
    buf.extend_from_slice(&recv_bps.to_be_bytes());
    buf.extend_from_slice(&(auth.len() as u16).to_be_bytes());
    buf.extend_from_slice(auth.as_bytes());
    w.write_all(&buf).await?;
    w.flush().await
}

async fn read_client_hello<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<(u64, u64, String)> {
    let ver = r.read_u8().await?;
    if ver != PROTOCOL_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported hysteria v1 version: {ver}"),
        ));
    }
    let send_bps = r.read_u64().await?;
    let recv_bps = r.read_u64().await?;
    if send_bps == 0 || recv_bps == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid hysteria v1 client rate",
        ));
    }
    let auth_len = usize::from(r.read_u16().await?);
    let mut auth_bytes = vec![0u8; auth_len];
    r.read_exact(&mut auth_bytes).await?;
    let auth = String::from_utf8(auth_bytes)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok((send_bps, recv_bps, auth))
}

async fn write_server_hello<W: AsyncWrite + Unpin>(
    w: &mut W,
    ok: bool,
    send_bps: u64,
    recv_bps: u64,
    msg: &str,
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(19 + msg.len());
    buf.push(u8::from(ok));
    buf.extend_from_slice(&send_bps.to_be_bytes());
    buf.extend_from_slice(&recv_bps.to_be_bytes());
    buf.extend_from_slice(&(msg.len() as u16).to_be_bytes());
    buf.extend_from_slice(msg.as_bytes());
    w.write_all(&buf).await?;
    w.flush().await
}

async fn read_server_hello<R: AsyncRead + Unpin>(
    r: &mut R,
) -> io::Result<(bool, u64, u64, String)> {
    let ok = r.read_u8().await? == 1;
    let send_bps = r.read_u64().await?;
    let recv_bps = r.read_u64().await?;
    let msg_len = usize::from(r.read_u16().await?);
    let mut msg = vec![0u8; msg_len];
    if msg_len > 0 {
        r.read_exact(&mut msg).await?;
    }
    Ok((
        ok,
        send_bps,
        recv_bps,
        String::from_utf8_lossy(&msg).into_owned(),
    ))
}

fn encode_client_request(udp: bool, host: &str, port: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + host.len() + payload.len());
    out.push(u8::from(udp));
    out.extend_from_slice(&(host.len() as u16).to_be_bytes());
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

async fn read_client_request<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<(bool, Socksaddr)> {
    let udp = r.read_u8().await? != 0;
    let host_len = usize::from(r.read_u16().await?);
    if host_len > 255 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "hysteria v1 host too long",
        ));
    }
    let mut host_bytes = vec![0u8; host_len];
    r.read_exact(&mut host_bytes).await?;
    let host = String::from_utf8(host_bytes)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let port = r.read_u16().await?;
    Ok((udp, Socksaddr::from_host_port(host, port)))
}

fn encode_server_response(ok: bool, udp_session_id: u32, msg: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(7 + msg.len() + payload.len());
    out.push(u8::from(ok));
    out.extend_from_slice(&udp_session_id.to_be_bytes());
    out.extend_from_slice(&(msg.len() as u16).to_be_bytes());
    out.extend_from_slice(msg.as_bytes());
    out.extend_from_slice(payload);
    out
}

async fn read_server_response<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<(bool, u32, String)> {
    let ok = r.read_u8().await? == 1;
    let sid = r.read_u32().await?;
    let msg_len = usize::from(r.read_u16().await?);
    let mut msg = vec![0u8; msg_len];
    if msg_len > 0 {
        r.read_exact(&mut msg).await?;
    }
    Ok((ok, sid, String::from_utf8_lossy(&msg).into_owned()))
}

#[derive(Clone, Debug)]
struct Hy1UdpMessage {
    session_id: u32,
    host: String,
    port: u16,
    packet_id: u16,
    frag_id: u8,
    frag_total: u8,
    data: Vec<u8>,
}

impl Hy1UdpMessage {
    fn header_size(&self) -> usize {
        14 + self.host.len()
    }

    fn pack(&self) -> Bytes {
        let mut out = Vec::with_capacity(self.header_size() + self.data.len());
        out.extend_from_slice(&self.session_id.to_be_bytes());
        out.extend_from_slice(&(self.host.len() as u16).to_be_bytes());
        out.extend_from_slice(self.host.as_bytes());
        out.extend_from_slice(&self.port.to_be_bytes());
        out.extend_from_slice(&self.packet_id.to_be_bytes());
        out.push(self.frag_id);
        out.push(self.frag_total);
        out.extend_from_slice(&(self.data.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.data);
        Bytes::from(out)
    }

    fn decode(raw: &[u8]) -> io::Result<Self> {
        if raw.len() < 14 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "hy1 udp packet too short",
            ));
        }
        let session_id = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let host_len = usize::from(u16::from_be_bytes([raw[4], raw[5]]));
        if host_len > 255 || raw.len() < 6 + host_len + 8 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "hy1 udp invalid host len",
            ));
        }
        let host = String::from_utf8(raw[6..6 + host_len].to_vec())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let off = 6 + host_len;
        let port = u16::from_be_bytes([raw[off], raw[off + 1]]);
        let packet_id = u16::from_be_bytes([raw[off + 2], raw[off + 3]]);
        let frag_id = raw[off + 4];
        let frag_total = raw[off + 5];
        let data_len = usize::from(u16::from_be_bytes([raw[off + 6], raw[off + 7]]));
        if raw.len() != off + 8 + data_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "hy1 udp data length mismatch",
            ));
        }
        Ok(Self {
            session_id,
            host,
            port,
            packet_id,
            frag_id,
            frag_total,
            data: raw[off + 8..].to_vec(),
        })
    }
}

fn fragment_hy1_udp(msg: &Hy1UdpMessage, max_pkt_size: usize) -> Vec<Hy1UdpMessage> {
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
        .map(|(idx, slice)| Hy1UdpMessage {
            session_id: msg.session_id,
            host: msg.host.clone(),
            port: msg.port,
            packet_id: msg.packet_id,
            frag_id: idx as u8,
            frag_total: total,
            data: slice.to_vec(),
        })
        .collect()
}

struct Hy1DefragItem {
    chunks: Vec<Option<Vec<u8>>>,
    received: usize,
    destination: Socksaddr,
    created: Instant,
}

#[derive(Default)]
struct Hy1Defragger {
    map: Mutex<HashMap<u16, Hy1DefragItem>>,
}

impl Hy1Defragger {
    fn feed(&self, msg: Hy1UdpMessage) -> Option<(Socksaddr, Vec<u8>)> {
        if msg.frag_total <= 1 {
            return Some((Socksaddr::from_host_port(msg.host, msg.port), msg.data));
        }
        if msg.frag_id >= msg.frag_total {
            return None;
        }
        let mut guard = self.map.lock();
        if guard.len() > 512 {
            guard.retain(|_, v| v.created.elapsed() <= Duration::from_secs(10));
        }
        let total = usize::from(msg.frag_total);
        let item = guard.entry(msg.packet_id).or_insert_with(|| Hy1DefragItem {
            chunks: vec![None; total],
            received: 0,
            destination: Socksaddr::empty(),
            created: Instant::now(),
        });
        if item.chunks.len() != total || item.created.elapsed() > Duration::from_secs(10) {
            *item = Hy1DefragItem {
                chunks: vec![None; total],
                received: 0,
                destination: Socksaddr::empty(),
                created: Instant::now(),
            };
        }
        let idx = usize::from(msg.frag_id);
        if item.chunks[idx].is_some() {
            return None;
        }
        if idx == 0 {
            item.destination = Socksaddr::from_host_port(msg.host, msg.port);
        }
        item.chunks[idx] = Some(msg.data);
        item.received += 1;
        if item.received < total {
            return None;
        }
        let finished = guard.remove(&msg.packet_id)?;
        let cap: usize = finished.chunks.iter().flatten().map(Vec::len).sum();
        let mut out = Vec::with_capacity(cap);
        for c in finished.chunks.into_iter().flatten() {
            out.extend_from_slice(&c);
        }
        Some((finished.destination, out))
    }
}

struct Hy1UdpSessionConn {
    session_id: u32,
    quic_conn: quinn::Connection,
    _hold_send: Mutex<Option<quinn::SendStream>>,
    rx: tokio::sync::Mutex<mpsc::Receiver<(Socksaddr, Vec<u8>)>>,
    packet_id: AtomicU32,
    closed: AtomicBool,
    cancel: CancelToken,
    on_close: Mutex<Option<Box<dyn FnOnce() + Send + Sync>>>,
}

#[async_trait]
impl AsyncPacketConn for Hy1UdpSessionConn {
    async fn read_packet(&self, buf: &mut PacketBuf) -> io::Result<Socksaddr> {
        let mut rx = self.rx.lock().await;
        tokio::select! {
            _ = self.cancel.cancelled() => {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "hy1 udp session closed"))
            }
            item = rx.recv() => match item {
                Some((dst, data)) => {
                    if buf.free_len() < data.len() {
                        return Err(io::Error::new(io::ErrorKind::WriteZero, "short buffer"));
                    }
                    buf.extend(data.len()).copy_from_slice(&data);
                    Ok(dst)
                }
                None => Err(io::Error::new(io::ErrorKind::BrokenPipe, "hy1 udp closed")),
            }
        }
    }

    async fn write_packet(&self, packet: PacketBuf, destination: &Socksaddr) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "hy1 udp closed"));
        }
        if packet.len() > 0xffff {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "hy1 datagram > 65535",
            ));
        }
        let pid = (self.packet_id.fetch_add(1, Ordering::Relaxed) % 65535) as u16;
        let max_dgram = self
            .quic_conn
            .max_datagram_size()
            .unwrap_or(1197)
            .saturating_sub(3)
            .max(512);
        let base = Hy1UdpMessage {
            session_id: self.session_id,
            host: destination.host_str(),
            port: destination.port,
            packet_id: pid,
            frag_id: 0,
            frag_total: 1,
            data: packet.bytes().to_vec(),
        };
        for frag in fragment_hy1_udp(&base, max_dgram) {
            self.quic_conn
                .send_datagram(frag.pack())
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
            if let Some(mut s) = self._hold_send.lock().take() {
                let _ = s.finish();
            }
            if let Some(cb) = self.on_close.lock().take() {
                cb();
            }
        }
        Ok(())
    }
}

// ============================================================================
// 1. Hysteria v1 Client (`hysteria/client.go` parity)
// ============================================================================

pub struct HysteriaClientOptions {
    pub dialer: Arc<dyn Dialer>,
    pub server_address: Socksaddr,
    pub server_ports: Vec<String>,
    pub hop_interval: Duration,
    pub server_name: String,
    pub tls_config: rustls::ClientConfig,
    pub quic_options: QuicOptions,
    pub password: String,
    pub xplus_password: String,
    pub send_bps: u64,
    pub receive_bps: u64,
    pub udp_disabled: bool,
}

type Hy1UdpSessionMap =
    Arc<RwLock<HashMap<u32, (mpsc::Sender<(Socksaddr, Vec<u8>)>, Hy1Defragger)>>>;

struct Hy1ActiveClientSession {
    quic_conn: quinn::Connection,
    socket: Arc<QuicPacketSocket>,
    _ctrl_send: quinn::SendStream,
    _ctrl_recv: quinn::RecvStream,
    udp_sessions: Hy1UdpSessionMap,
    cancel: CancelToken,
}

impl Hy1ActiveClientSession {
    fn is_alive(&self) -> bool {
        self.quic_conn.close_reason().is_none() && !self.cancel.is_cancelled()
    }
}

pub struct HysteriaClient {
    opts: HysteriaClientOptions,
    codec: Option<Arc<dyn PacketCodec>>,
    session_lock: tokio::sync::Mutex<Option<Arc<Hy1ActiveClientSession>>>,
    parent_cancel: CancelToken,
}

impl HysteriaClient {
    pub fn new(mut opts: HysteriaClientOptions) -> io::Result<Arc<Self>> {
        if opts.send_bps < MIN_SPEED_BPS {
            opts.send_bps = 10 * 125_000;
        }
        if opts.receive_bps < MIN_SPEED_BPS {
            opts.receive_bps = 50 * 125_000;
        }
        let codec: Option<Arc<dyn PacketCodec>> = if opts.xplus_password.is_empty() {
            None
        } else {
            Some(Arc::new(XPlusCodec::new(opts.xplus_password.as_bytes())))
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
    ) -> io::Result<Arc<Hy1ActiveClientSession>> {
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

    async fn connect_new(&self, cancel: &CancelToken) -> io::Result<Arc<Hy1ActiveClientSession>> {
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
                    self.opts.hop_interval,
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
            HYSTERIA_DEFAULT_ALPN,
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
                return Err(io::Error::new(io::ErrorKind::Interrupted, "hy1 connect cancelled"));
            }
            res = connecting => res.map_err(|e| {
                socket.close();
                io::Error::new(io::ErrorKind::ConnectionRefused, format!("hy1 quic handshake: {e}"))
            })?,
        };

        let (mut ctrl_send, mut ctrl_recv) = quic_conn
            .open_bi()
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::ConnectionAborted, e.to_string()))?;
        write_client_hello(
            &mut ctrl_send,
            self.opts.send_bps,
            self.opts.receive_bps,
            &self.opts.password,
        )
        .await?;
        let (ok, _srv_send_bps, srv_recv_bps, msg) = read_server_hello(&mut ctrl_recv).await?;
        if !ok {
            quic_conn.close(2u32.into(), b"auth error");
            socket.close();
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("hysteria v1 auth failed: {msg}"),
            ));
        }
        rate_handle.set_bps(self.opts.send_bps.min(srv_recv_bps));

        let sess_cancel = self.parent_cancel.child();
        let udp_sessions: Hy1UdpSessionMap = Arc::new(RwLock::new(HashMap::new()));

        if !self.opts.udp_disabled {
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
                    if let Ok(msg) = Hy1UdpMessage::decode(&dgram) {
                        let ready = {
                            let guard = map_ref.read();
                            guard.get(&msg.session_id).and_then(|(tx, defrag)| {
                                defrag.feed(msg).map(|(dst, data)| (tx.clone(), dst, data))
                            })
                        };
                        if let Some((tx, dst, data)) = ready {
                            let _ = tx.try_send((dst, data));
                        }
                    }
                }
            });
        }

        Ok(Arc::new(Hy1ActiveClientSession {
            quic_conn,
            socket,
            _ctrl_send: ctrl_send,
            _ctrl_recv: ctrl_recv,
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
        Ok(Box::new(Hy1ClientStream {
            send,
            recv,
            destination,
            req_sent: false,
            tx_buf: Vec::new(),
            tx_pos: 0,
            resp_phase: Hy1ClientRespPhase::NeedHeader {
                buf: [0u8; 7],
                filled: 0,
            },
        }))
    }

    pub async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        if self.opts.udp_disabled {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "hysteria v1 UDP disabled",
            ));
        }
        let sess = self.get_or_connect(cancel).await?;
        let (mut send, mut recv) = sess
            .quic_conn
            .open_bi()
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::ConnectionAborted, e.to_string()))?;
        let req_wire = encode_client_request(true, &destination.host_str(), destination.port, &[]);
        send.write_all(&req_wire).await?;
        send.flush().await?;

        let (ok, sid, msg) = read_server_response(&mut recv).await?;
        if !ok {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("hysteria v1 UDP rejected: {msg}"),
            ));
        }

        let (tx, rx) = mpsc::channel(64);
        sess.udp_sessions
            .write()
            .insert(sid, (tx, Hy1Defragger::default()));
        let map_cleanup = Arc::clone(&sess.udp_sessions);

        // Keep `recv` monitored so server closing the UDP session stream tears down the local conn
        let udp_cancel = sess.cancel.child();
        let uc_watch = udp_cancel.clone();
        tokio::spawn(async move {
            let mut sink = [0u8; 16];
            let _ = recv.read(&mut sink).await;
            uc_watch.cancel();
        });

        Ok(Arc::new(Hy1UdpSessionConn {
            session_id: sid,
            quic_conn: sess.quic_conn.clone(),
            _hold_send: Mutex::new(Some(send)),
            rx: tokio::sync::Mutex::new(rx),
            packet_id: AtomicU32::new(0),
            closed: AtomicBool::new(false),
            cancel: udp_cancel,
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

enum Hy1ClientRespPhase {
    NeedHeader { buf: [u8; 7], filled: usize },
    NeedMsg { ok: bool, buf: Vec<u8>, filled: usize },
    Ready,
}

struct Hy1ClientStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    destination: Socksaddr,
    req_sent: bool,
    tx_buf: Vec<u8>,
    tx_pos: usize,
    resp_phase: Hy1ClientRespPhase,
}

impl AsyncRead for Hy1ClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            match &mut this.resp_phase {
                Hy1ClientRespPhase::NeedHeader { buf, filled } => {
                    while *filled < 7 {
                        let mut sub = ReadBuf::new(&mut buf[*filled..]);
                        match Pin::new(&mut this.recv).poll_read(cx, &mut sub) {
                            Poll::Ready(Ok(())) => {
                                let n = sub.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "hy1 response EOF",
                                    )));
                                }
                                *filled += n;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    let ok = buf[0] == 1;
                    let msg_len = usize::from(u16::from_be_bytes([buf[5], buf[6]]));
                    this.resp_phase = Hy1ClientRespPhase::NeedMsg {
                        ok,
                        buf: vec![0u8; msg_len],
                        filled: 0,
                    };
                }
                Hy1ClientRespPhase::NeedMsg { ok, buf, filled } => {
                    while *filled < buf.len() {
                        let mut sub = ReadBuf::new(&mut buf[*filled..]);
                        match Pin::new(&mut this.recv).poll_read(cx, &mut sub) {
                            Poll::Ready(Ok(())) => {
                                let n = sub.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "hy1 response msg EOF",
                                    )));
                                }
                                *filled += n;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    if !*ok {
                        let msg = String::from_utf8_lossy(buf);
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::ConnectionRefused,
                            format!("hysteria v1 stream rejected: {msg}"),
                        )));
                    }
                    this.resp_phase = Hy1ClientRespPhase::Ready;
                }
                Hy1ClientRespPhase::Ready => {
                    return Pin::new(&mut this.recv).poll_read(cx, out);
                }
            }
        }
    }
}

impl AsyncWrite for Hy1ClientStream {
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
            this.tx_buf = encode_client_request(
                false,
                &this.destination.host_str(),
                this.destination.port,
                data,
            );
            this.req_sent = true;
            let _ = Pin::new(&mut *this).poll_flush(cx)?;
            return Poll::Ready(Ok(data.len()));
        }

        AsyncWrite::poll_write(Pin::new(&mut this.send), cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.req_sent {
            this.tx_buf = encode_client_request(
                false,
                &this.destination.host_str(),
                this.destination.port,
                &[],
            );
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

impl AsyncStream for Hy1ClientStream {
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

impl Drop for Hy1ClientStream {
    fn drop(&mut self) {
        let _ = self.recv.stop(0u32.into());
        let _ = self.send.finish();
    }
}

// ============================================================================
// 2. Hysteria v1 Server (`hysteria/service.go` parity)
// ============================================================================

pub struct HysteriaServiceOptions {
    pub tls_config: rustls::ServerConfig,
    pub quic_options: QuicOptions,
    pub send_bps: u64,
    pub receive_bps: u64,
    pub xplus_password: String,
    pub udp_disabled: bool,
    pub udp_timeout: Duration,
    pub parent_cancel: CancelToken,
}

pub struct HysteriaService<U: Clone + Eq + Hash + Send + Sync + 'static = ()> {
    opts: HysteriaServiceOptions,
    codec: Option<Arc<dyn PacketCodec>>,
    users_by_auth: RwLock<HashMap<String, U>>,
    handler: Arc<dyn QuicServerHandler<U>>,
    active_socket: Mutex<Option<Arc<QuicPacketSocket>>>,
    cancel: CancelToken,
}

impl<U: Clone + Eq + Hash + Send + Sync + 'static> HysteriaService<U> {
    pub fn new(
        mut opts: HysteriaServiceOptions,
        handler: Arc<dyn QuicServerHandler<U>>,
    ) -> io::Result<Arc<Self>> {
        if opts.send_bps < MIN_SPEED_BPS {
            opts.send_bps = 50 * 125_000;
        }
        if opts.receive_bps < MIN_SPEED_BPS {
            opts.receive_bps = 50 * 125_000;
        }
        let codec: Option<Arc<dyn PacketCodec>> = if opts.xplus_password.is_empty() {
            None
        } else {
            Some(Arc::new(XPlusCodec::new(opts.xplus_password.as_bytes())))
        };
        let cancel = opts.parent_cancel.child();
        Ok(Arc::new(Self {
            opts,
            codec,
            users_by_auth: RwLock::new(HashMap::new()),
            handler,
            active_socket: Mutex::new(None),
            cancel,
        }))
    }

    pub fn update_users(&self, users: &[U], auth_strings: &[String]) {
        let mut map = HashMap::with_capacity(users.len());
        for (u, a) in users.iter().zip(auth_strings.iter()) {
            map.insert(a.clone(), u.clone());
        }
        *self.users_by_auth.write() = map;
    }

    pub fn start(self: &Arc<Self>, listener_conn: ArcPacketConn) -> io::Result<()> {
        let mut transport = quinn::TransportConfig::default();
        transport.stream_receive_window(VarInt::from_u64(DEFAULT_STREAM_RECEIVE_WINDOW).unwrap());
        transport.receive_window(VarInt::from_u64(DEFAULT_CONN_RECEIVE_WINDOW).unwrap());
        transport.max_idle_timeout(Some(DEFAULT_MAX_IDLE_TIMEOUT.try_into().unwrap()));
        transport.keep_alive_interval(Some(DEFAULT_KEEP_ALIVE_PERIOD));
        transport.max_concurrent_bidi_streams(VarInt::from_u32(1024));
        if !self.opts.udp_disabled {
            transport.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
        }
        self.opts.quic_options.apply_to(&mut transport);

        let srv_cfg = quinn_server_config(
            self.opts.tls_config.clone(),
            HYSTERIA_DEFAULT_ALPN,
            Arc::new(transport),
        )?;

        let socket = QuicPacketSocket::new(&self.cancel, listener_conn, None, self.codec.clone(), None);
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
        let Ok((mut ctrl_send, mut ctrl_recv)) = tokio::time::timeout(
            Duration::from_secs(10),
            quic_conn.accept_bi(),
        )
        .await
        .unwrap_or(Err(quinn::ConnectionError::LocallyClosed)) else {
            quic_conn.close(1u32.into(), b"missing control stream");
            return;
        };

        let Ok((_cli_send, _cli_recv, auth_str)) = read_client_hello(&mut ctrl_recv).await else {
            quic_conn.close(1u32.into(), b"bad client hello");
            return;
        };

        let user_opt = self.users_by_auth.read().get(&auth_str).cloned();
        let Some(user) = user_opt else {
            let _ = write_server_hello(&mut ctrl_send, false, 0, 0, "Wrong password").await;
            quic_conn.close(2u32.into(), b"auth failed");
            return;
        };

        if write_server_hello(
            &mut ctrl_send,
            true,
            self.opts.send_bps,
            self.opts.receive_bps,
            "",
        )
        .await
        .is_err()
        {
            return;
        }

        let udp_sessions: Hy1UdpSessionMap = Arc::new(RwLock::new(HashMap::new()));
        let next_udp_sid = Arc::new(AtomicU32::new(1));

        if !self.opts.udp_disabled {
            let qc = quic_conn.clone();
            let map_ref = Arc::clone(&udp_sessions);
            let cc = conn_cancel.clone();
            tokio::spawn(async move {
                loop {
                    let dgram = tokio::select! {
                        _ = cc.cancelled() => break,
                        res = qc.read_datagram() => match res {
                            Ok(d) => d,
                            Err(_) => break,
                        }
                    };
                    if let Ok(msg) = Hy1UdpMessage::decode(&dgram) {
                        let ready = {
                            let guard = map_ref.read();
                            guard.get(&msg.session_id).and_then(|(tx, defrag)| {
                                defrag.feed(msg).map(|(dst, data)| (tx.clone(), dst, data))
                            })
                        };
                        if let Some((tx, dst, data)) = ready {
                            let _ = tx.try_send((dst, data));
                        }
                    }
                }
            });
        }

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
            let cc = conn_cancel.child();
            let src = peer_source.clone();
            let u = user.clone();
            let udp_map = Arc::clone(&udp_sessions);
            let sid_gen = Arc::clone(&next_udp_sid);

            tokio::spawn(async move {
                let Ok((is_udp, destination)) = read_client_request(&mut recv).await else {
                    return;
                };
                if !is_udp {
                    let unanswered_send: Arc<Mutex<Option<quinn::SendStream>>> =
                        Arc::new(Mutex::new(None));
                    let stream: BoxStream = Box::new(Hy1ServerStream {
                        send: Some(send),
                        recv,
                        resp_written: false,
                        unanswered_send: Arc::clone(&unanswered_send),
                        tx_buf: Vec::new(),
                        tx_pos: 0,
                        source: src.clone(),
                        destination: destination.clone(),
                    });
                    if let Err(e) = svc
                        .handler
                        .on_tcp_stream(cc, stream, src, destination, Some(u))
                        .await
                    {
                        let send_opt = unanswered_send.lock().take();
                        if let Some(mut s) = send_opt {
                            let wire = encode_server_response(false, 0, &e.to_string(), &[]);
                            let _ = s.write_all(&wire).await;
                            let _ = s.finish();
                        }
                    }
                } else {
                    if svc.opts.udp_disabled {
                        let wire = encode_server_response(false, 0, "UDP disabled by server", &[]);
                        let _ = send.write_all(&wire).await;
                        let _ = send.finish();
                        return;
                    }
                    let sid = sid_gen.fetch_add(1, Ordering::Relaxed);
                    let (tx, rx) = mpsc::channel(64);
                    udp_map.write().insert(sid, (tx, Hy1Defragger::default()));

                    let wire = encode_server_response(true, sid, "", &[]);
                    if send.write_all(&wire).await.is_err() || send.flush().await.is_err() {
                        udp_map.write().remove(&sid);
                        return;
                    }

                    let udp_cancel = cc.child();
                    let watch_cancel = udp_cancel.clone();
                    tokio::spawn(async move {
                        let mut sink = [0u8; 16];
                        let _ = recv.read(&mut sink).await;
                        watch_cancel.cancel();
                    });

                    let map_cleanup = Arc::clone(&udp_map);
                    let conn: ArcPacketConn = Arc::new(Hy1UdpSessionConn {
                        session_id: sid,
                        quic_conn: qc,
                        _hold_send: Mutex::new(Some(send)),
                        rx: tokio::sync::Mutex::new(rx),
                        packet_id: AtomicU32::new(0),
                        closed: AtomicBool::new(false),
                        cancel: udp_cancel.clone(),
                        on_close: Mutex::new(Some(Box::new(move || {
                            map_cleanup.write().remove(&sid);
                        }))),
                    });
                    svc.handler
                        .on_udp_session(udp_cancel, conn, src, destination, Some(u))
                        .await;
                }
            });
        }
        conn_cancel.cancel();
        let _ = (ctrl_send, ctrl_recv);
    }
}

struct Hy1ServerStream {
    send: Option<quinn::SendStream>,
    recv: quinn::RecvStream,
    resp_written: bool,
    unanswered_send: Arc<Mutex<Option<quinn::SendStream>>>,
    tx_buf: Vec<u8>,
    tx_pos: usize,
    source: Socksaddr,
    destination: Socksaddr,
}

impl AsyncRead for Hy1ServerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for Hy1ServerStream {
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
            this.tx_buf = encode_server_response(true, 0, "", data);
            this.resp_written = true;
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
            this.tx_buf = encode_server_response(true, 0, "", &[]);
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

impl AsyncStream for Hy1ServerStream {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        Ok(self.destination.clone())
    }
    fn remote_addr(&self) -> io::Result<Socksaddr> {
        Ok(self.source.clone())
    }
}

impl Drop for Hy1ServerStream {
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
