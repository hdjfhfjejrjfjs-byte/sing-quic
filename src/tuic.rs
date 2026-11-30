use std::collections::HashMap;
use std::hash::Hash;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use parking_lot::{Mutex, RwLock};
use quinn::{EndpointConfig, VarInt};
use sing::{
    ArcPacketConn, AsyncPacketConn, AsyncStream, BoxStream, CancelToken, Dialer, PacketBuf,
    SocksHost, Socksaddr,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc};

use crate::congestion::CongestionName;
use crate::hysteria2::QuicServerHandler;
use crate::socket::{
    DEFAULT_CONN_RECEIVE_WINDOW, DEFAULT_KEEP_ALIVE_PERIOD, DEFAULT_MAX_IDLE_TIMEOUT,
    DEFAULT_STREAM_RECEIVE_WINDOW, QuicBiStream, QuicOptions, QuicPacketSocket,
    quinn_client_config, quinn_server_config,
};

pub const TUIC_VERSION: u8 = 5;
pub const CMD_AUTHENTICATE: u8 = 0x00;
pub const CMD_CONNECT: u8 = 0x01;
pub const CMD_PACKET: u8 = 0x02;
pub const CMD_DISSOCIATE: u8 = 0x03;
pub const CMD_HEARTBEAT: u8 = 0x04;
const AUTHENTICATE_LEN: usize = 2 + 16 + 32;

// ============================================================================
// TUIC v5 Address Wire Serializer (`0x00` FQDN, `0x01` IPv4, `0x02` IPv6, `0xFF` Empty)
// ============================================================================

fn tuic_addr_len(addr: &Socksaddr) -> usize {
    match &addr.host {
        SocksHost::Empty => 1,
        SocksHost::Fqdn(s) => 1 + 1 + s.len() + 2,
        SocksHost::Ipv4(_) => 1 + 4 + 2,
        SocksHost::Ipv6(_) => 1 + 16 + 2,
    }
}

fn tuic_write_addr<W: Write>(w: &mut W, addr: &Socksaddr) -> io::Result<()> {
    match &addr.host {
        SocksHost::Empty => w.write_all(&[0xff]),
        SocksHost::Fqdn(s) => {
            if s.len() > 255 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "fqdn too long"));
            }
            w.write_all(&[0x00, s.len() as u8])?;
            w.write_all(s.as_bytes())?;
            w.write_all(&addr.port.to_be_bytes())
        }
        SocksHost::Ipv4(v4) => {
            w.write_all(&[0x01])?;
            w.write_all(&v4.octets())?;
            w.write_all(&addr.port.to_be_bytes())
        }
        SocksHost::Ipv6(v6) => {
            w.write_all(&[0x02])?;
            w.write_all(&v6.octets())?;
            w.write_all(&addr.port.to_be_bytes())
        }
    }
}

fn tuic_read_addr<R: Read>(r: &mut R) -> io::Result<Socksaddr> {
    let mut atyp = [0u8; 1];
    r.read_exact(&mut atyp)?;
    match atyp[0] {
        0xff => Ok(Socksaddr::empty()),
        0x00 => {
            let mut len = [0u8; 1];
            r.read_exact(&mut len)?;
            let mut domain = vec![0u8; usize::from(len[0])];
            r.read_exact(&mut domain)?;
            let mut port = [0u8; 2];
            r.read_exact(&mut port)?;
            let host = String::from_utf8(domain)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            Ok(Socksaddr::from_host_port(host, u16::from_be_bytes(port)))
        }
        0x01 => {
            let mut ip = [0u8; 4];
            let mut port = [0u8; 2];
            r.read_exact(&mut ip)?;
            r.read_exact(&mut port)?;
            Ok(Socksaddr::from_ipv4(
                Ipv4Addr::from(ip),
                u16::from_be_bytes(port),
            ))
        }
        0x02 => {
            let mut ip = [0u8; 16];
            let mut port = [0u8; 2];
            r.read_exact(&mut ip)?;
            r.read_exact(&mut port)?;
            Ok(Socksaddr::from_ipv6(
                Ipv6Addr::from(ip),
                u16::from_be_bytes(port),
            ))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown TUIC address type: {other:#x}"),
        )),
    }
}

async fn tuic_read_addr_async<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Socksaddr> {
    let atyp = r.read_u8().await?;
    match atyp {
        0xff => Ok(Socksaddr::empty()),
        0x00 => {
            let len = usize::from(r.read_u8().await?);
            let mut domain = vec![0u8; len];
            r.read_exact(&mut domain).await?;
            let port = r.read_u16().await?;
            let host = String::from_utf8(domain)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            Ok(Socksaddr::from_host_port(host, port))
        }
        0x01 => {
            let mut ip = [0u8; 4];
            r.read_exact(&mut ip).await?;
            let port = r.read_u16().await?;
            Ok(Socksaddr::from_ipv4(Ipv4Addr::from(ip), port))
        }
        0x02 => {
            let mut ip = [0u8; 16];
            r.read_exact(&mut ip).await?;
            let port = r.read_u16().await?;
            Ok(Socksaddr::from_ipv6(Ipv6Addr::from(ip), port))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown TUIC address type: {other:#x}"),
        )),
    }
}

// ============================================================================
// TUIC v5 UDP Packet Framing & Defragmentation (`tuic/packet.go` parity)
// ============================================================================

#[derive(Clone, Debug)]
struct TuicUdpMessage {
    session_id: u16,
    packet_id: u16,
    frag_total: u8,
    frag_id: u8,
    destination: Socksaddr,
    data: Vec<u8>,
}

impl TuicUdpMessage {
    fn header_size(&self) -> usize {
        10 + tuic_addr_len(&self.destination)
    }

    fn pack(&self) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(self.header_size() + self.data.len());
        out.push(TUIC_VERSION);
        out.push(CMD_PACKET);
        out.extend_from_slice(&self.session_id.to_be_bytes());
        out.extend_from_slice(&self.packet_id.to_be_bytes());
        out.push(self.frag_total);
        out.push(self.frag_id);
        out.extend_from_slice(&(self.data.len() as u16).to_be_bytes());
        tuic_write_addr(&mut out, &self.destination)?;
        out.extend_from_slice(&self.data);
        Ok(out)
    }

    fn decode_after_cmd(raw: &[u8]) -> io::Result<Self> {
        if raw.len() < 9 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "tuic udp packet too short",
            ));
        }
        let session_id = u16::from_be_bytes([raw[0], raw[1]]);
        let packet_id = u16::from_be_bytes([raw[2], raw[3]]);
        let frag_total = raw[4];
        let frag_id = raw[5];
        let data_len = usize::from(u16::from_be_bytes([raw[6], raw[7]]));
        let mut cursor = io::Cursor::new(&raw[8..]);
        let destination = tuic_read_addr(&mut cursor)?;
        let pos = 8 + (cursor.position() as usize);
        if raw.len() < pos + data_len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "tuic udp payload truncated",
            ));
        }
        Ok(Self {
            session_id,
            packet_id,
            frag_total,
            frag_id,
            destination,
            data: raw[pos..pos + data_len].to_vec(),
        })
    }

    async fn read_from_uni_after_cmd<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Self> {
        let session_id = r.read_u16().await?;
        let packet_id = r.read_u16().await?;
        let frag_total = r.read_u8().await?;
        let frag_id = r.read_u8().await?;
        let data_len = usize::from(r.read_u16().await?);
        let destination = tuic_read_addr_async(r).await?;
        let mut data = vec![0u8; data_len];
        r.read_exact(&mut data).await?;
        Ok(Self {
            session_id,
            packet_id,
            frag_total,
            frag_id,
            destination,
            data,
        })
    }
}

fn fragment_tuic_udp(msg: &TuicUdpMessage, max_pkt_size: usize) -> Vec<TuicUdpMessage> {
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
        .map(|(idx, slice)| TuicUdpMessage {
            session_id: msg.session_id,
            packet_id: msg.packet_id,
            frag_total: total,
            frag_id: idx as u8,
            destination: if idx == 0 {
                msg.destination.clone()
            } else {
                Socksaddr::empty()
            },
            data: slice.to_vec(),
        })
        .collect()
}

struct TuicDefragItem {
    chunks: Vec<Option<Vec<u8>>>,
    received: usize,
    destination: Socksaddr,
    created: Instant,
}

#[derive(Default)]
struct TuicDefragger {
    map: Mutex<HashMap<u16, TuicDefragItem>>,
}

impl TuicDefragger {
    fn feed(&self, msg: TuicUdpMessage) -> Option<(Socksaddr, Vec<u8>)> {
        if msg.frag_total <= 1 {
            return Some((msg.destination, msg.data));
        }
        if msg.frag_id >= msg.frag_total {
            return None;
        }
        let mut guard = self.map.lock();
        if guard.len() > 512 {
            guard.retain(|_, v| v.created.elapsed() <= Duration::from_secs(10));
        }
        let total = usize::from(msg.frag_total);
        let item = guard.entry(msg.packet_id).or_insert_with(|| TuicDefragItem {
            chunks: vec![None; total],
            received: 0,
            destination: Socksaddr::empty(),
            created: Instant::now(),
        });
        if item.chunks.len() != total || item.created.elapsed() > Duration::from_secs(10) {
            *item = TuicDefragItem {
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
            item.destination = msg.destination;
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

struct TuicUdpSessionConn {
    session_id: u16,
    quic_conn: quinn::Connection,
    udp_stream: bool,
    is_server: bool,
    rx: tokio::sync::Mutex<mpsc::Receiver<(Socksaddr, Vec<u8>)>>,
    packet_id: AtomicU32,
    closed: AtomicBool,
    cancel: CancelToken,
    on_close: Mutex<Option<Box<dyn FnOnce() + Send + Sync>>>,
}

#[async_trait]
impl AsyncPacketConn for TuicUdpSessionConn {
    async fn read_packet(&self, buf: &mut PacketBuf) -> io::Result<Socksaddr> {
        let mut rx = self.rx.lock().await;
        tokio::select! {
            _ = self.cancel.cancelled() => {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "tuic udp session closed"))
            }
            item = rx.recv() => match item {
                Some((dst, data)) => {
                    if buf.free_len() < data.len() {
                        return Err(io::Error::new(io::ErrorKind::WriteZero, "short buffer"));
                    }
                    buf.extend(data.len()).copy_from_slice(&data);
                    Ok(dst)
                }
                None => Err(io::Error::new(io::ErrorKind::BrokenPipe, "tuic udp closed")),
            }
        }
    }

    async fn write_packet(&self, packet: PacketBuf, destination: &Socksaddr) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "tuic udp closed"));
        }
        if packet.len() > 0xffff {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "tuic udp datagram > 65535",
            ));
        }
        let pid = (self.packet_id.fetch_add(1, Ordering::Relaxed) % 65535) as u16;
        let base = TuicUdpMessage {
            session_id: self.session_id,
            packet_id: pid,
            frag_total: 1,
            frag_id: 0,
            destination: destination.clone(),
            data: PacketBuf::bytes(&packet).to_vec(),
        };

        if self.udp_stream {
            let wire = base.pack()?;
            let mut uni = self
                .quic_conn
                .open_uni()
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
            uni.write_all(&wire).await?;
            uni.finish()
                .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
        } else {
            let max_dgram = self
                .quic_conn
                .max_datagram_size()
                .unwrap_or(1197)
                .saturating_sub(3)
                .max(512);
            for frag in fragment_tuic_udp(&base, max_dgram) {
                let wire = frag.pack()?;
                self.quic_conn
                    .send_datagram(Bytes::from(wire))
                    .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
            }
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
            if !self.is_server
                && let Ok(mut uni) = self.quic_conn.open_uni().await
            {
                let mut msg = [0u8; 4];
                msg[0] = TUIC_VERSION;
                msg[1] = CMD_DISSOCIATE;
                msg[2..4].copy_from_slice(&self.session_id.to_be_bytes());
                let _ = uni.write_all(&msg).await;
                let _ = uni.finish();
            }
        }
        Ok(())
    }
}

// ============================================================================
// 1. TUIC v5 Client (`tuic/client.go` parity)
// ============================================================================

pub struct TuicClientOptions {
    pub dialer: Arc<dyn Dialer>,
    pub server_address: Socksaddr,
    pub server_name: String,
    pub tls_config: rustls::ClientConfig,
    pub quic_options: QuicOptions,
    pub uuid: [u8; 16],
    pub password: String,
    pub congestion_control: String,
    pub udp_stream: bool,
    pub zero_rtt_handshake: bool,
    pub heartbeat: Duration,
}

type TuicUdpSessionMap =
    Arc<RwLock<HashMap<u16, (mpsc::Sender<(Socksaddr, Vec<u8>)>, TuicDefragger)>>>;

struct TuicActiveClientSession {
    quic_conn: quinn::Connection,
    socket: Arc<QuicPacketSocket>,
    next_session_id: AtomicU16,
    udp_sessions: TuicUdpSessionMap,
    cancel: CancelToken,
}

impl TuicActiveClientSession {
    fn is_alive(&self) -> bool {
        self.quic_conn.close_reason().is_none() && !self.cancel.is_cancelled()
    }
}

pub struct TuicClient {
    opts: TuicClientOptions,
    congestion: CongestionName,
    session_lock: tokio::sync::Mutex<Option<Arc<TuicActiveClientSession>>>,
    parent_cancel: CancelToken,
}

impl TuicClient {
    pub fn new(mut opts: TuicClientOptions) -> io::Result<Arc<Self>> {
        let congestion = CongestionName::parse(&opts.congestion_control)?;
        if opts.heartbeat.is_zero() {
            opts.heartbeat = Duration::from_secs(10);
        }
        Ok(Arc::new(Self {
            opts,
            congestion,
            session_lock: tokio::sync::Mutex::new(None),
            parent_cancel: CancelToken::new(),
        }))
    }

    async fn get_or_connect(
        &self,
        cancel: &CancelToken,
    ) -> io::Result<Arc<TuicActiveClientSession>> {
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

    async fn connect_new(&self, cancel: &CancelToken) -> io::Result<Arc<TuicActiveClientSession>> {
        let raw_pkt = self
            .opts
            .dialer
            .listen_packet(cancel, &self.opts.server_address)
            .await?;

        let mut transport = quinn::TransportConfig::default();
        transport.stream_receive_window(VarInt::from_u64(DEFAULT_STREAM_RECEIVE_WINDOW).unwrap());
        transport.receive_window(VarInt::from_u64(DEFAULT_CONN_RECEIVE_WINDOW).unwrap());
        transport.max_idle_timeout(Some(DEFAULT_MAX_IDLE_TIMEOUT.try_into().unwrap()));
        transport.keep_alive_interval(Some(DEFAULT_KEEP_ALIVE_PERIOD));
        transport.max_concurrent_uni_streams(VarInt::from_u32(1024));
        transport.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
        self.congestion.apply(&mut transport);
        self.opts.quic_options.apply_to(&mut transport);

        let mut tls_cfg = self.opts.tls_config.clone();
        if self.opts.zero_rtt_handshake {
            tls_cfg.enable_early_data = true;
        }
        let client_cfg = quinn_client_config(tls_cfg, b"h3", Arc::new(transport))?;

        let socket = QuicPacketSocket::new(
            &self.parent_cancel,
            raw_pkt,
            Some(self.opts.server_address.clone()),
            None,
            None,
        );
        let remote_sa = socket.remote_socket_addr_for(&self.opts.server_address);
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
                return Err(io::Error::new(io::ErrorKind::Interrupted, "tuic connect cancelled"));
            }
            res = connecting => res.map_err(|e| {
                socket.close();
                io::Error::new(io::ErrorKind::ConnectionRefused, format!("tuic quic handshake: {e}"))
            })?,
        };

        // Send TUIC v5 `CommandAuthenticate` over unidirectional stream using RFC 5705 EKM!
        let mut token = [0u8; 32];
        quic_conn
            .export_keying_material(&mut token, &self.opts.uuid, self.opts.password.as_bytes())
            .map_err(|_| io::Error::other("tuic export_keying_material failed"))?;

        let mut auth_uni = quic_conn
            .open_uni()
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::ConnectionAborted, e.to_string()))?;
        let mut auth_wire = [0u8; AUTHENTICATE_LEN];
        auth_wire[0] = TUIC_VERSION;
        auth_wire[1] = CMD_AUTHENTICATE;
        auth_wire[2..18].copy_from_slice(&self.opts.uuid);
        auth_wire[18..50].copy_from_slice(&token);
        auth_uni.write_all(&auth_wire).await?;
        let _ = auth_uni.finish();

        let sess_cancel = self.parent_cancel.child();
        let udp_sessions: TuicUdpSessionMap = Arc::new(RwLock::new(HashMap::new()));

        // Datagram receive loop
        {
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
                    if dgram.len() < 2 || dgram[0] != TUIC_VERSION {
                        continue;
                    }
                    if dgram[1] == CMD_PACKET
                        && let Ok(msg) = TuicUdpMessage::decode_after_cmd(&dgram[2..])
                    {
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

        // Unidirectional UDP-over-stream receive loop (when `udp_stream == true`)
        if self.opts.udp_stream {
            let qc = quic_conn.clone();
            let map_ref = Arc::clone(&udp_sessions);
            let tok = sess_cancel.child();
            tokio::spawn(async move {
                loop {
                    let mut uni = tokio::select! {
                        _ = tok.cancelled() => break,
                        res = qc.accept_uni() => match res {
                            Ok(s) => s,
                            Err(_) => break,
                        }
                    };
                    let map_c = Arc::clone(&map_ref);
                    tokio::spawn(async move {
                        let mut hdr = [0u8; 2];
                        if uni.read_exact(&mut hdr).await.is_err()
                            || hdr[0] != TUIC_VERSION
                            || hdr[1] != CMD_PACKET
                        {
                            return;
                        }
                        if let Ok(msg) = TuicUdpMessage::read_from_uni_after_cmd(&mut uni).await {
                            let ready = {
                                let guard = map_c.read();
                                guard.get(&msg.session_id).and_then(|(tx, defrag)| {
                                    defrag.feed(msg).map(|(dst, data)| (tx.clone(), dst, data))
                                })
                            };
                            if let Some((tx, dst, data)) = ready {
                                let _ = tx.try_send((dst, data));
                            }
                        }
                    });
                }
            });
        }

        // Heartbeat loop
        {
            let qc = quic_conn.clone();
            let hb_int = self.opts.heartbeat;
            let tok = sess_cancel.child();
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(hb_int);
                ticker.tick().await;
                loop {
                    tokio::select! {
                        _ = tok.cancelled() => break,
                        _ = ticker.tick() => {
                            if qc.send_datagram(Bytes::from_static(&[TUIC_VERSION, CMD_HEARTBEAT])).is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }

        Ok(Arc::new(TuicActiveClientSession {
            quic_conn,
            socket,
            next_session_id: AtomicU16::new(1),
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
        Ok(Box::new(TuicClientStream {
            send,
            recv,
            destination,
            req_written: false,
            tx_buf: Vec::new(),
            tx_pos: 0,
        }))
    }

    pub async fn listen_packet(&self, cancel: &CancelToken) -> io::Result<ArcPacketConn> {
        let sess = self.get_or_connect(cancel).await?;
        let sid = sess.next_session_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(64);
        sess.udp_sessions
            .write()
            .insert(sid, (tx, TuicDefragger::default()));

        let map_cleanup = Arc::clone(&sess.udp_sessions);
        Ok(Arc::new(TuicUdpSessionConn {
            session_id: sid,
            quic_conn: sess.quic_conn.clone(),
            udp_stream: self.opts.udp_stream,
            is_server: false,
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

struct TuicClientStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    destination: Socksaddr,
    req_written: bool,
    tx_buf: Vec<u8>,
    tx_pos: usize,
}

impl AsyncRead for TuicClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for TuicClientStream {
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

        if !this.req_written {
            let mut wire = Vec::with_capacity(2 + tuic_addr_len(&this.destination) + data.len());
            wire.push(TUIC_VERSION);
            wire.push(CMD_CONNECT);
            tuic_write_addr(&mut wire, &this.destination)?;
            wire.extend_from_slice(data);
            this.req_written = true;
            this.tx_buf = wire;
            this.tx_pos = 0;
            let _ = Pin::new(&mut *this).poll_flush(cx)?;
            return Poll::Ready(Ok(data.len()));
        }

        AsyncWrite::poll_write(Pin::new(&mut this.send), cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.req_written {
            this.tx_buf.push(TUIC_VERSION);
            this.tx_buf.push(CMD_CONNECT);
            tuic_write_addr(&mut this.tx_buf, &this.destination)?;
            this.req_written = true;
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

impl AsyncStream for TuicClientStream {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        Ok(Socksaddr::empty())
    }
    fn remote_addr(&self) -> io::Result<Socksaddr> {
        Ok(self.destination.clone())
    }
    fn need_handshake_for_write(&self) -> bool {
        !self.req_written
    }
}

// ============================================================================
// 2. TUIC v5 Server (`tuic/service.go` parity)
// ============================================================================

pub struct TuicServiceOptions {
    pub tls_config: rustls::ServerConfig,
    pub quic_options: QuicOptions,
    pub congestion_control: String,
    pub auth_timeout: Duration,
    pub zero_rtt_handshake: bool,
    pub heartbeat: Duration,
    pub udp_timeout: Duration,
    pub parent_cancel: CancelToken,
}

pub struct TuicService<U: Clone + Eq + Hash + Send + Sync + 'static = ()> {
    opts: TuicServiceOptions,
    congestion: CongestionName,
    users: RwLock<HashMap<[u8; 16], (U, String)>>,
    handler: Arc<dyn QuicServerHandler<U>>,
    active_socket: Mutex<Option<Arc<QuicPacketSocket>>>,
    cancel: CancelToken,
}

impl<U: Clone + Eq + Hash + Send + Sync + 'static> TuicService<U> {
    pub fn new(
        mut opts: TuicServiceOptions,
        handler: Arc<dyn QuicServerHandler<U>>,
    ) -> io::Result<Arc<Self>> {
        let congestion = CongestionName::parse(&opts.congestion_control)?;
        if opts.auth_timeout.is_zero() {
            opts.auth_timeout = Duration::from_secs(3);
        }
        if opts.heartbeat.is_zero() {
            opts.heartbeat = Duration::from_secs(10);
        }
        if opts.udp_timeout.is_zero() {
            opts.udp_timeout = Duration::from_secs(300);
        }
        let cancel = opts.parent_cancel.child();
        Ok(Arc::new(Self {
            opts,
            congestion,
            users: RwLock::new(HashMap::new()),
            handler,
            active_socket: Mutex::new(None),
            cancel,
        }))
    }

    pub fn update_users(&self, users: &[U], uuids: &[[u8; 16]], passwords: &[String]) {
        let mut map = HashMap::with_capacity(users.len());
        for ((u, id), pw) in users.iter().zip(uuids.iter()).zip(passwords.iter()) {
            map.insert(*id, (u.clone(), pw.clone()));
        }
        *self.users.write() = map;
    }

    pub fn start(self: &Arc<Self>, listener_conn: ArcPacketConn) -> io::Result<()> {
        let mut transport = quinn::TransportConfig::default();
        transport.stream_receive_window(VarInt::from_u64(DEFAULT_STREAM_RECEIVE_WINDOW).unwrap());
        transport.receive_window(VarInt::from_u64(DEFAULT_CONN_RECEIVE_WINDOW).unwrap());
        transport.max_idle_timeout(Some(DEFAULT_MAX_IDLE_TIMEOUT.try_into().unwrap()));
        transport.keep_alive_interval(Some(DEFAULT_KEEP_ALIVE_PERIOD));
        transport.max_concurrent_bidi_streams(VarInt::from_u32(1024));
        transport.max_concurrent_uni_streams(VarInt::from_u32(1024));
        transport.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
        self.congestion.apply(&mut transport);
        self.opts.quic_options.apply_to(&mut transport);

        let srv_cfg = quinn_server_config(
            self.opts.tls_config.clone(),
            b"h3",
            Arc::new(transport),
        )?;

        let socket = QuicPacketSocket::new(&self.cancel, listener_conn, None, None, None);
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
        let auth_user: Arc<Mutex<Option<U>>> = Arc::new(Mutex::new(None));
        let auth_notify = Arc::new(Notify::new());
        let udp_sessions: TuicUdpSessionMap = Arc::new(RwLock::new(HashMap::new()));

        // Auth timeout watchdog
        {
            let auth_u = Arc::clone(&auth_user);
            let auth_n = Arc::clone(&auth_notify);
            let qc = quic_conn.clone();
            let cc = conn_cancel.clone();
            let auth_to = self.opts.auth_timeout;
            tokio::spawn(async move {
                let notified = auth_n.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if auth_u.lock().is_some() {
                    return;
                }
                tokio::select! {
                    _ = cc.cancelled() => {}
                    _ = notified => {}
                    _ = tokio::time::sleep(auth_to) => {
                        if auth_u.lock().is_none() {
                            cc.cancel();
                            qc.close(0u32.into(), b"auth timeout");
                        }
                    }
                }
            });
        }

        // Unidirectional streams (`Authenticate`, `Packet`, `Dissociate`)
        {
            let svc = Arc::clone(&self);
            let qc = quic_conn.clone();
            let cc = conn_cancel.clone();
            let auth_u = Arc::clone(&auth_user);
            let auth_n = Arc::clone(&auth_notify);
            let udp_map = Arc::clone(&udp_sessions);
            tokio::spawn(async move {
                loop {
                    let mut uni = tokio::select! {
                        _ = cc.cancelled() => break,
                        res = qc.accept_uni() => match res {
                            Ok(u) => u,
                            Err(_) => break,
                        }
                    };
                    let svc_c = Arc::clone(&svc);
                    let qc_c = qc.clone();
                    let cc_c = cc.clone();
                    let auth_uc = Arc::clone(&auth_u);
                    let auth_nc = Arc::clone(&auth_n);
                    let udp_mc = Arc::clone(&udp_map);
                    tokio::spawn(async move {
                        let mut hdr = [0u8; 2];
                        if uni.read_exact(&mut hdr).await.is_err() || hdr[0] != TUIC_VERSION {
                            cc_c.cancel();
                            qc_c.close(0u32.into(), b"bad version");
                            return;
                        }
                        match hdr[1] {
                            CMD_AUTHENTICATE => {
                                let mut body = [0u8; AUTHENTICATE_LEN - 2];
                                if uni.read_exact(&mut body).await.is_err() {
                                    cc_c.cancel();
                                    qc_c.close(0u32.into(), b"short auth");
                                    return;
                                }
                                let mut uuid = [0u8; 16];
                                uuid.copy_from_slice(&body[..16]);
                                let user_pw = svc_c.users.read().get(&uuid).cloned();
                                let Some((user, pw)) = user_pw else {
                                    cc_c.cancel();
                                    qc_c.close(0u32.into(), b"unknown user");
                                    return;
                                };
                                let mut expected = [0u8; 32];
                                if qc_c
                                    .export_keying_material(&mut expected, &uuid, pw.as_bytes())
                                    .is_err()
                                    || expected != body[16..48]
                                {
                                    cc_c.cancel();
                                    qc_c.close(0u32.into(), b"token mismatch");
                                    return;
                                }
                                {
                                    let mut slot = auth_uc.lock();
                                    if slot.is_some() {
                                        cc_c.cancel();
                                        qc_c.close(0u32.into(), b"duplicate auth");
                                        return;
                                    }
                                    *slot = Some(user);
                                }
                                auth_nc.notify_waiters();
                            }
                            CMD_PACKET => {
                                if !wait_tuic_auth(&cc_c, &auth_uc, &auth_nc).await {
                                    return;
                                }
                                if let Ok(msg) =
                                    TuicUdpMessage::read_from_uni_after_cmd(&mut uni).await
                                {
                                    let user = auth_uc.lock().clone();
                                    svc_c
                                        .dispatch_server_udp_msg(
                                            &qc_c,
                                            &cc_c,
                                            &udp_mc,
                                            msg,
                                            true,
                                            user,
                                        )
                                        .await;
                                }
                            }
                            CMD_DISSOCIATE => {
                                if !wait_tuic_auth(&cc_c, &auth_uc, &auth_nc).await {
                                    return;
                                }
                                if let Ok(sid) = uni.read_u16().await {
                                    udp_mc.write().remove(&sid);
                                }
                            }
                            _ => {
                                cc_c.cancel();
                                qc_c.close(0u32.into(), b"unknown cmd");
                            }
                        }
                    });
                }
            });
        }

        // Datagrams (`Packet`, `Heartbeat`)
        {
            let svc = Arc::clone(&self);
            let qc = quic_conn.clone();
            let cc = conn_cancel.clone();
            let auth_u = Arc::clone(&auth_user);
            let auth_n = Arc::clone(&auth_notify);
            let udp_map = Arc::clone(&udp_sessions);
            tokio::spawn(async move {
                loop {
                    let dgram = tokio::select! {
                        _ = cc.cancelled() => break,
                        res = qc.read_datagram() => match res {
                            Ok(d) => d,
                            Err(_) => break,
                        }
                    };
                    if dgram.len() < 2 || dgram[0] != TUIC_VERSION {
                        continue;
                    }
                    if dgram[1] == CMD_PACKET {
                        if !wait_tuic_auth(&cc, &auth_u, &auth_n).await {
                            break;
                        }
                        if let Ok(msg) = TuicUdpMessage::decode_after_cmd(&dgram[2..]) {
                            let user = auth_u.lock().clone();
                            svc.dispatch_server_udp_msg(&qc, &cc, &udp_map, msg, false, user)
                                .await;
                        }
                    }
                }
            });
        }

        // Bidirectional TCP streams (`CommandConnect`)
        let peer_source = Socksaddr::from_socket_addr(quic_conn.remote_address());
        loop {
            let (send, mut recv) = tokio::select! {
                _ = conn_cancel.cancelled() => break,
                res = quic_conn.accept_bi() => match res {
                    Ok(bi) => bi,
                    Err(_) => break,
                }
            };
            let svc = Arc::clone(&self);
            let cc = conn_cancel.child();
            let auth_u = Arc::clone(&auth_user);
            let auth_n = Arc::clone(&auth_notify);
            let src = peer_source.clone();
            tokio::spawn(async move {
                let mut hdr = [0u8; 2];
                if recv.read_exact(&mut hdr).await.is_err()
                    || hdr[0] != TUIC_VERSION
                    || hdr[1] != CMD_CONNECT
                {
                    return;
                }
                let Ok(destination) = tuic_read_addr_async(&mut recv).await else {
                    return;
                };
                if !wait_tuic_auth(&cc, &auth_u, &auth_n).await {
                    return;
                }
                let user = auth_u.lock().clone();
                let stream: BoxStream = Box::new(QuicBiStream::new(
                    send,
                    recv,
                    destination.clone(),
                    src.clone(),
                    None,
                ));
                let _ = svc
                    .handler
                    .on_tcp_stream(cc, stream, src, destination, user)
                    .await;
            });
        }
        conn_cancel.cancel();
    }

    async fn dispatch_server_udp_msg(
        &self,
        quic_conn: &quinn::Connection,
        conn_cancel: &CancelToken,
        udp_sessions: &TuicUdpSessionMap,
        msg: TuicUdpMessage,
        udp_stream: bool,
        user: Option<U>,
    ) {
        let sid = msg.session_id;
        let tx = {
            let existing = udp_sessions.read().get(&sid).map(|(tx, _)| tx.clone());
            match existing {
                Some(t) => t,
                None => {
                    let (tx, rx) = mpsc::channel(64);
                    udp_sessions
                        .write()
                        .insert(sid, (tx.clone(), TuicDefragger::default()));
                    let sess_cancel = conn_cancel.child();
                    let map_cleanup = Arc::clone(udp_sessions);
                    let conn: ArcPacketConn = Arc::new(TuicUdpSessionConn {
                        session_id: sid,
                        quic_conn: quic_conn.clone(),
                        udp_stream,
                        is_server: true,
                        rx: tokio::sync::Mutex::new(rx),
                        packet_id: AtomicU32::new(0),
                        closed: AtomicBool::new(false),
                        cancel: sess_cancel.clone(),
                        on_close: Mutex::new(Some(Box::new(move || {
                            map_cleanup.write().remove(&sid);
                        }))),
                    });
                    let handler = Arc::clone(&self.handler);
                    let src = Socksaddr::from_socket_addr(quic_conn.remote_address());
                    let init_dst = msg.destination.clone();
                    tokio::spawn(async move {
                        handler
                            .on_udp_session(sess_cancel, conn, src, init_dst, user)
                            .await;
                    });
                    tx
                }
            }
        };

        let ready = {
            let guard = udp_sessions.read();
            guard
                .get(&sid)
                .and_then(|(_, defrag)| defrag.feed(msg))
        };
        if let Some((dst, data)) = ready {
            let _ = tx.try_send((dst, data));
        }
    }
}

async fn wait_tuic_auth<U>(
    cancel: &CancelToken,
    auth_user: &Mutex<Option<U>>,
    auth_notify: &Notify,
) -> bool {
    loop {
        let notified = auth_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if auth_user.lock().is_some() {
            return true;
        }
        tokio::select! {
            _ = cancel.cancelled() => return false,
            _ = notified => {}
        }
    }
}
