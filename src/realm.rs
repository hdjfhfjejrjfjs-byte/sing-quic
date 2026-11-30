//! Hysteria v2 `Realm` NAT discovery (RFC 5389 STUN), SHA-256 XOR UDP hole punching,
//! symmetric NAT port expansion, and HTTP/SSE signaling client (`hysteria2/realm` parity).

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper_util::rt::TokioIo;
use parking_lot::Mutex;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sing::{
    ArcPacketConn, BoxStream, CancelToken, Dialer, PacketBuf, Socksaddr, TlsClientConnector,
    TlsClientOptions,
};

use crate::socket::PacketInterceptor;

// ============================================================================
// 1. RFC 5389 STUN Binding Request & XOR-MAPPED-ADDRESS (`stun.go` parity)
// ============================================================================

pub const STUN_TRANSACTION_ID_SIZE: usize = 12;
pub const STUN_HEADER_SIZE: usize = 20;
const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const STUN_BINDING_REQUEST_TYPE: u16 = 0x0001;
const STUN_ATTR_XOR_MAPPED_ADDR: u16 = 0x0020;

#[derive(Clone, Debug)]
pub struct StunMessage {
    pub raw: Vec<u8>,
    pub transaction_id: [u8; STUN_TRANSACTION_ID_SIZE],
}

impl StunMessage {
    pub fn is_stun_packet(data: &[u8]) -> bool {
        data.len() >= STUN_HEADER_SIZE
            && u32::from_be_bytes([data[4], data[5], data[6], data[7]]) == STUN_MAGIC_COOKIE
    }

    pub fn new_binding_request() -> Self {
        let mut tx_id = [0u8; STUN_TRANSACTION_ID_SIZE];
        rand::thread_rng().fill_bytes(&mut tx_id);
        let mut raw = vec![0u8; STUN_HEADER_SIZE];
        raw[0..2].copy_from_slice(&STUN_BINDING_REQUEST_TYPE.to_be_bytes());
        raw[2..4].copy_from_slice(&0u16.to_be_bytes());
        raw[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        raw[8..STUN_HEADER_SIZE].copy_from_slice(&tx_id);
        Self {
            raw,
            transaction_id: tx_id,
        }
    }

    pub fn decode(data: &[u8]) -> io::Result<Self> {
        if data.len() < STUN_HEADER_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "STUN message too short",
            ));
        }
        if u32::from_be_bytes([data[4], data[5], data[6], data[7]]) != STUN_MAGIC_COOKIE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid STUN magic cookie",
            ));
        }
        let attr_len = usize::from(u16::from_be_bytes([data[2], data[3]]));
        if data.len() < STUN_HEADER_SIZE + attr_len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated STUN message",
            ));
        }
        let mut tx_id = [0u8; STUN_TRANSACTION_ID_SIZE];
        tx_id.copy_from_slice(&data[8..STUN_HEADER_SIZE]);
        Ok(Self {
            raw: data[..STUN_HEADER_SIZE + attr_len].to_vec(),
            transaction_id: tx_id,
        })
    }

    pub fn xor_mapped_address(&self) -> io::Result<SocketAddr> {
        let attr_len = usize::from(u16::from_be_bytes([self.raw[2], self.raw[3]]));
        let mut body = &self.raw[STUN_HEADER_SIZE..STUN_HEADER_SIZE + attr_len];
        while body.len() >= 4 {
            let attr_type = u16::from_be_bytes([body[0], body[1]]);
            let val_len = usize::from(u16::from_be_bytes([body[2], body[3]]));
            let padded_len = (val_len + 3) & !3;
            if 4 + padded_len > body.len() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated STUN attribute",
                ));
            }
            let val = &body[4..4 + val_len];
            body = &body[4 + padded_len..];
            if attr_type != STUN_ATTR_XOR_MAPPED_ADDR {
                continue;
            }
            if val.len() < 4 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "XOR-MAPPED-ADDRESS too short",
                ));
            }
            let family = val[1];
            let port = u16::from_be_bytes([val[2], val[3]]) ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
            let mut key = [0u8; 4 + STUN_TRANSACTION_ID_SIZE];
            key[0..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
            key[4..].copy_from_slice(&self.transaction_id);

            return match family {
                0x01 if val.len() == 8 => {
                    let mut ip = [0u8; 4];
                    for i in 0..4 {
                        ip[i] = val[4 + i] ^ key[i];
                    }
                    Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port))
                }
                0x02 if val.len() == 20 => {
                    let mut ip = [0u8; 16];
                    for i in 0..16 {
                        ip[i] = val[4 + i] ^ key[i];
                    }
                    Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), port))
                }
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid XOR-MAPPED-ADDRESS family/length",
                )),
            };
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "XOR-MAPPED-ADDRESS not found",
        ))
    }
}

/// Queries a STUN server over `conn` to discover external `SocketAddr`.
pub async fn stun_discover_address(
    cancel: &CancelToken,
    conn: &ArcPacketConn,
    stun_server: &Socksaddr,
    timeout: Duration,
) -> io::Result<SocketAddr> {
    let req = StunMessage::new_binding_request();
    conn.write_packet(PacketBuf::from(req.raw.clone()), stun_server)
        .await?;
    let deadline = tokio::time::Instant::now() + timeout.max(Duration::from_secs(2));
    loop {
        let mut buf = PacketBuf::with_size(2048);
        let read_fut = conn.read_packet(&mut buf);
        tokio::select! {
            _ = cancel.cancelled() => {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "stun cancelled"));
            }
            res = tokio::time::timeout_at(deadline, read_fut) => {
                let _from = res.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "stun timeout"))??;
                if let Ok(msg) = StunMessage::decode(buf.bytes())
                    && msg.transaction_id == req.transaction_id
                {
                    return msg.xor_mapped_address();
                }
            }
        }
    }
}

// ============================================================================
// 2. Realm Punch Packet Codec & Symmetric NAT Port Predictor (`punch*.go`)
// ============================================================================

pub const PUNCH_HELLO: u8 = 0x01;
pub const PUNCH_ACK: u8 = 0x02;

const PUNCH_SALT_LEN: usize = 8;
const PUNCH_MAGIC: [u8; 8] = *b"HYRLMv1\0";
const PUNCH_NONCE_LEN: usize = 16;
const PUNCH_MIN_BODY_LEN: usize = 8 + 1 + PUNCH_NONCE_LEN;
const PUNCH_MAX_PADDING: usize = 1024;
const PUNCH_MIN_PACKET_LEN: usize = PUNCH_SALT_LEN + PUNCH_MIN_BODY_LEN;

const SYMMETRIC_NAT_PORT_GAP: u16 = 4;
const SYMMETRIC_NAT_EXTRA_PORTS: u16 = 4;
const SYMMETRIC_NAT_MAX_PORTS_PER_HOST: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PunchMetadata {
    pub nonce: [u8; 16],
    pub obfuscation_key: [u8; 32],
}

impl PunchMetadata {
    pub fn generate() -> Self {
        let mut nonce = [0u8; 16];
        let mut obfuscation_key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut nonce);
        rand::thread_rng().fill_bytes(&mut obfuscation_key);
        Self {
            nonce,
            obfuscation_key,
        }
    }
}

fn xor_punch_obfuscate(obfs_key: &[u8; 32], salt: &[u8], body: &mut [u8]) {
    let mut h = Sha256::new();
    h.update(obfs_key);
    h.update(salt);
    let key: [u8; 32] = h.finalize().into();
    for (i, b) in body.iter_mut().enumerate() {
        *b ^= key[i % 32];
    }
}

pub fn encode_punch_packet(packet_type: u8, metadata: &PunchMetadata) -> Vec<u8> {
    let mut rnd = [0u8; PUNCH_SALT_LEN + 2];
    rand::thread_rng().fill_bytes(&mut rnd);
    let pad_len =
        usize::from(u16::from_be_bytes([rnd[PUNCH_SALT_LEN], rnd[PUNCH_SALT_LEN + 1]]))
            % (PUNCH_MAX_PADDING + 1);
    let mut pkt = vec![0u8; PUNCH_SALT_LEN + PUNCH_MIN_BODY_LEN + pad_len];
    pkt[..PUNCH_SALT_LEN].copy_from_slice(&rnd[..PUNCH_SALT_LEN]);
    let body = &mut pkt[PUNCH_SALT_LEN..];
    body[..8].copy_from_slice(&PUNCH_MAGIC);
    body[8] = packet_type;
    body[9..25].copy_from_slice(&metadata.nonce);
    if pad_len > 0 {
        rand::thread_rng().fill_bytes(&mut body[PUNCH_MIN_BODY_LEN..]);
    }
    xor_punch_obfuscate(&metadata.obfuscation_key, &rnd[..PUNCH_SALT_LEN], body);
    pkt
}

pub fn decode_punch_packet(data: &[u8], metadata: &PunchMetadata) -> io::Result<u8> {
    if data.len() < PUNCH_MIN_PACKET_LEN
        || data.len() > PUNCH_SALT_LEN + PUNCH_MIN_BODY_LEN + PUNCH_MAX_PADDING
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid punch packet length",
        ));
    }
    let mut body = data[PUNCH_SALT_LEN..].to_vec();
    xor_punch_obfuscate(&metadata.obfuscation_key, &data[..PUNCH_SALT_LEN], &mut body);
    if body[..8] != PUNCH_MAGIC {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "punch magic mismatch"));
    }
    let pkt_type = body[8];
    if pkt_type != PUNCH_HELLO && pkt_type != PUNCH_ACK {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "unknown punch type"));
    }
    if body[9..25] != metadata.nonce {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "punch nonce mismatch"));
    }
    Ok(pkt_type)
}

/// Expands discovered STUN `SocketAddr` candidates with symmetric NAT sequential port predictions.
pub fn candidate_punch_addrs(peer_addresses: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut seen = HashSet::new();
    let mut candidates = Vec::new();
    for &addr in peer_addresses {
        if addr.port() != 0 && seen.insert(addr) {
            candidates.push(addr);
        }
    }

    let mut ports_by_v4: HashMap<Ipv4Addr, Vec<u16>> = HashMap::new();
    for &addr in &candidates {
        if let IpAddr::V4(v4) = addr.ip() {
            ports_by_v4.entry(v4).or_default().push(addr.port());
        }
    }

    for (ip, mut ports) in ports_by_v4 {
        ports.sort_unstable();
        ports.dedup();
        if ports.len() < 2
            || ports
                .windows(2)
                .any(|w| w[1].saturating_sub(w[0]) > SYMMETRIC_NAT_PORT_GAP)
        {
            continue;
        }
        let start = ports[0];
        let end = ports.last().unwrap().saturating_add(SYMMETRIC_NAT_EXTRA_PORTS);
        let mut added = 0usize;
        for port in start..=end {
            if added >= SYMMETRIC_NAT_MAX_PORTS_PER_HOST {
                break;
            }
            let cand = SocketAddr::new(IpAddr::V4(ip), port);
            if seen.insert(cand) {
                candidates.push(cand);
                added += 1;
            }
        }
    }
    candidates
}

#[derive(Clone, Copy, Debug)]
pub struct PunchResult {
    pub peer_addr: SocketAddr,
    pub packet_type: u8,
}

/// Executes bidirectional UDP hole punching over `conn` against `peer_addresses`.
pub async fn punch_peer(
    cancel: &CancelToken,
    conn: &ArcPacketConn,
    peer_addresses: &[SocketAddr],
    metadata: &PunchMetadata,
    timeout: Duration,
) -> io::Result<PunchResult> {
    let candidates = candidate_punch_addrs(peer_addresses);
    if candidates.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no compatible peer addresses",
        ));
    }
    let deadline = tokio::time::Instant::now() + timeout.max(Duration::from_secs(1));
    let mut ticker = tokio::time::interval(Duration::from_millis(100));

    loop {
        let mut buf = PacketBuf::with_size(2048);
        tokio::select! {
            _ = cancel.cancelled() => {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "punch cancelled"));
            }
            _ = tokio::time::sleep_until(deadline) => {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "punch timeout"));
            }
            _ = ticker.tick() => {
                for &cand in &candidates {
                    let pkt = encode_punch_packet(PUNCH_HELLO, metadata);
                    let _ = conn.write_packet(PacketBuf::from(pkt), &Socksaddr::from_socket_addr(cand)).await;
                }
            }
            res = conn.read_packet(&mut buf) => {
                let src = res?;
                let Some(peer_sa) = src.socket_addr() else { continue };
                if let Ok(ptype) = decode_punch_packet(buf.bytes(), metadata) {
                    if ptype == PUNCH_HELLO {
                        let ack = encode_punch_packet(PUNCH_ACK, metadata);
                        let _ = conn.write_packet(PacketBuf::from(ack), &src).await;
                    }
                    return Ok(PunchResult {
                        peer_addr: peer_sa,
                        packet_type: ptype,
                    });
                }
            }
        }
    }
}

/// Server-side packet interceptor demultiplexing incoming `HYRLMv1` punch packets off a live
/// QUIC UDP listener without disturbing active QUIC sessions (`PunchPacketConn` parity).
#[derive(Default)]
pub struct ServerPunchInterceptor {
    active: Mutex<HashMap<String, (PunchMetadata, tokio::sync::mpsc::Sender<PunchResult>)>>,
}

impl ServerPunchInterceptor {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn register_attempt(
        &self,
        attempt_id: String,
        metadata: PunchMetadata,
    ) -> tokio::sync::mpsc::Receiver<PunchResult> {
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        self.active.lock().insert(attempt_id, (metadata, tx));
        rx
    }

    pub fn unregister_attempt(&self, attempt_id: &str) {
        self.active.lock().remove(attempt_id);
    }

    pub fn into_hook(self: &Arc<Self>) -> PacketInterceptor {
        let this = Arc::clone(self);
        Arc::new(move |wire: &[u8], peer: SocketAddr| -> bool {
            let guard = this.active.lock();
            for (_, (meta, tx)) in guard.iter() {
                if let Ok(ptype) = decode_punch_packet(wire, meta) {
                    let _ = tx.try_send(PunchResult {
                        peer_addr: peer,
                        packet_type: ptype,
                    });
                    return true;
                }
            }
            false
        })
    }
}

// ============================================================================
// 3. Realm Control Signaling HTTP Client (`control.go` parity, zero OpenSSL!)
// ============================================================================

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RealmRegistration {
    pub session_id: String,
    pub ttl: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct RegisterOrConnectAddresses {
    addresses: Vec<SocketAddr>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct HeartbeatResponse {
    ttl: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct PunchMetadataWire {
    addresses: Vec<SocketAddr>,
    nonce: String,
    obfs: String,
}

#[derive(Clone, Debug)]
pub struct RealmConnectResponse {
    pub addresses: Vec<SocketAddr>,
    pub metadata: PunchMetadata,
}

pub struct RealmControlClient {
    base_url: String,
    token: String,
    dialer: Arc<dyn Dialer>,
    tls_connector: Option<Arc<dyn TlsClientConnector>>,
}

impl RealmControlClient {
    pub fn new(
        server_url: &str,
        token: impl Into<String>,
        dialer: Arc<dyn Dialer>,
        tls_connector: Option<Arc<dyn TlsClientConnector>>,
    ) -> io::Result<Self> {
        let trimmed = server_url.trim().trim_end_matches('/').to_string();
        if trimmed.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "realm control server_url is required",
            ));
        }
        Ok(Self {
            base_url: trimmed,
            token: token.into(),
            dialer,
            tls_connector,
        })
    }

    async fn open_stream(&self, cancel: &CancelToken, uri: &http::Uri) -> io::Result<BoxStream> {
        let scheme = uri.scheme_str().unwrap_or("https");
        let host = uri.host().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "missing host in realm URL")
        })?;
        let port = uri
            .port_u16()
            .unwrap_or(if scheme == "https" { 443 } else { 80 });
        let raw = self
            .dialer
            .dial_stream(cancel, &Socksaddr::from_host_port(host, port))
            .await?;
        if scheme == "https" {
            let connector = match &self.tls_connector {
                Some(c) => Arc::clone(c),
                None => TlsClientOptions {
                    server_name: host.to_string(),
                    alpn: vec![b"http/1.1".to_vec()],
                    ..Default::default()
                }
                .build()?,
            };
            let tls_stream = connector.connect(cancel, raw).await?;
            Ok(tls_stream)
        } else {
            Ok(raw)
        }
    }

    async fn request_json(
        &self,
        cancel: &CancelToken,
        method: http::Method,
        path: &str,
        bearer: &str,
        body_json: Option<String>,
    ) -> io::Result<Vec<u8>> {
        let full_url = format!("{}{}", self.base_url, path);
        let uri: http::Uri = full_url
            .parse()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("bad uri: {e}")))?;
        let authority = uri
            .authority()
            .map(|a| a.as_str().to_string())
            .unwrap_or_default();
        let path_and_query = uri
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or("/");

        let stream = self.open_stream(cancel, &uri).await?;
        let io = TokioIo::new(stream);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| io::Error::other(format!("realm http handshake: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let mut builder = Request::builder()
            .method(method)
            .uri(path_and_query)
            .header("Host", authority);
        if !bearer.is_empty() {
            builder = builder.header("Authorization", format!("Bearer {bearer}"));
        }
        let body = if let Some(js) = body_json {
            builder = builder.header("Content-Type", "application/json");
            Full::new(Bytes::from(js))
        } else {
            Full::new(Bytes::new())
        };
        let req = builder
            .body(body)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| io::Error::other(format!("realm http send: {e}")))?;
        let status = resp.status();
        let collected = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| io::Error::other(format!("realm http body: {e}")))?
            .to_bytes();

        if !status.is_success() {
            return Err(io::Error::other(format!(
                "realm control HTTP {}: {}",
                status.as_u16(),
                String::from_utf8_lossy(&collected)
            )));
        }
        Ok(collected.to_vec())
    }

    pub async fn register(
        &self,
        cancel: &CancelToken,
        realm_id: &str,
        addresses: &[SocketAddr],
    ) -> io::Result<RealmRegistration> {
        let js = serde_json::to_string(&RegisterOrConnectAddresses {
            addresses: addresses.to_vec(),
        })?;
        let raw = self
            .request_json(
                cancel,
                http::Method::POST,
                &format!("/v1/{realm_id}"),
                &self.token,
                Some(js),
            )
            .await?;
        serde_json::from_slice(&raw)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
    }

    pub async fn deregister(
        &self,
        cancel: &CancelToken,
        realm_id: &str,
        session_token: &str,
    ) -> io::Result<()> {
        let _ = self
            .request_json(
                cancel,
                http::Method::DELETE,
                &format!("/v1/{realm_id}"),
                session_token,
                None,
            )
            .await?;
        Ok(())
    }

    pub async fn heartbeat(
        &self,
        cancel: &CancelToken,
        realm_id: &str,
        session_token: &str,
        addresses: &[SocketAddr],
    ) -> io::Result<u64> {
        let js = serde_json::to_string(&RegisterOrConnectAddresses {
            addresses: addresses.to_vec(),
        })?;
        let raw = self
            .request_json(
                cancel,
                http::Method::POST,
                &format!("/v1/{realm_id}/heartbeat"),
                session_token,
                Some(js),
            )
            .await?;
        let parsed: HeartbeatResponse = serde_json::from_slice(&raw)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        Ok(parsed.ttl)
    }

    pub async fn connect(
        &self,
        cancel: &CancelToken,
        realm_id: &str,
        addresses: &[SocketAddr],
        metadata: &PunchMetadata,
    ) -> io::Result<RealmConnectResponse> {
        let req_wire = PunchMetadataWire {
            addresses: addresses.to_vec(),
            nonce: hex::encode(metadata.nonce),
            obfs: hex::encode(metadata.obfuscation_key),
        };
        let js = serde_json::to_string(&req_wire)?;
        let raw = self
            .request_json(
                cancel,
                http::Method::POST,
                &format!("/v1/{realm_id}/connect"),
                &self.token,
                Some(js),
            )
            .await?;
        let resp_wire: PunchMetadataWire = serde_json::from_slice(&raw)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        let peer_meta = decode_wire_metadata(&resp_wire.nonce, &resp_wire.obfs)?;
        Ok(RealmConnectResponse {
            addresses: resp_wire.addresses,
            metadata: peer_meta,
        })
    }

    pub async fn connect_response(
        &self,
        cancel: &CancelToken,
        realm_id: &str,
        session_token: &str,
        nonce_hex: &str,
        addresses: &[SocketAddr],
    ) -> io::Result<()> {
        let js = serde_json::to_string(&RegisterOrConnectAddresses {
            addresses: addresses.to_vec(),
        })?;
        let _ = self
            .request_json(
                cancel,
                http::Method::POST,
                &format!("/v1/{realm_id}/connects/{nonce_hex}"),
                session_token,
                Some(js),
            )
            .await?;
        Ok(())
    }
}

pub fn decode_wire_metadata(nonce_hex: &str, obfs_hex: &str) -> io::Result<PunchMetadata> {
    let n = hex::decode(nonce_hex)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("bad nonce hex: {e}")))?;
    let o = hex::decode(obfs_hex)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("bad obfs hex: {e}")))?;
    if n.len() != 16 || o.len() != 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid realm punch metadata length",
        ));
    }
    let mut nonce = [0u8; 16];
    let mut obfuscation_key = [0u8; 32];
    nonce.copy_from_slice(&n);
    obfuscation_key.copy_from_slice(&o);
    Ok(PunchMetadata {
        nonce,
        obfuscation_key,
    })
}

/// Parses a single Server-Sent Events (`text/event-stream`) block into a `RealmConnectResponse`
/// when `event: punch` arrives (`EventStream.Next` parity).
pub fn parse_sse_punch_block(block: &str) -> Option<RealmConnectResponse> {
    let mut event_type = "";
    let mut data_lines = Vec::new();
    for line in block.lines() {
        if line.starts_with(':') {
            continue;
        }
        let Some((field, val)) = line.split_once(':') else {
            continue;
        };
        let val = val.trim_start();
        match field {
            "event" => event_type = val.trim(),
            "data" => data_lines.push(val),
            _ => {}
        }
    }
    if event_type != "punch" || data_lines.is_empty() {
        return None;
    }
    let joined = data_lines.join("\n");
    let wire: PunchMetadataWire = serde_json::from_str(&joined).ok()?;
    let metadata = decode_wire_metadata(&wire.nonce, &wire.obfs).ok()?;
    Some(RealmConnectResponse {
        addresses: wire.addresses,
        metadata,
    })
}
