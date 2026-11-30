use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest as Blake2Digest};
use parking_lot::Mutex;
use rand::{Rng, RngCore};
use sha2::Sha256;
use tokio::io::{AsyncRead, AsyncReadExt};

type Blake2b256 = Blake2b<U32>;

pub const OBFS_TYPE_SALAMANDER: &str = "salamander";
pub const OBFS_TYPE_GECKO: &str = "gecko";

const SALAMANDER_SALT_LEN: usize = 8;
const XPLUS_SALT_LEN: usize = 16;

const GECKO_FRAGMENT_FLAG: u8 = 0x80;
const GECKO_HEADER_LEN: usize = 5;
const GECKO_MIN_CHUNKS: usize = 2;
const GECKO_MAX_CHUNKS: usize = 8;
pub const GECKO_MAX_ON_WIRE_SIZE: usize = 2048;
pub const GECKO_DEFAULT_MIN_PACKET_SIZE: usize = 512;
pub const GECKO_DEFAULT_MAX_PACKET_SIZE: usize = 1200;
const GECKO_REASSEMBLY_TTL: Duration = Duration::from_secs(8);
const GECKO_MAX_REASSEMBLY: usize = 4096;
const GECKO_MAX_PER_SOURCE: usize = 8;

/// Wire-level UDP datagram obfuscation / fragmentation codec (`quic.PacketCodec` parity).
pub trait PacketCodec: Send + Sync + std::fmt::Debug + 'static {
    /// Encodes a single QUIC packet into one or more wire UDP datagrams.
    fn encode(&self, plain: &[u8]) -> Vec<Vec<u8>>;

    /// Decodes a wire UDP datagram, returning `Some(quic_packet)` once a complete packet is ready.
    fn decode(&self, wire: &[u8], peer: SocketAddr) -> Option<Vec<u8>>;

    /// Per-datagram header overhead in bytes.
    fn overhead(&self) -> usize;

    /// `true` if each QUIC packet maps 1:1 to a single wire UDP datagram.
    fn one_to_one(&self) -> bool {
        true
    }
}

/// Hysteria v2 `Salamander` BLAKE2b-256 XOR datagram obfuscator (`salamander.go` parity).
#[derive(Clone, Debug)]
pub struct SalamanderCodec {
    password: Vec<u8>,
}

impl SalamanderCodec {
    pub fn new(password: impl Into<Vec<u8>>) -> Self {
        Self {
            password: password.into(),
        }
    }

    pub fn encode_single(&self, plain: &[u8]) -> Vec<u8> {
        let mut salt = [0u8; SALAMANDER_SALT_LEN];
        rand::thread_rng().fill_bytes(&mut salt);
        let mut h = Blake2b256::new();
        h.update(&self.password);
        h.update(salt);
        let key: [u8; 32] = h.finalize().into();

        let mut out = Vec::with_capacity(SALAMANDER_SALT_LEN + plain.len());
        out.extend_from_slice(&salt);
        for (i, &b) in plain.iter().enumerate() {
            out.push(b ^ key[i % 32]);
        }
        out
    }

    pub fn decode_single(&self, wire: &[u8]) -> Option<Vec<u8>> {
        if wire.len() <= SALAMANDER_SALT_LEN {
            return None;
        }
        let salt = &wire[..SALAMANDER_SALT_LEN];
        let mut h = Blake2b256::new();
        h.update(&self.password);
        h.update(salt);
        let key: [u8; 32] = h.finalize().into();

        let body = &wire[SALAMANDER_SALT_LEN..];
        let mut out = Vec::with_capacity(body.len());
        for (i, &b) in body.iter().enumerate() {
            out.push(b ^ key[i % 32]);
        }
        Some(out)
    }
}

impl PacketCodec for SalamanderCodec {
    fn encode(&self, plain: &[u8]) -> Vec<Vec<u8>> {
        if plain.is_empty() {
            return Vec::new();
        }
        vec![self.encode_single(plain)]
    }

    fn decode(&self, wire: &[u8], _peer: SocketAddr) -> Option<Vec<u8>> {
        self.decode_single(wire)
    }

    fn overhead(&self) -> usize {
        SALAMANDER_SALT_LEN
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct GeckoKey {
    peer: SocketAddr,
    msg_id: u8,
}

#[derive(Debug)]
struct GeckoEntry {
    chunks: Vec<Option<Vec<u8>>>,
    received: usize,
    total: u8,
    deadline: Instant,
}

#[derive(Debug)]
struct GeckoState {
    reassembly: HashMap<GeckoKey, GeckoEntry>,
    per_source: HashMap<SocketAddr, usize>,
    last_sweep: Instant,
}

/// Hysteria v2 `Gecko` Long-Header QUIC fragmenter + Salamander obfuscator (`gecko.go` parity).
#[derive(Debug)]
pub struct GeckoCodec {
    salamander: SalamanderCodec,
    min_packet_size: usize,
    max_packet_size: usize,
    msg_id_counter: AtomicU32,
    state: Mutex<GeckoState>,
}

impl GeckoCodec {
    pub fn new(
        password: impl Into<Vec<u8>>,
        min_packet_size: usize,
        max_packet_size: usize,
    ) -> io::Result<Self> {
        let min_sz = if min_packet_size == 0 {
            GECKO_DEFAULT_MIN_PACKET_SIZE
        } else {
            min_packet_size
        };
        let max_sz = if max_packet_size == 0 {
            GECKO_DEFAULT_MAX_PACKET_SIZE
        } else {
            max_packet_size
        };
        if min_sz == 0 || min_sz > max_sz || max_sz > GECKO_MAX_ON_WIRE_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "gecko: invalid packet size range",
            ));
        }
        Ok(Self {
            salamander: SalamanderCodec::new(password),
            min_packet_size: min_sz,
            max_packet_size: max_sz,
            msg_id_counter: AtomicU32::new(0),
            state: Mutex::new(GeckoState {
                reassembly: HashMap::new(),
                per_source: HashMap::new(),
                last_sweep: Instant::now(),
            }),
        })
    }

    fn random_pad_len(&self, chunk_len: usize) -> u16 {
        let base = SALAMANDER_SALT_LEN + GECKO_HEADER_LEN + chunk_len;
        let lo = self.min_packet_size.max(base);
        if lo > self.max_packet_size {
            return 0;
        }
        let extra = rand::thread_rng().gen_range(0..=(self.max_packet_size - lo));
        (lo - base + extra) as u16
    }

    fn accept_chunk(
        &self,
        peer: SocketAddr,
        msg_id: u8,
        chunk_idx: u8,
        total_chunks: u8,
        payload: &[u8],
    ) -> Option<Vec<u8>> {
        let mut st = self.state.lock();
        let now = Instant::now();
        if now.saturating_duration_since(st.last_sweep) >= GECKO_REASSEMBLY_TTL / 2 {
            let expired: Vec<GeckoKey> = st
                .reassembly
                .iter()
                .filter_map(|(k, v)| (now > v.deadline).then_some(k.clone()))
                .collect();
            for k in expired {
                Self::drop_entry(&mut st, &k);
            }
            st.last_sweep = now;
        }

        let key = GeckoKey { peer, msg_id };
        if !st.reassembly.contains_key(&key) {
            if st.per_source.get(&peer).copied().unwrap_or(0) >= GECKO_MAX_PER_SOURCE {
                return None;
            }
            if st.reassembly.len() >= GECKO_MAX_REASSEMBLY
                && let Some(oldest_key) = st
                    .reassembly
                    .iter()
                    .min_by_key(|(_, e)| e.deadline)
                    .map(|(k, _)| k.clone())
            {
                Self::drop_entry(&mut st, &oldest_key);
            }
            st.reassembly.insert(
                key.clone(),
                GeckoEntry {
                    chunks: vec![None; usize::from(total_chunks)],
                    received: 0,
                    total: total_chunks,
                    deadline: now + GECKO_REASSEMBLY_TTL,
                },
            );
            *st.per_source.entry(peer).or_insert(0) += 1;
        }

        let entry = st.reassembly.get_mut(&key)?;
        if entry.total != total_chunks {
            return None;
        }
        let idx = usize::from(chunk_idx);
        if idx >= entry.chunks.len() || entry.chunks[idx].is_some() {
            return None;
        }
        entry.chunks[idx] = Some(payload.to_vec());
        entry.received += 1;
        if entry.received < usize::from(entry.total) {
            return None;
        }

        let chunks: Vec<Vec<u8>> = entry
            .chunks
            .iter_mut()
            .filter_map(Option::take)
            .collect();
        Self::drop_entry(&mut st, &key);

        let total_len: usize = chunks.iter().map(Vec::len).sum();
        let mut assembled = Vec::with_capacity(total_len);
        for c in chunks {
            assembled.extend_from_slice(&c);
        }
        Some(assembled)
    }

    fn drop_entry(st: &mut GeckoState, key: &GeckoKey) {
        if st.reassembly.remove(key).is_some()
            && let Some(cnt) = st.per_source.get_mut(&key.peer)
        {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                st.per_source.remove(&key.peer);
            }
        }
    }
}

impl PacketCodec for GeckoCodec {
    fn encode(&self, plain: &[u8]) -> Vec<Vec<u8>> {
        if plain.is_empty() {
            return Vec::new();
        }
        // Short-header QUIC packets (`0x80` bit clear) pass straight through Salamander!
        if plain[0] & GECKO_FRAGMENT_FLAG == 0 {
            return vec![self.salamander.encode_single(plain)];
        }
        let chunks = rand::thread_rng().gen_range(GECKO_MIN_CHUNKS..=GECKO_MAX_CHUNKS);
        let chunk_size = plain.len() / chunks;
        let msg_id = self.msg_id_counter.fetch_add(1, Ordering::Relaxed) as u8;
        let mut out = Vec::with_capacity(chunks);

        for i in 0..chunks {
            let start = i * chunk_size;
            let end = if i < chunks - 1 {
                start + chunk_size
            } else {
                plain.len()
            };
            let chunk = &plain[start..end];
            let pad_len = self.random_pad_len(chunk.len());
            let mut frame = vec![0u8; GECKO_HEADER_LEN + usize::from(pad_len) + chunk.len()];
            frame[0] = GECKO_FRAGMENT_FLAG;
            frame[1] = msg_id;
            frame[2] = ((i as u8) << 4) | ((chunks as u8) & 0x0f);
            frame[3..5].copy_from_slice(&pad_len.to_be_bytes());
            if pad_len > 0 {
                rand::thread_rng()
                    .fill_bytes(&mut frame[GECKO_HEADER_LEN..GECKO_HEADER_LEN + usize::from(pad_len)]);
            }
            frame[GECKO_HEADER_LEN + usize::from(pad_len)..].copy_from_slice(chunk);
            out.push(self.salamander.encode_single(&frame));
        }
        out
    }

    fn decode(&self, wire: &[u8], peer: SocketAddr) -> Option<Vec<u8>> {
        let data = self.salamander.decode_single(wire)?;
        if data.is_empty() {
            return None;
        }
        if data[0] & GECKO_FRAGMENT_FLAG == 0 {
            return Some(data);
        }
        if data.len() < GECKO_HEADER_LEN {
            return None;
        }
        let msg_id = data[1];
        let chunk_idx = data[2] >> 4;
        let total_chunks = data[2] & 0x0f;
        let pad_len = usize::from(u16::from_be_bytes([data[3], data[4]]));
        if usize::from(total_chunks) < GECKO_MIN_CHUNKS
            || usize::from(total_chunks) > GECKO_MAX_CHUNKS
            || chunk_idx >= total_chunks
        {
            return None;
        }
        let payload_start = GECKO_HEADER_LEN + pad_len;
        if payload_start > data.len() {
            return None;
        }
        self.accept_chunk(peer, msg_id, chunk_idx, total_chunks, &data[payload_start..])
    }

    fn overhead(&self) -> usize {
        SALAMANDER_SALT_LEN
    }

    fn one_to_one(&self) -> bool {
        false
    }
}

/// Hysteria v1 `XPlus` SHA-256 XOR datagram obfuscator (`xplus.go` parity).
#[derive(Clone, Debug)]
pub struct XPlusCodec {
    key: Vec<u8>,
}

impl XPlusCodec {
    pub fn new(key: impl Into<Vec<u8>>) -> Self {
        Self { key: key.into() }
    }
}

impl PacketCodec for XPlusCodec {
    fn encode(&self, plain: &[u8]) -> Vec<Vec<u8>> {
        if plain.is_empty() {
            return Vec::new();
        }
        let mut salt = [0u8; XPLUS_SALT_LEN];
        rand::thread_rng().fill_bytes(&mut salt);
        let mut h = Sha256::new();
        h.update(&self.key);
        h.update(salt);
        let digest: [u8; 32] = h.finalize().into();

        let mut out = Vec::with_capacity(XPLUS_SALT_LEN + plain.len());
        out.extend_from_slice(&salt);
        for (i, &b) in plain.iter().enumerate() {
            out.push(b ^ digest[i % 32]);
        }
        vec![out]
    }

    fn decode(&self, wire: &[u8], _peer: SocketAddr) -> Option<Vec<u8>> {
        if wire.len() <= XPLUS_SALT_LEN {
            return None;
        }
        let salt = &wire[..XPLUS_SALT_LEN];
        let mut h = Sha256::new();
        h.update(&self.key);
        h.update(salt);
        let digest: [u8; 32] = h.finalize().into();

        let body = &wire[XPLUS_SALT_LEN..];
        let mut out = Vec::with_capacity(body.len());
        for (i, &b) in body.iter().enumerate() {
            out.push(b ^ digest[i % 32]);
        }
        Some(out)
    }

    fn overhead(&self) -> usize {
        XPLUS_SALT_LEN
    }
}

// ============================================================================
// RFC 9000 QUIC Variable-Length Integer Helpers
// ============================================================================

pub const MAX_VARINT_1: u64 = 63;
pub const MAX_VARINT_2: u64 = 16_383;
pub const MAX_VARINT_4: u64 = 1_073_741_823;
pub const MAX_VARINT_8: u64 = 4_611_686_018_427_387_903;

#[inline]
pub const fn varint_len(v: u64) -> usize {
    if v <= MAX_VARINT_1 {
        1
    } else if v <= MAX_VARINT_2 {
        2
    } else if v <= MAX_VARINT_4 {
        4
    } else {
        8
    }
}

pub fn append_varint(dst: &mut Vec<u8>, v: u64) -> io::Result<()> {
    if v <= MAX_VARINT_1 {
        dst.push(v as u8);
    } else if v <= MAX_VARINT_2 {
        dst.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v <= MAX_VARINT_4 {
        dst.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    } else if v <= MAX_VARINT_8 {
        dst.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes());
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "quic varint overflow (> 62 bits)",
        ));
    }
    Ok(())
}

pub fn write_varint<W: Write>(writer: &mut W, v: u64) -> io::Result<()> {
    let mut tmp = Vec::with_capacity(8);
    append_varint(&mut tmp, v)?;
    writer.write_all(&tmp)
}

pub fn read_varint<R: Read>(reader: &mut R) -> io::Result<u64> {
    let mut b0 = [0u8; 1];
    reader.read_exact(&mut b0)?;
    let prefix = b0[0] >> 6;
    let first = u64::from(b0[0] & 0x3f);
    match prefix {
        0 => Ok(first),
        1 => {
            let mut rest = [0u8; 1];
            reader.read_exact(&mut rest)?;
            Ok((first << 8) | u64::from(rest[0]))
        }
        2 => {
            let mut rest = [0u8; 3];
            reader.read_exact(&mut rest)?;
            Ok((first << 24)
                | (u64::from(rest[0]) << 16)
                | (u64::from(rest[1]) << 8)
                | u64::from(rest[2]))
        }
        _ => {
            let mut rest = [0u8; 7];
            reader.read_exact(&mut rest)?;
            let mut v = first;
            for b in rest {
                v = (v << 8) | u64::from(b);
            }
            Ok(v)
        }
    }
}

pub async fn read_varint_async<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<u64> {
    let b0 = reader.read_u8().await?;
    let prefix = b0 >> 6;
    let first = u64::from(b0 & 0x3f);
    match prefix {
        0 => Ok(first),
        1 => {
            let b1 = reader.read_u8().await?;
            Ok((first << 8) | u64::from(b1))
        }
        2 => {
            let mut rest = [0u8; 3];
            reader.read_exact(&mut rest).await?;
            Ok((first << 24)
                | (u64::from(rest[0]) << 16)
                | (u64::from(rest[1]) << 8)
                | u64::from(rest[2]))
        }
        _ => {
            let mut rest = [0u8; 7];
            reader.read_exact(&mut rest).await?;
            let mut v = first;
            for b in rest {
                v = (v << 8) | u64::from(b);
            }
            Ok(v)
        }
    }
}

pub fn append_vstring(dst: &mut Vec<u8>, s: &str) -> io::Result<()> {
    append_varint(dst, s.len() as u64)?;
    dst.extend_from_slice(s.as_bytes());
    Ok(())
}

pub fn read_vstring<R: Read>(reader: &mut R, max_len: usize) -> io::Result<String> {
    let len = read_varint(reader)? as usize;
    if len > max_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "vstring exceeds max length",
        ));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

pub async fn read_vstring_async<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_len: usize,
) -> io::Result<String> {
    let len = read_varint_async(reader).await? as usize;
    if len > max_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "vstring exceeds max length",
        ));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}
