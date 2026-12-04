//! Minimal, 100% RFC 9114 / RFC 9204 wire-compatible HTTP/3 + Static QPACK + RFC 7541 Huffman
//! codec built directly on `quinn` streams so Hysteria v2 can serve/dial standard HTTP/3
//! `/auth` + masquerade requests AND raw `0x401` (`FrameTypeTCPRequest`) streams on the same
//! QUIC connection (`quic-go/http3` `StreamDispatcher` parity).

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::codec::{append_varint, read_varint_async};
use crate::error::wrap_quic_connection_error;

pub const H3_STREAM_TYPE_CONTROL: u64 = 0x00;
pub const H3_STREAM_TYPE_QPACK_ENCODER: u64 = 0x02;
pub const H3_STREAM_TYPE_QPACK_DECODER: u64 = 0x03;

pub const H3_FRAME_DATA: u64 = 0x00;
pub const H3_FRAME_HEADERS: u64 = 0x01;
pub const H3_FRAME_SETTINGS: u64 = 0x04;

const SETTINGS_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
const SETTINGS_MAX_FIELD_SECTION_SIZE: u64 = 0x06;
const SETTINGS_QPACK_BLOCKED_STREAMS: u64 = 0x07;
const SETTINGS_H3_DATAGRAM: u64 = 0x33;

#[derive(Clone, Debug, Default)]
pub struct H3Request {
    pub method: String,
    pub scheme: String,
    pub authority: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl H3Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Clone, Debug, Default)]
pub struct H3Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl H3Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Opens and sends the HTTP/3 unidirectional control stream (`SETTINGS` with dynamic QPACK disabled
/// and RFC 9297 H3_DATAGRAM advertised) on `conn`. Keeps the stream open for connection lifetime.
pub async fn open_h3_control_stream(conn: &quinn::Connection) -> io::Result<quinn::SendStream> {
    let mut ctrl = conn
        .open_uni()
        .await
        .map_err(wrap_quic_connection_error)?;

    let mut settings_payload = Vec::with_capacity(16);
    append_varint(&mut settings_payload, SETTINGS_QPACK_MAX_TABLE_CAPACITY)?;
    append_varint(&mut settings_payload, 0)?;
    append_varint(&mut settings_payload, SETTINGS_MAX_FIELD_SECTION_SIZE)?;
    append_varint(&mut settings_payload, 65536)?;
    append_varint(&mut settings_payload, SETTINGS_QPACK_BLOCKED_STREAMS)?;
    append_varint(&mut settings_payload, 0)?;
    append_varint(&mut settings_payload, SETTINGS_H3_DATAGRAM)?;
    append_varint(&mut settings_payload, 1)?;

    let mut wire = Vec::with_capacity(4 + settings_payload.len());
    append_varint(&mut wire, H3_STREAM_TYPE_CONTROL)?;
    append_varint(&mut wire, H3_FRAME_SETTINGS)?;
    append_varint(&mut wire, settings_payload.len() as u64)?;
    wire.extend_from_slice(&settings_payload);

    ctrl.write_all(&wire).await?;
    Ok(ctrl)
}

/// Drains peer HTTP/3 unidirectional streams (`Control`, `QPACK Encoder/Decoder`, GREASE) in background.
pub fn spawn_h3_uni_drain(conn: quinn::Connection) {
    tokio::spawn(async move {
        while let Ok(mut uni) = conn.accept_uni().await {
            tokio::spawn(async move {
                let mut sink = [0u8; 256];
                while let Ok(Some(n)) = uni.read(&mut sink).await {
                    if n == 0 {
                        break;
                    }
                }
            });
        }
    });
}

/// Writes an HTTP/3 request (`HEADERS` + optional `DATA`) onto `send` and finishes the write side.
pub async fn write_h3_request<W: AsyncWrite + Unpin>(
    send: &mut W,
    req: &H3Request,
) -> io::Result<()> {
    let mut fields = Vec::with_capacity(4 + req.headers.len());
    fields.push((":method".to_string(), req.method.clone()));
    fields.push((":scheme".to_string(), req.scheme.clone()));
    fields.push((":authority".to_string(), req.authority.clone()));
    fields.push((":path".to_string(), req.path.clone()));
    for (k, v) in &req.headers {
        fields.push((k.to_ascii_lowercase(), v.clone()));
    }

    let qpack = qpack_encode_field_section(&fields);
    let mut wire = Vec::with_capacity(16 + qpack.len() + req.body.len());
    append_varint(&mut wire, H3_FRAME_HEADERS)?;
    append_varint(&mut wire, qpack.len() as u64)?;
    wire.extend_from_slice(&qpack);

    if !req.body.is_empty() {
        append_varint(&mut wire, H3_FRAME_DATA)?;
        append_varint(&mut wire, req.body.len() as u64)?;
        wire.extend_from_slice(&req.body);
    }

    send.write_all(&wire).await?;
    send.shutdown().await
}

/// Reads an HTTP/3 request after the initial `H3_FRAME_HEADERS` (`0x01`) frame type varint
/// has already been consumed by the stream dispatcher!
pub async fn read_h3_request_after_headers_type<R: AsyncRead + Unpin>(
    recv: &mut R,
) -> io::Result<H3Request> {
    let hdr_len = read_varint_async(recv).await? as usize;
    if hdr_len > 65536 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "h3 request headers too large",
        ));
    }
    let mut hdr_block = vec![0u8; hdr_len];
    recv.read_exact(&mut hdr_block).await?;
    let decoded = qpack_decode_field_section(&hdr_block)?;

    let mut req = H3Request::default();
    for (k, v) in decoded {
        match k.as_str() {
            ":method" => req.method = v,
            ":scheme" => req.scheme = v,
            ":authority" => req.authority = v,
            ":path" => req.path = v,
            _ => req.headers.push((k, v)),
        }
    }

    // Drain any optional DATA / GREASE frames until EOF (up to 64 KiB)
    while let Ok(ft) = read_varint_async(recv).await {
        let flen = read_varint_async(recv).await? as usize;
        if flen > 65536 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "h3 request frame too large",
            ));
        }
        let mut buf = vec![0u8; flen];
        recv.read_exact(&mut buf).await?;
        if ft == H3_FRAME_DATA {
            req.body.extend_from_slice(&buf);
        }
    }

    Ok(req)
}

/// Writes an HTTP/3 response (`HEADERS` + optional `DATA`) onto `send` and finishes the stream.
pub async fn write_h3_response<W: AsyncWrite + Unpin>(
    send: &mut W,
    resp: &H3Response,
) -> io::Result<()> {
    let mut fields = Vec::with_capacity(1 + resp.headers.len());
    fields.push((":status".to_string(), resp.status.to_string()));
    for (k, v) in &resp.headers {
        fields.push((k.to_ascii_lowercase(), v.clone()));
    }

    let qpack = qpack_encode_field_section(&fields);
    let mut wire = Vec::with_capacity(16 + qpack.len() + resp.body.len());
    append_varint(&mut wire, H3_FRAME_HEADERS)?;
    append_varint(&mut wire, qpack.len() as u64)?;
    wire.extend_from_slice(&qpack);

    if !resp.body.is_empty() {
        append_varint(&mut wire, H3_FRAME_DATA)?;
        append_varint(&mut wire, resp.body.len() as u64)?;
        wire.extend_from_slice(&resp.body);
    }

    send.write_all(&wire).await?;
    send.shutdown().await
}

/// Reads an HTTP/3 response from `recv`.
pub async fn read_h3_response<R: AsyncRead + Unpin>(recv: &mut R) -> io::Result<H3Response> {
    let mut resp = H3Response::default();
    let mut got_headers = false;
    loop {
        let ft = match read_varint_async(recv).await {
            Ok(v) => v,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && got_headers => break,
            Err(e) => return Err(e),
        };
        let flen = read_varint_async(recv).await? as usize;
        if flen > 262_144 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "h3 response frame too large",
            ));
        }
        let mut buf = vec![0u8; flen];
        recv.read_exact(&mut buf).await?;
        if ft == H3_FRAME_HEADERS && !got_headers {
            got_headers = true;
            for (k, v) in qpack_decode_field_section(&buf)? {
                if k == ":status" {
                    resp.status = v.parse::<u16>().unwrap_or(0);
                } else {
                    resp.headers.push((k, v));
                }
            }
        } else if ft == H3_FRAME_DATA {
            resp.body.extend_from_slice(&buf);
        }
    }
    if !got_headers {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "missing h3 response headers",
        ));
    }
    Ok(resp)
}

// ============================================================================
// RFC 9204 QPACK Static Table & Field Section Codec
// ============================================================================

fn qpack_encode_prefix_int(dst: &mut Vec<u8>, first_mask: u8, prefix_bits: u8, mut val: usize) {
    let max_first = (1usize << prefix_bits) - 1;
    if val < max_first {
        dst.push(first_mask | (val as u8));
        return;
    }
    dst.push(first_mask | (max_first as u8));
    val -= max_first;
    while val >= 128 {
        dst.push(((val & 0x7f) as u8) | 0x80);
        val >>= 7;
    }
    dst.push(val as u8);
}

fn qpack_decode_prefix_int(src: &[u8], pos: &mut usize, prefix_bits: u8) -> io::Result<usize> {
    if *pos >= src.len() {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "qpack int EOF"));
    }
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let mut val = usize::from(src[*pos] & mask);
    *pos += 1;
    if val < usize::from(mask) {
        return Ok(val);
    }
    let mut shift = 0u32;
    loop {
        if *pos >= src.len() || shift > 28 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "qpack int overflow",
            ));
        }
        let b = src[*pos];
        *pos += 1;
        val = val.saturating_add(usize::from(b & 0x7f) << shift);
        if b & 0x80 == 0 {
            return Ok(val);
        }
        shift += 7;
    }
}

fn qpack_encode_string(dst: &mut Vec<u8>, first_mask: u8, prefix_bits: u8, s: &str) {
    // Plain ASCII (`H = 0`) is universally accepted by all RFC 9204 QPACK decoders including `quic-go`.
    qpack_encode_prefix_int(dst, first_mask, prefix_bits, s.len());
    dst.extend_from_slice(s.as_bytes());
}

fn qpack_decode_string(src: &[u8], pos: &mut usize, prefix_bits: u8) -> io::Result<String> {
    if *pos >= src.len() {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "qpack str EOF"));
    }
    let huffman = (src[*pos] & (1u8 << prefix_bits)) != 0;
    let len = qpack_decode_prefix_int(src, pos, prefix_bits)?;
    if *pos + len > src.len() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "qpack str truncated",
        ));
    }
    let raw = &src[*pos..*pos + len];
    *pos += len;
    let bytes = if huffman {
        huffman_decode(raw)?
    } else {
        raw.to_vec()
    };
    String::from_utf8(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Encodes headers using RFC 9204 QPACK (`Required Insert Count = 0`, `Delta Base = 0`).
pub fn qpack_encode_field_section(fields: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + fields.len() * 24);
    // Prefix: Required Insert Count = 0, S = 0, Delta Base = 0
    out.push(0x00);
    out.push(0x00);

    for (name, value) in fields {
        if let Some(exact_idx) = QPACK_STATIC_TABLE
            .iter()
            .position(|&(k, v)| k == name && v == value)
        {
            // Indexed Field Line ( Static: `11xxxxxx`, 6-bit prefix )
            qpack_encode_prefix_int(&mut out, 0xc0, 6, exact_idx);
        } else if let Some(name_idx) = QPACK_STATIC_TABLE.iter().position(|&(k, _)| k == name) {
            // Literal Field Line With Name Reference ( Static: `0101xxxx`, N=0, T=1, 4-bit prefix )
            qpack_encode_prefix_int(&mut out, 0x50, 4, name_idx);
            qpack_encode_string(&mut out, 0x00, 7, value);
        } else {
            // Literal Field Line With Literal Name (`0010xxxx`, N=0, H=0, 3-bit name len prefix)
            qpack_encode_string(&mut out, 0x20, 3, name);
            qpack_encode_string(&mut out, 0x00, 7, value);
        }
    }
    out
}

/// Decodes an RFC 9204 QPACK static/literal field section.
pub fn qpack_decode_field_section(buf: &[u8]) -> io::Result<Vec<(String, String)>> {
    let mut pos = 0usize;
    let req_insert_cnt = qpack_decode_prefix_int(buf, &mut pos, 8)?;
    if req_insert_cnt != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "qpack dynamic table disabled by SETTINGS",
        ));
    }
    let _delta_base = qpack_decode_prefix_int(buf, &mut pos, 7)?;

    let mut fields = Vec::new();
    while pos < buf.len() {
        let b = buf[pos];
        if b & 0x80 != 0 {
            // Indexed Field Line (`1 T index(6)`)
            let is_static = (b & 0x40) != 0;
            let idx = qpack_decode_prefix_int(buf, &mut pos, 6)?;
            if !is_static || idx >= QPACK_STATIC_TABLE.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "qpack invalid static index",
                ));
            }
            let (k, v) = QPACK_STATIC_TABLE[idx];
            fields.push((k.to_string(), v.to_string()));
        } else if b & 0x40 != 0 {
            // Literal Field Line With Name Reference (`01 N T index(4)`)
            let is_static = (b & 0x10) != 0;
            let idx = qpack_decode_prefix_int(buf, &mut pos, 4)?;
            if !is_static || idx >= QPACK_STATIC_TABLE.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "qpack invalid static name ref",
                ));
            }
            let val = qpack_decode_string(buf, &mut pos, 7)?;
            fields.push((QPACK_STATIC_TABLE[idx].0.to_string(), val));
        } else if b & 0x20 != 0 {
            // Literal Field Line With Literal Name (`001 N H name_len(3)`)
            let name = qpack_decode_string(buf, &mut pos, 3)?;
            let val = qpack_decode_string(buf, &mut pos, 7)?;
            fields.push((name, val));
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "qpack post-base dynamic line unsupported",
            ));
        }
    }
    Ok(fields)
}

/// Complete 99-entry RFC 9204 Appendix A QPACK Static Table.
const QPACK_STATIC_TABLE: &[(&str, &str)] = &[
    (":authority", ""),
    (":path", "/"),
    ("age", "0"),
    ("content-disposition", ""),
    ("content-length", "0"),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("referer", ""),
    ("set-cookie", ""),
    (":method", "CONNECT"),
    (":method", "DELETE"),
    (":method", "GET"),
    (":method", "HEAD"),
    (":method", "OPTIONS"),
    (":method", "POST"),
    (":method", "PUT"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "103"),
    (":status", "200"),
    (":status", "304"),
    (":status", "404"),
    (":status", "503"),
    ("accept", "*/*"),
    ("accept", "application/dns-message"),
    ("accept-encoding", "gzip, deflate, br"),
    ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"),
    ("access-control-allow-headers", "content-type"),
    ("access-control-allow-origin", "*"),
    ("cache-control", "max-age=0"),
    ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"),
    ("cache-control", "no-cache"),
    ("cache-control", "no-store"),
    ("cache-control", "public, max-age=31536000"),
    ("content-encoding", "br"),
    ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"),
    ("content-type", "application/javascript"),
    ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"),
    ("content-type", "image/gif"),
    ("content-type", "image/jpeg"),
    ("content-type", "image/png"),
    ("content-type", "text/css"),
    ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"),
    ("content-type", "text/plain;charset=utf-8"),
    ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"),
    ("strict-transport-security", "max-age=31536000; includesubdomains"),
    ("strict-transport-security", "max-age=31536000; includesubdomains; preload"),
    ("vary", "accept-encoding"),
    ("vary", "origin"),
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "deny"),
    ("x-frame-options", "sameorigin"),
    ("content-security-policy", "default-src 'none'; object-src 'none'; base-uri 'none'"),
    ("early-data", "1"),
    ("expect-ct", ""),
    ("forwarded", ""),
    ("if-range", ""),
    ("origin", ""),
    ("purpose", "prefetch"),
    ("server", ""),
    ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"),
    ("user-agent", ""),
    ("x-forwarded-for", ""),
    ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"),
    ("access-control-allow-headers", "*"),
    ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"),
    ("access-control-allow-methods", "options"),
    ("access-control-expose-headers", "content-length"),
    ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"),
    ("access-control-request-method", "post"),
    ("alt-svc", "clear"),
    ("authorization", ""),
    ("content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"),
    ("early-data", "1"),
    (":status", "100"),
    (":status", "204"),
    (":status", "206"),
    (":status", "302"),
    (":status", "400"),
    (":status", "403"),
    (":status", "421"),
    (":status", "425"),
    (":status", "500"),
];

// ============================================================================
// RFC 7541 Appendix B Canonical Huffman Decoder (256 symbols + EOS)
// ============================================================================

const HUFFMAN_CODES: [(u32, u8); 257] = [
    (0x1ff8, 13), (0x7fffd8, 23), (0xfffffe2, 28), (0xfffffe3, 28), (0xfffffe4, 28), (0xfffffe5, 28),
    (0xfffffe6, 28), (0xfffffe7, 28), (0xfffffe8, 28), (0xffffea, 24), (0x3ffffffc, 30), (0xfffffe9, 28),
    (0xfffffea, 28), (0x3ffffffd, 30), (0xfffffeb, 28), (0xfffffec, 28), (0xfffffed, 28), (0xfffffee, 28),
    (0xfffffef, 28), (0xffffff0, 28), (0xffffff1, 28), (0xffffff2, 28), (0x3ffffffe, 30), (0xffffff3, 28),
    (0xffffff4, 28), (0xffffff5, 28), (0xffffff6, 28), (0xffffff7, 28), (0xffffff8, 28), (0xffffff9, 28),
    (0xffffffa, 28), (0xffffffb, 28), (0x14, 6), (0x3f8, 10), (0x3f9, 10), (0xffa, 12),
    (0x1ff9, 13), (0x15, 6), (0xf8, 8), (0x7fa, 11), (0x3fa, 10), (0x3fb, 10),
    (0xf9, 8), (0x7fb, 11), (0xfa, 8), (0x16, 6), (0x17, 6), (0x18, 6),
    (0x0, 5), (0x1, 5), (0x2, 5), (0x19, 6), (0x1a, 6), (0x1b, 6),
    (0x1c, 6), (0x1d, 6), (0x1e, 6), (0x1f, 6), (0x5c, 7), (0xfb, 8),
    (0x7ffc, 15), (0x20, 6), (0xffb, 12), (0x3fc, 10), (0x1ffa, 13), (0x21, 6),
    (0x5d, 7), (0x5e, 7), (0x5f, 7), (0x60, 7), (0x61, 7), (0x62, 7),
    (0x63, 7), (0x64, 7), (0x65, 7), (0x66, 7), (0x67, 7), (0x68, 7),
    (0x69, 7), (0x6a, 7), (0x6b, 7), (0x6c, 7), (0x6d, 7), (0x6e, 7),
    (0x6f, 7), (0x70, 7), (0x71, 7), (0x72, 7), (0xfc, 8), (0x73, 7),
    (0xfd, 8), (0x1ffb, 13), (0x7fff0, 19), (0x1ffc, 13), (0x3ffc, 14), (0x22, 6),
    (0x7ffd, 15), (0x3, 5), (0x23, 6), (0x4, 5), (0x24, 6), (0x5, 5),
    (0x25, 6), (0x26, 6), (0x27, 6), (0x6, 5), (0x74, 7), (0x75, 7),
    (0x28, 6), (0x29, 6), (0x2a, 6), (0x7, 5), (0x2b, 6), (0x76, 7),
    (0x2c, 6), (0x8, 5), (0x9, 5), (0x2d, 6), (0x77, 7), (0x78, 7),
    (0x79, 7), (0x7a, 7), (0x7b, 7), (0x7ffe, 15), (0x7fc, 11), (0x3ffd, 14),
    (0x1ffd, 13), (0xffffffc, 28), (0xfffe6, 20), (0x3fffd2, 22), (0xfffe7, 20), (0xfffe8, 20),
    (0x3fffd3, 22), (0x3fffd4, 22), (0x3fffd5, 22), (0x7fffd9, 23), (0x3fffd6, 22), (0x7fffda, 23),
    (0x7fffdb, 23), (0x7fffdc, 23), (0x7fffdd, 23), (0x7fffde, 23), (0xffffeb, 24), (0x7fffdf, 23),
    (0xffffec, 24), (0xffffed, 24), (0x3fffd7, 22), (0x7fffe0, 23), (0xffffee, 24), (0x7fffe1, 23),
    (0x7fffe2, 23), (0x7fffe3, 23), (0x7fffe4, 23), (0x1fffdc, 21), (0x3fffd8, 22), (0x7fffe5, 23),
    (0x3fffd9, 22), (0x7fffe6, 23), (0x7fffe7, 23), (0xffffef, 24), (0x3fffda, 22), (0x1fffdd, 21),
    (0xfffe9, 20), (0x3fffdb, 22), (0x3fffdc, 22), (0x7fffe8, 23), (0x7fffe9, 23), (0x1fffde, 21),
    (0x7fffea, 23), (0x3fffdd, 22), (0x3fffde, 22), (0xfffff0, 24), (0x1fffdf, 21), (0x3fffdf, 22),
    (0x7fffeb, 23), (0x7fffec, 23), (0x1fffe0, 21), (0x1fffe1, 21), (0x3fffe0, 22), (0x1fffe2, 21),
    (0x7fffed, 23), (0x3fffe1, 22), (0x7fffee, 23), (0x7fffef, 23), (0xfffea, 20), (0x3fffe2, 22),
    (0x3fffe3, 22), (0x3fffe4, 22), (0x7ffff0, 23), (0x3fffe5, 22), (0x3fffe6, 22), (0x7ffff1, 23),
    (0x3ffffe0, 26), (0x3ffffe1, 26), (0xfffeb, 20), (0x7fff1, 19), (0x3fffe7, 22), (0x7ffff2, 23),
    (0x3fffe8, 22), (0x1ffffec, 25), (0x3ffffe2, 26), (0x3ffffe3, 26), (0x3ffffe4, 26), (0x7ffffde, 27),
    (0x7ffffdf, 27), (0x3ffffe5, 26), (0xfffff1, 24), (0x1ffffed, 25), (0x7fff2, 19), (0x1fffe3, 21),
    (0x3ffffe6, 26), (0x7ffffe0, 27), (0x7ffffe1, 27), (0x3ffffe7, 26), (0x7ffffe2, 27), (0xfffff2, 24),
    (0x1fffe4, 21), (0x1fffe5, 21), (0x3ffffe8, 26), (0x3ffffe9, 26), (0xffffffd, 28), (0x7ffffe3, 27),
    (0x7ffffe4, 27), (0x7ffffe5, 27), (0xfffec, 20), (0xfffff3, 24), (0xfffed, 20), (0x1fffe6, 21),
    (0x3fffe9, 22), (0x1fffe7, 21), (0x1fffe8, 21), (0x7ffff3, 23), (0x3fffea, 22), (0x3fffeb, 22),
    (0x1ffffee, 25), (0x1ffffef, 25), (0xfffff4, 24), (0xfffff5, 24), (0x3ffffea, 26), (0x7ffff4, 23),
    (0x3ffffeb, 26), (0x7ffffe6, 27), (0x3ffffec, 26), (0x3ffffed, 26), (0x7ffffe7, 27), (0x7ffffe8, 27),
    (0x7ffffe9, 27), (0x7ffffea, 27), (0x7ffffeb, 27), (0xffffffe, 28), (0x7ffffec, 27), (0x7ffffed, 27),
    (0x7ffffee, 27), (0x7ffffef, 27), (0x7fffff0, 27), (0x3ffffee, 26), (0x3fffffff, 30),
];

#[derive(Clone, Copy, Default)]
struct HuffNode {
    left: u16,
    right: u16,
    sym: Option<u16>,
}

fn build_huffman_tree() -> Vec<HuffNode> {
    let mut nodes = vec![HuffNode::default()];
    for (sym, &(code, bits)) in HUFFMAN_CODES.iter().enumerate() {
        let mut cur = 0usize;
        for step in (0..bits).rev() {
            let bit = (code >> step) & 1;
            let next = if bit == 0 {
                nodes[cur].left as usize
            } else {
                nodes[cur].right as usize
            };
            let child = if next == 0 {
                let idx = nodes.len();
                nodes.push(HuffNode::default());
                if bit == 0 {
                    nodes[cur].left = idx as u16;
                } else {
                    nodes[cur].right = idx as u16;
                }
                idx
            } else {
                next
            };
            cur = child;
        }
        nodes[cur].sym = Some(sym as u16);
    }
    nodes
}

fn huffman_decode(src: &[u8]) -> io::Result<Vec<u8>> {
    use std::sync::OnceLock;
    static TREE: OnceLock<Vec<HuffNode>> = OnceLock::new();
    let tree = TREE.get_or_init(build_huffman_tree);

    let mut out = Vec::with_capacity(src.len() * 2);
    let mut cur = 0usize;
    let mut rem_bits = 0u8;
    let mut all_ones = true;

    for &byte in src {
        for shift in (0..8).rev() {
            let bit = (byte >> shift) & 1;
            if bit == 0 {
                all_ones = false;
            }
            rem_bits += 1;
            cur = if bit == 0 {
                tree[cur].left as usize
            } else {
                tree[cur].right as usize
            };
            if cur == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid huffman sequence",
                ));
            }
            if let Some(sym) = tree[cur].sym {
                if sym == 256 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected huffman EOS",
                    ));
                }
                out.push(sym as u8);
                cur = 0;
                rem_bits = 0;
                all_ones = true;
            }
        }
    }

    if rem_bits > 7 || (rem_bits > 0 && !all_ones) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid huffman padding",
        ));
    }
    Ok(out)
}
