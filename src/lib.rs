#![forbid(unsafe_code)]

//! `sing-quic`: Pure-Rust Tokio async QUIC transport and protocol crate for `hiddify-sing-box`.
//!
//! Provides:
//! - Abstract `QuicPacketSocket` (`quinn::AsyncUdpSocket`) running over any `sing::ArcPacketConn`
//!   (OS UDP socket, chained Shadowsocks/SOCKS5/WireGuard detour, or `PortHopPacketConn`).
//! - Wire datagram obfuscators: `SalamanderCodec` (BLAKE2b-256 XOR), `GeckoCodec` (Long-Header
//!   `2..=8` chunk fragmenter + random padding + Salamander), and `XPlusCodec` (SHA-256 XOR).
//! - Congestion controllers: `SwitchableBrutalFactory` (`BrutalRateHandle` runtime negotiation
//!   over 5-second rolling ACK-rate slots + BBR fallback) and `CongestionName` (`Cubic`/`Bbr`/`NewReno`).
//! - **Hysteria v2** (`Hysteria2Client` & `Hysteria2Service`) with HTTP/3 static-QPACK/Huffman
//!   `/auth` + masquerade + raw `0x401` TCP streams + fragmented QUIC datagram UDP.
//! - **Realm** (`StunMessage`, `PunchMetadata`, symmetric NAT port prediction, `punch_peer`,
//!   `ServerPunchInterceptor`, and HTTP/SSE `RealmControlClient`).
//! - **TUIC v5** (`TuicClient` & `TuicService`) with RFC 5705 `export_keying_material`, TCP streams,
//!   and both `native` (QUIC datagram) and `quic` (unidirectional stream) UDP relay modes.
//! - **Hysteria v1** (`HysteriaClient` & `HysteriaService`) protocol v3 client & server.
//! - **V2Ray QUIC** (`QuicTransportClient` & `QuicTransportServer`) raw stream multiplexer.

pub mod codec;
pub mod congestion;
pub mod error;
pub mod h3_lite;
pub mod hysteria;
pub mod hysteria2;
pub mod realm;
pub mod socket;
pub mod tuic;
pub mod v2ray_quic;

pub use codec::{
    GECKO_DEFAULT_MAX_PACKET_SIZE, GECKO_DEFAULT_MIN_PACKET_SIZE, GECKO_MAX_ON_WIRE_SIZE,
    GeckoCodec, OBFS_TYPE_GECKO, OBFS_TYPE_SALAMANDER, PacketCodec, SalamanderCodec, XPlusCodec,
};
pub use congestion::{
    BrutalRateHandle, CongestionName, MBPS_TO_BPS, MIN_SPEED_BPS, SwitchableBrutalFactory,
};
pub use error::{
    H3_ERR_NO_ERROR, H3_ERR_REQUEST_CANCELLED, QuicClosedError, is_benign_connection_close,
    is_benign_h3_error_code, is_quic_closed_error, is_quic_eof_error, wrap_quic_connection_error,
    wrap_quic_io_error, wrap_quic_read_error, wrap_quic_read_poll, wrap_quic_write_error,
};
pub use hysteria::{
    HYSTERIA_DEFAULT_ALPN, HysteriaClient, HysteriaClientOptions, HysteriaService,
    HysteriaServiceOptions,
};
pub use hysteria2::{
    FRAME_TYPE_TCP_REQUEST, Hysteria2Client, Hysteria2ClientOptions, Hysteria2Obfs,
    Hysteria2Service, Hysteria2ServiceOptions, MAX_UDP_SIZE, MasqueradeHandler, QuicServerHandler,
    STATUS_AUTH_OK, StaticMasquerade,
};
pub use realm::{
    PUNCH_ACK, PUNCH_HELLO, PunchMetadata, PunchResult, RealmConnectResponse, RealmControlClient,
    RealmRegistration, ServerPunchInterceptor, StunMessage, candidate_punch_addrs,
    decode_punch_packet, encode_punch_packet, parse_sse_punch_block, punch_peer,
    stun_discover_address,
};
pub use socket::{
    PortHopPacketConn, QuicBiStream, QuicOptions, QuicPacketSocket, parse_port_ranges,
    quinn_client_config, quinn_server_config,
};
pub use tuic::{TUIC_VERSION, TuicClient, TuicClientOptions, TuicService, TuicServiceOptions};
pub use v2ray_quic::{QuicTransportClient, QuicTransportServer};
