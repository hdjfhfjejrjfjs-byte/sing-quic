use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use sing::tls::{RustlsClientConnector, RustlsServerAcceptor, TlsClientOptions, TlsServerOptions};
use sing::{ArcPacketConn, BoxStream, CancelToken, Dialer, PacketBuf, Socksaddr, SystemDialer};
use sing_quic::{
    GeckoCodec, H3_ERR_NO_ERROR, H3_ERR_REQUEST_CANCELLED, Hysteria2Client, Hysteria2ClientOptions,
    Hysteria2Obfs, Hysteria2Service, Hysteria2ServiceOptions, HysteriaClient,
    HysteriaClientOptions, HysteriaService, HysteriaServiceOptions, PacketCodec, PunchMetadata,
    QuicOptions, QuicServerHandler, QuicTransportClient, QuicTransportServer, SalamanderCodec,
    StaticMasquerade, StunMessage, TuicClient, TuicClientOptions, TuicService, TuicServiceOptions,
    XPlusCodec, candidate_punch_addrs, is_quic_closed_error, is_quic_eof_error,
    parse_sse_punch_block, punch_peer, wrap_quic_connection_error, wrap_quic_io_error,
    wrap_quic_read_error, wrap_quic_write_error,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

fn generate_test_tls_configs() -> (rustls::ClientConfig, rustls::ServerConfig) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_pem = cert.cert.pem().into_bytes();
    let key_pem = cert.key_pair.serialize_pem().into_bytes();

    let client_conn = RustlsClientConnector::new(TlsClientOptions {
        server_name: "localhost".to_string(),
        root_pem_certs: vec![cert_pem.clone()],
        ..Default::default()
    })
    .unwrap();
    let server_acc = RustlsServerAcceptor::new(TlsServerOptions {
        cert_pem,
        key_pem,
        ..Default::default()
    })
    .unwrap();
    ((*client_conn.rustls_config()).clone(), (*server_acc.rustls_config()).clone())
}

struct EchoQuicHandler<U = ()> {
    users: Mutex<Vec<Option<U>>>,
}

impl<U> EchoQuicHandler<U> {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            users: Mutex::new(Vec::new()),
        })
    }
}

#[async_trait]
impl<U: Clone + Send + Sync + 'static> QuicServerHandler<U> for EchoQuicHandler<U> {
    async fn on_tcp_stream(
        &self,
        _cancel: CancelToken,
        mut stream: BoxStream,
        _source: Socksaddr,
        destination: Socksaddr,
        user: Option<U>,
    ) -> io::Result<()> {
        self.users.lock().push(user);
        let tag = format!("[quic-tcp={destination}]");
        stream.write_all(tag.as_bytes()).await?;
        stream.flush().await?;

        let mut buf = [0u8; 4096];
        loop {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            stream.write_all(&buf[..n]).await?;
            stream.flush().await?;
        }
        let _ = stream.shutdown().await;
        Ok(())
    }

    async fn on_udp_session(
        &self,
        cancel: CancelToken,
        conn: ArcPacketConn,
        _source: Socksaddr,
        _destination: Socksaddr,
        user: Option<U>,
    ) {
        self.users.lock().push(user);
        loop {
            let mut pkt = PacketBuf::with_size(65535);
            let dst = tokio::select! {
                _ = cancel.cancelled() => break,
                res = conn.read_packet(&mut pkt) => match res {
                    Ok(d) => d,
                    Err(_) => break,
                }
            };
            let mut reply = format!("[quic-udp={dst}]").into_bytes();
            reply.extend_from_slice(pkt.bytes());
            if conn.write_packet(PacketBuf::from(reply), &dst).await.is_err() {
                break;
            }
        }
    }
}

#[test]
fn test_h_quic_codecs_gecko_out_of_order_salamander_and_xplus() {
    let peer: SocketAddr = "127.0.0.1:4433".parse().unwrap();

    // Salamander
    let sal = SalamanderCodec::new(b"salamander-secret".to_vec());
    let plain_short = vec![0x42, 1, 2, 3, 4, 5, 6, 7];
    let enc = sal.encode(&plain_short);
    assert_eq!(enc.len(), 1);
    assert_eq!(sal.decode(&enc[0], peer).unwrap(), plain_short);

    // Gecko: Long-Header (`0x80` bit set) splits into 2..=8 chunks and reassembles out-of-order!
    let gecko = GeckoCodec::new(b"gecko-secret".to_vec(), 512, 1200).unwrap();
    let mut long_hdr = vec![0xc3u8]; // QUIC Initial Long Header
    long_hdr.extend((0..1200).map(|i| (i % 251) as u8));
    let mut frags = gecko.encode(&long_hdr);
    assert!((2..=8).contains(&frags.len()));
    frags.reverse(); // Deliberate out-of-order delivery!
    let mut reassembled = None;
    for (idx, f) in frags.iter().enumerate() {
        assert!((512..=1200).contains(&f.len()));
        let res = gecko.decode(f, peer);
        if idx < frags.len() - 1 {
            assert!(res.is_none());
        } else {
            reassembled = res;
        }
    }
    assert_eq!(reassembled.unwrap(), long_hdr);

    // XPlus
    let xplus = XPlusCodec::new(b"xplus-key".to_vec());
    let xp_enc = xplus.encode(&plain_short);
    assert_eq!(xplus.decode(&xp_enc[0], peer).unwrap(), plain_short);
}

#[tokio::test]
async fn test_h_hysteria2_gecko_brutal_masquerade_and_fragmented_udp() {
    let cancel = CancelToken::new();
    let (client_tls, server_tls) = generate_test_tls_configs();
    let dialer: Arc<dyn Dialer> = Arc::new(SystemDialer::default());

    for obfs in [
        Some(Hysteria2Obfs::Gecko {
            password: "gecko-e2e-password".to_string(),
            min_packet_size: 512,
            max_packet_size: 1200,
        }),
        Some(Hysteria2Obfs::Salamander {
            password: "salamander-e2e-password".to_string(),
        }),
    ] {
        let srv_udp: ArcPacketConn = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let srv_addr = srv_udp.local_addr().unwrap();

        let handler = EchoQuicHandler::<String>::new();
        let svc = Hysteria2Service::new(
            Hysteria2ServiceOptions {
                tls_config: server_tls.clone(),
                quic_options: QuicOptions::default(),
                send_bps: 100 * 125_000,
                receive_bps: 100 * 125_000,
                ignore_client_bandwidth: false,
                obfs: obfs.clone(),
                udp_disabled: false,
                udp_timeout: Duration::from_secs(60),
                masquerade: Some(Arc::new(StaticMasquerade {
                    status: 418,
                    headers: vec![("x-masq".to_string(), "teapot".to_string())],
                    body: b"masquerade-ok".to_vec(),
                })),
                punch_interceptor: None,
                parent_cancel: cancel.child(),
            },
            Arc::clone(&handler) as Arc<dyn QuicServerHandler<String>>,
        )
        .unwrap();
        svc.update_users(&["alice".to_string()], &["hy2-pass-alice".to_string()]);
        svc.start(srv_udp).unwrap();

        // 1. Wrong password triggers HTTP/3 masquerade status 418 -> PermissionDenied!
        let bad_client = Hysteria2Client::new(Hysteria2ClientOptions {
            dialer: Arc::clone(&dialer),
            server_address: srv_addr.clone(),
            server_ports: Vec::new(),
            hop_interval: Duration::ZERO,
            hop_interval_max: Duration::ZERO,
            server_name: "localhost".to_string(),
            tls_config: client_tls.clone(),
            quic_options: QuicOptions::default(),
            password: "wrong-password".to_string(),
            send_bps: 50 * 125_000,
            receive_bps: 50 * 125_000,
            obfs: obfs.clone(),
            udp_disabled: false,
        })
        .unwrap();
        let err = bad_client
            .dial_stream(&cancel, Socksaddr::parse("1.1.1.1:443"))
            .await
            .err()
            .expect("bad password must trigger masquerade error");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("418"));
        bad_client.close().await;

        // 2. Authenticated client with port-hopping + Brutal + TCP + fragmented 3000B UDP!
        let port_str = srv_addr.port.to_string();
        let client = Hysteria2Client::new(Hysteria2ClientOptions {
            dialer: Arc::clone(&dialer),
            server_address: srv_addr.clone(),
            server_ports: vec![format!("{port_str}-{port_str}")],
            hop_interval: Duration::from_millis(20),
            hop_interval_max: Duration::from_millis(40),
            server_name: "localhost".to_string(),
            tls_config: client_tls.clone(),
            quic_options: QuicOptions::default(),
            password: "hy2-pass-alice".to_string(),
            send_bps: 50 * 125_000,
            receive_bps: 50 * 125_000,
            obfs,
            udp_disabled: false,
        })
        .unwrap();

        let mut tcp = client
            .dial_stream(&cancel, Socksaddr::from_host_port("hy2.hiddify.com", 443))
            .await
            .unwrap();
        tcp.write_all(b"hello-hy2-gecko").await.unwrap();
        tcp.flush().await.unwrap();
        let expected = b"[quic-tcp=hy2.hiddify.com:443]hello-hy2-gecko";
        let mut got = vec![0u8; expected.len()];
        tcp.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, expected);
        drop(tcp);

        // 3000-byte UDP payload forces multi-datagram fragmentation & defragmentation!
        let udp = client.listen_packet(&cancel).await.unwrap();
        let big_udp: Vec<u8> = (0..3000).map(|i| (i % 239) as u8).collect();
        let target = Socksaddr::from_host_port("dns.google", 53);
        udp.write_packet(PacketBuf::from(big_udp.clone()), &target)
            .await
            .unwrap();
        let mut resp = PacketBuf::with_size(8192);
        let from = udp.read_packet(&mut resp).await.unwrap();
        assert_eq!(from, target);
        assert!(resp.bytes().starts_with(b"[quic-udp=dns.google:53]"));
        assert_eq!(&resp.bytes()[24..], big_udp.as_slice());

        client.close().await;
        svc.close();
    }
    cancel.cancel();
}

#[tokio::test]
async fn test_h_tuic_v5_native_and_quic_uni_stream_udp_modes() {
    let cancel = CancelToken::new();
    let (client_tls, server_tls) = generate_test_tls_configs();
    let dialer: Arc<dyn Dialer> = Arc::new(SystemDialer::default());
    let uuid = [0x55u8; 16];

    for udp_stream_mode in [false, true] {
        let srv_udp: ArcPacketConn = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let srv_addr = srv_udp.local_addr().unwrap();

        let handler = EchoQuicHandler::<String>::new();
        let svc = TuicService::new(
            TuicServiceOptions {
                tls_config: server_tls.clone(),
                quic_options: QuicOptions::default(),
                congestion_control: "bbr".to_string(),
                auth_timeout: Duration::from_secs(5),
                zero_rtt_handshake: false,
                heartbeat: Duration::from_secs(5),
                udp_timeout: Duration::from_secs(60),
                parent_cancel: cancel.child(),
            },
            Arc::clone(&handler) as Arc<dyn QuicServerHandler<String>>,
        )
        .unwrap();
        svc.update_users(
            &["tuic-user".to_string()],
            &[uuid],
            &["tuic-secret-pw".to_string()],
        );
        svc.start(srv_udp).unwrap();

        let client = TuicClient::new(TuicClientOptions {
            dialer: Arc::clone(&dialer),
            server_address: srv_addr,
            server_name: "localhost".to_string(),
            tls_config: client_tls.clone(),
            quic_options: QuicOptions::default(),
            uuid,
            password: "tuic-secret-pw".to_string(),
            congestion_control: "bbr".to_string(),
            udp_stream: udp_stream_mode,
            zero_rtt_handshake: false,
            heartbeat: Duration::from_secs(5),
        })
        .unwrap();

        let mut tcp = client
            .dial_stream(&cancel, Socksaddr::from_host_port("tuic.example.com", 8443))
            .await
            .unwrap();
        tcp.write_all(b"tuic-v5-payload").await.unwrap();
        tcp.flush().await.unwrap();
        let expected = b"[quic-tcp=tuic.example.com:8443]tuic-v5-payload";
        let mut got = vec![0u8; expected.len()];
        tcp.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, expected);
        drop(tcp);

        let udp = client.listen_packet(&cancel).await.unwrap();
        let payload: Vec<u8> = (0..2600).map(|i| (i % 199) as u8).collect();
        let dst = Socksaddr::parse("9.9.9.9:53");
        udp.write_packet(PacketBuf::from(payload.clone()), &dst)
            .await
            .unwrap();
        let mut rx = PacketBuf::with_size(8192);
        let from = udp.read_packet(&mut rx).await.unwrap();
        assert_eq!(from, dst);
        assert!(rx.bytes().starts_with(b"[quic-udp=9.9.9.9:53]"));
        assert_eq!(&rx.bytes()[21..], payload.as_slice());
        udp.close().await.unwrap();

        client.close().await;
        svc.close();
    }
    cancel.cancel();
}

#[tokio::test]
async fn test_h_hysteria_v1_xplus_and_v2ray_quic_transport() {
    let cancel = CancelToken::new();
    let (client_tls, server_tls) = generate_test_tls_configs();
    let dialer: Arc<dyn Dialer> = Arc::new(SystemDialer::default());

    // 1. Hysteria v1 + XPlus obfuscation
    let srv_udp: ArcPacketConn = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let srv_addr = srv_udp.local_addr().unwrap();
    let handler = EchoQuicHandler::<String>::new();
    let hy1_svc = HysteriaService::new(
        HysteriaServiceOptions {
            tls_config: server_tls.clone(),
            quic_options: QuicOptions::default(),
            send_bps: 50 * 125_000,
            receive_bps: 50 * 125_000,
            xplus_password: "xplus-obfs-password".to_string(),
            udp_disabled: false,
            udp_timeout: Duration::from_secs(60),
            parent_cancel: cancel.child(),
        },
        Arc::clone(&handler) as Arc<dyn QuicServerHandler<String>>,
    )
    .unwrap();
    hy1_svc.update_users(&["bob".to_string()], &["hy1-auth-token".to_string()]);
    hy1_svc.start(srv_udp).unwrap();

    let hy1_cli = HysteriaClient::new(HysteriaClientOptions {
        dialer: Arc::clone(&dialer),
        server_address: srv_addr,
        server_ports: Vec::new(),
        hop_interval: Duration::ZERO,
        server_name: "localhost".to_string(),
        tls_config: client_tls.clone(),
        quic_options: QuicOptions::default(),
        password: "hy1-auth-token".to_string(),
        xplus_password: "xplus-obfs-password".to_string(),
        send_bps: 20 * 125_000,
        receive_bps: 50 * 125_000,
        udp_disabled: false,
    })
    .unwrap();

    let mut s = hy1_cli
        .dial_stream(&cancel, Socksaddr::parse("1.1.1.1:80"))
        .await
        .unwrap();
    s.write_all(b"hy1-tcp").await.unwrap();
    s.flush().await.unwrap();
    let exp = b"[quic-tcp=1.1.1.1:80]hy1-tcp";
    let mut got = vec![0u8; exp.len()];
    s.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, exp);
    drop(s);

    let udp_dst = Socksaddr::parse("8.8.4.4:53");
    let u = hy1_cli.listen_packet(&cancel, &udp_dst).await.unwrap();
    u.write_packet(PacketBuf::from(b"hy1-udp".to_vec()), &udp_dst)
        .await
        .unwrap();
    let mut u_rx = PacketBuf::with_size(4096);
    let u_from = u.read_packet(&mut u_rx).await.unwrap();
    assert_eq!(u_from, udp_dst);
    assert_eq!(u_rx.bytes(), b"[quic-udp=8.8.4.4:53]hy1-udp");
    u.close().await.unwrap();
    hy1_cli.close().await;
    hy1_svc.close();

    // 2. V2Ray QUIC multiplexed stream transport
    let v2_udp: ArcPacketConn = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let v2_addr = v2_udp.local_addr().unwrap();
    let v2_srv = QuicTransportServer::new(
        &cancel,
        server_tls,
        QuicOptions::default(),
        EchoQuicHandler::<()>::new(),
    );
    v2_srv.start(v2_udp).unwrap();

    let v2_cli = QuicTransportClient::new(
        dialer,
        v2_addr,
        "localhost".to_string(),
        client_tls,
        QuicOptions::default(),
    );
    let mut v2_s = v2_cli.open_stream(&cancel).await.unwrap();
    v2_s.write_all(b"v2rayquic-stream").await.unwrap();
    v2_s.flush().await.unwrap();
    let exp_v2 = b"[quic-tcp=:0]v2rayquic-stream";
    let mut got_v2 = vec![0u8; exp_v2.len()];
    v2_s.read_exact(&mut got_v2).await.unwrap();
    assert_eq!(&got_v2, exp_v2);
    drop(v2_s);
    v2_cli.close().await;
    v2_srv.close();
    cancel.cancel();
}

#[tokio::test]
async fn test_h_realm_stun_symmetric_nat_punch_and_sse() {
    let cancel = CancelToken::new();

    // 1. Symmetric NAT sequential port prediction
    let base_addrs: Vec<SocketAddr> = vec![
        "203.0.113.10:30001".parse().unwrap(),
        "203.0.113.10:30003".parse().unwrap(),
    ];
    let expanded = candidate_punch_addrs(&base_addrs);
    assert!(expanded.contains(&"203.0.113.10:30002".parse().unwrap()));
    assert!(expanded.contains(&"203.0.113.10:30007".parse().unwrap()));

    // 2. STUN BindingRequest + synthetic XOR-MAPPED-ADDRESS decode
    let req = StunMessage::new_binding_request();
    assert!(StunMessage::is_stun_packet(&req.raw));
    let mut stun_resp = vec![0u8; 20 + 12];
    stun_resp[0..2].copy_from_slice(&0x0101u16.to_be_bytes());
    stun_resp[2..4].copy_from_slice(&12u16.to_be_bytes());
    stun_resp[4..8].copy_from_slice(&0x2112_A442u32.to_be_bytes());
    stun_resp[8..20].copy_from_slice(&req.transaction_id);
    // Attribute XOR-MAPPED-ADDRESS (`0x0020`, len 8, family IPv4 `0x01`, port `12345`, IP `198.51.100.7`)
    stun_resp[20..22].copy_from_slice(&0x0020u16.to_be_bytes());
    stun_resp[22..24].copy_from_slice(&8u16.to_be_bytes());
    stun_resp[25] = 0x01;
    let xport = 12345u16 ^ 0x2112u16;
    stun_resp[26..28].copy_from_slice(&xport.to_be_bytes());
    let raw_ip = [198u8, 51, 100, 7];
    let cookie = 0x2112_A442u32.to_be_bytes();
    for i in 0..4 {
        stun_resp[28 + i] = raw_ip[i] ^ cookie[i];
    }
    let decoded_stun = StunMessage::decode(&stun_resp).unwrap();
    assert_eq!(
        decoded_stun.xor_mapped_address().unwrap(),
        "198.51.100.7:12345".parse::<SocketAddr>().unwrap()
    );

    // 3. Bidirectional UDP Hole Punching (`HYRLMv1`)
    let meta = PunchMetadata::generate();
    let sock_a: ArcPacketConn = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let sock_b: ArcPacketConn = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr_a = sock_a.local_addr().unwrap().socket_addr().unwrap();
    let addr_b = sock_b.local_addr().unwrap().socket_addr().unwrap();

    let ca = cancel.child();
    let cb = cancel.child();
    let meta_b = meta;
    let task_a = tokio::spawn(async move {
        punch_peer(&ca, &sock_a, &[addr_b], &meta, Duration::from_secs(2)).await
    });
    let task_b = tokio::spawn(async move {
        punch_peer(&cb, &sock_b, &[addr_a], &meta_b, Duration::from_secs(2)).await
    });
    let res_a = task_a.await.unwrap().unwrap();
    let res_b = task_b.await.unwrap().unwrap();
    assert_eq!(res_a.peer_addr, addr_b);
    assert_eq!(res_b.peer_addr, addr_a);

    // 4. SSE punch event parser
    let sse = format!(
        ": keepalive\nevent: punch\ndata: {{\"addresses\":[\"127.0.0.1:9999\"],\"nonce\":\"{}\",\"obfs\":\"{}\"}}\n",
        hex::encode(meta.nonce),
        hex::encode(meta.obfuscation_key)
    );
    let parsed = parse_sse_punch_block(&sse).unwrap();
    assert_eq!(parsed.metadata, meta);
    assert_eq!(parsed.addresses, vec!["127.0.0.1:9999".parse().unwrap()]);
    cancel.cancel();
}

#[test]
fn test_quic_error_wrapping_parity() {
    // 1. Local stream code-0 close (`ReadError::ClosedStream`) -> clean EOF (`None`) or `is_quic_eof_error`
    assert!(wrap_quic_read_error(quinn::ReadError::ClosedStream).is_none());
    let local_read_io = wrap_quic_io_error(io::Error::from(quinn::ReadError::ClosedStream));
    assert!(is_quic_closed_error(&local_read_io));
    assert!(is_quic_eof_error(&local_read_io));

    // 2. Remote raw stream reset code 0 is NOT local EOF and NOT benign H3 close
    let remote_reset0 = wrap_quic_read_error(quinn::ReadError::Reset(0u32.into())).unwrap();
    assert!(!is_quic_closed_error(&remote_reset0));
    assert!(!is_quic_eof_error(&remote_reset0));

    // 3. HTTP/3 `H3_NO_ERROR` (0x100) and `H3_REQUEST_CANCELLED` (0x10c) -> benign close (`!is_eof`)
    for code in [H3_ERR_NO_ERROR, H3_ERR_REQUEST_CANCELLED] {
        let h3_r = wrap_quic_read_error(quinn::ReadError::Reset(
            quinn::VarInt::from_u64(code).unwrap(),
        ))
        .unwrap();
        assert!(is_quic_closed_error(&h3_r));
        assert!(!is_quic_eof_error(&h3_r));

        let h3_w = wrap_quic_write_error(quinn::WriteError::Stopped(
            quinn::VarInt::from_u64(code).unwrap(),
        ));
        assert!(is_quic_closed_error(&h3_w));
        assert!(!is_quic_eof_error(&h3_w));
    }

    // 4. Connection close classification: `LocallyClosed`, `NO_ERROR`, and app code `0` are benign;
    //    `TimedOut` and non-zero application/transport errors pass through unwrapped.
    let benign_local = wrap_quic_connection_error(quinn::ConnectionError::LocallyClosed);
    assert!(is_quic_closed_error(&benign_local));
    assert!(!is_quic_eof_error(&benign_local));

    let benign_app0 = wrap_quic_connection_error(quinn::ConnectionError::ApplicationClosed(
        quinn::ApplicationClose {
            error_code: 0u32.into(),
            reason: bytes::Bytes::new(),
        },
    ));
    assert!(is_quic_closed_error(&benign_app0));

    let real_app42 = wrap_quic_connection_error(quinn::ConnectionError::ApplicationClosed(
        quinn::ApplicationClose {
            error_code: 42u32.into(),
            reason: bytes::Bytes::from_static(b"fatal"),
        },
    ));
    assert!(!is_quic_closed_error(&real_app42));

    let timeout_err = wrap_quic_connection_error(quinn::ConnectionError::TimedOut);
    assert_eq!(timeout_err.kind(), io::ErrorKind::TimedOut);
    assert!(!is_quic_closed_error(&timeout_err));
}
