//! Raw multiplexed QUIC stream client and server (`transport/v2rayquic` parity).

use std::io;
use std::sync::Arc;

use parking_lot::Mutex;
use quinn::{EndpointConfig, VarInt};
use sing::{ArcPacketConn, BoxStream, CancelToken, Dialer, Socksaddr};

use crate::error::wrap_quic_connection_error;
use crate::hysteria2::QuicServerHandler;
use crate::socket::{
    DEFAULT_CONN_RECEIVE_WINDOW, DEFAULT_KEEP_ALIVE_PERIOD, DEFAULT_MAX_IDLE_TIMEOUT,
    DEFAULT_STREAM_RECEIVE_WINDOW, QuicBiStream, QuicOptions, QuicPacketSocket,
    quinn_client_config, quinn_server_config,
};

pub struct QuicTransportClient {
    dialer: Arc<dyn Dialer>,
    server_address: Socksaddr,
    server_name: String,
    tls_config: rustls::ClientConfig,
    quic_options: QuicOptions,
    active: tokio::sync::Mutex<Option<(quinn::Connection, Arc<QuicPacketSocket>)>>,
    parent_cancel: CancelToken,
}

impl QuicTransportClient {
    pub fn new(
        dialer: Arc<dyn Dialer>,
        server_address: Socksaddr,
        server_name: String,
        tls_config: rustls::ClientConfig,
        quic_options: QuicOptions,
    ) -> Arc<Self> {
        Arc::new(Self {
            dialer,
            server_address,
            server_name,
            tls_config,
            quic_options,
            active: tokio::sync::Mutex::new(None),
            parent_cancel: CancelToken::new(),
        })
    }

    pub async fn open_stream(&self, cancel: &CancelToken) -> io::Result<BoxStream> {
        let conn = {
            let mut guard = self.active.lock().await;
            if let Some((existing, _)) = guard.as_ref()
                && existing.close_reason().is_none()
            {
                existing.clone()
            } else {
                let raw_pkt = self
                    .dialer
                    .listen_packet(cancel, &self.server_address)
                    .await?;
                let mut transport = quinn::TransportConfig::default();
                transport.stream_receive_window(
                    VarInt::from_u64(DEFAULT_STREAM_RECEIVE_WINDOW).unwrap(),
                );
                transport.receive_window(VarInt::from_u64(DEFAULT_CONN_RECEIVE_WINDOW).unwrap());
                transport.max_idle_timeout(Some(DEFAULT_MAX_IDLE_TIMEOUT.try_into().unwrap()));
                transport.keep_alive_interval(Some(DEFAULT_KEEP_ALIVE_PERIOD));
                self.quic_options.apply_to(&mut transport);

                let client_cfg =
                    quinn_client_config(self.tls_config.clone(), b"h3", Arc::new(transport))?;
                let socket = QuicPacketSocket::new(
                    &self.parent_cancel,
                    raw_pkt,
                    Some(self.server_address.clone()),
                    None,
                    None,
                );
                let remote_sa = socket.remote_socket_addr_for(&self.server_address);
                let mut endpoint =
                    Arc::clone(&socket).into_endpoint(EndpointConfig::default(), None)?;
                endpoint.set_default_client_config(client_cfg);

                let sni = if self.server_name.is_empty() {
                    let h = self.server_address.host_str();
                    if h.is_empty() {
                        "localhost".to_string()
                    } else {
                        h
                    }
                } else {
                    self.server_name.clone()
                };

                let connecting = endpoint
                    .connect(remote_sa, &sni)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
                let c = tokio::select! {
                    _ = cancel.cancelled() => {
                        socket.close();
                        return Err(io::Error::new(io::ErrorKind::Interrupted, "v2rayquic cancelled"));
                    }
                    res = connecting => res.map_err(|e| {
                        socket.close();
                        io::Error::new(io::ErrorKind::ConnectionRefused, e.to_string())
                    })?,
                };
                *guard = Some((c.clone(), socket));
                c
            }
        };

        let (send, recv) = conn
            .open_bi()
            .await
            .map_err(wrap_quic_connection_error)?;
        Ok(Box::new(QuicBiStream::new(
            send,
            recv,
            Socksaddr::empty(),
            self.server_address.clone(),
            None,
        )))
    }

    pub async fn close(&self) {
        self.parent_cancel.cancel();
        if let Some((conn, sock)) = self.active.lock().await.take() {
            conn.close(0u32.into(), b"");
            sock.close();
        }
    }
}

pub struct QuicTransportServer {
    tls_config: rustls::ServerConfig,
    quic_options: QuicOptions,
    handler: Arc<dyn QuicServerHandler<()>>,
    active_socket: Mutex<Option<Arc<QuicPacketSocket>>>,
    cancel: CancelToken,
}

impl QuicTransportServer {
    pub fn new(
        parent_cancel: &CancelToken,
        tls_config: rustls::ServerConfig,
        quic_options: QuicOptions,
        handler: Arc<dyn QuicServerHandler<()>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            tls_config,
            quic_options,
            handler,
            active_socket: Mutex::new(None),
            cancel: parent_cancel.child(),
        })
    }

    pub fn start(self: &Arc<Self>, listener_conn: ArcPacketConn) -> io::Result<()> {
        let mut transport = quinn::TransportConfig::default();
        transport.stream_receive_window(VarInt::from_u64(DEFAULT_STREAM_RECEIVE_WINDOW).unwrap());
        transport.receive_window(VarInt::from_u64(DEFAULT_CONN_RECEIVE_WINDOW).unwrap());
        transport.max_idle_timeout(Some(DEFAULT_MAX_IDLE_TIMEOUT.try_into().unwrap()));
        transport.keep_alive_interval(Some(DEFAULT_KEEP_ALIVE_PERIOD));
        transport.max_concurrent_bidi_streams(VarInt::from_u32(1024));
        self.quic_options.apply_to(&mut transport);

        let srv_cfg = quinn_server_config(self.tls_config.clone(), b"h3", Arc::new(transport))?;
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
                let srv = Arc::clone(&this);
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else { return };
                    let peer = Socksaddr::from_socket_addr(conn.remote_address());
                    while let Ok((send, recv)) = conn.accept_bi().await {
                        let h = Arc::clone(&srv.handler);
                        let p = peer.clone();
                        let cc = srv.cancel.child();
                        tokio::spawn(async move {
                            let stream: BoxStream = Box::new(QuicBiStream::new(
                                send,
                                recv,
                                Socksaddr::empty(),
                                p.clone(),
                                None,
                            ));
                            let _ = h
                                .on_tcp_stream(cc, stream, p, Socksaddr::empty(), None)
                                .await;
                        });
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
}
