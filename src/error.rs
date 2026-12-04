//! QUIC and HTTP/3 error classification and `std::io::Error` wrapping (`quic_error.go` parity).
//!
//! Mirrors upstream `sing-quic` `WrapError` (`2c66a5f`):
//! - Local stream close with code `0` (`quinn::ReadError::ClosedStream`) maps to clean EOF (`is_eof = true`)
//!   and is recognized as a benign closed error (`is_quic_closed_error == true`).
//! - Peer/local transport `NO_ERROR` (`0x0`), peer application close with code `0`, and HTTP/3
//!   `H3_NO_ERROR` (`0x100`) / `H3_REQUEST_CANCELLED` (`0x10c`) wrap into [`QuicClosedError`]
//!   (`ErrorKind::ConnectionAborted` / `BrokenPipe`, `is_quic_closed_error == true`).
//! - All other transport, stream reset, timeout, and protocol errors pass through unwrapped
//!   (`is_quic_closed_error == false`) so callers never mistake real failures for benign closes.

use std::error::Error as StdError;
use std::fmt;
use std::io;
use std::task::Poll;

/// RFC 9114 HTTP/3 `H3_NO_ERROR`.
pub const H3_ERR_NO_ERROR: u64 = 0x0100;
/// RFC 9114 HTTP/3 `H3_REQUEST_CANCELLED`.
pub const H3_ERR_REQUEST_CANCELLED: u64 = 0x010c;

#[inline]
pub fn is_benign_h3_error_code(code: u64) -> bool {
    code == H3_ERR_NO_ERROR || code == H3_ERR_REQUEST_CANCELLED
}

/// Marker wrapper corresponding to upstream `sing-quic`'s `quicError{err, isEOF}`.
#[derive(Debug)]
pub struct QuicClosedError {
    source: Box<dyn StdError + Send + Sync + 'static>,
    is_eof: bool,
}

impl QuicClosedError {
    pub fn new<E: StdError + Send + Sync + 'static>(err: E, is_eof: bool) -> Self {
        Self {
            source: Box::new(err),
            is_eof,
        }
    }

    pub fn is_eof(&self) -> bool {
        self.is_eof
    }
}

impl fmt::Display for QuicClosedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Display::fmt(&*self.source, f)
    }
}

use fmt::Display;

impl StdError for QuicClosedError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        Some(&*self.source)
    }
}

/// Returns `true` if `err` represents a benign QUIC/H3 close (`errors.Is(err, net.ErrClosed)` parity).
pub fn is_quic_closed_error(err: &io::Error) -> bool {
    err.get_ref()
        .and_then(|inner| inner.downcast_ref::<QuicClosedError>())
        .is_some()
}

/// Returns `true` if `err` represents a local stream code-0 EOF (`errors.Is(err, io.EOF)` parity).
pub fn is_quic_eof_error(err: &io::Error) -> bool {
    err.get_ref()
        .and_then(|inner| inner.downcast_ref::<QuicClosedError>())
        .is_some_and(QuicClosedError::is_eof)
}

/// Returns `true` if `conn_err` is a benign connection close (`NO_ERROR`, remote app code `0`,
/// local close, or HTTP/3 `H3_NO_ERROR` / `H3_REQUEST_CANCELLED`).
pub fn is_benign_connection_close(conn_err: &quinn::ConnectionError) -> bool {
    match conn_err {
        quinn::ConnectionError::LocallyClosed => true,
        quinn::ConnectionError::ConnectionClosed(close) => {
            close.error_code == quinn::TransportErrorCode::NO_ERROR
        }
        quinn::ConnectionError::ApplicationClosed(close) => {
            let code = close.error_code.into_inner();
            code == 0 || is_benign_h3_error_code(code)
        }
        _ => false,
    }
}

/// Wraps a `quinn::ConnectionError` into `io::Error` following upstream `WrapError` rules.
pub fn wrap_quic_connection_error(conn_err: quinn::ConnectionError) -> io::Error {
    if is_benign_connection_close(&conn_err) {
        return io::Error::new(
            io::ErrorKind::ConnectionAborted,
            QuicClosedError::new(conn_err, false),
        );
    }
    let kind = match &conn_err {
        quinn::ConnectionError::TimedOut => io::ErrorKind::TimedOut,
        quinn::ConnectionError::Reset => io::ErrorKind::ConnectionReset,
        quinn::ConnectionError::TransportError(_) | quinn::ConnectionError::VersionMismatch => {
            io::ErrorKind::InvalidData
        }
        quinn::ConnectionError::CidsExhausted => io::ErrorKind::Other,
        quinn::ConnectionError::ConnectionClosed(_)
        | quinn::ConnectionError::ApplicationClosed(_) => io::ErrorKind::ConnectionReset,
        quinn::ConnectionError::LocallyClosed => unreachable!(),
    };
    io::Error::new(kind, conn_err)
}

/// Wraps a `quinn::ReadError` into `Option<io::Error>`:
/// - `None` indicates clean EOF (`ReadError::ClosedStream`, i.e. local stream closed with code 0).
/// - `Some(io::Error)` wraps benign closes in [`QuicClosedError`] and passes real errors through.
pub fn wrap_quic_read_error(read_err: quinn::ReadError) -> Option<io::Error> {
    match read_err {
        quinn::ReadError::ClosedStream => None,
        quinn::ReadError::Reset(code) if is_benign_h3_error_code(code.into_inner()) => {
            Some(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                QuicClosedError::new(read_err, false),
            ))
        }
        quinn::ReadError::ConnectionLost(conn_err) => Some(wrap_quic_connection_error(conn_err)),
        other => Some(io::Error::from(other)),
    }
}

/// Wraps a `quinn::WriteError` into `io::Error` following upstream `WrapError` rules.
pub fn wrap_quic_write_error(write_err: quinn::WriteError) -> io::Error {
    match write_err {
        quinn::WriteError::ClosedStream => io::Error::new(
            io::ErrorKind::BrokenPipe,
            QuicClosedError::new(write_err, true),
        ),
        quinn::WriteError::Stopped(code) if is_benign_h3_error_code(code.into_inner()) => {
            io::Error::new(
                io::ErrorKind::BrokenPipe,
                QuicClosedError::new(write_err, false),
            )
        }
        quinn::WriteError::ConnectionLost(conn_err) => wrap_quic_connection_error(conn_err),
        other => io::Error::from(other),
    }
}

/// Re-classifies an `io::Error` emitted by `quinn`'s `AsyncRead` / `AsyncWrite` implementations.
pub fn wrap_quic_io_error(err: io::Error) -> io::Error {
    if is_quic_closed_error(&err) {
        return err;
    }
    if let Some(read_err) = err
        .get_ref()
        .and_then(|e| e.downcast_ref::<quinn::ReadError>())
        .cloned()
    {
        return match wrap_quic_read_error(read_err) {
            None => io::Error::new(
                io::ErrorKind::UnexpectedEof,
                QuicClosedError::new(quinn::ReadError::ClosedStream, true),
            ),
            Some(mapped) => mapped,
        };
    }
    if let Some(write_err) = err
        .get_ref()
        .and_then(|e| e.downcast_ref::<quinn::WriteError>())
        .cloned()
    {
        return wrap_quic_write_error(write_err);
    }
    if let Some(conn_err) = err
        .get_ref()
        .and_then(|e| e.downcast_ref::<quinn::ConnectionError>())
        .cloned()
    {
        return wrap_quic_connection_error(conn_err);
    }
    err
}

/// Normalizes a `Poll<io::Result<()>>` from `quinn::RecvStream::poll_read`:
/// local `ReadError::ClosedStream` becomes clean EOF (`Poll::Ready(Ok(()))`), benign QUIC/H3
/// closes wrap in [`QuicClosedError`], and real errors pass through untouched.
pub fn wrap_quic_read_poll(poll: Poll<io::Result<()>>) -> Poll<io::Result<()>> {
    match poll {
        Poll::Ready(Err(err)) => {
            if err
                .get_ref()
                .and_then(|e| e.downcast_ref::<quinn::ReadError>())
                .is_some_and(|re| matches!(re, quinn::ReadError::ClosedStream))
            {
                return Poll::Ready(Ok(()));
            }
            Poll::Ready(Err(wrap_quic_io_error(err)))
        }
        other => other,
    }
}
