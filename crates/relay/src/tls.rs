//! The relay's own end of TLS for the control host name.

use crate::control_tls::Configs;
use rustls::crypto::CryptoProvider;
use rustls::crypto::ring::kx_group;
use rustls::server::Acceptor;
use std::cell::RefCell;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::LazyConfigAcceptor;
use tokio_rustls::server::TlsStream;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// The most that one read takes from the system.
const READ: usize = 64 * 1024;

/// The cryptography of every TLS connection. X25519 comes first: it is the fastest, and
/// nearly every peer sends its share for it, so that no second round trip is needed.
#[allow(deprecated)] // The replacement needs another cryptography library.
pub fn provider() -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1];
    Arc::new(provider)
}

/// A connection of a broker to the control host name.
pub type ControlStream = TlsStream<Buffered>;

/// A connection whose first bytes were read already. It reads as much as there is at once, because the TLS side
/// asks for small parts. It holds memory only while bytes wait.
pub struct Buffered {
    tcp: TcpStream,
    data: Vec<u8>,
    used: usize,
}

thread_local! {
    static BUFFER: RefCell<Box<[u8]>> = RefCell::new(vec![0; READ].into());
}

impl AsyncRead for Buffered {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context, output: &mut ReadBuf) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.used == this.data.len() {
            return BUFFER.with_borrow_mut(|buffer| {
                let mut input = ReadBuf::new(buffer);
                ready!(Pin::new(&mut this.tcp).poll_read(cx, &mut input))?;
                let (now, later) = input.filled().split_at(input.filled().len().min(output.remaining()));
                output.put_slice(now);
                (this.data, this.used) = (later.to_vec(), 0);
                Poll::Ready(Ok(()))
            });
        }
        let waiting = &this.data[this.used..];
        let count = waiting.len().min(output.remaining());
        output.put_slice(&waiting[..count]);
        this.used += count;
        if this.used == this.data.len() {
            (this.data, this.used) = (Vec::new(), 0);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Buffered {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context, data: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.tcp).poll_write(cx, data)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context,
        data: &[io::IoSlice],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.tcp).poll_write_vectored(cx, data)
    }

    fn is_write_vectored(&self) -> bool {
        self.tcp.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_shutdown(cx)
    }
}

/// Do the TLS handshake of a connection whose ClientHello was read already. `None` when it fails.
pub async fn accept(tcp: TcpStream, hello: Vec<u8>, configs: &Configs) -> Option<ControlStream> {
    let stream = Buffered { tcp, data: hello, used: 0 };
    let handshake = async {
        let start = LazyConfigAcceptor::new(Acceptor::default(), stream).await?;
        let hello = start.client_hello();
        let config = configs.choose(hello.alpn(), hello.named_groups());
        start.into_stream(config).await
    };
    tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake).await.ok()?.ok()
}
