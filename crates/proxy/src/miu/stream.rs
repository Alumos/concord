use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use concord_common::Stream;
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio_util::sync::{CancellationToken, DropGuard};

/// The application's end of a Miu stream. Dropping it tells the lane's task at
/// once, which takes the stream back with RESET as FlMeow's `Close` does.
pub(super) struct MiuStream {
    pipe: DuplexStream,
    _gone: DropGuard,
}

impl MiuStream {
    pub(super) fn new(pipe: DuplexStream, gone: CancellationToken) -> MiuStream {
        MiuStream {
            pipe,
            _gone: gone.drop_guard(),
        }
    }
}

impl AsyncRead for MiuStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.pipe).poll_read(cx, buf)
    }
}

impl AsyncWrite for MiuStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.pipe).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.pipe).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.pipe).poll_shutdown(cx)
    }
}

impl Stream for MiuStream {
    concord_common::stream_policy!(default: read_requirements, write_requirements, poll_read_buffer,
        poll_write_buffer, tcp, peer_addr, needs_handshake, direct, into_split, into_tcp);
}
