//! Joins the two byte streams of an upgraded (WebSocket) HTTP/1 connection.

use std::io;
use std::pin::{Pin, pin};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf, copy_bidirectional};

use crate::l4_proxy::IdleDeadline;

/// Copy between `a` and `b` until both have closed, one fails, or, with
/// `TimedOut`, no bytes have moved in either direction for `idle`. Without
/// `idle`, a silent session stays open.
pub async fn copy_upgraded<A, B>(
    a: &mut A,
    b: &mut B,
    idle: Option<Duration>,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let Some(idle) = idle else {
        return copy_bidirectional(a, b).await;
    };
    let deadline = IdleDeadline::new(idle);
    let timer = pin!(tokio::time::sleep_until(deadline.get()));
    let mut a = Watched::new(a, &deadline);
    let mut b = Watched::new(b, &deadline);
    deadline
        .bound(timer, copy_bidirectional(&mut a, &mut b))
        .await
}

/// A stream that moves the deadline with every read and write of bytes.
struct Watched<'a, S> {
    stream: &'a mut S,
    deadline: &'a IdleDeadline,
}

impl<'a, S> Watched<'a, S> {
    fn new(stream: &'a mut S, deadline: &'a IdleDeadline) -> Self {
        Self { stream, deadline }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Watched<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut *self.stream).poll_read(cx, buf))?;
        if buf.filled().len() > before {
            self.deadline.touch();
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Watched<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let written = ready!(Pin::new(&mut *self.stream).poll_write(cx, buf))?;
        if written > 0 {
            self.deadline.touch();
        }
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
#[path = "upgrade_tests.rs"]
mod tests;
