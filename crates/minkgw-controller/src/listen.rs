//! Listeners of the controller on every interface, with or without IPv6.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::net::TcpListener;

/// Bind `port` on every interface: on `[::]`, or on `0.0.0.0` when the node's
/// kernel has no IPv6 (for example `ipv6.disable=1`). `[::]` accepts IPv4 too
/// unless its network namespace sets `net.ipv6.bindv6only=1`.
pub async fn bind_all_interfaces(port: u16) -> io::Result<TcpListener> {
    bind_with(port, TcpListener::bind).await
}

async fn bind_with<L, F>(port: u16, bind: impl Fn(SocketAddr) -> F) -> io::Result<L>
where
    F: Future<Output = io::Result<L>>,
{
    match bind(SocketAddr::from((Ipv6Addr::UNSPECIFIED, port))).await {
        Err(e) if e.raw_os_error() == Some(libc::EAFNOSUPPORT) => {
            bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))).await
        }
        result => result,
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::sync::Mutex;
    use std::time::Duration;

    use tokio::net::TcpStream;

    use super::*;

    /// Bind port 8082 with a kernel that answers `[::]` with `v6`, and return
    /// the result with the addresses that were tried.
    async fn bind_when_v6_answers(v6: io::Result<()>) -> (io::Result<SocketAddr>, Vec<String>) {
        let v6 = Mutex::new(Some(v6));
        let tried = Mutex::new(Vec::new());
        let result = bind_with(8082, |addr| {
            tried.lock().unwrap().push(addr.to_string());
            let answer = if addr.is_ipv6() {
                v6.lock().unwrap().take().expect("[::] is tried once")
            } else {
                Ok(())
            };
            async move { answer.map(|()| addr) }
        })
        .await;
        (result, tried.into_inner().unwrap())
    }

    #[tokio::test]
    async fn a_node_with_ipv6_listens_on_the_ipv6_wildcard() {
        let (bound, tried) = bind_when_v6_answers(Ok(())).await;
        assert_eq!(bound.unwrap().to_string(), "[::]:8082");
        assert_eq!(tried, ["[::]:8082"]);
    }

    #[tokio::test]
    async fn a_node_without_ipv6_listens_on_ipv4() {
        let no_ipv6 = io::Error::from_raw_os_error(libc::EAFNOSUPPORT);
        let (bound, tried) = bind_when_v6_answers(Err(no_ipv6)).await;
        assert_eq!(bound.unwrap().to_string(), "0.0.0.0:8082");
        assert_eq!(tried, ["[::]:8082", "0.0.0.0:8082"]);
    }

    #[tokio::test]
    async fn any_other_bind_error_is_returned_without_a_fallback() {
        for errno in [libc::EADDRINUSE, libc::EACCES, libc::EADDRNOTAVAIL] {
            let (bound, tried) =
                bind_when_v6_answers(Err(io::Error::from_raw_os_error(errno))).await;
            assert_eq!(bound.unwrap_err().raw_os_error(), Some(errno));
            assert_eq!(tried, ["[::]:8082"]);
        }
    }

    /// Connect to `listener` on a loopback address of either family.
    async fn assert_accepts(listener: TcpListener, loopback: &[IpAddr]) {
        let port = listener.local_addr().unwrap().port();
        let addrs: Vec<_> = loopback
            .iter()
            .map(|ip| SocketAddr::new(*ip, port))
            .collect();
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::try_join!(TcpStream::connect(&addrs[..]), listener.accept())
        })
        .await
        .expect("a connection within 5 s")
        .unwrap();
    }

    #[tokio::test]
    async fn the_listener_accepts_connections_on_this_node() {
        // Not every node with IPv6 has `::1` or accepts IPv4 on `[::]`.
        let loopback = [Ipv6Addr::LOCALHOST.into(), Ipv4Addr::LOCALHOST.into()];
        assert_accepts(bind_all_interfaces(0).await.unwrap(), &loopback).await;
    }

    #[tokio::test]
    async fn the_fallback_listener_accepts_ipv4() {
        let listener = bind_with(0, |addr| async move {
            if addr.is_ipv6() {
                return Err(io::Error::from_raw_os_error(libc::EAFNOSUPPORT));
            }
            TcpListener::bind(addr).await
        })
        .await
        .unwrap();
        assert_accepts(listener, &[Ipv4Addr::LOCALHOST.into()]).await;
    }
}
