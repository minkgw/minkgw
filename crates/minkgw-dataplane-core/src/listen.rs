//! Sockets that listen on every interface, with or without IPv6.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use socket2::{Domain, Protocol, Socket, Type};

/// As for `tokio::net::TcpListener::bind`.
const BACKLOG: i32 = 1024;

/// Listen for TCP connections on `port`.
pub fn tcp(port: u16) -> io::Result<tokio::net::TcpListener> {
    let socket = bind_all_interfaces(port, |addr| {
        let socket = open(addr, Type::STREAM, Protocol::TCP)?;
        // A restarted process can bind while old connections are in TIME_WAIT.
        socket.set_reuse_address(true)?;
        socket.bind(&addr.into())?;
        socket.listen(BACKLOG)?;
        Ok(socket)
    })?;
    tokio::net::TcpListener::from_std(socket.into())
}

/// Receive UDP datagrams on `port`.
pub fn udp(port: u16) -> io::Result<tokio::net::UdpSocket> {
    let socket = bind_all_interfaces(port, |addr| {
        let socket = open(addr, Type::DGRAM, Protocol::UDP)?;
        socket.bind(&addr.into())?;
        Ok(socket)
    })?;
    tokio::net::UdpSocket::from_std(socket.into())
}

/// An IPv6 socket also takes IPv4 clients, whatever `net.ipv6.bindv6only` says.
/// Their addresses are IPv4-mapped then: see [`canonical`].
fn open(addr: SocketAddr, kind: Type, protocol: Protocol) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(addr), kind, Some(protocol))?;
    if addr.is_ipv6() {
        socket.set_only_v6(false)?;
    }
    socket.set_nonblocking(true)?;
    Ok(socket)
}

/// Bind `port` on `[::]`, or on `0.0.0.0` when the node's kernel has no IPv6
/// (for example `ipv6.disable=1`).
fn bind_all_interfaces<L>(port: u16, bind: impl Fn(SocketAddr) -> io::Result<L>) -> io::Result<L> {
    match bind((Ipv6Addr::UNSPECIFIED, port).into()) {
        Err(e) if e.raw_os_error() == Some(libc::EAFNOSUPPORT) => {
            bind((Ipv4Addr::UNSPECIFIED, port).into())
        }
        result => result,
    }
}

/// `addr` as its host knows it: an IPv4 client of an IPv6 socket has an
/// IPv4-mapped address (`::ffff:10.0.0.1`), which must not reach backends,
/// authorization servers or logs.
pub fn canonical(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    /// The result of binding port 80 with a kernel that answers `[::]` with
    /// `errno`, if any, and the addresses that were tried.
    fn bind_when_v6_fails(errno: Option<i32>) -> (io::Result<SocketAddr>, Vec<String>) {
        let tried = RefCell::new(Vec::new());
        let bound = bind_all_interfaces(80, |addr| {
            tried.borrow_mut().push(addr.to_string());
            match errno {
                Some(errno) if addr.is_ipv6() => Err(io::Error::from_raw_os_error(errno)),
                _ => Ok(addr),
            }
        });
        (bound, tried.into_inner())
    }

    #[test]
    fn ipv4_alone_is_used_only_when_the_kernel_has_no_ipv6() {
        let (bound, tried) = bind_when_v6_fails(None);
        assert_eq!(bound.unwrap().to_string(), "[::]:80");
        assert_eq!(tried, ["[::]:80"]);

        let (bound, tried) = bind_when_v6_fails(Some(libc::EAFNOSUPPORT));
        assert_eq!(bound.unwrap().to_string(), "0.0.0.0:80");
        assert_eq!(tried, ["[::]:80", "0.0.0.0:80"]);

        for errno in [libc::EADDRINUSE, libc::EACCES] {
            let (bound, tried) = bind_when_v6_fails(Some(errno));
            assert_eq!(bound.unwrap_err().raw_os_error(), Some(errno));
            assert_eq!(tried, ["[::]:80"]);
        }
    }

    #[tokio::test]
    async fn clients_of_every_family_of_the_node_are_served_under_their_own_address() {
        let tcp = tcp(0).unwrap();
        let tcp_port = tcp.local_addr().unwrap().port();
        let udp = udp(0).unwrap();
        let udp_port = udp.local_addr().unwrap().port();
        let mut hosts = vec!["127.0.0.1"];
        // Not every node that runs the tests has IPv6.
        if std::net::TcpListener::bind("[::1]:0").is_ok() {
            hosts.push("::1");
        }
        for host in hosts {
            let client = tokio::net::TcpStream::connect((host, tcp_port))
                .await
                .unwrap();
            let (served, peer) = tcp.accept().await.unwrap();
            assert_eq!(canonical(peer), client.local_addr().unwrap());
            let local = canonical(served.local_addr().unwrap());
            assert_eq!(local, client.peer_addr().unwrap());

            let client = tokio::net::UdpSocket::bind((host, 0)).await.unwrap();
            client.send_to(b"ping", (host, udp_port)).await.unwrap();
            let (_, peer) = udp.recv_from(&mut [0; 4]).await.unwrap();
            assert_eq!(canonical(peer), client.local_addr().unwrap());
            // The reply goes to the address as the socket reported it.
            udp.send_to(b"pong", peer).await.unwrap();
            let mut reply = [0; 4];
            client.recv_from(&mut reply).await.unwrap();
            assert_eq!(&reply, b"pong");
        }
    }

    #[test]
    fn an_ipv4_mapped_address_is_the_ipv4_address() {
        for (addr, expected) in [
            ("[::ffff:10.0.0.1]:80", "10.0.0.1:80"),
            ("10.0.0.1:80", "10.0.0.1:80"),
            ("[2001:db8::1]:80", "[2001:db8::1]:80"),
        ] {
            assert_eq!(canonical(addr.parse().unwrap()).to_string(), expected);
        }
    }
}
