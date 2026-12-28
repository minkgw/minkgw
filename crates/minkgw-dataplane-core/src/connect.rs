//! The time limit for opening a connection to a backend.
//!
//! An endpoint that has just gone away (pod terminating, node gone) otherwise
//! holds the client for the kernel's SYN retries, which take minutes, and one
//! that accepts the connection but never answers the TLS handshake holds it for
//! ever.

use std::fmt;
use std::sync::OnceLock;
use std::time::Duration;

const LIMIT_ENV: &str = "MINKGW_BACKEND_CONNECT_TIMEOUT_SECONDS";
const DEFAULT_LIMIT_SECONDS: u64 = 10;

/// How long the TCP connect and the TLS handshake with a backend may take
/// together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectLimit(Option<Duration>);

impl ConnectLimit {
    /// Zero disables the limit.
    pub fn from_secs(seconds: u64) -> Self {
        Self((seconds > 0).then(|| Duration::from_secs(seconds)))
    }

    /// The limit of this process, read once from
    /// `MINKGW_BACKEND_CONNECT_TIMEOUT_SECONDS`.
    pub fn from_env() -> Self {
        static LIMIT: OnceLock<ConnectLimit> = OnceLock::new();
        *LIMIT.get_or_init(|| Self::parse(std::env::var(LIMIT_ENV).ok().as_deref()))
    }

    fn parse(raw: Option<&str>) -> Self {
        let seconds = match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None => DEFAULT_LIMIT_SECONDS,
            Some(v) => v.parse().unwrap_or_else(|e| {
                log::warn!(
                    "invalid {LIMIT_ENV}={v:?} ({e}); falling back to {DEFAULT_LIMIT_SECONDS}"
                );
                DEFAULT_LIMIT_SECONDS
            }),
        };
        Self::from_secs(seconds)
    }

    /// Run `dial`, which opens a connection to `backend`, for at most this long.
    pub async fn run<T, E: From<ConnectTimeout>>(
        self,
        backend: impl fmt::Display,
        dial: impl Future<Output = Result<T, E>>,
    ) -> Result<T, E> {
        let Some(limit) = self.0 else {
            return dial.await;
        };
        tokio::time::timeout(limit, dial).await.unwrap_or_else(|_| {
            Err(E::from(ConnectTimeout {
                backend: backend.to_string(),
                limit,
            }))
        })
    }
}

/// A backend connection was not open within the [`ConnectLimit`].
#[derive(Debug)]
pub struct ConnectTimeout {
    backend: String,
    limit: Duration,
}

impl fmt::Display for ConnectTimeout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "connect or TLS handshake with backend {} timed out after {:?}",
            self.backend, self.limit
        )
    }
}

impl std::error::Error for ConnectTimeout {}

impl From<ConnectTimeout> for std::io::Error {
    fn from(timeout: ConnectTimeout) -> Self {
        Self::new(std::io::ErrorKind::TimedOut, timeout)
    }
}

#[cfg(any(test, feature = "test-support"))]
pub mod test_support {
    use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
    use std::time::Duration;

    /// A backend whose accept queue is full, so that the kernel drops every
    /// further SYN: a connect to it neither succeeds nor fails.
    pub struct Unreachable {
        pub addr: SocketAddr,
        _held: (TcpListener, Vec<TcpStream>),
    }

    impl Unreachable {
        /// Needs a Tokio runtime.
        pub fn start() -> Self {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let listener = socket.listen(0).unwrap().into_std().unwrap();
            let addr = listener.local_addr().unwrap();
            let connect = || TcpStream::connect_timeout(&addr, Duration::from_millis(200)).ok();
            let held: Vec<_> = std::iter::from_fn(connect).take(64).collect();
            assert!(held.len() < 64, "the accept queue does not fill up");
            Self {
                addr,
                _held: (listener, held),
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io;

    use tokio::time::Instant;

    pub(crate) use super::test_support::Unreachable;
    use super::*;

    #[test]
    fn the_setting_defaults_to_ten_seconds_and_zero_disables_the_limit() {
        let default = ConnectLimit(Some(Duration::from_secs(10)));
        for raw in [
            None,
            Some(""),
            Some("  "),
            Some("-1"),
            Some("2.5"),
            Some("5s"),
        ] {
            assert_eq!(ConnectLimit::parse(raw), default, "{raw:?}");
        }
        assert_eq!(ConnectLimit::parse(Some("0")), ConnectLimit(None));
        let three = ConnectLimit(Some(Duration::from_secs(3)));
        assert_eq!(ConnectLimit::parse(Some(" 3 ")), three);
    }

    #[tokio::test(start_paused = true)]
    async fn a_dial_that_takes_too_long_times_out() {
        let start = Instant::now();
        let dial = std::future::pending::<io::Result<()>>();
        let error = ConnectLimit::from_secs(3).run("10.0.0.1:80", dial).await;
        let error = error.unwrap_err();
        assert_eq!(start.elapsed().as_secs(), 3);
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(error.to_string().contains("10.0.0.1:80"), "{error}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_dial_in_time_keeps_its_result() {
        let dial = |result: io::Result<u8>| async {
            tokio::time::sleep(Duration::from_millis(2_999)).await;
            result
        };
        let limit = ConnectLimit::from_secs(3);
        assert_eq!(limit.run("b", dial(Ok(7))).await.unwrap(), 7);
        let refused = dial(Err(io::ErrorKind::ConnectionRefused.into()));
        let error = limit.run("b", refused).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
    }

    #[tokio::test(start_paused = true)]
    async fn no_limit_and_the_largest_one_wait() {
        for seconds in [0, u64::MAX] {
            let dial = async {
                tokio::time::sleep(Duration::from_secs(86_400)).await;
                io::Result::Ok(())
            };
            ConnectLimit::from_secs(seconds)
                .run("b", dial)
                .await
                .unwrap();
        }
    }
}
