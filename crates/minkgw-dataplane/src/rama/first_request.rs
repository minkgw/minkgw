//! A limit on how long a connection may take to send its first request.
//!
//! Rama's HTTP server reads the first bytes of a connection to tell HTTP/1
//! from HTTP/2, and waits for them without limit. An HTTP/2 connection may
//! likewise stay without a request for ever. A connection that the listener
//! manager has handed off no longer counts against its connection limit, so
//! nothing else bounds the connections that wait here.
//!
//! An HTTP/1 connection that has sent something is under Rama's own limit of
//! 30 seconds for a request head, which also closes it when it is idle between
//! requests. An HTTP/2 connection that has made a request stays open while its
//! client keeps it.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use log::debug;
use rama::Service;
use rama::extensions::{Extension, ExtensionsRef};
use rama::http::Request;
use rama::net::stream::SocketInfo;

#[cfg(all(test, not(coverage)))]
use super::dp_model::Mutation;

/// How long a connection has for the head of its first request, from the
/// moment the HTTP server gets it: for HTTPS that is the end of the TLS
/// handshake, which has a limit of its own.
pub const FIRST_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Whether a request has arrived on the connection that carries this.
#[derive(Clone, Debug, Default)]
struct FirstRequest(Arc<AtomicBool>);

impl Extension for FirstRequest {}

/// Serves a connection, and closes it when [`FIRST_REQUEST_TIMEOUT`] passes
/// before [`RequestArrivals`] has seen a request on it. Once a request has
/// arrived the limit no longer applies to the connection.
#[derive(Clone)]
pub struct FirstRequestDeadline<S> {
    inner: S,
}

impl<S> FirstRequestDeadline<S> {
    /// `inner` must serve the requests of each connection through
    /// [`RequestArrivals`], or every connection ends at the limit.
    pub fn new(inner: S) -> Self {
        Self { inner }
    }
}

impl<S, IO> Service<IO> for FirstRequestDeadline<S>
where
    S: Service<IO, Output = ()>,
    IO: ExtensionsRef + Send + 'static,
{
    type Output = ();
    type Error = S::Error;

    async fn serve(&self, stream: IO) -> Result<Self::Output, Self::Error> {
        #[cfg(all(test, not(coverage)))]
        if Mutation::NoFirstRequestLimit.is_active() {
            return self.inner.serve(stream).await;
        }
        let first = FirstRequest::default();
        let peer = stream
            .extensions()
            .get_ref::<SocketInfo>()
            .map(SocketInfo::peer_addr);
        stream.extensions().insert(first.clone());
        let mut served = std::pin::pin!(self.inner.serve(stream));
        tokio::select! {
            biased;
            ended = &mut served => return ended,
            () = tokio::time::sleep(FIRST_REQUEST_TIMEOUT) => {}
        }
        let arrived = first.0.load(Ordering::Relaxed);
        #[cfg(all(test, not(coverage)))]
        let arrived = arrived && !Mutation::LimitAfterFirstRequest.is_active();
        if arrived {
            return served.await;
        }
        match peer {
            Some(peer) => debug!(
                "rama: closing the connection from {peer}: no request within {FIRST_REQUEST_TIMEOUT:?}"
            ),
            None => {
                debug!("rama: closing a connection: no request within {FIRST_REQUEST_TIMEOUT:?}")
            }
        }
        Ok(())
    }
}

/// Tells [`FirstRequestDeadline`] that a request has arrived on its
/// connection, then serves the request.
#[derive(Clone)]
pub struct RequestArrivals<S> {
    inner: S,
}

impl<S> RequestArrivals<S> {
    pub fn new(inner: S) -> Self {
        Self { inner }
    }
}

impl<S> Service<Request> for RequestArrivals<S>
where
    S: Service<Request>,
{
    type Output = S::Output;
    type Error = S::Error;

    async fn serve(&self, req: Request) -> Result<Self::Output, Self::Error> {
        // Written once: later requests only read the flag of their connection.
        if let Some(first) = req.extensions().get_ref::<FirstRequest>()
            && !first.0.load(Ordering::Relaxed)
        {
            first.0.store(true, Ordering::Relaxed);
        }
        self.inner.serve(req).await
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::sync::Arc;

    use rama::http::{Body, Response};
    use rama::rt::Executor;
    use rama::tcp::TcpStream;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
    use tokio::sync::{Notify, mpsc};
    use tokio::task::JoinHandle;
    use tokio_rustls::client::TlsStream;

    use super::super::frontend_tls_tests::{
        accepted_on_443, client, handshake, server_cert, tls_table_443,
    };
    use super::super::gateway_http;
    use super::super::tls::PortTlsAcceptor;
    use super::*;

    /// Real time in which a connection that is due to be closed is closed.
    const SOON: Duration = Duration::from_secs(3);
    const H1_REQUEST: &[u8] = b"GET / HTTP/1.1\r\nhost: x\r\n\r\n";
    /// The connection preface and an empty SETTINGS frame.
    const H2_PREFACE: &[u8] =
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";

    /// A HEADERS frame that ends its stream: `GET http://x/`.
    fn h2_get(stream: u8) -> Vec<u8> {
        let mut frame = vec![0, 0, 6, 1, 0x05, 0, 0, 0, stream];
        frame.extend_from_slice(&[0x82, 0x86, 0x84, 0x41, 0x01, b'x']);
        frame
    }

    /// What the requests of one connection wait for before they are answered.
    #[derive(Clone)]
    struct Requests {
        arrived: mpsc::UnboundedSender<()>,
        answer: Arc<Notify>,
    }

    impl Service<Request> for Requests {
        type Output = Response;
        type Error = Infallible;

        async fn serve(&self, _req: Request) -> Result<Response, Infallible> {
            let _ = self.arrived.send(());
            self.answer.notified().await;
            Ok(Response::new(Body::from("ok")))
        }
    }

    /// One connection to the Gateway's HTTP server, as `serve_gateway` builds
    /// it, with its requests under the test's control.
    struct Connection<C = tokio::net::TcpStream> {
        client: C,
        served: JoinHandle<()>,
        arrived: mpsc::UnboundedReceiver<()>,
        answer: Arc<Notify>,
    }

    /// The requests of a new connection, and the test's ends of them.
    fn requests() -> (Requests, mpsc::UnboundedReceiver<()>, Arc<Notify>) {
        let (arrived_tx, arrived) = mpsc::unbounded_channel();
        let answer = Arc::new(Notify::new());
        let requests = Requests {
            arrived: arrived_tx,
            answer: Arc::clone(&answer),
        };
        (requests, arrived, answer)
    }

    /// A connected socket and the server's end of it.
    async fn socket_pair() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (accepted, _) = listener.accept().await.unwrap();
        (client, accepted)
    }

    impl Connection {
        /// A connection to an HTTP listener.
        async fn open() -> Self {
            let (requests, arrived, answer) = requests();
            let server = gateway_http(Executor::default(), requests);
            let (client, accepted) = socket_pair().await;
            // The test's runtime has one thread, so the server has run up to
            // its first wait, and its limit has begun, once this arrives.
            let (begun, serving) = tokio::sync::oneshot::channel();
            let served = tokio::spawn(async move {
                let _ = begun.send(());
                let _ = server.serve(TcpStream::new(accepted)).await;
            });
            serving.await.unwrap();
            Self {
                client,
                served,
                arrived,
                answer,
            }
        }
    }

    /// Tells the test that the server below it has a connection: for an HTTPS
    /// listener the handshake has ended, and the limit begins.
    #[derive(Clone)]
    struct Entered<S> {
        entered: mpsc::UnboundedSender<()>,
        inner: S,
    }

    impl<S, IO> Service<IO> for Entered<S>
    where
        S: Service<IO>,
        IO: Send + 'static,
    {
        type Output = S::Output;
        type Error = S::Error;

        async fn serve(&self, stream: IO) -> Result<Self::Output, Self::Error> {
            let _ = self.entered.send(());
            self.inner.serve(stream).await
        }
    }

    /// A connection that an HTTPS listener has accepted and whose client has
    /// not begun the TLS handshake.
    struct Accepted {
        tcp: tokio::net::TcpStream,
        /// The CA of the server's certificate.
        ca: String,
        entered: mpsc::UnboundedReceiver<()>,
        served: JoinHandle<()>,
        arrived: mpsc::UnboundedReceiver<()>,
        answer: Arc<Notify>,
    }

    impl Accepted {
        async fn new() -> Self {
            let (requests, arrived, answer) = requests();
            let (entered_tx, entered) = mpsc::unbounded_channel();
            let cert = server_cert("localhost");
            let server = PortTlsAcceptor::new(
                tls_table_443((&cert.cert, &cert.key), None),
                Entered {
                    entered: entered_tx,
                    inner: gateway_http(Executor::default(), requests),
                },
            );
            let (tcp, accepted) = socket_pair().await;
            // As in `Connection::open`: the server waits for the handshake,
            // under that limit, once this arrives.
            let (begun, serving) = tokio::sync::oneshot::channel();
            let served = tokio::spawn(async move {
                let _ = begun.send(());
                let _ = server.serve(accepted_on_443(accepted)).await;
            });
            serving.await.unwrap();
            Self {
                tcp,
                ca: cert.ca,
                entered,
                served,
                arrived,
                answer,
            }
        }

        /// The handshake, in which the client offers `alpn`, up to the moment
        /// the HTTP server has the connection.
        async fn handshake(
            mut self,
            alpn: &[&[u8]],
        ) -> Connection<TlsStream<tokio::net::TcpStream>> {
            let mut config = (*client(&[&self.ca], None)).clone();
            config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
            let client = handshake(self.tcp, &Arc::new(config), "localhost")
                .await
                .unwrap();
            tokio::time::timeout(SOON, self.entered.recv())
                .await
                .expect("the server ends its side of the handshake in time")
                .expect("the server is running");
            Connection {
                client,
                served: self.served,
                arrived: self.arrived,
                answer: self.answer,
            }
        }
    }

    impl Connection<TlsStream<tokio::net::TcpStream>> {
        /// A connection to an HTTPS listener, after its handshake, in which
        /// the client offered `alpn`.
        async fn open_tls(alpn: &[&[u8]]) -> Self {
            Accepted::new().await.handshake(alpn).await
        }
    }

    impl<C: AsyncRead + AsyncWrite + Unpin> Connection<C> {
        /// Send `bytes` and wait until its request has arrived.
        async fn request(&mut self, bytes: &[u8]) {
            self.client.write_all(bytes).await.unwrap();
            tokio::time::timeout(SOON, self.arrived.recv())
                .await
                .expect("the request arrives in time")
                .expect("the server is running");
        }

        /// Whether the server closes the connection within `limit`.
        async fn closes_within(&mut self, limit: Duration) -> bool {
            let mut buf = [0u8; 1024];
            let closed = async { while self.client.read(&mut buf).await.is_ok_and(|n| n > 0) {} };
            tokio::time::timeout(limit, closed).await.is_ok()
        }

        /// Read until `needle` has been received.
        async fn read_until(&mut self, needle: &[u8]) {
            let mut seen = Vec::new();
            let mut buf = [0u8; 1024];
            while !seen.windows(needle.len()).any(|w| w == needle) {
                let n = tokio::time::timeout(SOON, self.client.read(&mut buf))
                    .await
                    .unwrap_or_else(|_| panic!("no {needle:?} in time: {seen:?}"))
                    .unwrap();
                assert!(n > 0, "closed before {needle:?}: {seen:?}");
                seen.extend_from_slice(&buf[..n]);
            }
        }
    }

    /// Move the clock by `time` and let every task run that this wakes. The
    /// clock is paused only meanwhile, so that it cannot overtake the sockets.
    async fn pass(time: Duration) {
        tokio::time::pause();
        tokio::time::advance(time).await;
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        tokio::time::resume();
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_that_sends_nothing_is_closed_at_the_first_request_limit() {
        let mut connection = Connection::open().await;
        // Nothing else has a timer, so the paused clock moves only to this
        // limit or to the outer one.
        let start = tokio::time::Instant::now();
        assert!(
            connection.closes_within(FIRST_REQUEST_TIMEOUT * 6).await,
            "still open long after the limit"
        );
        let elapsed = start.elapsed();
        assert!(
            elapsed >= FIRST_REQUEST_TIMEOUT
                && elapsed <= FIRST_REQUEST_TIMEOUT + Duration::from_millis(2),
            "{elapsed:?}"
        );
        connection.served.await.unwrap();
    }

    /// Rama gives such a head 30 seconds; the first one gets no more than the
    /// limit.
    #[tokio::test]
    async fn a_first_request_head_that_is_not_finished_in_time_closes_the_connection() {
        let mut connection = Connection::open().await;
        connection
            .client
            .write_all(b"GET / HTTP/1.1\r\nhost: x\r\n")
            .await
            .unwrap();
        // Time for the server to read what there is of the head.
        tokio::time::sleep(Duration::from_millis(50)).await;
        pass(FIRST_REQUEST_TIMEOUT).await;
        assert!(connection.closes_within(SOON).await);
        assert!(connection.arrived.try_recv().is_err());
    }

    #[tokio::test]
    async fn an_http2_connection_without_a_request_is_closed_at_the_first_request_limit() {
        let mut connection = Connection::open().await;
        connection.client.write_all(H2_PREFACE).await.unwrap();
        // The server acknowledges the SETTINGS frame: it speaks HTTP/2 here.
        connection.read_until(&[0, 0, 0, 4, 1, 0, 0, 0, 0]).await;
        pass(FIRST_REQUEST_TIMEOUT).await;
        assert!(connection.closes_within(SOON).await);
    }

    /// The limit is for the request to arrive, not for its answer.
    #[tokio::test]
    async fn a_request_that_arrived_in_time_may_take_longer_than_the_limit() {
        let mut connection = Connection::open().await;
        connection.request(H1_REQUEST).await;
        pass(FIRST_REQUEST_TIMEOUT * 2).await;
        assert!(!connection.served.is_finished(), "cut off by the limit");
        connection.answer.notify_one();
        connection.read_until(b"ok").await;
    }

    /// The limit is not an idle timeout: a later request has Rama's 30 seconds.
    #[tokio::test]
    async fn an_http1_connection_stays_open_between_requests_after_the_limit() {
        let mut connection = Connection::open().await;
        connection.request(H1_REQUEST).await;
        connection.answer.notify_one();
        connection.read_until(b"ok").await;
        pass(FIRST_REQUEST_TIMEOUT * 2).await;
        assert!(!connection.served.is_finished(), "cut off by the limit");
        connection.request(H1_REQUEST).await;
        connection.answer.notify_one();
        connection.read_until(b"ok").await;
    }

    #[tokio::test]
    async fn an_http2_connection_that_made_a_request_stays_open_without_one() {
        let mut connection = Connection::open().await;
        connection.client.write_all(H2_PREFACE).await.unwrap();
        connection.request(&h2_get(1)).await;
        connection.answer.notify_one();
        connection.read_until(b"ok").await;
        pass(FIRST_REQUEST_TIMEOUT * 60).await;
        assert!(!connection.served.is_finished(), "cut off by the limit");
        connection.request(&h2_get(3)).await;
        connection.answer.notify_one();
        connection.read_until(b"ok").await;
    }

    /// The TLS handshake has its own limit; this one begins where that ends.
    #[tokio::test]
    async fn a_client_that_says_nothing_after_its_tls_handshake_is_closed_at_the_limit() {
        let mut connection = Connection::open_tls(&[]).await;
        pass(FIRST_REQUEST_TIMEOUT / 2).await;
        assert!(!connection.served.is_finished(), "closed before the limit");
        pass(FIRST_REQUEST_TIMEOUT / 2).await;
        assert!(connection.closes_within(SOON).await);
        connection.served.await.unwrap();
    }

    /// The time a client takes to begin its handshake counts against the
    /// handshake's limit only: the first request has all of this one after it.
    #[tokio::test]
    async fn a_late_tls_handshake_leaves_the_first_request_its_whole_limit() {
        let accepted = Accepted::new().await;
        pass(FIRST_REQUEST_TIMEOUT / 2).await;
        let mut connection = accepted.handshake(&[]).await;
        pass(FIRST_REQUEST_TIMEOUT * 3 / 4).await;
        assert!(
            !connection.served.is_finished(),
            "the limit began before the handshake ended"
        );
        pass(FIRST_REQUEST_TIMEOUT / 4).await;
        assert!(connection.closes_within(SOON).await);
        connection.served.await.unwrap();
    }

    /// A request over TLS is seen on its connection like one without.
    #[tokio::test]
    async fn an_https_connection_that_made_a_request_outlives_the_limit() {
        let mut connection = Connection::open_tls(&[b"http/1.1"]).await;
        connection.request(H1_REQUEST).await;
        connection.answer.notify_one();
        connection.read_until(b"ok").await;
        pass(FIRST_REQUEST_TIMEOUT * 2).await;
        assert!(!connection.served.is_finished(), "cut off by the limit");
        connection.request(H1_REQUEST).await;
        connection.answer.notify_one();
        connection.read_until(b"ok").await;
    }

    #[tokio::test]
    async fn an_http2_connection_over_tls_that_made_a_request_outlives_the_limit() {
        let mut connection = Connection::open_tls(&[b"h2"]).await;
        connection.client.write_all(H2_PREFACE).await.unwrap();
        connection.request(&h2_get(1)).await;
        connection.answer.notify_one();
        connection.read_until(b"ok").await;
        pass(FIRST_REQUEST_TIMEOUT * 60).await;
        assert!(!connection.served.is_finished(), "cut off by the limit");
        connection.request(&h2_get(3)).await;
        connection.answer.notify_one();
        connection.read_until(b"ok").await;
    }
}
