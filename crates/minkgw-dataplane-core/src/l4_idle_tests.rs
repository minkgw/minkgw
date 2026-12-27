//! The idle deadline, the TLS handshake limit and the backend connect limit of an L4 session on the paused
//! clock (MIP-0004 §4.4).
//!
//! Both ends are scripted. The driver never lets the runtime go idle, so time
//! moves only when a test advances it.

use std::collections::VecDeque;
use std::io;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::{
    DEFAULT_L4_IDLE_TIMEOUT, copy_bidirectional_idle, end_session, proxy_streams, serve_connection,
    terminate_tls,
};
use crate::connect::ConnectLimit;
use crate::tls::TLS_HANDSHAKE_TIMEOUT;

/// One end of a session, as its peer controls and sees it.
#[derive(Debug, Default)]
pub(crate) struct Wire {
    /// Bytes the peer has sent and the proxy has not read.
    pub(crate) inbox: VecDeque<u8>,
    /// The peer sends nothing more.
    pub(crate) eof: bool,
    /// The proxy has read the end of the peer's bytes.
    pub(crate) eof_read: bool,
    /// How many bytes the peer still accepts.
    pub(crate) window: usize,
    /// Accept every write at once and pass it on when polled again, like a
    /// TLS stream.
    pub(crate) buffers: bool,
    pub(crate) buffered: VecDeque<u8>,
    pub(crate) received: Vec<u8>,
    /// A shutdown completes at once.
    pub(crate) finishes: bool,
    /// The proxy is waiting for a shutdown to complete.
    pub(crate) shutting_down: bool,
    pub(crate) shut: bool,
    pub(crate) wakers: Vec<Waker>,
}

impl Wire {
    fn drain(&mut self) {
        let n = self.buffered.len().min(self.window);
        self.window -= n;
        self.received.extend(self.buffered.drain(..n));
    }

    fn wait<T>(&mut self, cx: &Context<'_>) -> Poll<T> {
        self.wakers.push(cx.waker().clone());
        Poll::Pending
    }
}

/// The test's handle on a [`Wire`]; the proxy has the other one.
#[derive(Clone, Debug, Default)]
pub(crate) struct Peer(Arc<Mutex<Wire>>);

impl Peer {
    pub(crate) fn new(wire: Wire) -> Self {
        Self(Arc::new(Mutex::new(wire)))
    }

    /// Accepts everything.
    pub(crate) fn open() -> Self {
        Self::new(Wire {
            window: usize::MAX,
            finishes: true,
            ..Wire::default()
        })
    }

    pub(crate) fn wire(&self) -> MutexGuard<'_, Wire> {
        self.0.lock().expect("no holder panics")
    }

    /// Change the script and wake the proxy.
    pub(crate) fn update(&self, change: impl FnOnce(&mut Wire)) {
        let mut wire = self.wire();
        change(&mut wire);
        let wakers = std::mem::take(&mut wire.wakers);
        drop(wire);
        wakers.into_iter().for_each(Waker::wake);
    }

    pub(crate) fn send(&self, bytes: &[u8]) {
        self.update(|wire| wire.inbox.extend(bytes));
    }

    pub(crate) fn close(&self) {
        self.update(|wire| wire.eof = true);
    }

    pub(crate) fn accept(&self, bytes: usize) {
        self.update(|wire| wire.window = bytes);
    }

    pub(crate) fn received(&self) -> String {
        String::from_utf8(self.wire().received.clone()).expect("the tests send text")
    }

    /// The proxy has dropped its end.
    pub(crate) fn is_released(&self) -> bool {
        Arc::strong_count(&self.0) == 1
    }
}

/// The proxy's end of a [`Wire`].
pub(crate) struct ProxyEnd(Peer);

impl Peer {
    pub(crate) fn proxy_end(&self) -> ProxyEnd {
        ProxyEnd(self.clone())
    }
}

impl AsyncRead for ProxyEnd {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut wire = self.0.wire();
        if wire.inbox.is_empty() {
            if wire.eof {
                wire.eof_read = true;
                return Poll::Ready(Ok(()));
            }
            return wire.wait(cx);
        }
        let n = wire.inbox.len().min(buf.remaining());
        let bytes: Vec<u8> = wire.inbox.drain(..n).collect();
        buf.put_slice(&bytes);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for ProxyEnd {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut wire = self.0.wire();
        wire.drain();
        let accepted = if wire.buffers {
            if wire.buffered.is_empty() {
                buf.len()
            } else {
                0
            }
        } else {
            buf.len().min(wire.window)
        };
        if accepted == 0 {
            return wire.wait(cx);
        }
        wire.buffered.extend(&buf[..accepted]);
        wire.drain();
        if !wire.buffered.is_empty() {
            wire.wakers.push(cx.waker().clone());
        }
        Poll::Ready(Ok(accepted))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut wire = self.0.wire();
        wire.drain();
        if wire.buffered.is_empty() {
            Poll::Ready(Ok(()))
        } else {
            wire.wait(cx)
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut wire = self.0.wire();
        wire.drain();
        wire.shut = wire.finishes && wire.buffered.is_empty();
        wire.shutting_down = !wire.shut;
        if wire.shut {
            Poll::Ready(Ok(()))
        } else {
            wire.wait(cx)
        }
    }
}

/// A transport whose writes block while the gate is closed.
struct Gated {
    inner: DuplexStream,
    gate: Gate,
}

#[derive(Clone, Default)]
struct Gate(Arc<Mutex<GateState>>);

#[derive(Default)]
struct GateState {
    closed: bool,
    blocked_writes: usize,
    wakers: Vec<Waker>,
}

impl Gate {
    fn state(&self) -> MutexGuard<'_, GateState> {
        self.0.lock().expect("no holder panics")
    }

    fn close(&self) {
        self.state().closed = true;
    }

    fn open(&self) {
        let wakers = {
            let mut state = self.state();
            state.closed = false;
            std::mem::take(&mut state.wakers)
        };
        wakers.into_iter().for_each(Waker::wake);
    }

    fn blocked_writes(&self) -> usize {
        self.state().blocked_writes
    }
}

impl AsyncRead for Gated {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Gated {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        {
            let mut state = self.gate.state();
            if state.closed {
                state.blocked_writes += 1;
                state.wakers.push(cx.waker().clone());
                return Poll::Pending;
            }
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// The paused clock. It fails the test if time moves by itself.
pub(crate) struct Clock(Instant);

impl Clock {
    pub(crate) fn start() -> Self {
        Self(Instant::now())
    }

    /// Let every task run until it waits. Yielding keeps the runtime busy.
    pub(crate) async fn settle(&self) {
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        assert_eq!(Instant::now(), self.0, "the clock moved by itself");
    }

    pub(crate) async fn advance(&mut self, by: Duration) {
        tokio::time::advance(by).await;
        self.0 += by;
        self.settle().await;
    }
}

async fn poll_once<F: Future>(mut future: Pin<&mut F>) -> Poll<F::Output> {
    std::future::poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await
}

const BACKEND: &str = "10.0.0.1:443";
const IDLE: Duration = Duration::from_secs(10);
const MS: Duration = Duration::from_millis(1);

fn secs(secs: u64) -> Duration {
    Duration::from_secs(secs)
}

pub(crate) type Session = JoinHandle<io::Result<(u64, u64)>>;

async fn start(client: &Peer, backend: &Peer) -> (Session, Clock) {
    let clock = Clock::start();
    let ends = (client.proxy_end(), backend.proxy_end());
    let session = tokio::spawn(copy_bidirectional_idle(ends.0, ends.1, IDLE));
    clock.settle().await;
    (session, clock)
}

/// The session is open one millisecond before `after` has passed and has timed
/// out right then.
pub(crate) async fn assert_times_out_after(session: Session, clock: &mut Clock, after: Duration) {
    clock.advance(after - MS).await;
    assert!(!session.is_finished(), "closed before the deadline");
    clock.advance(MS).await;
    assert!(session.is_finished(), "still open at the deadline");
    let error = session.await.unwrap().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

#[tokio::test(start_paused = true)]
async fn traffic_in_one_direction_moves_the_deadline_of_both() {
    let (client, backend) = (Peer::open(), Peer::open());
    let (session, mut clock) = start(&client, &backend).await;

    clock.advance(IDLE - MS).await;
    client.send(b"ping");
    clock.settle().await;
    assert_eq!(backend.received(), "ping");
    // The backend's direction reaches its own deadline and stays open.
    clock.advance(MS).await;
    assert!(!session.is_finished(), "the other direction was active");

    assert_times_out_after(session, &mut clock, IDLE - MS).await;
    assert!(client.is_released() && backend.is_released());
}

#[tokio::test(start_paused = true)]
async fn partial_writes_after_a_half_close_keep_the_session_open() {
    for resumes in [true, false] {
        let (client, backend) = (Peer::open(), Peer::open());
        client.accept(0);
        let (session, mut clock) = start(&client, &backend).await;
        client.close();
        clock.settle().await;
        assert!(backend.wire().shut, "the backend learns of the half-close");

        backend.send(b"abcdefgh");
        clock.settle().await;
        for part in ["abc", "abcdef"] {
            clock.advance(secs(9)).await;
            client.accept(3);
            clock.settle().await;
            assert_eq!(client.received(), part);
        }
        if resumes {
            clock.advance(IDLE - MS).await;
            client.accept(usize::MAX);
            backend.close();
            clock.settle().await;
            assert_eq!(session.await.unwrap().unwrap(), (0, 8));
            assert_eq!(client.received(), "abcdefgh");
        } else {
            assert_times_out_after(session, &mut clock, IDLE).await;
            assert_eq!(client.received(), "abcdef");
        }
        assert!(client.is_released() && backend.is_released());
    }
}

/// A client that accepts all bytes, but not the end of the stream.
async fn stalled_shutdown() -> (Peer, Peer, Session, Clock) {
    let (client, backend) = (Peer::open(), Peer::open());
    client.update(|wire| wire.finishes = false);
    let (session, mut clock) = start(&client, &backend).await;
    backend.send(b"bye");
    clock.settle().await;
    clock.advance(secs(4)).await;
    backend.close();
    clock.settle().await;
    assert_eq!(client.received(), "bye");
    assert!(backend.wire().eof_read && client.wire().shutting_down);
    (client, backend, session, clock)
}

#[tokio::test(start_paused = true)]
async fn a_stalled_shutdown_gets_no_fresh_budget() {
    let (client, backend, session, mut clock) = stalled_shutdown().await;
    assert_times_out_after(session, &mut clock, secs(6)).await;
    assert!(client.is_released() && backend.is_released());
}

#[tokio::test(start_paused = true)]
async fn the_other_direction_extends_a_pending_shutdown() {
    let (client, backend, session, mut clock) = stalled_shutdown().await;
    clock.advance(secs(5)).await;
    client.send(b"late");
    clock.settle().await;
    assert_eq!(backend.received(), "late");
    assert_times_out_after(session, &mut clock, IDLE).await;
}

#[tokio::test(start_paused = true)]
async fn a_shutdown_that_completes_in_time_ends_the_session_cleanly() {
    let (client, _backend, session, mut clock) = stalled_shutdown().await;
    clock.advance(secs(6) - MS).await;
    client.update(|wire| wire.finishes = true);
    client.close();
    clock.settle().await;
    assert_eq!(session.await.unwrap().unwrap(), (0, 3));
}

/// The session's task may run late, when its deadline has passed and its peer
/// reads again. The deadline wins, and nothing more is sent.
#[tokio::test(start_paused = true)]
async fn an_expired_session_does_not_resume_a_blocked_write_or_shutdown() {
    for stalls_in_shutdown in [false, true] {
        for other_direction_active in [false, true] {
            let (client, backend) = (Peer::open(), Peer::open());
            client.update(|wire| {
                wire.finishes = false;
                wire.window = if stalls_in_shutdown { 100 } else { 2 };
            });
            // Half-closed, unless the client's direction is needed below.
            if !other_direction_active {
                client.close();
            }
            backend.send(b"data");
            backend.close();
            let ends = (client.proxy_end(), backend.proxy_end());
            let mut copy = pin!(copy_bidirectional_idle(ends.0, ends.1, IDLE));
            assert!(poll_once(copy.as_mut()).await.is_pending());
            assert_eq!(client.wire().shutting_down, stalls_in_shutdown);
            let sent = client.received();
            assert_eq!(sent, if stalls_in_shutdown { "data" } else { "da" });

            tokio::time::advance(IDLE - MS).await;
            if other_direction_active {
                client.send(b"more");
                assert!(poll_once(copy.as_mut()).await.is_pending());
                assert_eq!(backend.received(), "more");
                // The first timer is stale now: this wake must not end it.
                tokio::time::advance(MS).await;
                assert!(poll_once(copy.as_mut()).await.is_pending());
                tokio::time::advance(IDLE - MS).await;
            } else {
                tokio::time::advance(MS).await;
            }
            client.update(|wire| {
                wire.window = usize::MAX;
                wire.finishes = true;
            });
            let Poll::Ready(ended) = poll_once(copy.as_mut()).await else {
                panic!("still open after the deadline");
            };
            assert_eq!(ended.unwrap_err().kind(), io::ErrorKind::TimedOut);
            assert_eq!(client.received(), sent);
            assert!(!client.wire().shut);
        }
    }
}

/// `L4_IDLE_TIMEOUT_SECS` may be any number.
#[tokio::test(start_paused = true)]
async fn an_unlimited_idle_timeout_is_accepted() {
    let (client, backend) = (Peer::open(), Peer::open());
    client.close();
    backend.close();
    let copy = copy_bidirectional_idle(client.proxy_end(), backend.proxy_end(), Duration::MAX);
    assert_eq!(copy.await.unwrap(), (0, 0));
}

/// Run `connection` as the accept loop does and return its limit.
fn limited(
    connection: impl Future<Output = Result<(), Box<dyn std::error::Error>>> + Send + 'static,
) -> Arc<Semaphore> {
    let limit = Arc::new(Semaphore::new(1));
    let permit = Arc::clone(&limit).try_acquire_owned().unwrap();
    let peer = ([192, 0, 2, 1], 40_000).into();
    tokio::spawn(serve_connection(permit, peer, 9300, connection));
    limit
}

#[tokio::test(start_paused = true)]
async fn stalled_writes_and_shutdowns_release_the_connection_permit() {
    for stalls_in_shutdown in [false, true] {
        let (client, backend) = (Peer::open(), Peer::open());
        client.update(|wire| {
            wire.finishes = false;
            wire.window = if stalls_in_shutdown { 100 } else { 0 };
        });
        let mut clock = Clock::start();
        let limit = limited(proxy_streams(client.proxy_end(), backend.proxy_end()));
        backend.send(b"data");
        backend.close();
        clock.settle().await;
        assert_eq!(client.wire().shutting_down, stalls_in_shutdown);
        clock.advance(DEFAULT_L4_IDLE_TIMEOUT - MS).await;
        assert_eq!(limit.available_permits(), 0);
        clock.advance(MS).await;
        assert_eq!(limit.available_permits(), 1);
        assert!(client.is_released() && backend.is_released());
    }
}

const HOST: &str = "tls.example.com";

type Ended = Arc<Mutex<Option<io::Result<(u64, u64)>>>>;

/// A TLSRoute Terminate session between a real TLS client and a scripted
/// backend, past the handshake and one response.
struct Terminated {
    client: tokio_rustls::client::TlsStream<DuplexStream>,
    /// Blocks what the proxy sends to the client.
    gate: Gate,
    backend: Peer,
    limit: Arc<Semaphore>,
    /// How the session ended, before that counts as a normal closure.
    ended: Ended,
    clock: Clock,
}

/// A listener certificate for `tls.example.com` and a client config that
/// trusts it.
fn tls_pair() -> (Arc<rustls::sign::CertifiedKey>, Arc<rustls::ClientConfig>) {
    let (ca, _, cert_pem, key_pem) = super::tests::mint_ca_and_leaf(&[HOST], &[]);
    let cert = crate::tls::load_certified_key_from_pem(&cert_pem, &key_pem).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.into()).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(crate::tls::crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    (Arc::new(cert), Arc::new(config))
}

fn server_name() -> rustls_pki_types::ServerName<'static> {
    rustls_pki_types::ServerName::try_from(HOST).unwrap()
}

async fn terminated() -> Terminated {
    let clock = Clock::start();
    let (cert, config) = tls_pair();

    let (far, inner) = tokio::io::duplex(1 << 20);
    let gate = Gate::default();
    let transport = Gated {
        inner,
        gate: gate.clone(),
    };
    let backend = Peer::open();
    let upstream = backend.proxy_end();
    let ended = Ended::default();
    let server_config = crate::tls::build_tls_terminate_server_config(cert, None).unwrap();
    let limit = limited({
        let ended = Arc::clone(&ended);
        async move {
            let session = terminate_tls(
                transport,
                server_config,
                BACKEND,
                unlimited(),
                async { Ok(upstream) },
                None,
            )
            .await?;
            let copy = session
                .as_ref()
                .map(|&counts| counts)
                .map_err(|e| e.kind().into());
            *ended.lock().unwrap() = Some(copy);
            end_session(session)
        }
    });
    let connector = tokio_rustls::TlsConnector::from(config);
    let mut client = connector.connect(server_name(), far).await.unwrap();
    backend.send(b"hello");
    let mut hello = [0; 5];
    client.read_exact(&mut hello).await.unwrap();
    assert_eq!(&hello, b"hello");
    clock.settle().await;
    Terminated {
        client,
        gate,
        backend,
        limit,
        ended,
        clock,
    }
}

impl Terminated {
    async fn assert_times_out_after(mut self, after: Duration) {
        self.clock.advance(after - MS).await;
        assert!(self.ended.lock().unwrap().is_none());
        assert_eq!(self.limit.available_permits(), 0);
        self.clock.advance(MS).await;
        let ended = self.ended.lock().unwrap().take();
        let error = ended.expect("still open at the deadline").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(self.limit.available_permits(), 1);
        assert!(self.backend.is_released());
        // Without a close_notify the client can tell that the end is missing.
        let error = self.client.read_to_end(&mut Vec::new()).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    /// The backend closes while the client takes nothing: all data has
    /// arrived, only the close_notify is left to flush.
    async fn stall_in_shutdown(&mut self) {
        self.clock.advance(secs(60)).await;
        self.gate.close();
        assert_eq!(self.gate.blocked_writes(), 0);
        self.backend.close();
        self.clock.settle().await;
        assert!(self.backend.wire().eof_read);
        assert!(self.gate.blocked_writes() > 0, "pending on the flush");
    }
}

#[tokio::test(start_paused = true)]
async fn a_stalled_tls_shutdown_times_out() {
    let mut session = terminated().await;
    session.stall_in_shutdown().await;
    let left = DEFAULT_L4_IDLE_TIMEOUT - secs(60);
    session.assert_times_out_after(left).await;
}

#[tokio::test(start_paused = true)]
async fn a_tls_shutdown_that_flushes_in_time_closes_cleanly() {
    let mut session = terminated().await;
    session.stall_in_shutdown().await;
    let left = DEFAULT_L4_IDLE_TIMEOUT - secs(60);
    session.clock.advance(left - MS).await;
    session.gate.open();
    // A clean end of the stream needs the close_notify.
    let mut rest = Vec::new();
    session.client.read_to_end(&mut rest).await.unwrap();
    assert_eq!(rest, b"");
    session.client.shutdown().await.unwrap();
    session.clock.settle().await;
    let ended = session.ended.lock().unwrap().take();
    assert_eq!(ended.unwrap().unwrap(), (0, 5));
    assert_eq!(session.limit.available_permits(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_stalled_tls_write_times_out() {
    let session = terminated().await;
    session.gate.close();
    session.backend.send(b"never seen");
    session.clock.settle().await;
    assert!(!session.backend.wire().eof_read);
    assert!(session.gate.blocked_writes() > 0);
    session
        .assert_times_out_after(DEFAULT_L4_IDLE_TIMEOUT)
        .await;
}

/// A TLS stream accepts a write that it cannot send yet. The client gets the
/// rest once it reads again, even if nothing else is sent.
#[tokio::test(start_paused = true)]
async fn a_blocked_tls_client_gets_the_rest_when_it_reads_again() {
    let mut session = terminated().await;
    session.gate.close();
    session.backend.send(b"the rest");
    session.clock.settle().await;
    session.gate.open();
    session.clock.settle().await;
    let mut rest = [0; 8];
    tokio::time::timeout(IDLE, session.client.read_exact(&mut rest))
        .await
        .expect("the bytes are stuck in the TLS stream")
        .unwrap();
    assert_eq!(&rest, b"the rest");
}

/// The session is open one millisecond before [`TLS_HANDSHAKE_TIMEOUT`] and has
/// failed and given back its place right then. `passed` is how much of the
/// limit is already over.
async fn assert_handshake_limit(
    session: JoinHandle<Result<(), String>>,
    limit: &Semaphore,
    clock: &mut Clock,
    passed: Duration,
) {
    clock.advance(TLS_HANDSHAKE_TIMEOUT - passed - MS).await;
    assert!(!session.is_finished(), "closed before the limit");
    assert_eq!(limit.available_permits(), 0);
    clock.advance(MS).await;
    assert!(session.is_finished(), "still open at the limit");
    assert_eq!(limit.available_permits(), 1);
    let error = session.await.unwrap().unwrap_err();
    assert!(error.contains("TLS handshake"), "{error}");
}

/// A TLSRoute Terminate session that holds the only place of the returned
/// semaphore.
fn terminate<C>(
    client: C,
    cert: Arc<rustls::sign::CertifiedKey>,
    connect_limit: ConnectLimit,
    connect: impl Future<Output = io::Result<ProxyEnd>> + Send + 'static,
    backend_tls: Option<(String, Arc<rustls::ClientConfig>)>,
) -> (JoinHandle<Result<(), String>>, Arc<Semaphore>)
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let server_config = crate::tls::build_tls_terminate_server_config(cert, None).unwrap();
    let backend_tls = backend_tls.map(|(h, c)| (h, c, None));
    let limit = Arc::new(Semaphore::new(1));
    let permit = Arc::clone(&limit).try_acquire_owned().unwrap();
    let session = tokio::spawn(async move {
        let _permit = permit;
        let ended = terminate_tls(
            client,
            server_config,
            BACKEND,
            connect_limit,
            connect,
            backend_tls,
        )
        .await;
        ended.map(|_| ()).map_err(|e| e.to_string())
    });
    (session, limit)
}

async fn never_dialled() -> io::Result<ProxyEnd> {
    panic!("the backend is dialled only after the client's handshake")
}

fn client_hello(config: Arc<rustls::ClientConfig>) -> Vec<u8> {
    let mut hello = Vec::new();
    rustls::ClientConnection::new(config, server_name())
        .unwrap()
        .write_tls(&mut hello)
        .unwrap();
    hello
}

#[tokio::test(start_paused = true)]
async fn a_client_that_stops_after_its_client_hello_times_out() {
    let mut clock = Clock::start();
    let (cert, config) = tls_pair();
    let client = Peer::open();
    let (session, limit) = terminate(client.proxy_end(), cert, unlimited(), never_dialled(), None);
    client.send(&client_hello(config));
    clock.settle().await;
    assert!(
        !client.wire().received.is_empty(),
        "the server has answered"
    );
    assert_handshake_limit(session, &limit, &mut clock, Duration::ZERO).await;
    assert!(client.is_released());
}

/// The limit is for the whole handshake: progress does not extend it.
#[tokio::test(start_paused = true)]
async fn a_client_that_trickles_its_client_hello_times_out() {
    let mut clock = Clock::start();
    let (cert, config) = tls_pair();
    let client = Peer::open();
    let (session, limit) = terminate(client.proxy_end(), cert, unlimited(), never_dialled(), None);
    clock.settle().await;
    let hello = client_hello(config);
    let seconds = TLS_HANDSHAKE_TIMEOUT.as_secs() - 1;
    for byte in hello.iter().take(seconds as usize) {
        client.send(&[*byte]);
        clock.advance(secs(1)).await;
    }
    assert_handshake_limit(session, &limit, &mut clock, secs(seconds)).await;
    assert!(client.is_released());
}

fn unlimited() -> ConnectLimit {
    ConnectLimit::from_secs(0)
}

/// With a BackendTLSPolicy the proxy is the client of a second handshake. The
/// session starts with `connect`, and its backend never answers the ClientHello.
async fn silent_backend(
    clock: &Clock,
    limit: ConnectLimit,
    connect: Duration,
) -> (
    JoinHandle<Result<(), String>>,
    Arc<Semaphore>,
    Peer,
    impl Sized + use<>,
) {
    let (cert, config) = tls_pair();
    let (far, near) = tokio::io::duplex(1 << 20);
    let backend = Peer::open();
    let upstream = backend.proxy_end();
    let dial = async move {
        tokio::time::sleep(connect).await;
        Ok(upstream)
    };
    let backend_tls = Some((HOST.to_string(), Arc::clone(&config)));
    let (session, places) = terminate(near, cert, limit, dial, backend_tls);
    let connector = tokio_rustls::TlsConnector::from(config);
    let client = connector.connect(server_name(), far).await.unwrap();
    clock.settle().await;
    (session, places, backend, client)
}

/// The connect and the handshake share the limit.
#[tokio::test(start_paused = true)]
async fn a_backend_that_never_answers_the_tls_handshake_times_out() {
    let mut clock = Clock::start();
    let limit = ConnectLimit::from_secs(7);
    let (session, places, backend, _client) = silent_backend(&clock, limit, secs(4)).await;
    clock.advance(secs(4)).await;
    assert!(!backend.wire().received.is_empty(), "got a ClientHello");
    clock.advance(secs(3) - MS).await;
    assert!(!session.is_finished(), "closed before the limit");
    clock.advance(MS).await;
    assert!(session.is_finished(), "still open at the limit");
    assert_eq!(places.available_permits(), 1);
    assert!(backend.is_released());
    let error = session.await.unwrap().unwrap_err();
    assert!(error.contains(BACKEND) && error.contains("7s"), "{error}");
}

#[tokio::test(start_paused = true)]
async fn without_a_connect_limit_a_silent_backend_keeps_the_session() {
    let mut clock = Clock::start();
    let (session, ..) = silent_backend(&clock, unlimited(), Duration::ZERO).await;
    clock.advance(secs(86_400)).await;
    assert!(!session.is_finished());
}
