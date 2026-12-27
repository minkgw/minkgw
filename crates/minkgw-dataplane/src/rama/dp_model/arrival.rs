//! The first-request world: connections to the production HTTP server of a
//! Gateway that send their requests part by part, or nothing, while time
//! passes.
//!
//! Every connection is in memory, and all of them share one server, as in
//! `serve_gateway`. The paused clock moves only in [`ArrivalStep::Tick`], by
//! half of [`FIRST_REQUEST_TIMEOUT`]. After each event the harness compares
//! what the handler and the clients saw with its own account: the server
//! closes a connection when the limit has passed since it got the connection
//! and the head of no request is complete, and for no other reason. The world
//! ends before the 30 seconds that Rama gives an HTTP/1 connection to send a
//! request head.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use minkgw_model_check::search::{Inconclusive, World};
use rama::http::{Body, Request, Response};
use rama::rt::Executor;
use rama::{Service, ServiceInput};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf};
use tokio::sync::oneshot;
use tokio::time::Instant;

use super::super::first_request::FIRST_REQUEST_TIMEOUT;
use super::super::{GatewayHttp, gateway_http};
use super::{LOG, Mutation, Seen, record};

/// The limit in ticks.
const LIMIT_TICKS: u8 = 2;
const TICK: Duration = Duration::from_secs(FIRST_REQUEST_TIMEOUT.as_secs() / 2);
const _: () = assert!(TICK.as_secs() * 2 == FIRST_REQUEST_TIMEOUT.as_secs());

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Protocol {
    Http1,
    /// With prior knowledge.
    Http2,
}

impl Protocol {
    /// What a client sends before its first request.
    fn preface(self) -> Option<Vec<u8>> {
        // The connection preface and an empty SETTINGS frame.
        let preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";
        (self == Self::Http2).then(|| preface.to_vec())
    }

    /// Request `n` of connection `c`, for the path `/c`, in two parts: the
    /// head is complete with the second.
    fn request(self, c: usize, n: usize) -> [Vec<u8>; 2] {
        let digit = |n: usize| b'0' + u8::try_from(n).expect("a digit");
        match self {
            Self::Http1 => [
                format!("GET /{c} HTTP/1.1\r\nhost: x\r\n").into_bytes(),
                b"\r\n".to_vec(),
            ],
            Self::Http2 => {
                // A HEADERS frame that ends its stream: GET, http, the path
                // and the authority `x`.
                let stream = 1 + 2 * u8::try_from(n).expect("a few requests");
                let head = vec![0, 0, 9, 1, 0x05, 0, 0, 0, stream];
                let fields = [0x82, 0x86, 0x44, 0x02, b'/', digit(c), 0x41, 0x01, b'x'];
                [head, fields.to_vec()]
            }
        }
    }

    /// Everything the client of connection `c` says, part by part.
    fn script(self, c: usize, requests: usize) -> Vec<Vec<u8>> {
        let requests = (0..requests).flat_map(|n| self.request(c, n));
        self.preface().into_iter().chain(requests).collect()
    }

    /// How many parts a client with this many requests has to say: what opens
    /// the connection, if anything, and two for each request.
    fn parts(self, requests: usize) -> usize {
        usize::from(self == Self::Http2) + 2 * requests
    }

    /// Whether a request head is complete with this part: with the second
    /// part of each request.
    fn completes(self, part: usize) -> bool {
        let of_requests = part.checked_sub(usize::from(self == Self::Http2));
        of_requests.is_some_and(|part| part % 2 == 1)
    }

    /// How many responses have begun in what the server has sent.
    fn answers(self, received: &[u8]) -> usize {
        match self {
            Self::Http1 => {
                let status = b"HTTP/1.1 200";
                received
                    .windows(status.len())
                    .filter(|w| w == status)
                    .count()
            }
            Self::Http2 => {
                let (mut rest, mut headers) = (received, 0);
                while let [a, b, c, kind, _flags, _, _, _, _, payload @ ..] = rest {
                    let length = usize::from(*a) << 16 | usize::from(*b) << 8 | usize::from(*c);
                    let Some(next) = payload.get(length..) else {
                        break;
                    };
                    headers += usize::from(*kind == 1);
                    rest = next;
                }
                headers
            }
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct Arrivals {
    pub(super) name: &'static str,
    /// The protocol of each connection.
    pub(super) connections: &'static [Protocol],
    /// How many requests each client may send.
    pub(super) requests: usize,
    /// How often time may pass. Five ticks are short of Rama's 30 seconds.
    pub(super) ticks: u8,
    pub(super) max_states: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum ArrivalStep {
    /// The listener hands this connection to the server.
    Open(usize),
    /// Its client sends the next part of what it has to say.
    Send(usize),
    /// The handler answers its request.
    Answer(usize),
    Tick,
}

impl fmt::Display for ArrivalStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

/// A connection that the server has got.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(super) struct Connection {
    /// Ticks since then, while they matter.
    age: u8,
    /// How many parts its client has sent.
    sent: usize,
    /// How many request heads are complete, and how many are answered.
    pub(super) arrived: usize,
    answered: usize,
    pub(super) closed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct ArrivalKey {
    pub(super) connections: Vec<Option<Connection>>,
    pub(super) ticks: u8,
    violated: bool,
}

impl fmt::Display for ArrivalKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "after {} ticks: {:?}", self.ticks, self.connections)
    }
}

/// What should happen, restated from the design.
#[derive(Clone, Debug)]
struct Account {
    connections: Vec<Option<Connection>>,
    ticks: u8,
}

impl Account {
    fn open(&mut self, c: usize) -> &mut Connection {
        self.connections[c].as_mut().expect("an open connection")
    }

    /// The events that `step` should lead to.
    fn expect(&mut self, world: &Arrivals, step: ArrivalStep) -> Vec<String> {
        match step {
            ArrivalStep::Open(c) => {
                self.connections[c] = Some(Connection::default());
                Vec::new()
            }
            ArrivalStep::Send(c) => {
                let connection = self.open(c);
                let completes = world.connections[c].completes(connection.sent);
                connection.sent += 1;
                connection.arrived += usize::from(completes);
                Vec::from_iter(completes.then(|| format!("c{c} has sent a request")))
            }
            ArrivalStep::Answer(c) => {
                self.open(c).answered += 1;
                vec![format!("c{c} got its answer")]
            }
            ArrivalStep::Tick => {
                self.ticks += 1;
                let open = self.connections.iter_mut().enumerate();
                let waiting = open.filter_map(|(c, connection)| {
                    let connection = connection.as_mut()?;
                    (!connection.closed && connection.arrived == 0).then_some((c, connection))
                });
                let closed = waiting.filter_map(|(c, connection)| {
                    connection.age += 1;
                    connection.closed = connection.age == LIMIT_TICKS;
                    connection.closed.then(|| format!("c{c} is closed"))
                });
                closed.collect()
            }
        }
    }
}

type Waiting = Arc<Mutex<BTreeMap<usize, oneshot::Sender<()>>>>;

/// Reports each request and answers it when the script says so.
#[derive(Clone)]
struct Handler {
    waiting: Waiting,
}

impl Service<Request> for Handler {
    type Output = Response;
    type Error = Infallible;

    async fn serve(&self, req: Request) -> Result<Response, Infallible> {
        let path = req.uri().path().map(|p| p.as_encoded_str().into_owned());
        let c = path.and_then(|p| p.trim_start_matches('/').parse::<usize>().ok());
        let c = c.expect("the path names the connection");
        record(format!("c{c} has sent a request"));
        let (answer, answered) = oneshot::channel();
        let waiting = self
            .waiting
            .lock()
            .expect("no holder panics")
            .insert(c, answer);
        assert!(waiting.is_none(), "c{c} sends one request at a time");
        // The harness is gone when this fails.
        let _ = answered.await;
        Ok(Response::new(Body::from("ok")))
    }
}

/// The client's side of connection `c`: reports each response that begins and
/// the end of the connection.
async fn reader(mut from_server: ReadHalf<DuplexStream>, c: usize, protocol: Protocol) {
    let (mut received, mut answers) = (Vec::new(), 0);
    while matches!(from_server.read_buf(&mut received).await, Ok(1..)) {
        let begun = protocol.answers(&received);
        for _ in answers..begun {
            record(format!("c{c} got its answer"));
        }
        answers = begun;
    }
    record(format!("c{c} is closed"));
}

pub(super) struct ArrivalHarness {
    world: Arrivals,
    account: Account,
    server: Arc<GatewayHttp<Handler>>,
    waiting: Waiting,
    /// What each client has to say, part by part.
    scripts: Vec<Vec<Vec<u8>>>,
    /// Where each client writes.
    clients: BTreeMap<usize, WriteHalf<DuplexStream>>,
    started: Instant,
    violated: bool,
    runtime: tokio::runtime::Runtime,
}

impl Drop for ArrivalHarness {
    fn drop(&mut self) {
        LOG.set(None);
    }
}

impl ArrivalHarness {
    fn new(world: &Arrivals) -> Result<Self, Inconclusive> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .map_err(|e| Inconclusive(format!("no runtime: {e}")))?;
        LOG.set(Some(Vec::new()));
        let waiting = Waiting::default();
        let handler = Handler {
            waiting: Arc::clone(&waiting),
        };
        let (server, started) = runtime.block_on(async {
            let server = gateway_http(Executor::default(), handler);
            (Arc::new(server), Instant::now())
        });
        let script = |(c, protocol): (usize, &Protocol)| {
            let script = protocol.script(c, world.requests);
            assert_eq!(script.len(), protocol.parts(world.requests));
            script
        };
        Ok(Self {
            world: world.clone(),
            scripts: world.connections.iter().enumerate().map(script).collect(),
            account: Account {
                connections: vec![None; world.connections.len()],
                ticks: 0,
            },
            server,
            waiting,
            clients: BTreeMap::new(),
            started,
            violated: false,
            runtime,
        })
    }

    /// Run `step` until every task waits. `part` is which part of its script
    /// a client sends in it.
    fn run(&mut self, step: ArrivalStep, part: Option<usize>) -> Result<(), Inconclusive> {
        let lost = |c: usize| Inconclusive(format!("c{c} is not open"));
        match step {
            ArrivalStep::Open(c) => {
                let (near, far) = tokio::io::duplex(1 << 12);
                let (from_server, to_server) = tokio::io::split(near);
                self.clients.insert(c, to_server);
                let server = Arc::clone(&self.server);
                let _entered = self.runtime.enter();
                tokio::spawn(reader(from_server, c, self.world.connections[c]));
                tokio::spawn(async move {
                    // Its error is the client's: the reader reports the end.
                    let _ = server.serve(ServiceInput::new(far)).await;
                });
            }
            ArrivalStep::Send(c) => {
                let client = self.clients.get_mut(&c).ok_or_else(|| lost(c))?;
                let part = part.and_then(|part| self.scripts[c].get(part));
                let part = part.ok_or_else(|| Inconclusive(format!("c{c} has no more to say")))?;
                let sent = self.runtime.block_on(client.write_all(part));
                sent.map_err(|e| Inconclusive(format!("c{c} cannot send: {e}")))?;
            }
            ArrivalStep::Answer(c) => {
                let answer = self.waiting.lock().expect("no holder panics").remove(&c);
                answer
                    .and_then(|answer| answer.send(()).ok())
                    .ok_or_else(|| Inconclusive(format!("c{c} waits for no answer")))?;
            }
            ArrivalStep::Tick => self.runtime.block_on(tokio::time::advance(TICK)),
        }
        let expected = self.started + TICK * u32::from(self.account.ticks);
        self.runtime.block_on(async {
            // Yielding keeps the runtime busy, so the clock cannot move.
            for _ in 0..64 {
                tokio::task::yield_now().await;
            }
            if Instant::now() == expected {
                Ok(())
            } else {
                Err(Inconclusive("the clock moved by itself".into()))
            }
        })
    }
}

impl World for Arrivals {
    type Harness = ArrivalHarness;
    type Key = ArrivalKey;
    type Step = ArrivalStep;
    type Effects = Seen;

    fn inherit_fault() -> impl Fn() + Sync {
        Mutation::inherit()
    }

    fn name(&self) -> &'static str {
        self.name
    }

    fn max_states(&self) -> usize {
        self.max_states
    }

    fn bounds(&self) -> String {
        format!(
            "connections={:?} requests={} ticks={}",
            self.connections, self.requests, self.ticks
        )
    }

    fn start(&self) -> Result<ArrivalHarness, Inconclusive> {
        ArrivalHarness::new(self)
    }

    fn key(harness: &ArrivalHarness) -> ArrivalKey {
        ArrivalKey {
            connections: harness.account.connections.clone(),
            ticks: harness.account.ticks,
            violated: harness.violated,
        }
    }

    fn apply(harness: &mut ArrivalHarness, step: &ArrivalStep) -> Result<Seen, Inconclusive> {
        let world = harness.world.clone();
        let part = match *step {
            ArrivalStep::Send(c) => Some(harness.account.open(c).sent),
            _ => None,
        };
        let mut expected = harness.account.expect(&world, *step);
        harness.run(*step, part)?;
        let events = LOG.with_borrow_mut(|log| log.replace(Vec::new()));
        let mut events = events.ok_or_else(|| Inconclusive("another harness ended".into()))?;
        // Connections that end in the same tick end in no particular order.
        expected.sort();
        events.sort();
        let violation = (events != expected).then(|| format!("instead of {expected:?}"));
        harness.violated |= violation.is_some();
        Ok(Seen { events, violation })
    }

    fn enabled(
        &self,
        _prefix: &[ArrivalStep],
        key: &ArrivalKey,
    ) -> Result<Vec<ArrivalStep>, Inconclusive> {
        if key.violated {
            return Ok(Vec::new());
        }
        let mut steps = Vec::new();
        if key.ticks < self.ticks {
            steps.push(ArrivalStep::Tick);
        }
        for (c, connection) in key.connections.iter().enumerate() {
            let Some(connection) = connection else {
                steps.push(ArrivalStep::Open(c));
                continue;
            };
            if connection.closed {
                continue;
            }
            if connection.arrived > connection.answered {
                steps.push(ArrivalStep::Answer(c));
            } else if connection.sent < self.connections[c].parts(self.requests) {
                // One request at a time: HTTP/1 would hold the next one back.
                steps.push(ArrivalStep::Send(c));
            }
        }
        Ok(steps)
    }

    /// The handler answers in the end, and time passes.
    fn is_system(step: &ArrivalStep) -> bool {
        matches!(step, ArrivalStep::Answer(_) | ArrivalStep::Tick)
    }

    fn is_timer(step: &ArrivalStep) -> bool {
        *step == ArrivalStep::Tick
    }

    fn is_good(key: &ArrivalKey) -> bool {
        let rests = |c: &Connection| c.arrived == c.answered;
        key.connections.iter().flatten().all(rests)
    }
}
