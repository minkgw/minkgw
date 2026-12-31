//! Bounded model check of who gets a Gateway's config and whose reports count.
//!
//! Runs the production [`ConfigServer`] and its [`DataPlaneAuthenticator`]
//! under a paused clock, between an API server that answers each `TokenReview`
//! when the search says so and pods that open streams, report and vanish.
//! [`Pod`] is the server's view of a data plane: `dp_model::startup` checks that
//! the production receiver keeps its side, which is to connect again after a
//! stream ends and to report until it succeeds, also after each reconnect.
//!
//! After every event, what the server did is compared with what [`Key::expect`]
//! allows, and these invariants are checked on what was observed:
//!
//! 1. A config reaches only pods whose token was accepted for its Gateway, and
//!    contains nothing of another Gateway.
//! 2. No config follows a refused review, nor a due one before its answer.
//!    Without answers a stream ends once its token must have expired. A due
//!    review is asked at once, whatever else the stream's address sends.
//! 3. A record is of the pod and Gateway of the token, whatever the call
//!    claims, and lasts only as long as one of the pod's streams.
//! 4. From every state, once faults stop, each running pod's current config is
//!    recorded if its namespace has room, and nothing is left of a deleted pod.
//!
//! Reviews are decided when they arrive and answered later, so an answer may be
//! outdated. Each pod calls from an address of its own, and a flood of made-up
//! tokens from there takes every place that the address has for reviews, for as
//! long as a refused review counts. Left out are the limit on concurrent reviews
//! of all addresses and the timeout of a review, which ends like one that the
//! API server fails.
//!
//! [`DataPlaneAuthenticator`]: crate::dataplane_auth::DataPlaneAuthenticator

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::Duration;

use futures::future::BoxFuture;
use futures::stream::{BoxStream, StreamExt};
use kube::client::Body;
use minkgw_model_check::EdgeRef;
use minkgw_model_check::search::{Exploration, Inconclusive, World, explore};
use minkgw_types::proto::minkgw::config::v1::config_distribution_server::ConfigDistribution;
use minkgw_types::{AppliedReport, CompiledConfig, ConfigRequest, Listener};
use serde_json::{Value, json};
use tokio::sync::{oneshot, watch};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tonic::transport::server::TcpConnectInfo;
use tonic::{Request, Status};

use crate::compiler::scope_config;
use crate::dataplane_auth::{
    DataPlaneAuthenticator, FAILURE_PENALTY, MAX_REVIEWS_PER_ADDRESS, fake, gateway_audience,
};
use crate::grpc_server::ConfigServer;
use crate::store::{AppliedState, ConfigStore, NamespacedName, data_plane_node};

const MINUTE: u64 = 60_000;
const REVIEW_INTERVAL: u64 = 5 * MINUTE;
const REVIEW_LIMIT: u64 = 60 * MINUTE;
const GRACE: u64 = 10_000;
const MEMORY: u64 = MINUTE;
const RETRY: u64 = 5_000;
/// How long a flood keeps the places of its address.
const FLOODED: u64 = FAILURE_PENALTY.as_millis() as u64;

/// A deliberate fault in production code, which the model must detect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mutation {
    /// Accept a token for a Gateway in another namespace.
    IgnoreNamespace,
    /// Send every Gateway's config on every stream.
    SendWholeConfig,
    /// Open a stream on the strength of an earlier review.
    OpenFromMemory,
    /// Never review the token of an open stream again.
    ReviewOnce,
    /// Let configs pass while a review is due.
    SendBeforeReview,
    /// Keep a stream open however long the API server gives no answer.
    OutlastOutage,
    /// Believe the name in the message instead of the token.
    TrustNodeId,
    /// Record a report of a pod without a stream.
    RecordWithoutStream,
    /// Forget the pod when any of its streams closes.
    ForgetOnAnyClose,
    /// Forget it at once when its token has expired.
    ForgetWithoutGrace,
    /// Make the review of an open stream wait for a place of its address.
    ReviewWaitsForItsAddress,
}

thread_local! {
    static ACTIVE: Cell<Option<Mutation>> = const { Cell::new(None) };
}

impl Mutation {
    pub(crate) fn is_active(self) -> bool {
        ACTIVE.get() == Some(self)
    }

    pub(super) fn during<T>(self, f: impl FnOnce() -> T) -> T {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                ACTIVE.set(None);
            }
        }
        ACTIVE.set(Some(self));
        let _reset = Reset;
        f()
    }
}

/// A pod and the Gateway it serves.
#[derive(Clone, Copy, Debug)]
pub(super) struct PodRef {
    pub(super) namespace: &'static str,
    pub(super) name: &'static str,
    pub(super) gateway: &'static str,
}

impl PodRef {
    fn node(&self) -> String {
        data_plane_node(self.namespace, self.name)
    }

    fn gateway(&self) -> NamespacedName {
        NamespacedName {
            namespace: self.namespace.into(),
            name: self.gateway.into(),
        }
    }

    /// The token of rotation `nth`.
    fn token(&self, nth: u8) -> String {
        let audience = gateway_audience(self.namespace, self.gateway);
        numbered(&fake::token(self.namespace, self.name, &audience), nth)
    }
}

fn numbered(token: &str, nth: u8) -> String {
    format!("{token}#{nth}")
}

/// A pod's stream: the one it reads, or an older one whose end the server has
/// not noticed yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum Stream {
    Read(usize),
    Lost(usize),
}

impl Stream {
    fn pod(self) -> usize {
        match self {
            Self::Read(pod) | Self::Lost(pod) => pod,
        }
    }
}

/// What asked for a review.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum Asked {
    Open(usize),
    Report(usize),
    Again(Stream),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Fault {
    /// Compile a new config for every Gateway.
    Publish,
    Delete(usize),
    /// The pod's token expires, and the kubelet mounts another one.
    Rotate(usize),
    /// The pod loses its connection.
    Disconnect(usize),
    /// The pod reports without a reason, and maybe without a stream.
    Report(usize),
    ApiDown,
    /// Somebody at the pod's address sends more made-up tokens than the
    /// address has places for.
    Flood(usize),
    /// Another data plane leaves the full store.
    MakeRoom,
    /// Time passes although somebody still has something to do.
    Stall,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Step {
    Open(usize),
    Report(usize),
    /// The server writes to the stream, or finds a review due.
    Poll(Stream),
    /// The API server's answer arrives.
    Answer(Asked),
    /// Time passes until the next deadline.
    Advance,
    Fault(Fault),
    ApiUp,
    /// The server notices the end of a connection.
    Close(Stream),
    /// Every pod tries its tokens on the Gateways of the others.
    Trespass,
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Verdict {
    Accept,
    Refuse,
    /// The API server fails.
    Fail,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Owes {
    Nothing,
    Now,
    /// Again after a delay.
    Later,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Open {
    token: u8,
    /// Whether the current config still has to be sent.
    unsent: bool,
    /// Milliseconds since the last review that accepted the token.
    accepted: u64,
    /// Milliseconds until the next review.
    review_in: u64,
    reviewing: Option<Verdict>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Reporting {
    token: u8,
    version: u64,
    verdict: Verdict,
    /// The pod still waits for the answer.
    wanted: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Pod {
    node: String,
    alive: bool,
    token: u8,
    /// The config it runs, or `0`.
    runs: u64,
    owes: Owes,
    reporting: Option<Reporting>,
    /// The token and its review.
    opening: Option<(u8, Verdict)>,
    /// It waits before it connects again.
    backs_off: bool,
    /// Milliseconds until its address has a place for a new call again.
    flooded: u64,
    read: Option<Open>,
    lost: Option<Open>,
    /// Milliseconds for which its streams that the server ended still count.
    retired: Vec<u64>,
}

impl Pod {
    fn new(pod: &PodRef) -> Self {
        Self {
            node: pod.node(),
            alive: true,
            token: 0,
            runs: 0,
            owes: Owes::Nothing,
            reporting: None,
            opening: None,
            backs_off: false,
            flooded: 0,
            read: None,
            lost: None,
            retired: Vec::new(),
        }
    }

    fn streams(&self) -> usize {
        self.retired.len() + [self.read, self.lost].iter().flatten().count()
    }

    fn open_mut(&mut self) -> impl Iterator<Item = &mut Open> {
        [&mut self.read, &mut self.lost].into_iter().flatten()
    }

    /// The pod's stream is over, and so is the report that belongs to it.
    fn hang_up(&mut self) {
        self.owes = Owes::Nothing;
        self.give_up_report();
    }

    fn retry(&mut self) {
        self.backs_off = false;
        if self.owes == Owes::Later {
            self.owes = Owes::Now;
        }
    }

    fn give_up_report(&mut self) {
        if let Some(reporting) = &mut self.reporting {
            reporting.wanted = false;
        }
    }
}

/// What the server holds, as observed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
struct Held {
    /// The Gateway and version recorded for each node.
    records: BTreeMap<String, (String, u64)>,
    /// How many more nodes of the first pod's namespace fit. The other
    /// namespaces have room for all.
    room: usize,
    /// The number of streams of each node.
    streams: BTreeMap<String, usize>,
    /// How many milliseconds an accepted review of a pod's token still counts.
    remembered: BTreeMap<(usize, u8), u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct Key {
    faults: u8,
    api_up: bool,
    version: u64,
    pods: Vec<Pod>,
    held: Held,
}

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

/// What a pod or the API server sees of a step.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Seen {
    Nothing,
    /// The server asks for a review.
    Review,
    Config(u64),
    End,
    Opened,
    Reported,
    /// The call fails.
    Refused,
}

/// What is wrong with a step, if anything.
type Violation = Option<String>;

impl Key {
    fn stream(&mut self, stream: Stream) -> &mut Option<Open> {
        match stream {
            Stream::Read(pod) => &mut self.pods[pod].read,
            Stream::Lost(pod) => &mut self.pods[pod].lost,
        }
    }

    fn all_streams(&self) -> impl Iterator<Item = (Stream, &Open)> {
        self.pods.iter().enumerate().flat_map(|(n, pod)| {
            let read = pod.read.iter().map(move |open| (Stream::Read(n), open));
            read.chain(pod.lost.iter().map(move |open| (Stream::Lost(n), open)))
        })
    }

    fn verdict(&self, pod: usize, token: u8) -> Verdict {
        match &self.pods[pod] {
            _ if !self.api_up => Verdict::Fail,
            pod if pod.alive && pod.token == token => Verdict::Accept,
            _ => Verdict::Refuse,
        }
    }

    /// What happens without delay once somebody gets to run.
    fn immediate(&self) -> Vec<Step> {
        let mut steps = Vec::new();
        for (n, pod) in self.pods.iter().enumerate() {
            // A new call waits for a place of its address; a due review does not.
            let calls = pod.alive && pod.flooded == 0;
            if pod.opening.is_some() {
                steps.push(Step::Answer(Asked::Open(n)));
            } else if calls && pod.read.is_none() && !pod.backs_off {
                steps.push(Step::Open(n));
            }
            if pod.reporting.is_some() {
                steps.push(Step::Answer(Asked::Report(n)));
            } else if calls && pod.read.is_some() && pod.owes == Owes::Now {
                steps.push(Step::Report(n));
            }
        }
        for (stream, open) in self.all_streams() {
            if open.reviewing.is_some() {
                steps.push(Step::Answer(Asked::Again(stream)));
            } else if open.unsent || open.review_in == 0 {
                steps.push(Step::Poll(stream));
            }
        }
        steps
    }

    /// The time to the next deadline. Reviews take no time.
    fn next_deadline(&self) -> Option<u64> {
        let deadlines = self.all_streams().map(|(_, open)| open.review_in);
        let deadlines = deadlines.chain(self.pods.iter().flat_map(|p| p.retired.iter().copied()));
        let deadlines = deadlines.chain(self.pods.iter().map(|p| p.flooded));
        let retries = |pod: &Pod| pod.alive && (pod.backs_off || pod.owes == Owes::Later);
        deadlines
            .filter(|&ms| ms > 0)
            .min()
            .or_else(|| self.pods.iter().any(retries).then_some(RETRY))
    }

    fn advance(&mut self, scenario: &Scenario, ms: u64) {
        self.held.remembered.retain(|_, left| {
            *left = left.saturating_sub(ms);
            *left > 0
        });
        for n in 0..self.pods.len() {
            let pod = &mut self.pods[n];
            pod.flooded = pod.flooded.saturating_sub(ms);
            for open in pod.open_mut() {
                open.accepted += ms;
                open.review_in = open.review_in.saturating_sub(ms);
            }
            pod.retry();
            let before = pod.retired.len();
            pod.retired.retain_mut(|left| {
                *left = left.saturating_sub(ms);
                *left > 0
            });
            if pod.retired.len() < before {
                self.closed(scenario, n);
            }
        }
    }

    /// A stream of `pod` no longer counts.
    fn closed(&mut self, scenario: &Scenario, pod: usize) {
        let (node, streams) = (scenario.pods[pod].node(), self.pods[pod].streams());
        if streams > 0 {
            self.held.streams.insert(node, streams);
        } else {
            self.held.streams.remove(&node);
            if self.held.records.remove(&node).is_some() {
                self.held.room += usize::from(scenario.shares_room(pod));
            }
        }
    }

    /// Whether the server records that `pod` runs `version`.
    fn record(&mut self, scenario: &Scenario, pod: usize, version: u64) -> bool {
        let takes_room = scenario.shares_room(pod);
        let pod = scenario.pods[pod];
        let node = pod.node();
        let known = self.held.records.contains_key(&node);
        if version == 0 || !(known || !takes_room || self.held.room > 0) {
            return false;
        }
        self.held.room -= usize::from(takes_room && !known);
        let gateway = data_plane_node(pod.namespace, pod.gateway);
        self.held.records.insert(node, (gateway, version));
        true
    }

    /// Send what is unsent, unless a review is due.
    fn poll(&mut self, stream: Stream) -> Seen {
        let (version, pod) = (self.version, stream.pod());
        let token = self.stream(stream).expect("an open stream").token;
        let verdict = self.verdict(pod, token);
        let open = self.stream(stream).as_mut().expect("an open stream");
        if open.review_in == 0 {
            open.reviewing = Some(verdict);
            return Seen::Review;
        }
        if !std::mem::take(&mut open.unsent) {
            return Seen::Nothing;
        }
        let pod = &mut self.pods[pod];
        if matches!(stream, Stream::Read(_)) && pod.alive && pod.runs != version {
            pod.runs = version;
            pod.owes = Owes::Now;
            pod.give_up_report();
        }
        Seen::Config(version)
    }

    fn report_ends(
        &mut self,
        scenario: &Scenario,
        n: usize,
        version: u64,
        accepted: bool,
        wanted: bool,
    ) -> Seen {
        let streams = self.pods[n].streams() > 0;
        let recorded = accepted && streams && self.record(scenario, n, version);
        let pod = &mut self.pods[n];
        if wanted && pod.owes != Owes::Nothing {
            pod.owes = if recorded { Owes::Nothing } else { Owes::Later };
        }
        if recorded {
            Seen::Reported
        } else {
            Seen::Refused
        }
    }

    fn answer(&mut self, scenario: &Scenario, asked: Asked) -> Seen {
        match asked {
            Asked::Open(n) => {
                let (token, verdict) = self.pods[n].opening.take().expect("an open call");
                let pod = &mut self.pods[n];
                if verdict != Verdict::Accept {
                    pod.backs_off = true;
                    return Seen::Refused;
                }
                pod.read = Some(Open {
                    token,
                    unsent: true,
                    accepted: 0,
                    review_in: REVIEW_INTERVAL,
                    reviewing: None,
                });
                let runs = pod.runs;
                if runs != 0 && pod.alive && scenario.reports_after_reconnect {
                    pod.owes = Owes::Now;
                }
                self.held.remembered.insert((n, token), MEMORY);
                self.closed(scenario, n);
                self.record(scenario, n, runs);
                Seen::Opened
            }
            Asked::Report(n) => {
                let call = self.pods[n].reporting.take().expect("a report");
                let accepted = call.verdict == Verdict::Accept;
                if accepted {
                    self.held.remembered.insert((n, call.token), MEMORY);
                }
                self.report_ends(scenario, n, call.version, accepted, call.wanted)
            }
            Asked::Again(stream) => {
                let n = stream.pod();
                let open = self.stream(stream).as_mut().expect("an open stream");
                let verdict = open.reviewing.take().expect("a review");
                open.review_in = REVIEW_INTERVAL;
                let (token, stays) = match verdict {
                    Verdict::Accept => {
                        open.accepted = 0;
                        (open.token, true)
                    }
                    Verdict::Fail => (open.token, open.accepted < REVIEW_LIMIT),
                    Verdict::Refuse => (open.token, false),
                };
                if verdict == Verdict::Accept {
                    self.held.remembered.insert((n, token), MEMORY);
                }
                if stays {
                    return self.poll(stream);
                }
                *self.stream(stream) = None;
                self.pods[n].retired.push(GRACE);
                if matches!(stream, Stream::Read(_)) {
                    self.pods[n].hang_up();
                }
                Seen::End
            }
        }
    }

    /// Take the step as the specification has it.
    fn expect(&mut self, scenario: &Scenario, step: Step) -> Seen {
        match step {
            Step::Open(n) => {
                let token = self.pods[n].token;
                self.pods[n].opening = Some((token, self.verdict(n, token)));
                Seen::Review
            }
            Step::Report(n) => self.report(scenario, n, true),
            Step::Poll(stream) => self.poll(stream),
            Step::Answer(asked) => self.answer(scenario, asked),
            Step::Advance => {
                let ms = self.next_deadline().expect("a deadline");
                self.advance(scenario, ms);
                Seen::Nothing
            }
            Step::ApiUp => {
                self.api_up = true;
                self.pods.iter_mut().for_each(Pod::retry);
                Seen::Nothing
            }
            Step::Close(stream) => {
                *self.stream(stream) = None;
                self.closed(scenario, stream.pod());
                Seen::Nothing
            }
            Step::Trespass => Seen::Nothing,
            Step::Fault(fault) => {
                self.faults -= 1;
                self.fault(scenario, fault)
            }
        }
    }

    fn report(&mut self, scenario: &Scenario, n: usize, wanted: bool) -> Seen {
        let Pod { token, runs, .. } = self.pods[n];
        if self.held.remembered.contains_key(&(n, token)) {
            return self.report_ends(scenario, n, runs, true, wanted);
        }
        self.pods[n].reporting = Some(Reporting {
            token,
            version: runs,
            verdict: self.verdict(n, token),
            wanted,
        });
        Seen::Review
    }

    fn fault(&mut self, scenario: &Scenario, fault: Fault) -> Seen {
        match fault {
            Fault::Publish => {
                self.version += 1;
                let streams = self.pods.iter_mut().flat_map(Pod::open_mut);
                streams.for_each(|open| open.unsent = true);
            }
            Fault::Delete(n) => {
                self.pods[n].alive = false;
                self.pods[n].hang_up();
            }
            Fault::Rotate(n) => self.pods[n].token += 1,
            Fault::Disconnect(n) => {
                let pod = &mut self.pods[n];
                pod.lost = pod.read.take();
                pod.hang_up();
            }
            Fault::Report(n) => return self.report(scenario, n, false),
            Fault::ApiDown => self.api_up = false,
            Fault::Flood(n) => self.pods[n].flooded = FLOODED,
            Fault::MakeRoom => {
                self.held.room += 1;
                self.pods.iter_mut().for_each(Pod::retry);
            }
            Fault::Stall => {
                let ms = self.next_deadline().expect("a deadline");
                self.advance(scenario, ms);
            }
        }
        Seen::Nothing
    }

    fn allows(&self, fault: Fault) -> bool {
        let can_report = |pod: &Pod| pod.runs != 0 && pod.reporting.is_none() && pod.flooded == 0;
        match fault {
            Fault::Publish => true,
            Fault::Delete(n) | Fault::Rotate(n) => self.pods[n].alive,
            Fault::Disconnect(n) => {
                let pod = &self.pods[n];
                pod.alive && pod.read.is_some_and(|o| o.reviewing.is_none()) && pod.lost.is_none()
            }
            Fault::Report(n) => can_report(&self.pods[n]),
            Fault::ApiDown => self.api_up,
            Fault::Flood(n) => self.pods[n].flooded == 0,
            Fault::MakeRoom => self.held.room == 0,
            Fault::Stall => {
                let work = self.immediate();
                let answers = work.iter().any(|s| matches!(s, Step::Answer(_)));
                !work.is_empty() && !answers && self.next_deadline().is_some()
            }
        }
    }

    /// Invariant 3, on what the server holds.
    fn check_records(&self, scenario: &Scenario) -> Violation {
        for (node, (gateway, _)) in &self.held.records {
            let Some(pod) = scenario.pods.iter().find(|pod| pod.node() == *node) else {
                return Some(format!("a record of {node}, which no token names"));
            };
            if *gateway != data_plane_node(pod.namespace, pod.gateway) {
                return Some(format!("{node} is recorded for {gateway}"));
            }
            if !self.held.streams.contains_key(node) {
                return Some(format!("the record of {node} has outlived its streams"));
            }
        }
        None
    }
}

#[derive(Clone, Debug)]
pub(super) struct Scenario {
    pub(super) name: &'static str,
    pub(super) pods: &'static [PodRef],
    pub(super) faults: &'static [Fault],
    pub(super) budget: u8,
    /// How many pods of the first one's namespace fit into the store.
    pub(super) room: usize,
    pub(super) max_states: usize,
    /// What the production receiver does (`dp_model::startup`).
    pub(super) reports_after_reconnect: bool,
}

impl Scenario {
    /// Whether `room` counts for the pod, because it is in the first one's
    /// namespace.
    fn shares_room(&self, pod: usize) -> bool {
        self.pods[pod].namespace == self.pods[0].namespace
    }
}

/// The API server's side of the reviews.
#[derive(Default)]
struct Reviews {
    /// What the next review is for, and how it ends.
    next: Option<(Asked, Verdict)>,
    waiting: BTreeMap<Asked, oneshot::Sender<()>>,
}

type Reply = Result<Option<BoxStream<'static, Result<CompiledConfig, Status>>>, Status>;

pub(super) struct Harness {
    scenario: Scenario,
    key: Key,
    violation: Violation,
    server: Arc<ConfigServer>,
    reviews: Arc<Mutex<Reviews>>,
    calls: BTreeMap<Asked, BoxFuture<'static, Reply>>,
    streams: BTreeMap<Stream, BoxStream<'static, Result<CompiledConfig, Status>>>,
    started: Instant,
    elapsed: u64,
    /// The version of each fingerprint.
    versions: BTreeMap<u64, u64>,
    // Last, because the others need it while they are dropped.
    runtime: tokio::runtime::Runtime,
}

/// The config of every Gateway, each with a private key.
fn config(scenario: &Scenario, version: u64) -> CompiledConfig {
    let gateways: BTreeSet<_> = scenario
        .pods
        .iter()
        .map(|pod| (pod.namespace, pod.gateway))
        .collect();
    let listener = |(namespace, name): (&str, &str)| Listener {
        name: format!("key of {namespace}/{name}, version {version}"),
        port: 443,
        gateway_namespace: namespace.into(),
        gateway_name: name.into(),
        ..Default::default()
    };
    CompiledConfig {
        schema_version: minkgw_types::SCHEMA_VERSION.into(),
        version,
        fingerprint: version,
        listeners: gateways.into_iter().map(listener).collect(),
        ..Default::default()
    }
}

/// An authenticator whose reviews wait in `reviews` for their answer. Without
/// an entry there, the token is reviewed at once, as one that never expires.
fn authenticator(reviews: &Arc<Mutex<Reviews>>) -> Arc<DataPlaneAuthenticator> {
    let reviews = Arc::clone(reviews);
    let api = tower::service_fn(move |request: http::Request<Body>| {
        let reviews = Arc::clone(&reviews);
        async move {
            let body = request.into_body().collect_bytes().await.expect("a body");
            let mut review: Value = serde_json::from_slice(&body).expect("a TokenReview");
            let next = {
                let mut reviews = reviews.lock().unwrap();
                reviews.next.take().map(|(asked, verdict)| {
                    let (answer, answered) = oneshot::channel();
                    assert!(reviews.waiting.insert(asked, answer).is_none());
                    (verdict, answered)
                })
            };
            let verdict = match next {
                Some((verdict, answered)) => {
                    answered.await.expect("an answer");
                    verdict
                }
                None => Verdict::Accept,
            };
            let token = review["spec"]["token"].as_str().unwrap_or_default();
            let token = token.split('#').next().unwrap_or_default();
            let status = match verdict {
                Verdict::Refuse => json!({"error": "the token has expired"}),
                _ => fake::review(token, &review["spec"]["audiences"]),
            };
            review["status"] = status;
            let (code, body) = match verdict {
                Verdict::Fail => (503, json!({"kind": "Status", "code": 503})),
                _ => (201, review),
            };
            let body = Body::from(serde_json::to_vec(&body).expect("JSON"));
            let response = http::Response::builder().status(code).body(body);
            Ok::<_, Infallible>(response.expect("a response"))
        }
    });
    Arc::new(DataPlaneAuthenticator::new(kube::Client::new(
        api, "default",
    )))
}

/// More polls than any chain of tasks between a call and its review needs.
const POLLS: usize = 8;

/// The request as it arrives from the address of pod `from`, or from an
/// unknown address, whose calls do not wait for each other.
fn arriving<T>(mut request: Request<T>, from: Option<usize>) -> Request<T> {
    if let Some(n) = from {
        let host = u8::try_from(n + 1).expect("a few pods");
        let remote_addr = Some(SocketAddr::from(([10, 0, 0, host], 40_000)));
        request.extensions_mut().insert(TcpConnectInfo {
            local_addr: None,
            remote_addr,
        });
    }
    request
}

impl Harness {
    fn start(scenario: &Scenario) -> Self {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .expect("a runtime");
        let entered = runtime.enter();
        let reviews = Arc::<Mutex<Reviews>>::default();
        let store = Arc::new(ConfigStore::new());
        let sharing = (0..scenario.pods.len()).filter(|&pod| scenario.shares_room(pod));
        let tight = scenario.room < sharing.count();
        let others = if tight {
            ConfigStore::MAX_DATA_PLANE_NODES - scenario.room
        } else {
            0
        };
        for n in 0..others {
            store.data_plane_applied.insert(
                format!("others/{n}"),
                AppliedState {
                    gateway: scenario.pods[0].gateway(),
                    fingerprint: 1,
                    enforce_digest: String::new(),
                    audit_digest: String::new(),
                },
            );
        }
        let server = Arc::new(ConfigServer {
            tx: watch::channel(config(scenario, 1)).0,
            store,
            shutdown: CancellationToken::new(),
            auth: authenticator(&reviews),
        });
        let mut versions = BTreeMap::new();
        for version in 1..=2 + u64::from(scenario.budget) {
            for pod in scenario.pods {
                let scoped = scope_config(&config(scenario, version), pod.namespace, pod.gateway);
                versions.insert(scoped.fingerprint, version);
            }
        }
        let room = ConfigStore::MAX_DATA_PLANE_NODES - others;
        let started = Instant::now();
        drop(entered);
        Self {
            key: Key {
                faults: scenario.budget,
                api_up: true,
                version: 1,
                pods: scenario.pods.iter().map(Pod::new).collect(),
                held: Held {
                    room,
                    ..Held::default()
                },
            },
            scenario: scenario.clone(),
            violation: None,
            server,
            reviews,
            calls: BTreeMap::new(),
            streams: BTreeMap::new(),
            started,
            elapsed: 0,
            versions,
            runtime,
        }
    }

    fn fingerprint(&self, pod: usize, version: u64) -> u64 {
        if version == 0 {
            return 0;
        }
        let pod = &self.scenario.pods[pod];
        scope_config(&config(&self.scenario, version), pod.namespace, pod.gateway).fingerprint
    }

    /// Open a stream of `gateway` from the address of pod `from`, if any. The
    /// message claims to come from another pod.
    fn open(
        &self,
        from: Option<usize>,
        gateway: &NamespacedName,
        runs: u64,
        token: &str,
    ) -> BoxFuture<'static, Reply> {
        let request = ConfigRequest {
            node_id: "somebody-else".into(),
            schema_version: minkgw_types::SCHEMA_VERSION.into(),
            last_applied_fingerprint: runs,
            gateway_namespace: gateway.namespace.clone(),
            gateway_name: gateway.name.clone(),
            ..Default::default()
        };
        let request = arriving(fake::with_token(request, token), from);
        let server = Arc::clone(&self.server);
        Box::pin(async move {
            let opened = server.stream_config(request).await?;
            Ok(Some(opened.into_inner().boxed()))
        })
    }

    fn report(
        &self,
        from: Option<usize>,
        gateway: &NamespacedName,
        runs: u64,
        token: &str,
    ) -> BoxFuture<'static, Reply> {
        let report = AppliedReport {
            node_id: "somebody-else".into(),
            fingerprint: runs,
            gateway_namespace: gateway.namespace.clone(),
            gateway_name: gateway.name.clone(),
            ..Default::default()
        };
        let report = arriving(fake::with_token(report, token), from);
        let server = Arc::clone(&self.server);
        Box::pin(async move { server.report_applied(report).await.map(|_| None) })
    }

    /// Poll the call until it ends or its review waits for an answer.
    fn drive(&mut self, asked: Asked, mut call: BoxFuture<'static, Reply>) -> Seen {
        let reviews = Arc::clone(&self.reviews);
        let reply = self.runtime.block_on(async {
            for _ in 0..POLLS {
                if let Poll::Ready(reply) = futures::poll!(&mut call) {
                    return Some(reply);
                }
                if reviews.lock().unwrap().waiting.contains_key(&asked) {
                    return None;
                }
                tokio::task::yield_now().await;
            }
            None
        });
        match (reply, asked) {
            (None, _) => {
                self.calls.insert(asked, call);
                Seen::Review
            }
            (Some(Ok(Some(stream))), Asked::Open(pod)) => {
                self.streams.insert(Stream::Read(pod), stream);
                Seen::Opened
            }
            (Some(Ok(_)), _) => Seen::Reported,
            (Some(Err(_)), _) => Seen::Refused,
        }
    }

    /// Poll the stream until it has something, or as often as a review needs.
    fn poll(&mut self, id: Stream) -> Seen {
        let mut stream = self.streams.remove(&id).expect("an open stream");
        let (reviews, asked) = (Arc::clone(&self.reviews), Asked::Again(id));
        let polled = self.runtime.block_on(async {
            for _ in 0..POLLS {
                if let Poll::Ready(item) = futures::poll!(stream.next()) {
                    return Some(item);
                }
                if reviews.lock().unwrap().waiting.contains_key(&asked) {
                    break;
                }
                tokio::task::yield_now().await;
            }
            None
        });
        let seen = match polled {
            None if self.reviews.lock().unwrap().waiting.contains_key(&asked) => Seen::Review,
            None => Seen::Nothing,
            Some(None) => return Seen::End,
            Some(Some(Err(status))) => panic!("the server never sends an error: {status}"),
            Some(Some(Ok(config))) => {
                self.check_config(id.pod(), &config);
                Seen::Config(config.version)
            }
        };
        self.streams.insert(id, stream);
        seen
    }

    /// Invariant 1, on what arrives.
    fn check_config(&mut self, pod: usize, config: &CompiledConfig) {
        let pod = &self.scenario.pods[pod];
        let own = format!("key of {}/{},", pod.namespace, pod.gateway);
        if let Some(foreign) = config.listeners.iter().find(|l| !l.name.starts_with(&own)) {
            self.violation = Some(format!("{} gets the {}", pod.node(), foreign.name));
        }
    }

    fn answer(&mut self, asked: Asked) -> Seen {
        let answer = self.reviews.lock().unwrap().waiting.remove(&asked);
        let Some(answer) = answer else {
            return Seen::Nothing;
        };
        answer.send(()).expect("a review that waits");
        match asked {
            Asked::Again(stream) => self.poll(stream),
            _ => {
                let call = self.calls.remove(&asked).expect("a call that waits");
                self.drive(asked, call)
            }
        }
    }

    fn sleep(&mut self, ms: u64) -> Seen {
        self.elapsed += ms;
        let step = Duration::from_millis(ms);
        self.runtime.block_on(tokio::time::advance(step));
        Seen::Nothing
    }

    /// Let the server's own tasks run.
    fn settle(&self) {
        self.runtime.block_on(async {
            for _ in 0..POLLS {
                tokio::task::yield_now().await;
            }
        });
    }

    /// Twice as many calls as the address of pod `n` has places for, each with
    /// a token that the API server refuses at once. A call that finds no place
    /// waits, and its caller hangs up.
    fn flood(&mut self, n: usize) {
        let gateway = self.scenario.pods[n].gateway();
        for _ in 0..2 * MAX_REVIEWS_PER_ADDRESS {
            let mut call = self.open(Some(n), &gateway, 1, "made-up");
            let reply = self.runtime.block_on(async {
                for _ in 0..POLLS {
                    if let Poll::Ready(reply) = futures::poll!(&mut call) {
                        return Some(reply);
                    }
                    tokio::task::yield_now().await;
                }
                None
            });
            if matches!(reply, Some(Ok(_))) {
                self.violation = Some("a made-up token is accepted".into());
            }
        }
    }

    /// Every pod calls for each Gateway that is not its own, with its own token
    /// and with one that it requested for that Gateway. The calls come from no
    /// known address, so that each one is refused for its token and none waits
    /// for a place.
    fn trespass(&mut self) {
        let pods = self.scenario.pods;
        for (caller, victim) in pods.iter().flat_map(|c| pods.iter().map(move |v| (c, v))) {
            let gateway = victim.gateway();
            if caller.gateway() == gateway {
                continue;
            }
            let audience = gateway_audience(&gateway.namespace, &gateway.name);
            let mut tokens = vec![caller.token(0)];
            // Within a namespace, whoever creates pods may mint this one.
            if caller.namespace != victim.namespace {
                let minted = fake::token(caller.namespace, caller.name, &audience);
                tokens.push(numbered(&minted, 0));
            }
            for token in tokens {
                for call in [
                    self.open(None, &gateway, 1, &token),
                    self.report(None, &gateway, 1, &token),
                ] {
                    let reply = self.runtime.block_on(call);
                    if reply.is_ok() {
                        let caller = caller.node();
                        let what = format!("{caller} is accepted for {gateway:?} by {token}");
                        self.violation = Some(what);
                    }
                }
            }
        }
    }

    /// Take the step against the server.
    fn observe(&mut self, before: &Key, step: Step) -> Seen {
        let ask = |asked, pod: usize, token| {
            self.reviews.lock().unwrap().next = Some((asked, before.verdict(pod, token)));
        };
        match step {
            Step::Open(n) => {
                let (pod, asked) = (&before.pods[n], Asked::Open(n));
                ask(asked, n, pod.token);
                let named = self.scenario.pods[n];
                let runs = self.fingerprint(n, pod.runs);
                self.drive(
                    asked,
                    self.open(Some(n), &named.gateway(), runs, &named.token(pod.token)),
                )
            }
            Step::Report(n) | Step::Fault(Fault::Report(n)) => {
                let (pod, asked) = (&before.pods[n], Asked::Report(n));
                ask(asked, n, pod.token);
                let named = self.scenario.pods[n];
                let runs = self.fingerprint(n, pod.runs);
                self.drive(
                    asked,
                    self.report(Some(n), &named.gateway(), runs, &named.token(pod.token)),
                )
            }
            Step::Poll(stream) => {
                let open = match stream {
                    Stream::Read(n) => before.pods[n].read,
                    Stream::Lost(n) => before.pods[n].lost,
                };
                let token = open.expect("an open stream").token;
                ask(Asked::Again(stream), stream.pod(), token);
                self.poll(stream)
            }
            Step::Answer(asked) => self.answer(asked),
            Step::Advance | Step::Fault(Fault::Stall) => {
                self.sleep(before.next_deadline().expect("a deadline"))
            }
            Step::Close(stream) => {
                self.streams.remove(&stream);
                Seen::Nothing
            }
            Step::Trespass => {
                self.trespass();
                Seen::Nothing
            }
            Step::Fault(Fault::Flood(n)) => {
                self.flood(n);
                Seen::Nothing
            }
            Step::Fault(Fault::Disconnect(n)) => {
                let stream = self.streams.remove(&Stream::Read(n)).expect("a stream");
                self.streams.insert(Stream::Lost(n), stream);
                Seen::Nothing
            }
            Step::Fault(Fault::Publish) => {
                let next = config(&self.scenario, before.version + 1);
                self.server.tx.send_replace(next);
                Seen::Nothing
            }
            Step::Fault(Fault::MakeRoom) => {
                let store = &self.server.store;
                let node = |n| format!("others/{n}");
                let other = (0..)
                    .map(node)
                    .find(|n| store.data_plane_applied.contains_key(n));
                store.forget_data_plane(&other.expect("another data plane"));
                Seen::Nothing
            }
            Step::ApiUp | Step::Fault(Fault::ApiDown | Fault::Delete(_) | Fault::Rotate(_)) => {
                Seen::Nothing
            }
        }
    }

    fn held(&self) -> Held {
        // For its clock.
        let _runtime = self.runtime.enter();
        let store = &self.server.store;
        let version = |fingerprint| self.versions.get(&fingerprint).copied().unwrap_or(u64::MAX);
        let records = store.data_plane_applied.iter();
        let records = records
            .filter(|entry| !entry.key().starts_with("others/"))
            .map(|entry| {
                let NamespacedName { namespace, name } = &entry.gateway;
                let gateway = data_plane_node(namespace, name);
                (entry.key().clone(), (gateway, version(entry.fingerprint)))
            });
        let tokens = self
            .key
            .pods
            .iter()
            .enumerate()
            .flat_map(|(n, pod)| (0..=pod.token).map(move |nth| (n, nth)));
        let remembered = tokens.filter_map(|(n, nth)| {
            let pod = &self.scenario.pods[n];
            let left = self
                .server
                .auth
                .remembers(&pod.token(nth), &pod.gateway())?;
            Some(((n, nth), left.as_millis() as u64))
        });
        Held {
            records: records.collect(),
            room: ConfigStore::MAX_DATA_PLANE_NODES
                - store.data_planes_in(self.scenario.pods[0].namespace),
            streams: self.server.auth.open_streams(),
            remembered: remembered.collect(),
        }
    }

    fn step(&mut self, step: Step) -> Result<Violation, Inconclusive> {
        self.violation = None;
        let before = self.key.clone();
        let expected = self.key.expect(&self.scenario, step);
        let seen = self.observe(&before, step);
        self.reviews.lock().unwrap().next = None;
        // Only the end of a stream starts a task, and only time wakes it.
        if seen == Seen::End || matches!(step, Step::Advance | Step::Fault(Fault::Stall)) {
            self.settle();
        }
        let now = self.runtime.block_on(async { Instant::now() });
        if now - self.started != Duration::from_millis(self.elapsed) {
            return Err(Inconclusive(format!("{step} moved the clock")));
        }
        let held = self.held();
        if let Step::Answer(Asked::Again(stream)) | Step::Poll(stream) = step
            && seen == Seen::End
        {
            self.streams.remove(&stream);
        }
        if self.violation.is_none() && seen != expected {
            self.violation = Some(format!("expected {expected:?}, observed {seen:?}"));
        }
        let allowed = std::mem::replace(&mut self.key.held, held);
        if self.violation.is_none() {
            self.violation = self.key.check_records(&self.scenario);
        }
        if self.violation.is_none() && self.key.held != allowed {
            self.violation = Some(format!(
                "expected {allowed:?}, observed {:?}",
                self.key.held
            ));
        }
        Ok(self.violation.clone())
    }
}

impl World for Scenario {
    type Harness = Harness;
    type Key = Key;
    type Step = Step;
    type Effects = Violation;

    fn inherit_fault() -> impl Fn() + Sync {
        let active = ACTIVE.get();
        move || ACTIVE.set(active)
    }

    fn name(&self) -> &'static str {
        self.name
    }

    fn max_states(&self) -> usize {
        self.max_states
    }

    fn bounds(&self) -> String {
        format!("pods={} faults={}", self.pods.len(), self.budget)
    }

    fn start(&self) -> Result<Harness, Inconclusive> {
        Ok(Harness::start(self))
    }

    fn key(harness: &Harness) -> Key {
        harness.key.clone()
    }

    fn apply(harness: &mut Harness, step: &Step) -> Result<Violation, Inconclusive> {
        harness.step(*step)
    }

    fn enabled(&self, _: &[Step], key: &Key) -> Result<Vec<Step>, Inconclusive> {
        let mut steps = key.immediate();
        if steps.is_empty() && key.next_deadline().is_some() {
            steps.push(Step::Advance);
        }
        if !key.api_up {
            steps.push(Step::ApiUp);
        }
        for (stream, open) in key.all_streams() {
            let gone = matches!(stream, Stream::Lost(_)) || !key.pods[stream.pod()].alive;
            if gone && open.reviewing.is_none() {
                steps.push(Step::Close(stream));
            }
        }
        if key.faults > 0 {
            let faults = self.faults.iter().filter(|&&fault| key.allows(fault));
            steps.extend(faults.map(|&fault| Step::Fault(fault)));
        }
        if self
            .pods
            .iter()
            .any(|pod| pod.gateway() != self.pods[0].gateway())
        {
            steps.push(Step::Trespass);
        }
        Ok(steps)
    }

    fn is_system(step: &Step) -> bool {
        match step {
            Step::Open(_) | Step::Report(_) | Step::Poll(_) | Step::Answer(_) | Step::Advance => {
                true
            }
            Step::Fault(_) | Step::ApiUp | Step::Close(_) | Step::Trespass => false,
        }
    }

    fn is_timer(step: &Step) -> bool {
        *step == Step::Advance
    }

    /// Invariant 4. Nothing is promised while the API server is down.
    fn is_good(key: &Key) -> bool {
        let namespace = |pod: &Pod| pod.node.split('/').next().map(str::to_string);
        let settled = |pod: &Pod| {
            let recorded = key.held.records.get(&pod.node).map(|(_, version)| *version);
            if !pod.alive {
                return recorded.is_none() && pod.streams() == 0;
            }
            let current = Some(key.version);
            let has_no_room = key.held.room == 0 && namespace(pod) == namespace(&key.pods[0]);
            pod.read.is_some()
                && pod.runs == key.version
                && (recorded == current || recorded.is_none() && has_no_room)
        };
        !key.api_up || key.pods.iter().all(settled)
    }
}

/// Why a scenario fails, with a shortest way there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Failure {
    /// The last step did something that is never allowed.
    Unsafe(String),
    /// The state is not good, and system steps lead back to it for ever.
    BadCycle,
    /// The state is not good, and nothing happens any more.
    BadEnd,
}

/// Every state must be safe and lead to a good one, whatever the order of the
/// system's steps.
pub(super) fn verdict(found: &Exploration<Scenario>) -> Result<(), (Failure, String)> {
    let graph = &found.graph;
    let paths = graph.shortest_paths();
    let nodes = 0..graph.nodes.len();
    let describe = |failure: Failure, path: &[EdgeRef]| {
        let end = path.last().map_or(0, |&edge| graph.edge(edge).to);
        let path = graph.labels(path).join("\n  ");
        let trace = format!("{failure:?} after\n  {path}\nin {}", found.keys[end]);
        Err((failure, trace))
    };

    let unsafe_edges = nodes.clone().flat_map(|n| {
        let edges = graph.nodes[n].edges.iter().enumerate();
        edges.filter_map(move |(i, e)| e.effect.clone().map(|why| ((n, i), why)))
    });
    if let Some((edge, why)) = unsafe_edges.min_by_key(|((n, _), _)| paths.distance(*n)) {
        let mut path = paths.path_to(edge.0);
        path.push(edge);
        return describe(Failure::Unsafe(why), &path);
    }

    let components = graph.components(|e| e.is_system);
    let ends = |n: usize| !graph.nodes[n].edges.iter().any(|e| e.is_system);
    let bad: Vec<usize> = nodes
        .filter(|&n| !Scenario::is_good(&found.keys[n]))
        .collect();
    let cyclic = |n: &usize| components.is_cyclic(components.component_of(*n));
    let closest = |failure, bad: Vec<usize>| paths.closest(&bad).map(|n| (failure, n));
    let cycle = closest(
        Failure::BadCycle,
        bad.iter().copied().filter(cyclic).collect(),
    );
    let end = || {
        closest(
            Failure::BadEnd,
            bad.iter().copied().filter(|&n| ends(n)).collect(),
        )
    };
    match cycle.or_else(end) {
        Some((failure, n)) => describe(failure, &paths.path_to(n)),
        None => Ok(()),
    }
}

pub(super) fn check(scenario: &Scenario) -> (Exploration<Scenario>, Result<(), (Failure, String)>) {
    let started = std::time::Instant::now();
    let found = explore(scenario).unwrap_or_else(|e| panic!("{e}"));
    let verdict = verdict(&found);
    println!(
        "identity scenario=\"{}\" {} states={} edges={} runtime={:.2?} verdict={}",
        scenario.name,
        scenario.bounds(),
        found.keys.len(),
        found.edge_count(),
        started.elapsed(),
        if verdict.is_ok() { "PASS" } else { "FAIL" },
    );
    (found, verdict)
}
