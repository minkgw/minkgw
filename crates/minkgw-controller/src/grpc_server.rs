use std::sync::Arc;
use std::time::Duration;

use futures::{Stream, StreamExt};
use minkgw_types::proto::minkgw::config::v1::config_distribution_server::{
    ConfigDistribution, ConfigDistributionServer,
};
use minkgw_types::{AppliedAck, AppliedReport, CompiledConfig, ConfigRequest};
use std::pin::Pin;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::time::Instant;
use tonic::transport::server::TcpIncoming;
use tonic::{Request, Response, Status};

use tokio_util::sync::CancellationToken;

use crate::dataplane_auth::{Caller, DataPlaneAuthenticator, Standing};
#[cfg(all(test, not(coverage)))]
use crate::esr_model::identity::Mutation;
use crate::reconcilers::provisioner::{is_dns_label, is_dns_subdomain};
use crate::store::{ConfigStore, NamespacedName};
use crate::tls::GrpcTls;

/// The Gateway a data plane says it serves, if that can be a Gateway at all.
fn gateway_ref(namespace: &str, name: &str) -> Option<NamespacedName> {
    (is_dns_label(namespace) && is_dns_subdomain(name)).then(|| NamespacedName {
        namespace: namespace.to_string(),
        name: name.to_string(),
    })
}

/// The part of `whole` for the data planes of `gateway`. Nothing else is copied,
/// because the whole config can be many times larger.
fn config_for(whole: &CompiledConfig, gateway: &NamespacedName) -> CompiledConfig {
    #[cfg(all(test, not(coverage)))]
    if Mutation::SendWholeConfig.is_active() {
        return whole.clone();
    }
    if whole.version == 0 {
        return whole.clone();
    }
    crate::compiler::scope_config(whole, &gateway.namespace, &gateway.name)
}

pub struct ConfigServer {
    pub tx: watch::Sender<CompiledConfig>,
    pub store: Arc<ConfigStore>,
    pub shutdown: CancellationToken,
    pub auth: Arc<DataPlaneAuthenticator>,
}

/// The largest config sent to a data plane; it can include TLS certificates.
const MAX_CONFIG_BYTES: usize = 64 * 1024 * 1024;

/// The largest request read from a caller. A request is a few names and
/// digests, and it is read before its caller is authenticated.
const MAX_REQUEST_BYTES: usize = 16 * 1024;

/// The most calls that one connection may have open. A data plane has its
/// config stream and reports on the same connection, one report at a time.
const MAX_STREAMS_PER_CONNECTION: u32 = 16;

impl ConfigServer {
    /// The gRPC service, with the size limits of its messages.
    pub fn into_service(self) -> ConfigDistributionServer<Self> {
        ConfigDistributionServer::new(self)
            .max_encoding_message_size(MAX_CONFIG_BYTES)
            .max_decoding_message_size(MAX_REQUEST_BYTES)
    }

    /// Serve the config stream on `listener` until the shutdown.
    pub async fn serve(
        self,
        listener: TcpListener,
        tls: Option<GrpcTls>,
    ) -> Result<(), tonic::transport::Error> {
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let shutdown = self.shutdown.clone().cancelled_owned();
        let router = Self::transport().add_service(self.into_service());
        let Some(tls) = tls.map(Arc::new) else {
            return router
                .serve_with_incoming_shutdown(incoming, shutdown)
                .await;
        };
        let incoming = Arc::clone(&tls).accept(incoming);
        tokio::select! {
            served = router.serve_with_incoming_shutdown(incoming, shutdown) => served,
            never = tls.follow_files() => match never {},
        }
    }

    /// The transport settings that the config stream is served with.
    fn transport() -> tonic::transport::Server {
        tonic::transport::Server::builder()
            .http2_keepalive_interval(Some(Duration::from_secs(15)))
            .http2_keepalive_timeout(Some(Duration::from_secs(60)))
            .http2_adaptive_window(Some(true))
            .max_concurrent_streams(MAX_STREAMS_PER_CONNECTION)
    }
}

/// How often the token of an open stream is reviewed again.
const STREAM_REVIEW_INTERVAL: Duration = Duration::from_secs(5 * 60);
/// How long a stream stays open without a successful review while the API server
/// gives no answer. The token has expired by then.
const STREAM_REVIEW_LIMIT: Duration = Duration::from_secs(60 * 60);
/// How long a data plane whose stream was closed here still counts as connected.
const RECONNECT_GRACE: Duration = Duration::from_secs(10);

/// An open config stream. Dropped together with it, it removes the data plane
/// from the store unless the pod has opened another stream (pod gone,
/// connection dropped).
struct DataPlaneSession {
    store: Arc<ConfigStore>,
    auth: Arc<DataPlaneAuthenticator>,
    node: Arc<str>,
    caller: Caller,
    gateway: NamespacedName,
    reviewed: Instant,
    next_review: Instant,
}

impl DataPlaneSession {
    /// Whether the stream may stay open, by another review of its token.
    async fn review(&mut self) -> bool {
        #[cfg(all(test, not(coverage)))]
        if Mutation::ReviewOnce.is_active() {
            self.next_review += STREAM_REVIEW_INTERVAL;
            return true;
        }
        let standing = self.auth.standing(&self.caller, &self.gateway).await;
        let now = Instant::now();
        self.next_review = now + STREAM_REVIEW_INTERVAL;
        match standing {
            Standing::Accepted => {
                self.reviewed = now;
                true
            }
            #[cfg(all(test, not(coverage)))]
            Standing::Unknown if Mutation::OutlastOutage.is_active() => true,
            Standing::Unknown => now - self.reviewed < STREAM_REVIEW_LIMIT,
            Standing::Refused => false,
        }
    }

    /// End a stream whose token no longer counts. A healthy pod reconnects at
    /// once with the token it has now. Its Gateway stays Programmed meanwhile.
    fn retire(self) {
        log::info!(
            "closing the config stream of {}: its token is no longer accepted",
            self.node
        );
        #[cfg(all(test, not(coverage)))]
        if Mutation::ForgetWithoutGrace.is_active() {
            return;
        }
        tokio::spawn(async move {
            tokio::time::sleep(RECONNECT_GRACE).await;
            drop(self);
        });
    }
}

impl Drop for DataPlaneSession {
    fn drop(&mut self) {
        log::info!("data plane disconnected: node={}", self.node);
        self.auth.stream_closed(&self.node, || {
            self.store.forget_data_plane(&self.node);
        });
    }
}

/// Attach a [`DataPlaneSession`] to a stream so it terminates promptly when
/// `shutdown` is cancelled, dropping `session` with the stream. It also ends
/// when a review refuses the session's token, and no item passes while a review
/// is due.
fn with_session_until<S>(
    stream: S,
    session: DataPlaneSession,
    shutdown: CancellationToken,
) -> impl Stream<Item = S::Item>
where
    S: Stream + Unpin,
{
    futures::stream::unfold(
        (stream, session, shutdown),
        |(mut stream, mut session, shutdown)| async move {
            loop {
                let due = session.next_review;
                #[cfg(all(test, not(coverage)))]
                let due = if Mutation::SendBeforeReview.is_active() {
                    due + Duration::from_millis(1)
                } else {
                    due
                };
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => return None,
                    _ = tokio::time::sleep_until(due) => {}
                    item = stream.next() => {
                        return item.map(|item| (item, (stream, session, shutdown)));
                    }
                }
                let accepted = tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => return None,
                    accepted = session.review() => accepted,
                };
                if !accepted {
                    session.retire();
                    return None;
                }
            }
        },
    )
}

#[tonic::async_trait]
impl ConfigDistribution for ConfigServer {
    type StreamConfigStream = Pin<Box<dyn Stream<Item = Result<CompiledConfig, Status>> + Send>>;

    async fn stream_config(
        &self,
        request: Request<ConfigRequest>,
    ) -> Result<Response<Self::StreamConfigStream>, Status> {
        if self.shutdown.is_cancelled() {
            return Err(Status::unavailable("controller is no longer leader"));
        }

        let caller = Caller::of(&request);
        let req = request.into_inner();
        let Some(gateway) = gateway_ref(&req.gateway_namespace, &req.gateway_name) else {
            return Err(Status::invalid_argument(
                "ConfigRequest must name the Gateway this data plane serves (gateway_namespace/gateway_name)",
            ));
        };
        // Validate schema version compatibility (major version must match).
        // Reject older major versions (e.g. 1.x, 2.x) and empty versions so an
        // incompatible dataplane cannot accept a snapshot and silently drop its
        // fail-closed content: unknown proto3 fields like ExternalAuthConfig or
        // BackendTlsConfig.invalid, or a ClientValidation without any CA.
        let our_major = minkgw_types::SCHEMA_MAJOR;
        let their_major = req.schema_version.split('.').next().unwrap_or("");
        if req.schema_version.is_empty() || their_major != our_major {
            return Err(Status::failed_precondition(format!(
                "incompatible schema version: '{}' (expected major version {})",
                req.schema_version, our_major
            )));
        }

        // `req.node_id` is only a claim; the pod of the token is the identity.
        #[cfg(all(test, not(coverage)))]
        let node = if Mutation::OpenFromMemory.is_active() {
            self.auth.authenticate_recent(&caller, &gateway).await?
        } else if Mutation::TrustNodeId.is_active() {
            self.auth.authenticate(&caller, &gateway).await?;
            crate::store::data_plane_node(&gateway.namespace, &req.node_id).into()
        } else {
            self.auth.authenticate(&caller, &gateway).await?
        };
        #[cfg(not(all(test, not(coverage))))]
        let node = self.auth.authenticate(&caller, &gateway).await?;
        log::info!(
            "data plane connected: node={}, gateway={}/{}, schema_version={}, last_applied_fingerprint={:#x}",
            node,
            gateway.namespace,
            gateway.name,
            req.schema_version,
            req.last_applied_fingerprint,
        );

        // Before the node is recorded, so that the end of its previous stream
        // does not remove the new record.
        let now = Instant::now();
        self.auth.stream_opened(&node);
        let session = DataPlaneSession {
            store: Arc::clone(&self.store),
            auth: Arc::clone(&self.auth),
            node: Arc::clone(&node),
            caller,
            gateway: gateway.clone(),
            reviewed: now,
            next_review: now + STREAM_REVIEW_INTERVAL,
        };
        // A reconnecting data plane tells us what it is running right now;
        // that is a Programmed ACK for that content.
        let recorded = self.store.record_applied_with_digests(
            &node,
            gateway.clone(),
            req.last_applied_fingerprint,
            req.last_applied_enforce_digest.clone(),
            req.last_applied_audit_digest.clone(),
        );
        if !recorded && !self.store.accepts_data_plane(&node, &gateway.namespace) {
            log::warn!(
                "rejecting data plane registration for node '{}': max {} nodes per namespace reached",
                node,
                ConfigStore::MAX_DATA_PLANE_NODES
            );
        }

        let rx = self.tx.subscribe();
        let store_for_stream = Arc::clone(&self.store);
        let shutdown = self.shutdown.clone();
        // Stream only this Gateway's slice, withholding real (`version > 0`) configs
        // while `withheld_gateways` marks its GatewayClass Unresolved.
        let inner_stream = Box::pin(futures::stream::unfold(
            (rx, store_for_stream, gateway, true),
            |(mut rx, store, gateway, mut pending_delivery)| async move {
                enum Step {
                    Yield(Box<CompiledConfig>),
                    Continue,
                    Stop,
                }
                loop {
                    let step = if pending_delivery {
                        let notified = store.withheld_notify.notified();
                        tokio::pin!(notified);
                        notified.as_mut().enable();
                        let withheld_before = store.is_gateway_withheld(&gateway);
                        let config = {
                            let whole = rx.borrow_and_update();
                            (whole.version == 0 || !withheld_before)
                                .then(|| config_for(&whole, &gateway))
                        };
                        let withheld_after = store.is_gateway_withheld(&gateway);
                        match config {
                            Some(cfg) if cfg.version == 0 => Step::Yield(Box::new(cfg)),
                            Some(cfg) if !withheld_after && !rx.has_changed().unwrap_or(false) => {
                                Step::Yield(Box::new(cfg))
                            }
                            // Changed or released in the meantime; re-loop to borrow the
                            // freshly published snapshot.
                            _ if !withheld_after => Step::Continue,
                            _ => tokio::select! {
                                _ = &mut notified => Step::Continue,
                                res = rx.changed() => {
                                    if res.is_err() {
                                        Step::Stop
                                    } else {
                                        Step::Continue
                                    }
                                }
                            },
                        }
                    } else if rx.changed().await.is_err() {
                        Step::Stop
                    } else {
                        pending_delivery = true;
                        Step::Continue
                    };
                    match step {
                        Step::Yield(out) => return Some((Ok(*out), (rx, store, gateway, false))),
                        Step::Continue => {}
                        Step::Stop => return None,
                    }
                }
            },
        ));
        let stream: Self::StreamConfigStream =
            Box::pin(with_session_until(inner_stream, session, shutdown));

        Ok(Response::new(stream))
    }

    async fn report_applied(
        &self,
        request: Request<AppliedReport>,
    ) -> Result<Response<AppliedAck>, Status> {
        if self.shutdown.is_cancelled() {
            return Err(Status::unavailable("controller is no longer leader"));
        }

        let caller = Caller::of(&request);
        let report = request.into_inner();
        if report.fingerprint == 0 {
            return Err(Status::invalid_argument("fingerprint must be non-zero"));
        }
        let Some(gateway) = gateway_ref(&report.gateway_namespace, &report.gateway_name) else {
            return Err(Status::invalid_argument(
                "AppliedReport must name the Gateway this data plane serves (gateway_namespace/gateway_name)",
            ));
        };
        let node = self.auth.authenticate_recent(&caller, &gateway).await?;
        let recorded = self.auth.while_streaming(&node, || {
            self.store.record_applied_with_digests(
                &node,
                gateway,
                report.fingerprint,
                report.applied_enforce_digest,
                report.applied_audit_digest,
            )
        });
        let Some(recorded) = recorded else {
            return Err(Status::failed_precondition(
                "the data plane has no open config stream",
            ));
        };
        if !recorded {
            return Err(Status::resource_exhausted(format!(
                "max {} data plane nodes per namespace reached",
                ConfigStore::MAX_DATA_PLANE_NODES
            )));
        }
        log::debug!(
            "data plane {} applied config v{} (fingerprint {:#x}); programmed={}",
            node,
            report.version,
            report.fingerprint,
            self.store.is_programmed()
        );
        Ok(Response::new(AppliedAck {}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataplane_auth::{fake, gateway_audience};

    /// A message whose `node_id` is padded so that it encodes to `bytes`.
    fn padded_to<M: prost::Message>(bytes: usize, with_node_id: impl Fn(String) -> M) -> M {
        (0..=bytes)
            .rev()
            .map(|len| with_node_id("a".repeat(len)))
            .find(|message| message.encoded_len() == bytes)
            .expect("a node_id of some length encodes to this size")
    }

    /// A request's size is checked before its caller is authenticated, so the
    /// limit is what anyone who reaches the port can make the server buffer
    /// for one call.
    #[tokio::test]
    async fn a_request_larger_than_any_data_plane_sends_is_refused_unread() {
        use minkgw_types::proto::minkgw::config::v1::config_distribution_client::ConfigDistributionClient;

        let (tx, _rx) = watch::channel(CompiledConfig::default());
        let shutdown = CancellationToken::new();
        let (addr, _done) = crate::test_support::spawn_test_config_server(
            tx,
            Arc::new(ConfigStore::new()),
            shutdown.clone(),
            None,
        )
        .await;
        let mut client = ConfigDistributionClient::connect(format!("http://{addr}"))
            .await
            .unwrap();
        let request = |bytes| {
            padded_to(bytes, |node_id| ConfigRequest {
                node_id,
                ..Default::default()
            })
        };
        let report = |bytes| {
            padded_to(bytes, |node_id| AppliedReport {
                node_id,
                ..Default::default()
            })
        };

        // One byte over the limit is refused before a handler sees it.
        let refused = client
            .stream_config(request(MAX_REQUEST_BYTES + 1))
            .await
            .unwrap_err();
        assert_eq!(refused.code(), tonic::Code::OutOfRange, "{refused:?}");
        let refused = client
            .report_applied(report(MAX_REQUEST_BYTES + 1))
            .await
            .unwrap_err();
        assert_eq!(refused.code(), tonic::Code::OutOfRange, "{refused:?}");

        // A request of exactly the limit reaches its handler, which refuses
        // these two for what they leave out.
        let handled = client
            .stream_config(request(MAX_REQUEST_BYTES))
            .await
            .unwrap_err();
        assert_eq!(handled.code(), tonic::Code::InvalidArgument, "{handled:?}");
        assert!(
            handled.message().contains("must name the Gateway"),
            "{handled:?}"
        );
        let handled = client
            .report_applied(report(MAX_REQUEST_BYTES))
            .await
            .unwrap_err();
        assert_eq!(handled.code(), tonic::Code::InvalidArgument, "{handled:?}");
        assert!(
            handled.message().contains("fingerprint must be non-zero"),
            "{handled:?}"
        );
        shutdown.cancel();
    }

    #[tokio::test]
    async fn test_stream_config_watch() {
        let (tx, _rx) = watch::channel::<CompiledConfig>(CompiledConfig::default());
        let store = Arc::new(ConfigStore::new());
        let server = ConfigServer {
            tx: tx.clone(),
            store: Arc::clone(&store),
            shutdown: CancellationToken::new(),
            auth: fake::authenticator(),
        };

        let request = fake::stream(ConfigRequest {
            node_id: "test-node".to_string(),
            last_known_version: 0,
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            last_applied_version: 0,
            last_applied_fingerprint: 0,
            gateway_namespace: "ns".to_string(),
            gateway_name: "gw".to_string(),
            last_applied_enforce_digest: String::new(),
            last_applied_audit_digest: String::new(),
        });

        let response = server.stream_config(request).await.unwrap();
        let mut stream = response.into_inner();

        // WatchStream yields the current (default) value immediately
        let initial = futures::StreamExt::next(&mut stream)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(initial.version, 0); // default config

        // Send a real config
        let config = CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            version: 42,
            ..Default::default()
        };
        tx.send(config).unwrap();

        // Client should receive it
        let received = futures::StreamExt::next(&mut stream)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received.version, 42);
        assert_eq!(received.schema_version, minkgw_types::SCHEMA_VERSION);
    }

    /// Calls for `team-a/gw` that its own pods did not make.
    fn foreign_tokens() -> [(Option<String>, tonic::Code); 5] {
        use tonic::Code::{PermissionDenied, Unauthenticated};
        let own = gateway_audience("team-a", "gw");
        [
            (None, Unauthenticated),
            (Some("garbage".into()), Unauthenticated),
            // The mounted token of a pod of another Gateway.
            (
                Some(fake::token(
                    "team-b",
                    "dp",
                    &gateway_audience("team-b", "gw"),
                )),
                Unauthenticated,
            ),
            (
                Some(fake::token(
                    "team-a",
                    "dp",
                    &gateway_audience("team-a", "gw2"),
                )),
                Unauthenticated,
            ),
            // One that a pod in another namespace requested for this Gateway.
            (Some(fake::token("team-b", "dp", &own)), PermissionDenied),
        ]
    }

    fn call<T>(message: T, token: Option<&str>) -> Request<T> {
        match token {
            Some(token) => fake::with_token(message, token),
            None => Request::new(message),
        }
    }

    #[tokio::test]
    async fn only_pods_of_the_gateway_get_its_config_or_report_for_it() {
        let (tx, _rx) = watch::channel(CompiledConfig::default());
        let store = Arc::new(ConfigStore::new());
        let server = ConfigServer {
            tx,
            store: Arc::clone(&store),
            shutdown: CancellationToken::new(),
            auth: fake::authenticator(),
        };
        let stream = ConfigRequest {
            node_id: "dp".into(),
            schema_version: minkgw_types::SCHEMA_VERSION.into(),
            gateway_namespace: "team-a".into(),
            gateway_name: "gw".into(),
            ..Default::default()
        };
        let report = AppliedReport {
            node_id: "dp".into(),
            fingerprint: 0xbeef,
            version: 1,
            gateway_namespace: "team-a".into(),
            gateway_name: "gw".into(),
            ..Default::default()
        };

        for (token, code) in foreign_tokens() {
            let token = token.as_deref();
            let refused = server.stream_config(call(stream.clone(), token)).await;
            assert_eq!(refused.err().map(|e| e.code()), Some(code), "{token:?}");
            let refused = server.report_applied(call(report.clone(), token)).await;
            assert_eq!(refused.err().map(|e| e.code()), Some(code), "{token:?}");
        }
        assert!(store.data_plane_applied.is_empty(), "no trace of them");

        let own = fake::token("team-a", "dp", &gateway_audience("team-a", "gw"));
        let opened = server.stream_config(call(stream, Some(&own))).await;
        assert!(opened.is_ok());
        assert!(
            server
                .report_applied(call(report, Some(&own)))
                .await
                .is_ok()
        );
    }

    /// A server whose API server answers reviews with `code` (as `0` it refuses
    /// the token), and an open stream of `ns/dp`, which runs what is compiled.
    async fn reviewed_stream() -> (
        ConfigServer,
        Arc<std::sync::atomic::AtomicU16>,
        <ConfigServer as ConfigDistribution>::StreamConfigStream,
    ) {
        let code = Arc::new(std::sync::atomic::AtomicU16::new(201));
        let answer = Arc::clone(&code);
        let (auth, _) = fake::answering(move |token, audiences| {
            match answer.load(std::sync::atomic::Ordering::SeqCst) {
                0 => (201, serde_json::json!({"error": "the pod is gone"})),
                code => (code, fake::review(token, audiences)),
            }
        });
        let server = ConfigServer {
            tx: watch::channel(CompiledConfig::default()).0,
            store: Arc::new(ConfigStore::new()),
            shutdown: CancellationToken::new(),
            auth,
        };
        let gateway = NamespacedName {
            namespace: "ns".into(),
            name: "gw".into(),
        };
        let compiled = &server.store.compiled_fingerprint;
        compiled.store(7, std::sync::atomic::Ordering::Release);
        server.store.set_compiled_slice(&gateway, 7);
        let mut stream = reconnect(&server).await;
        stream.next().await.unwrap().unwrap();
        (server, code, stream)
    }

    /// Open a stream of the pod `node_id`, which does not run a config yet.
    async fn connect(
        server: &ConfigServer,
        namespace: &str,
        gateway: &str,
        node_id: &str,
    ) -> <ConfigServer as ConfigDistribution>::StreamConfigStream {
        let request = ConfigRequest {
            node_id: node_id.into(),
            schema_version: minkgw_types::SCHEMA_VERSION.into(),
            gateway_namespace: namespace.into(),
            gateway_name: gateway.into(),
            ..Default::default()
        };
        let stream = server.stream_config(fake::stream(request)).await;
        stream.unwrap().into_inner()
    }

    async fn reconnect(
        server: &ConfigServer,
    ) -> <ConfigServer as ConfigDistribution>::StreamConfigStream {
        let request = ConfigRequest {
            node_id: "dp".into(),
            schema_version: minkgw_types::SCHEMA_VERSION.into(),
            last_applied_fingerprint: 7,
            gateway_namespace: "ns".into(),
            gateway_name: "gw".into(),
            ..Default::default()
        };
        let stream = server.stream_config(fake::stream(request)).await;
        stream.unwrap().into_inner()
    }

    /// Whether nothing more arrives before the server ends the stream.
    async fn ends(stream: &mut <ConfigServer as ConfigDistribution>::StreamConfigStream) -> bool {
        let next = tokio::time::timeout(2 * STREAM_REVIEW_LIMIT, stream.next()).await;
        next.is_ok_and(|item| item.is_none())
    }

    fn publish(server: &ConfigServer, version: u64) {
        server.tx.send_replace(CompiledConfig {
            version,
            ..Default::default()
        });
    }

    /// A deleted pod, or whoever has its token, gets no later config, which may
    /// hold new private keys.
    #[tokio::test(start_paused = true)]
    async fn an_open_stream_ends_once_its_token_is_refused() {
        use std::sync::atomic::Ordering::SeqCst;

        let (server, code, mut stream) = reviewed_stream().await;
        // Many reviews later, a stream with a good token is still open.
        let idle = tokio::time::timeout(3 * STREAM_REVIEW_LIMIT, stream.next()).await;
        assert!(idle.is_err());
        publish(&server, 1);
        assert_eq!(stream.next().await.unwrap().unwrap().version, 1);

        code.store(0, SeqCst);
        let started = Instant::now();
        assert!(ends(&mut stream).await);
        assert!(started.elapsed() <= STREAM_REVIEW_INTERVAL);

        // Also if the client reads nothing until a config is waiting for it.
        code.store(201, SeqCst);
        let mut stream = reconnect(&server).await;
        stream.next().await.unwrap().unwrap();
        code.store(0, SeqCst);
        tokio::time::advance(STREAM_REVIEW_INTERVAL).await;
        publish(&server, 2);
        assert!(ends(&mut stream).await);
    }

    #[tokio::test(start_paused = true)]
    async fn an_open_stream_outlasts_an_api_outage_until_its_token_has_expired() {
        let (_server, code, mut stream) = reviewed_stream().await;
        code.store(503, std::sync::atomic::Ordering::SeqCst);
        let started = Instant::now();
        assert!(ends(&mut stream).await);
        let open = started.elapsed();
        assert!(open >= STREAM_REVIEW_LIMIT, "{open:?}");
        assert!(
            open <= STREAM_REVIEW_LIMIT + STREAM_REVIEW_INTERVAL,
            "{open:?}"
        );
    }

    /// Tokens expire, so every healthy pod reconnects now and then.
    #[tokio::test(start_paused = true)]
    async fn the_gateway_stays_programmed_while_a_pod_renews_its_stream() {
        use std::sync::atomic::Ordering::SeqCst;

        let (server, code, mut stream) = reviewed_stream().await;
        code.store(0, SeqCst);
        assert!(ends(&mut stream).await);
        drop(stream);
        tokio::time::sleep(RECONNECT_GRACE / 2).await;
        assert!(server.store.is_programmed(), "it may reconnect");
        code.store(201, SeqCst);
        let stream = reconnect(&server).await;
        tokio::time::sleep(2 * RECONNECT_GRACE).await;
        assert!(server.store.is_programmed(), "it has reconnected");

        // An old connection that is only noticed now does not count.
        let newer = reconnect(&server).await;
        drop(stream);
        assert!(server.store.is_programmed());
        drop(newer);
        assert!(!server.store.is_programmed());

        // Without a new stream, the data plane is forgotten.
        let mut stream = reconnect(&server).await;
        stream.next().await.unwrap().unwrap();
        code.store(0, SeqCst);
        assert!(ends(&mut stream).await);
        tokio::time::sleep(2 * RECONNECT_GRACE).await;
        assert!(!server.store.is_programmed());
    }

    #[test]
    fn only_possible_names_are_a_gateway() {
        let long = "a".repeat(253);
        for (namespace, name) in [("ns", "gw"), ("n-1", "api.prod.example"), ("ns", &long)] {
            assert!(gateway_ref(namespace, name).is_some(), "{namespace}/{name}");
        }
        for (namespace, name) in [
            ("", "gw"),
            ("ns", ""),
            ("a.b", "gw"),
            ("-ns", "gw"),
            ("ns-", "gw"),
            ("NS", "gw"),
            (&long, "gw"),
            ("ns", "a..b"),
            ("ns", ".a"),
            ("ns", "a-.b"),
            ("ns", "a/b"),
            ("ns", &format!("{long}a")),
        ] {
            assert!(gateway_ref(namespace, name).is_none(), "{namespace}/{name}");
        }
    }

    #[tokio::test]
    async fn the_node_is_the_pod_of_the_token_whatever_the_message_claims() {
        let (tx, _rx) = watch::channel(CompiledConfig::default());
        let store = Arc::new(ConfigStore::new());
        let server = ConfigServer {
            tx,
            store: Arc::clone(&store),
            shutdown: CancellationToken::new(),
            auth: fake::authenticator(),
        };
        let token = fake::token("team-a", "dp-real", &gateway_audience("team-a", "gw"));
        let request = ConfigRequest {
            node_id: "dp-other".into(),
            schema_version: minkgw_types::SCHEMA_VERSION.into(),
            gateway_namespace: "team-a".into(),
            gateway_name: "gw".into(),
            last_applied_fingerprint: 0xbeef,
            ..Default::default()
        };
        let _stream = server
            .stream_config(fake::with_token(request, &token))
            .await
            .unwrap();
        let nodes: Vec<_> = store
            .data_plane_applied
            .iter()
            .map(|e| e.key().to_string())
            .collect();
        assert_eq!(nodes, ["team-a/dp-real"]);
    }

    #[tokio::test]
    async fn test_stream_config_records_applied_fingerprint_on_connect() {
        let (tx, _rx) = watch::channel::<CompiledConfig>(CompiledConfig::default());
        let store = Arc::new(ConfigStore::new());
        store
            .compiled_fingerprint
            .store(0x5150, std::sync::atomic::Ordering::Release);
        store.compiled_gateway_fingerprints.insert(
            crate::store::NamespacedName {
                namespace: "ns".into(),
                name: "gw".into(),
            },
            0x5150,
        );

        let server = ConfigServer {
            tx: tx.clone(),
            store: Arc::clone(&store),
            shutdown: CancellationToken::new(),
            auth: fake::authenticator(),
        };

        let request = fake::stream(ConfigRequest {
            node_id: "test-node".to_string(),
            last_known_version: 0,
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            last_applied_version: 0,
            last_applied_fingerprint: 0x5150,
            gateway_namespace: "ns".to_string(),
            gateway_name: "gw".to_string(),
            last_applied_enforce_digest: String::new(),
            last_applied_audit_digest: String::new(),
        });

        let _response = server.stream_config(request).await.unwrap();

        assert_eq!(
            store
                .data_plane_applied
                .get("ns/test-node")
                .unwrap()
                .value()
                .fingerprint,
            0x5150
        );
        assert!(store.is_programmed());
    }

    #[tokio::test]
    async fn test_stream_config_scopes_to_the_requesting_gateway() {
        use minkgw_types::{Listener, RouteConfig};
        let (tx, _rx) = watch::channel::<CompiledConfig>(CompiledConfig::default());
        let store = Arc::new(ConfigStore::new());
        let server = ConfigServer {
            tx: tx.clone(),
            store: Arc::clone(&store),
            shutdown: CancellationToken::new(),
            auth: fake::authenticator(),
        };
        let request = fake::stream(ConfigRequest {
            node_id: "dp-a".to_string(),
            last_known_version: 0,
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            last_applied_version: 0,
            last_applied_fingerprint: 0,
            gateway_namespace: "ns".to_string(),
            gateway_name: "a".to_string(),
            last_applied_enforce_digest: String::new(),
            last_applied_audit_digest: String::new(),
        });
        let mut stream = server.stream_config(request).await.unwrap().into_inner();
        let sentinel = futures::StreamExt::next(&mut stream)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sentinel.version, 0);

        let mk_route = |gw: &str, svc: &str| RouteConfig {
            host: "*".into(),
            service_name: svc.into(),
            port: 8080,
            gateway_namespace: "ns".into(),
            gateway_name: gw.into(),
            ..Default::default()
        };
        let mk_listener = |gw: &str| Listener {
            name: "http".into(),
            port: 80,
            protocol: "HTTP".into(),
            gateway_namespace: "ns".into(),
            gateway_name: gw.into(),
            ..Default::default()
        };
        tx.send(CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.into(),
            version: 7,
            fingerprint: 0xffff,
            routes: vec![mk_route("a", "svc-a"), mk_route("b", "svc-b")],
            listeners: vec![mk_listener("a"), mk_listener("b")],
            ..Default::default()
        })
        .unwrap();
        let scoped = futures::StreamExt::next(&mut stream)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(scoped.version, 7);
        assert_eq!(scoped.routes.len(), 1);
        assert_eq!(scoped.routes[0].service_name, "svc-a");
        assert_eq!(scoped.listeners.len(), 1);
        assert_ne!(
            scoped.fingerprint, 0xffff,
            "slice carries its own fingerprint"
        );
        assert_ne!(scoped.fingerprint, 0);
    }

    #[tokio::test]
    async fn test_dropping_the_stream_forgets_the_data_plane() {
        let (tx, _rx) = watch::channel::<CompiledConfig>(CompiledConfig::default());
        let store = Arc::new(ConfigStore::new());
        store
            .compiled_fingerprint
            .store(0x77, std::sync::atomic::Ordering::Release);
        store.compiled_gateway_fingerprints.insert(
            crate::store::NamespacedName {
                namespace: "ns".into(),
                name: "gw".into(),
            },
            0x77,
        );
        let server = ConfigServer {
            tx: tx.clone(),
            store: Arc::clone(&store),
            shutdown: CancellationToken::new(),
            auth: fake::authenticator(),
        };
        let request = fake::stream(ConfigRequest {
            node_id: "dp-gone".to_string(),
            last_known_version: 0,
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            last_applied_version: 0,
            last_applied_fingerprint: 0x77,
            gateway_namespace: "ns".to_string(),
            gateway_name: "gw".to_string(),
            last_applied_enforce_digest: String::new(),
            last_applied_audit_digest: String::new(),
        });
        let mut stream = server.stream_config(request).await.unwrap().into_inner();
        let _ = futures::StreamExt::next(&mut stream).await;
        assert!(store.is_programmed());

        drop(stream);

        assert!(
            store.data_plane_applied.get("ns/dp-gone").is_none(),
            "node forgotten on disconnect"
        );
        assert!(!store.is_programmed());
        // The cap is free again for the replacement pod.
        assert!(store.accepts_data_plane("dp-replacement", "ns"));
    }

    /// Only the end of a stream removes a record, so a report that comes later
    /// must not add one.
    #[tokio::test]
    async fn a_report_without_a_stream_leaves_no_record() {
        let (server, _, stream) = reviewed_stream().await;
        let report = || {
            fake::report(AppliedReport {
                node_id: "dp".into(),
                fingerprint: 7,
                gateway_namespace: "ns".into(),
                gateway_name: "gw".into(),
                ..Default::default()
            })
        };
        server.report_applied(report()).await.unwrap();
        assert!(server.store.is_programmed());

        drop(stream);
        let refused = server.report_applied(report()).await.unwrap_err();
        assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
        assert!(server.store.data_plane_applied.is_empty());
    }

    #[tokio::test]
    async fn test_report_applied_updates_programmed_state() {
        let (tx, _rx) = watch::channel::<CompiledConfig>(CompiledConfig::default());
        let store = Arc::new(ConfigStore::new());
        store
            .compiled_fingerprint
            .store(0xbeef, std::sync::atomic::Ordering::Release);
        store.compiled_gateway_fingerprints.insert(
            crate::store::NamespacedName {
                namespace: "ns".into(),
                name: "gw".into(),
            },
            0xbeef,
        );
        let server = ConfigServer {
            tx,
            store: Arc::clone(&store),
            shutdown: CancellationToken::new(),
            auth: fake::authenticator(),
        };

        let _stream = connect(&server, "ns", "gw", "dp-1").await;
        // Stale content: recorded, not programmed.
        server
            .report_applied(fake::report(AppliedReport {
                node_id: "dp-1".into(),
                fingerprint: 0xdead,
                version: 3,
                gateway_namespace: "ns".into(),
                gateway_name: "gw".into(),
                applied_enforce_digest: String::new(),
                applied_audit_digest: String::new(),
            }))
            .await
            .unwrap();
        assert!(!store.is_programmed());

        // Current content: programmed.
        server
            .report_applied(fake::report(AppliedReport {
                node_id: "dp-1".into(),
                fingerprint: 0xbeef,
                version: 4,
                gateway_namespace: "ns".into(),
                gateway_name: "gw".into(),
                applied_enforce_digest: String::new(),
                applied_audit_digest: String::new(),
            }))
            .await
            .unwrap();
        assert!(store.is_programmed());

        // A report that names no Gateway is rejected.
        let err = server
            .report_applied(fake::report(AppliedReport {
                node_id: "dp-1".into(),
                fingerprint: 0xbeef,
                version: 5,
                gateway_namespace: String::new(),
                gateway_name: String::new(),
                applied_enforce_digest: String::new(),
                applied_audit_digest: String::new(),
            }))
            .await
            .expect_err("rejected");
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        // Zero is not a fingerprint.
        let err = server
            .report_applied(fake::report(AppliedReport {
                node_id: "dp-1".into(),
                fingerprint: 0,
                version: 4,
                gateway_namespace: "ns".into(),
                gateway_name: "gw".into(),
                applied_enforce_digest: String::new(),
                applied_audit_digest: String::new(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn test_stream_config_rejects_a_data_plane_without_a_gateway() {
        let (tx, _rx) = watch::channel::<CompiledConfig>(CompiledConfig::default());
        let store = Arc::new(ConfigStore::new());
        let server = ConfigServer {
            tx,
            store: Arc::clone(&store),
            shutdown: CancellationToken::new(),
            auth: fake::authenticator(),
        };
        let request = fake::stream(ConfigRequest {
            node_id: "anon".to_string(),
            last_known_version: 0,
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            last_applied_version: 0,
            last_applied_fingerprint: 0,
            gateway_namespace: String::new(),
            gateway_name: String::new(),
            last_applied_enforce_digest: String::new(),
            last_applied_audit_digest: String::new(),
        });
        let err = server
            .stream_config(request)
            .await
            .err()
            .expect("must be rejected");
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(store.data_plane_applied.is_empty());
    }

    #[tokio::test]
    async fn test_stream_config_rejects_incompatible_schema_versions() {
        let (tx, _rx) = watch::channel::<CompiledConfig>(CompiledConfig::default());
        let store = Arc::new(ConfigStore::new());
        let server = ConfigServer {
            tx,
            store: Arc::clone(&store),
            shutdown: CancellationToken::new(),
            auth: fake::authenticator(),
        };

        for bad_version in [
            "1.0.0", "1.9.0", "2.0.0", "2.1.0", "3.0.0", "3.1.0", "4.0.0", "4.9.0", "", "6.0.0",
        ] {
            let request = fake::stream(ConfigRequest {
                node_id: format!("dp-{bad_version}"),
                last_known_version: 0,
                schema_version: bad_version.to_string(),
                last_applied_version: 0,
                // A warm data plane reconnecting: must not count as an ACK.
                last_applied_fingerprint: 0x4000,
                gateway_namespace: "ns".to_string(),
                gateway_name: "gw".to_string(),
                last_applied_enforce_digest: String::new(),
                last_applied_audit_digest: String::new(),
            });
            let err = server
                .stream_config(request)
                .await
                .err()
                .unwrap_or_else(|| panic!("schema_version '{bad_version}' must be rejected"));
            assert_eq!(
                err.code(),
                tonic::Code::FailedPrecondition,
                "schema_version '{bad_version}' should fail with FailedPrecondition"
            );
        }
        assert!(store.data_plane_applied.is_empty());

        for ok_version in ["5.0.0", "5.1.0"] {
            let request = fake::stream(ConfigRequest {
                node_id: format!("dp-{ok_version}"),
                last_known_version: 0,
                schema_version: ok_version.to_string(),
                last_applied_version: 0,
                last_applied_fingerprint: 0,
                gateway_namespace: "ns".to_string(),
                gateway_name: "gw".to_string(),
                last_applied_enforce_digest: String::new(),
                last_applied_audit_digest: String::new(),
            });
            assert!(
                server.stream_config(request).await.is_ok(),
                "schema_version '{ok_version}' should be accepted"
            );
        }
    }

    #[tokio::test]
    async fn test_shutdown_token_terminates_active_stream_and_rejects_new_requests() {
        let (tx, _rx) = watch::channel::<CompiledConfig>(CompiledConfig::default());
        let store = Arc::new(ConfigStore::new());
        let shutdown = CancellationToken::new();
        let server = ConfigServer {
            tx: tx.clone(),
            store: Arc::clone(&store),
            shutdown: shutdown.clone(),
            auth: fake::authenticator(),
        };

        let request = fake::stream(ConfigRequest {
            node_id: "dp-active".to_string(),
            last_known_version: 0,
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            last_applied_version: 0,
            last_applied_fingerprint: 0x5150,
            gateway_namespace: "ns".to_string(),
            gateway_name: "gw".to_string(),
            last_applied_enforce_digest: String::new(),
            last_applied_audit_digest: String::new(),
        });
        let mut stream = server.stream_config(request).await.unwrap().into_inner();
        let _ = futures::StreamExt::next(&mut stream)
            .await
            .unwrap()
            .unwrap();
        assert!(store.data_plane_applied.contains_key("ns/dp-active"));

        shutdown.cancel();

        // Active stream must terminate immediately without emitting further updates.
        assert!(
            futures::StreamExt::next(&mut stream).await.is_none(),
            "stream_config must close on shutdown cancellation"
        );
        drop(stream);
        assert!(
            !store.data_plane_applied.contains_key("ns/dp-active"),
            "session dropped cleanly on stream end"
        );

        // Subsequent RPCs must be rejected with Unavailable.
        let stream_err = server
            .stream_config(fake::stream(ConfigRequest {
                node_id: "dp-new".to_string(),
                last_known_version: 0,
                schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
                last_applied_version: 0,
                last_applied_fingerprint: 0,
                gateway_namespace: "ns".to_string(),
                gateway_name: "gw".to_string(),
                last_applied_enforce_digest: String::new(),
                last_applied_audit_digest: String::new(),
            }))
            .await
            .err()
            .expect("post-shutdown stream_config must fail");
        assert_eq!(stream_err.code(), tonic::Code::Unavailable);

        let report_err = server
            .report_applied(fake::report(AppliedReport {
                node_id: "dp-new".into(),
                fingerprint: 1,
                version: 1,
                gateway_namespace: "ns".into(),
                gateway_name: "gw".into(),
                applied_enforce_digest: String::new(),
                applied_audit_digest: String::new(),
            }))
            .await
            .expect_err("post-shutdown report_applied must fail");
        assert_eq!(report_err.code(), tonic::Code::Unavailable);
    }

    #[tokio::test]
    async fn mip0002_withheld_gateways_blocks_until_sync_releases() {
        let store = Arc::new(ConfigStore::new());
        let gw_key = NamespacedName {
            namespace: "ns-withhold".into(),
            name: "gw-withhold".into(),
        };
        store.gateway_classes.insert(
            "cls-withhold".into(),
            crate::store::GatewayClassState {
                accepted: false,
                generation: 1,
                deleted: false,
                policy_state: crate::store::GatewayClassPolicyState::Unresolved {
                    reason: "InvalidLkg".into(),
                    message: "corrupt LKG".into(),
                    pre_sync: false,
                },
            },
        );
        store.gateways.insert(
            gw_key.clone(),
            crate::store::GatewayState {
                name: "gw-withhold".into(),
                namespace: "ns-withhold".into(),
                gateway_class_name: "cls-withhold".into(),
                ..Default::default()
            },
        );
        store.mark_unresolved_gateways();
        assert!(store.is_gateway_withheld(&gw_key));

        let (mut v1, v1_withheld) = crate::compiler::compile_config_with_withheld(&store);
        assert!(v1_withheld.contains(&gw_key));
        assert!(v1.gateway_tls_crypto_policies.is_empty());
        v1.version = 1;
        v1.fingerprint = crate::compiler::config_fingerprint(&v1);
        let (tx, _rx) = watch::channel(v1);

        let server = ConfigServer {
            tx: tx.clone(),
            store: Arc::clone(&store),
            shutdown: CancellationToken::new(),
            auth: fake::authenticator(),
        };
        let mk_req = |node_id: &str| {
            fake::stream(ConfigRequest {
                node_id: node_id.into(),
                last_known_version: 0,
                schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
                last_applied_version: 0,
                last_applied_fingerprint: 0,
                gateway_namespace: "ns-withhold".into(),
                gateway_name: "gw-withhold".into(),
                last_applied_enforce_digest: String::new(),
                last_applied_audit_digest: String::new(),
            })
        };
        let mut waiting_stream = server
            .stream_config(mk_req("dp-withhold"))
            .await
            .unwrap()
            .into_inner();

        // Real config must stay withheld while GatewayClass is Unresolved.
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(60),
                futures::StreamExt::next(&mut waiting_stream)
            )
            .await
            .is_err(),
            "StreamConfig must withhold real config while Gateway is in withheld_gateways"
        );

        // Repair GatewayClass to Active audit policy BEFORE compiler publishes v2.
        let crate::tls_policy::ValidatedTlsPolicy::Active(audit_policy) =
            crate::tls_policy::validate_tls_policy_yaml_with_support(
                "audit:\n  blockedKeyAlgorithms: [P-256]\n",
                false,
            )
            .unwrap()
        else {
            panic!("expected Active policy");
        };
        let expected_audit_digest = audit_policy.audit_digest.clone();
        store.gateway_classes.insert(
            "cls-withhold".into(),
            crate::store::GatewayClassState {
                accepted: true,
                generation: 2,
                deleted: false,
                policy_state: crate::store::GatewayClassPolicyState::Active {
                    policy: *audit_policy,
                    cm_namespace: "minkgw".into(),
                    cm_name: "repaired".into(),
                    cm_rv: "2".into(),
                },
            },
        );
        store.mark_unresolved_gateways();

        // A freshly reconnected pod AND the waiting stream must BOTH stay blocked over a 50ms
        // compile delay rather than receiving the stale v1 snapshot compiled while Unresolved.
        let mut reconnected_stream = server
            .stream_config(mk_req("dp-reconnect"))
            .await
            .unwrap()
            .into_inner();
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(50),
                futures::StreamExt::next(&mut waiting_stream)
            )
            .await
            .is_err(),
            "waiting stream must NOT receive stale v1 before v2 publishes"
        );
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(50),
                futures::StreamExt::next(&mut reconnected_stream)
            )
            .await
            .is_err(),
            "reconnecting stream must NOT receive stale v1 before v2 publishes"
        );

        // Compile and publish v2, then commit withheld state -> BOTH streams receive v2 with repaired policy.
        let (mut v2, v2_withheld) = crate::compiler::compile_config_with_withheld(&store);
        assert!(!v2_withheld.contains(&gw_key));
        v2.version = 2;
        v2.fingerprint = crate::compiler::config_fingerprint(&v2);
        tx.send(v2).unwrap();
        store.commit_compiled_withheld(&v2_withheld);
        assert!(!store.is_gateway_withheld(&gw_key));

        for (label, mut st) in [
            ("waiting", waiting_stream),
            ("reconnected", reconnected_stream),
        ] {
            let delivered = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                futures::StreamExt::next(&mut st),
            )
            .await
            .expect("stream must deliver repaired v2 config")
            .unwrap()
            .unwrap();
            assert_eq!(delivered.version, 2, "{label} stream must deliver v2");
            assert_eq!(
                delivered.gateway_tls_crypto_policies.len(),
                1,
                "{label} stream must include repaired TLS crypto policy"
            );
            assert_eq!(
                delivered.gateway_tls_crypto_policies[0].audit_policy_digest,
                expected_audit_digest
            );
        }
    }

    #[tokio::test]
    async fn mip0002_pending_pods_tracks_endpointslice_vs_acked_digests() {
        let (tx, _rx) = watch::channel(CompiledConfig::default());
        let store = Arc::new(ConfigStore::new());
        let gw_key = NamespacedName {
            namespace: "ns-pending".into(),
            name: "gw-pending".into(),
        };
        let svc_key = (
            "ns-pending".to_string(),
            "minkgw-gw-pending-nouid".to_string(),
        );
        store
            .gateway_dataplane_service
            .insert(gw_key.clone(), svc_key.clone());
        let mut slices = std::collections::HashMap::new();
        slices.insert(
            "slice-1".to_string(),
            vec!["pod-a".to_string(), "pod-b".to_string()],
        );
        store.service_ready_pods.insert(svc_key, slices);
        store.compiled_gateway_policy_digests.insert(
            gw_key.clone(),
            ("default".to_string(), "0123456789abcdef".to_string()),
        );
        store.refresh_policy_pending_pods();
        assert_eq!(
            crate::tls_policy::TLS_POLICY_METRICS.pending_pods("ns-pending", "gw-pending"),
            2
        );

        let server = ConfigServer {
            tx,
            store: Arc::clone(&store),
            shutdown: CancellationToken::new(),
            auth: fake::authenticator(),
        };

        let _streams = [
            connect(&server, "ns-pending", "gw-pending", "pod-a").await,
            connect(&server, "ns-pending", "gw-pending", "pod-b").await,
        ];
        // pod-a sends audit-only fallback (empty audit digest) -> still pending!
        server
            .report_applied(fake::report(AppliedReport {
                node_id: "pod-a".into(),
                fingerprint: 100,
                version: 1,
                gateway_namespace: "ns-pending".into(),
                gateway_name: "gw-pending".into(),
                applied_enforce_digest: "default".into(),
                applied_audit_digest: String::new(),
            }))
            .await
            .unwrap();
        assert_eq!(
            crate::tls_policy::TLS_POLICY_METRICS.pending_pods("ns-pending", "gw-pending"),
            2
        );

        // pod-a reports matching digests -> drops to 1; pod-b reports matching digests -> drops to 0.
        server
            .report_applied(fake::report(AppliedReport {
                node_id: "pod-a".into(),
                fingerprint: 101,
                version: 2,
                gateway_namespace: "ns-pending".into(),
                gateway_name: "gw-pending".into(),
                applied_enforce_digest: "default".into(),
                applied_audit_digest: "0123456789abcdef".into(),
            }))
            .await
            .unwrap();
        assert_eq!(
            crate::tls_policy::TLS_POLICY_METRICS.pending_pods("ns-pending", "gw-pending"),
            1
        );

        server
            .report_applied(fake::report(AppliedReport {
                node_id: "pod-b".into(),
                fingerprint: 101,
                version: 2,
                gateway_namespace: "ns-pending".into(),
                gateway_name: "gw-pending".into(),
                applied_enforce_digest: "default".into(),
                applied_audit_digest: "0123456789abcdef".into(),
            }))
            .await
            .unwrap();
        assert_eq!(
            crate::tls_policy::TLS_POLICY_METRICS.pending_pods("ns-pending", "gw-pending"),
            0
        );

        // Pod disconnect restores pending count.
        store.forget_data_plane("ns-pending/pod-b");
        assert_eq!(
            crate::tls_policy::TLS_POLICY_METRICS.pending_pods("ns-pending", "gw-pending"),
            1
        );
    }
}
