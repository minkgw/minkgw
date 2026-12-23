use std::sync::Arc;

use futures::{Stream, StreamExt};
use minkgw_types::proto::minkgw::config::v1::config_distribution_server::ConfigDistribution;
use minkgw_types::{AppliedAck, AppliedReport, CompiledConfig, ConfigRequest};
use std::pin::Pin;
use tokio::sync::watch;
use tonic::{Request, Response, Status};

use tokio_util::sync::CancellationToken;

use crate::store::{ConfigStore, NamespacedName};

/// Gateway a data plane says it is dedicated to; None for a shared data plane.
fn gateway_ref(namespace: &str, name: &str) -> Option<NamespacedName> {
    if namespace.is_empty() || name.is_empty() {
        None
    } else {
        Some(NamespacedName {
            namespace: namespace.to_string(),
            name: name.to_string(),
        })
    }
}

pub struct ConfigServer {
    pub tx: watch::Sender<CompiledConfig>,
    pub store: Arc<ConfigStore>,
    pub shutdown: CancellationToken,
}

/// Removes the data plane from the store when its config stream ends (pod
/// gone, connection dropped). Lives inside the stream so it fires exactly when
/// tonic drops the response stream.
struct DataPlaneSession {
    store: Arc<ConfigStore>,
    node_id: String,
}

impl Drop for DataPlaneSession {
    fn drop(&mut self) {
        log::info!("data plane disconnected: node_id={}", self.node_id);
        self.store.forget_data_plane(&self.node_id);
    }
}

/// Attach a [`DataPlaneSession`] to a stream so it terminates promptly when
/// `shutdown` is cancelled, dropping `session` with the stream.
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
        |(mut stream, session, shutdown)| async move {
            if shutdown.is_cancelled() {
                return None;
            }
            let next = tokio::select! {
                biased;
                _ = shutdown.cancelled() => None,
                item = stream.next() => Some(item),
            };
            let item = next??;
            Some((item, (stream, session, shutdown)))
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

        let req = request.into_inner();
        let Some(gateway) = gateway_ref(&req.gateway_namespace, &req.gateway_name) else {
            return Err(Status::invalid_argument(
                "ConfigRequest must name the Gateway this data plane serves (gateway_namespace/gateway_name)",
            ));
        };
        log::info!(
            "data plane connected: node_id={}, gateway={}/{}, schema_version={}, last_applied_fingerprint={:#x}",
            req.node_id,
            gateway.namespace,
            gateway.name,
            req.schema_version,
            req.last_applied_fingerprint,
        );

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

        if self.store.accepts_data_plane(&req.node_id) {
            // A reconnecting data plane tells us what it is running right now;
            // that is a Programmed ACK for that content.
            self.store.record_applied_with_digests(
                &req.node_id,
                gateway.clone(),
                req.last_applied_fingerprint,
                req.last_applied_enforce_digest.clone(),
                req.last_applied_audit_digest.clone(),
            );
        } else {
            log::warn!(
                "rejecting data plane registration for node_id '{}': max {} nodes reached",
                req.node_id,
                ConfigStore::MAX_DATA_PLANE_NODES
            );
        }

        let rx = self.tx.subscribe();
        let store_for_stream = Arc::clone(&self.store);
        let session = DataPlaneSession {
            store: Arc::clone(&self.store),
            node_id: req.node_id.clone(),
        };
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
                        let cfg = rx.borrow_and_update().clone();
                        let withheld_after = store.is_gateway_withheld(&gateway);
                        if cfg.version == 0 {
                            Step::Yield(Box::new(cfg))
                        } else if !withheld_before && !withheld_after {
                            if rx.has_changed().unwrap_or(false) {
                                Step::Continue
                            } else {
                                Step::Yield(Box::new(crate::compiler::scope_config(
                                    &cfg,
                                    &gateway.namespace,
                                    &gateway.name,
                                )))
                            }
                        } else if !withheld_after {
                            // Released between withheld_before and withheld_after; re-loop to borrow
                            // the freshly published snapshot.
                            Step::Continue
                        } else {
                            tokio::select! {
                                _ = &mut notified => Step::Continue,
                                res = rx.changed() => {
                                    if res.is_err() {
                                        Step::Stop
                                    } else {
                                        Step::Continue
                                    }
                                }
                            }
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

        let report = request.into_inner();
        if report.fingerprint == 0 {
            return Err(Status::invalid_argument("fingerprint must be non-zero"));
        }
        let Some(gateway) = gateway_ref(&report.gateway_namespace, &report.gateway_name) else {
            return Err(Status::invalid_argument(
                "AppliedReport must name the Gateway this data plane serves (gateway_namespace/gateway_name)",
            ));
        };
        if !self.store.record_applied_with_digests(
            &report.node_id,
            gateway,
            report.fingerprint,
            report.applied_enforce_digest,
            report.applied_audit_digest,
        ) {
            return Err(Status::resource_exhausted(format!(
                "max {} data plane nodes reached",
                ConfigStore::MAX_DATA_PLANE_NODES
            )));
        }
        log::debug!(
            "data plane {} applied config v{} (fingerprint {:#x}); programmed={}",
            report.node_id,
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

    #[tokio::test]
    async fn test_stream_config_watch() {
        let (tx, _rx) = watch::channel::<CompiledConfig>(CompiledConfig::default());
        let store = Arc::new(ConfigStore::new());
        let server = ConfigServer {
            tx: tx.clone(),
            store: Arc::clone(&store),
            shutdown: CancellationToken::new(),
        };

        let request = Request::new(ConfigRequest {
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
        };

        let request = Request::new(ConfigRequest {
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
                .get("test-node")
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
        };
        let request = Request::new(ConfigRequest {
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
        };
        let request = Request::new(ConfigRequest {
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
            store.data_plane_applied.get("dp-gone").is_none(),
            "node forgotten on disconnect"
        );
        assert!(!store.is_programmed());
        // The cap is free again for the replacement pod.
        assert!(store.accepts_data_plane("dp-replacement"));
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
        };

        // Stale content: recorded, not programmed.
        server
            .report_applied(Request::new(AppliedReport {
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
            .report_applied(Request::new(AppliedReport {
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
            .report_applied(Request::new(AppliedReport {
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
            .report_applied(Request::new(AppliedReport {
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
        };
        let request = Request::new(ConfigRequest {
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
        };

        for bad_version in [
            "1.0.0", "1.9.0", "2.0.0", "2.1.0", "3.0.0", "3.1.0", "4.0.0", "4.9.0", "", "6.0.0",
        ] {
            let request = Request::new(ConfigRequest {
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
            let request = Request::new(ConfigRequest {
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
        };

        let request = Request::new(ConfigRequest {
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
        assert!(store.data_plane_applied.contains_key("dp-active"));

        shutdown.cancel();

        // Active stream must terminate immediately without emitting further updates.
        assert!(
            futures::StreamExt::next(&mut stream).await.is_none(),
            "stream_config must close on shutdown cancellation"
        );
        drop(stream);
        assert!(
            !store.data_plane_applied.contains_key("dp-active"),
            "session dropped cleanly on stream end"
        );

        // Subsequent RPCs must be rejected with Unavailable.
        let stream_err = server
            .stream_config(Request::new(ConfigRequest {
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
            .report_applied(Request::new(AppliedReport {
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
        };
        let mk_req = |node_id: &str| {
            Request::new(ConfigRequest {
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
        };

        // pod-a sends audit-only fallback (empty audit digest) -> still pending!
        server
            .report_applied(Request::new(AppliedReport {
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
            .report_applied(Request::new(AppliedReport {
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
            .report_applied(Request::new(AppliedReport {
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
        store.forget_data_plane("pod-b");
        assert_eq!(
            crate::tls_policy::TLS_POLICY_METRICS.pending_pods("ns-pending", "gw-pending"),
            1
        );
    }
}
