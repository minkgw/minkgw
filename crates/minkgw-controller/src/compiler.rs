use std::cell::LazyCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;
#[cfg(test)]
use tokio::time::Instant;

use log;
use tokio::sync::watch;

use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use minkgw_types::*;

use crate::reconcilers::listener_set::ListenerClaims;
use crate::reconcilers::policy_common::is_policy_winner;
use crate::route_budget::{GatewayBudgets, matches_too_large};
use crate::store::{
    ConfigStore, GRPCRouteState, GatewayState, HTTPFilterState, HTTPRouteRuleState, HTTPRouteState,
    L4RouteState, NamespacedName, ParentKind, RouteKind, ServiceKey, TLSRouteState,
};

/// The Gateway a parentRef ultimately belongs to: the Gateway itself, or the
/// parent Gateway of a ListenerSet.
fn owner_gateway(
    parent_kind: &crate::store::ParentKind,
    parent_ns: &str,
    parent_name: &str,
    ls_map: &HashMap<NamespacedName, crate::store::ListenerSetState>,
) -> (String, String) {
    match parent_kind {
        crate::store::ParentKind::Gateway => (parent_ns.to_string(), parent_name.to_string()),
        crate::store::ParentKind::ListenerSet => ls_map
            .get(&NamespacedName {
                namespace: parent_ns.to_string(),
                name: parent_name.to_string(),
            })
            .map(|ls| {
                (
                    ls.parent_gateway.namespace.clone(),
                    ls.parent_gateway.name.clone(),
                )
            })
            .unwrap_or_else(|| (parent_ns.to_string(), parent_name.to_string())),
    }
}

/// The slice of a compiled config that one Gateway's dedicated data plane
/// needs: its listeners, the routes bound to them, the backends those routes
/// reference, and the TLS passthrough hostnames of its own TLS listeners.
/// `version` is carried over; `fingerprint` is recomputed for the slice so it
/// only changes when this Gateway's content changes.
pub fn scope_config(config: &CompiledConfig, namespace: &str, name: &str) -> CompiledConfig {
    let owned = |ns: &str, n: &str| ns == namespace && n == name;
    let routes: Vec<RouteConfig> = config
        .routes
        .iter()
        .filter(|r| owned(&r.gateway_namespace, &r.gateway_name))
        .cloned()
        .collect();
    let listeners: Vec<Listener> = config
        .listeners
        .iter()
        .filter(|l| owned(&l.gateway_namespace, &l.gateway_name))
        .cloned()
        .collect();
    let tls_passthrough_routes: Vec<TlsPassthroughRoute> = config
        .tls_passthrough_routes
        .iter()
        .filter(|t| owned(&t.gateway_namespace, &t.gateway_name))
        .cloned()
        .collect();
    let tcp_proxy_routes: Vec<L4ProxyRoute> = config
        .tcp_proxy_routes
        .iter()
        .filter(|t| owned(&t.gateway_namespace, &t.gateway_name))
        .cloned()
        .collect();
    let udp_proxy_routes: Vec<L4ProxyRoute> = config
        .udp_proxy_routes
        .iter()
        .filter(|t| owned(&t.gateway_namespace, &t.gateway_name))
        .cloned()
        .collect();

    let mut wanted_by_name: std::collections::HashSet<(&str, u32)> =
        std::collections::HashSet::new();
    let mut wanted_by_ns: std::collections::HashSet<(&str, &str, u32)> =
        std::collections::HashSet::new();
    fn mark_backend<'a>(
        wanted_by_ns: &mut std::collections::HashSet<(&'a str, &'a str, u32)>,
        wanted_by_name: &mut std::collections::HashSet<(&'a str, u32)>,
        ns: &'a str,
        svc: &'a str,
        port: u32,
    ) {
        if svc.is_empty() {
            return;
        }
        if !ns.is_empty() {
            wanted_by_ns.insert((ns, svc, port));
        } else {
            wanted_by_name.insert((svc, port));
        }
    }
    for r in &routes {
        mark_backend(
            &mut wanted_by_ns,
            &mut wanted_by_name,
            &r.service_namespace,
            &r.service_name,
            r.port,
        );
        for w in &r.weighted_backends {
            mark_backend(
                &mut wanted_by_ns,
                &mut wanted_by_name,
                &w.service_namespace,
                &w.service_name,
                w.port,
            );
        }
        for m in &r.mirror_backends {
            mark_backend(
                &mut wanted_by_ns,
                &mut wanted_by_name,
                &m.service_namespace,
                &m.service_name,
                m.port,
            );
        }
        for ea in &r.external_auth_filters {
            if !ea.fail_closed_invalid && ea.port > 0 {
                mark_backend(
                    &mut wanted_by_ns,
                    &mut wanted_by_name,
                    &ea.service_namespace,
                    &ea.service_name,
                    ea.port,
                );
            }
        }
    }
    for l in &listeners {
        for ea in &l.external_auth_filters {
            if !ea.fail_closed_invalid && ea.port > 0 {
                mark_backend(
                    &mut wanted_by_ns,
                    &mut wanted_by_name,
                    &ea.service_namespace,
                    &ea.service_name,
                    ea.port,
                );
            }
        }
    }
    for w in tls_passthrough_routes.iter().flat_map(|t| &t.backends) {
        mark_backend(
            &mut wanted_by_ns,
            &mut wanted_by_name,
            &w.service_namespace,
            &w.service_name,
            w.port,
        );
    }
    for t in tcp_proxy_routes.iter().chain(&udp_proxy_routes) {
        if !t.backends.is_empty() {
            for w in &t.backends {
                mark_backend(
                    &mut wanted_by_ns,
                    &mut wanted_by_name,
                    &w.service_namespace,
                    &w.service_name,
                    w.port,
                );
            }
        } else {
            mark_backend(
                &mut wanted_by_ns,
                &mut wanted_by_name,
                "",
                &t.backend_service,
                t.backend_port,
            );
        }
    }
    let backends: Vec<BackendGroup> = config
        .backends
        .iter()
        .filter(|b| {
            wanted_by_name.contains(&(b.service_name.as_str(), b.port))
                || wanted_by_ns.contains(&(
                    b.service_namespace.as_str(),
                    b.service_name.as_str(),
                    b.port,
                ))
        })
        .cloned()
        .collect();

    let tls_passthrough_listener_hostnames: Vec<String> = listeners
        .iter()
        .filter(|l| l.protocol == "TLS" && !l.hostname.is_empty())
        .map(|l| l.hostname.clone())
        .collect();
    let gateway_backend_tls: Vec<GatewayBackendTls> = config
        .gateway_backend_tls
        .iter()
        .filter(|g| owned(&g.gateway_namespace, &g.gateway_name))
        .cloned()
        .collect();
    let gateway_tls_crypto_policies: Vec<GatewayTlsCryptoPolicy> = config
        .gateway_tls_crypto_policies
        .iter()
        .filter(|p| owned(&p.gateway_namespace, &p.gateway_name))
        .cloned()
        .collect();

    let mut scoped = CompiledConfig {
        schema_version: config.schema_version.clone(),
        version: config.version,
        fingerprint: 0,
        routes,
        backends,
        listeners,
        tls_passthrough_routes,
        tcp_proxy_routes,
        udp_proxy_routes,
        tls_passthrough_listener_hostnames,
        gateway_backend_tls,
        gateway_tls_crypto_policies,
    };
    scoped.fingerprint = config_fingerprint(&scoped);
    scoped
}

/// Drop the listeners on a port the data plane reserves for itself, whatever
/// their stored state says.
fn drop_reserved_ports(listeners: &mut Vec<crate::store::ListenerState>) {
    listeners.retain(|l| !minkgw_types::is_reserved_port(l.port));
}

/// The frontend client validation of the HTTPS listeners on one port of Gateway
/// `gw`, its ListenerSets' included; `None` only without a configured policy.
/// It inlines the `ca.crt` of every referenced ConfigMap that exists and that
/// the Gateway may still reference. Permission and presence are checked here
/// because the outcome in the store lags behind both until the Gateway
/// reconciles. Without any usable CA the policy stays, with an empty list: the
/// data plane then accepts no client certificate.
fn client_validation_for_port(
    store: &ConfigStore,
    gw: &GatewayState,
    port: u16,
) -> Option<ClientValidation> {
    let refs = match gw.tls.frontend_validation_for_port(port)? {
        crate::store::ClientValidationOutcome::Invalid { mode, .. } => {
            return Some(ClientValidation {
                ca_cert_pems: Vec::new(),
                mode: mode.clone(),
            });
        }
        crate::store::ClientValidationOutcome::Valid(refs) => refs,
    };
    let ca_cert_pems = refs
        .ca_config_maps
        .iter()
        .filter(|cm| {
            crate::reconcilers::is_reference_allowed(
                &store.reference_grants,
                &gw.namespace,
                "Gateway",
                &cm.namespace,
                "ConfigMap",
                Some(&cm.name),
            )
        })
        .filter_map(|cm_key| {
            store
                .config_maps
                .get(cm_key)
                .and_then(|cm| cm.data.get("ca.crt").cloned())
                .filter(|pem| !pem.trim().is_empty())
        })
        .collect();
    Some(ClientValidation {
        ca_cert_pems,
        mode: refs.mode.clone(),
    })
}

/// What a listener's primary `certificateRefs` entry gives it to serve.
#[derive(Clone)]
enum ListenerCert {
    /// No reference, or one that is forbidden or whose Secret does not exist.
    Missing,
    /// The Secret exists but holds no valid pair.
    Malformed,
    Pair(TlsCertRef),
}

impl ListenerCert {
    fn pair(self) -> Option<TlsCertRef> {
        match self {
            Self::Pair(pair) => Some(pair),
            Self::Missing | Self::Malformed => None,
        }
    }
}

/// Server certificates resolved in one compilation. A listener and its
/// TLSRoute entries share a single read of the Secret, so a rotation during the
/// compilation cannot give them different revisions.
struct ListenerCerts<'a> {
    store: &'a ConfigStore,
    /// By owner kind, owner namespace and Secret.
    resolved: HashMap<(&'static str, String, NamespacedName), ListenerCert>,
}

impl<'a> ListenerCerts<'a> {
    fn new(store: &'a ConfigStore) -> Self {
        Self {
            store,
            resolved: HashMap::new(),
        }
    }

    /// Resolve a listener's primary `certificateRefs` entry against the current
    /// ReferenceGrants and Secret. The stored listener state can predate both
    /// the removal of a grant and a change to the Secret.
    fn get(
        &mut self,
        owner_kind: &'static str,
        owner_namespace: &str,
        listener: &crate::store::ListenerState,
    ) -> ListenerCert {
        let Some((namespace, name)) = listener.tls_cert_refs.first() else {
            return ListenerCert::Missing;
        };
        let secret = NamespacedName {
            namespace: namespace.clone(),
            name: name.clone(),
        };
        let store = self.store;
        self.resolved
            .entry((owner_kind, owner_namespace.to_string(), secret))
            .or_insert_with_key(|(_, _, secret)| {
                if !crate::reconcilers::is_reference_allowed(
                    &store.reference_grants,
                    owner_namespace,
                    owner_kind,
                    &secret.namespace,
                    "Secret",
                    Some(&secret.name),
                ) {
                    return ListenerCert::Missing;
                }
                let Some(state) = store.secrets.get(secret) else {
                    return ListenerCert::Missing;
                };
                match state.tls_pair() {
                    Ok((cert_pem, key_pem)) => ListenerCert::Pair(TlsCertRef {
                        cert_pem: cert_pem.to_string(),
                        key_pem: key_pem.to_string(),
                    }),
                    Err(_) => ListenerCert::Malformed,
                }
            })
            .clone()
    }
}

/// Whether a route of `kind` in `route_namespace` may use `backend` now. The
/// route's reconciler decides this too, but its outcome in the store lags
/// behind a revoked ReferenceGrant until the route reconciles.
fn backend_permitted(
    store: &ConfigStore,
    kind: RouteKind,
    route_namespace: &str,
    backend: &crate::store::BackendRefState,
) -> bool {
    let granted = crate::reconcilers::is_reference_allowed(
        &store.reference_grants,
        route_namespace,
        kind.kind(),
        &backend.namespace,
        "Service",
        Some(&backend.name),
    );
    #[cfg(all(test, not(coverage)))]
    let granted = granted || crate::esr_model::mutations::l4_compile_trusts_reconciled_grants();
    !backend.name.is_empty() && granted
}

/// The backends of a TLSRoute, TCPRoute or UDPRoute. One that the route may not
/// use has no name but keeps its weight, so its share of the connections fails.
fn l4_backends(
    store: &ConfigStore,
    kind: RouteKind,
    route_namespace: &str,
    refs: &[crate::store::BackendRefState],
) -> Vec<WeightedBackend> {
    let backend = |b: &crate::store::BackendRefState| {
        let placeholder = WeightedBackend {
            weight: b.weight,
            ..Default::default()
        };
        if !backend_permitted(store, kind, route_namespace, b) {
            return placeholder;
        }
        WeightedBackend {
            service_name: b.name.clone(),
            service_namespace: b.namespace.clone(),
            port: b.port.into(),
            ..placeholder
        }
    };
    refs.iter().map(backend).collect()
}

/// The Services among `backends`.
fn service_keys(backends: &[WeightedBackend]) -> impl Iterator<Item = ServiceKey> + '_ {
    let services = backends.iter().filter(|b| !b.service_name.is_empty());
    services.map(|b| ServiceKey {
        namespace: b.service_namespace.clone(),
        name: b.service_name.clone(),
        port: b.port as u16,
    })
}

/// The entry of `route` on `listener`, which belongs to the `owner` kind and
/// namespace and is served by `gateway`. None if route and listener have no
/// hostname in common.
fn compile_tls_route_entry(
    route: &TLSRouteState,
    backends: &[WeightedBackend],
    listener: &crate::store::ListenerState,
    (owner_kind, owner_namespace): (&'static str, &str),
    gateway: &NamespacedName,
    section_name: Option<&str>,
    certs: &mut ListenerCerts<'_>,
) -> Option<TlsPassthroughRoute> {
    // Effective hostnames strictly for THIS listener.
    let effective_pairs = compute_effective_hostnames_with_source(
        std::slice::from_ref(&listener.hostname),
        &route.hostnames,
    );
    if effective_pairs.is_empty() {
        return None;
    }
    let (sni_hostnames, route_hostnames) = effective_pairs.into_iter().unzip();

    let tls_mode = listener.tls_mode.as_deref().unwrap_or("Passthrough");
    // For Terminate mode, resolve cert data from the listener's certificateRef Secret
    let tls_cert_blocked = tls_mode == "Terminate" && listener.tls_cert_blocked;
    let (cert_pem, key_pem) = if tls_mode == "Terminate" && !tls_cert_blocked {
        certs
            .get(owner_kind, owner_namespace, listener)
            .pair()
            .map(|cert| (cert.cert_pem, cert.key_pem))
            .unwrap_or_default()
    } else {
        Default::default()
    };
    // Without a backend the SNI is still registered, so the mux rejects instead
    // of forwarding to the HTTPS service.
    let first = backends
        .iter()
        .find(|b| b.weight > 0 && !b.service_name.is_empty());
    let (backend_namespace, backend_service, backend_port) = first
        .map(|b| (b.service_namespace.clone(), b.service_name.clone(), b.port))
        .unwrap_or_default();

    Some(TlsPassthroughRoute {
        sni_hostnames,
        route_hostnames,
        backend_service,
        backend_port,
        listener_name: section_name.unwrap_or(&listener.name).to_string(),
        listener_hostname: listener.hostname.clone().unwrap_or_default(),
        tls_mode: tls_mode.to_string(),
        cert_pem,
        key_pem,
        listener_port: listener.port.into(),
        gateway_namespace: gateway.namespace.clone(),
        gateway_name: gateway.name.clone(),
        backend_namespace,
        tls_cert_blocked,
        backends: backends.to_vec(),
    })
}

/// Backend client certificates (`spec.tls.backend.clientCertificateRef`), one
/// per Gateway that may reference its Secret now and whose Secret is present
/// with `tls.crt`/`tls.key`.
fn compile_gateway_backend_tls(
    store: &ConfigStore,
    gateways: &[(NamespacedName, GatewayState)],
) -> Vec<GatewayBackendTls> {
    let mut out: Vec<GatewayBackendTls> = gateways
        .iter()
        .filter_map(|(key, gw)| {
            if gw.tls.backend_client_cert_blocked {
                return Some(GatewayBackendTls {
                    gateway_namespace: key.namespace.clone(),
                    gateway_name: key.name.clone(),
                    cert_pem: String::new(),
                    key_pem: String::new(),
                    cert_blocked: true,
                });
            }
            let secret_key = gw.tls.backend_client_cert_ref.as_ref()?;
            // The resolved reference can predate a ReferenceGrant's removal.
            if !crate::reconcilers::is_reference_allowed(
                &store.reference_grants,
                &key.namespace,
                "Gateway",
                &secret_key.namespace,
                "Secret",
                Some(&secret_key.name),
            ) {
                return None;
            }
            let secret = store.secrets.get(secret_key)?;
            let cert_pem = secret.data.get("tls.crt")?.clone();
            let key_pem = secret.data.get("tls.key")?.clone();
            Some(GatewayBackendTls {
                gateway_namespace: key.namespace.clone(),
                gateway_name: key.name.clone(),
                cert_pem,
                key_pem,
                cert_blocked: false,
            })
        })
        .collect();
    out.sort_by(|a, b| {
        (&a.gateway_namespace, &a.gateway_name).cmp(&(&b.gateway_namespace, &b.gateway_name))
    });
    out
}

/// Per-Gateway cryptographic policy (`GatewayTlsCryptoPolicy`), emitted for
/// every Gateway whose `GatewayClass` has an active or retained policy, plus
/// the exact set of Gateways observed as `Unresolved` during compilation.
fn compile_gateway_tls_crypto_policies_with_withheld(
    store: &ConfigStore,
    gateways: &[(NamespacedName, GatewayState)],
) -> (
    Vec<GatewayTlsCryptoPolicy>,
    std::collections::HashSet<NamespacedName>,
) {
    let mut withheld = std::collections::HashSet::new();
    let mut out: Vec<GatewayTlsCryptoPolicy> = gateways
        .iter()
        .filter_map(|(gw_key, gw)| {
            let gc = store.gateway_classes.get(&gw.gateway_class_name)?;
            if gc.policy_state.is_unresolved() {
                withheld.insert(gw_key.clone());
                return None;
            }
            let policy = gc.policy_state.effective_policy()?;
            Some(policy.to_proto(&gw.namespace, &gw.name))
        })
        .collect();
    out.sort_by(|a, b| {
        (&a.gateway_namespace, &a.gateway_name).cmp(&(&b.gateway_namespace, &b.gateway_name))
    });
    (out, withheld)
}

pub fn compile_config(store: &ConfigStore) -> CompiledConfig {
    compile_config_with_withheld(store).0
}

pub fn compile_config_with_withheld(
    store: &ConfigStore,
) -> (CompiledConfig, std::collections::HashSet<NamespacedName>) {
    compile_parents(store, Parents::snapshot(store, |_| {}))
}

/// The Gateways and ListenerSets one compilation works on, copied out of the
/// store so that no shard stays locked while it runs.
struct Parents {
    gateways: Vec<(NamespacedName, GatewayState)>,
    listener_sets: Vec<(NamespacedName, crate::store::ListenerSetState)>,
}

/// A read in [`Parents::snapshot`] that follows its read of all Gateways.
#[derive(Clone, Copy, PartialEq)]
enum SnapshotRead {
    /// The keys of all ListenerSets.
    ListenerSetKeys,
    /// A Gateway with ListenerSets, again.
    Gateway,
    /// The ListenerSets of that Gateway, whose guard is held.
    ItsListenerSets,
}

impl Parents {
    /// A ListenerSet's listeners take their client validation from its Gateway,
    /// so each Gateway that has ListenerSets is read again together with them,
    /// under a read guard that keeps it from changing. One pass, however often
    /// the store changes. Like the ListenerSet reconciler, it locks `gateways`
    /// before `listener_sets`; the reverse could deadlock.
    ///
    /// `before` runs before each [`SnapshotRead`]; tests change the store there.
    fn snapshot(store: &ConfigStore, mut before: impl FnMut(SnapshotRead)) -> Self {
        let mut gateways: BTreeMap<NamespacedName, GatewayState> = store
            .gateways
            .iter()
            .map(|e| (e.key().clone(), e.value().clone()))
            .collect();
        before(SnapshotRead::ListenerSetKeys);
        let mut sets_by_parent: BTreeMap<NamespacedName, Vec<NamespacedName>> = BTreeMap::new();
        for entry in store.listener_sets.iter() {
            sets_by_parent
                .entry(entry.value().parent_gateway.clone())
                .or_default()
                .push(entry.key().clone());
        }
        let mut listener_sets = Vec::new();
        for (parent, keys) in sets_by_parent {
            before(SnapshotRead::Gateway);
            let gateway = store.gateways.get(&parent);
            before(SnapshotRead::ItsListenerSets);
            let mut sets: Vec<_> = keys
                .into_iter()
                .filter_map(|key| {
                    let set = store.listener_sets.get(&key)?.clone();
                    (set.parent_gateway == parent).then_some((key, set))
                })
                .collect();
            match gateway {
                Some(gateway) => gateways.insert(parent, gateway.clone()),
                None => gateways.remove(&parent),
            };
            // The precedence the ListenerSet reconciler gives siblings.
            sets.sort_by(|(ka, a), (kb, b)| {
                (a.creation_timestamp, ka).cmp(&(b.creation_timestamp, kb))
            });
            listener_sets.extend(sets);
        }
        Self {
            gateways: gateways.into_iter().collect(),
            listener_sets,
        }
    }
}

fn compile_parents(
    store: &ConfigStore,
    parents: Parents,
) -> (CompiledConfig, std::collections::HashSet<NamespacedName>) {
    let Parents {
        mut gateways,
        mut listener_sets,
    } = parents;
    let version: u64 = 0; // Version is set by compilation_loop after fingerprinting
    let mut routes = Vec::new();
    let mut listeners = Vec::new();
    let mut backend_keys = std::collections::HashSet::new();
    let mut backend_ns_index: HashMap<(String, u16), String> = HashMap::new();

    for (_, gw) in &mut gateways {
        drop_reserved_ports(&mut gw.listeners);
    }
    let gw_map: HashMap<NamespacedName, GatewayState> = gateways
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    // A listener that lost its port or hostname is still accepted until its
    // ListenerSet reconciles. Without it, data planes get what they get then.
    let mut claims: HashMap<NamespacedName, ListenerClaims> = HashMap::new();
    for (_, ls) in &mut listener_sets {
        drop_reserved_ports(&mut ls.listeners);
        if !ls.is_attached() {
            continue;
        }
        let Some(gw) = gw_map.get(&ls.parent_gateway) else {
            continue;
        };
        let claims = claims
            .entry(ls.parent_gateway.clone())
            .or_insert_with(|| ListenerClaims::of_gateway(&gw.listeners));
        // As in the reconciler, a known loser claims nothing.
        ls.listeners.retain(|l| {
            l.conflicted
                || claims
                    .claim(l.port, l.hostname.as_deref(), &l.protocol)
                    .is_ok()
        });
    }
    // The HTTP/gRPC/TLS compile paths resolve parentRefs with kind=ListenerSet
    // alongside Gateway parents.
    let ls_map: HashMap<NamespacedName, crate::store::ListenerSetState> =
        listener_sets.iter().cloned().collect();
    let mut http_routes: Vec<(NamespacedName, HTTPRouteState)> = store
        .http_routes
        .iter()
        .map(|e| (e.key().clone(), e.value().clone()))
        .collect();
    http_routes.sort_by(|(ka, a), (kb, b)| {
        cmp_route_age(
            ka,
            a.creation_timestamp.as_ref(),
            kb,
            b.creation_timestamp.as_ref(),
        )
    });
    let mut grpc_routes: Vec<(NamespacedName, GRPCRouteState)> = store
        .grpc_routes
        .iter()
        .map(|e| (e.key().clone(), e.value().clone()))
        .collect();
    grpc_routes.sort_by(|(ka, a), (kb, b)| {
        cmp_route_age(
            ka,
            a.creation_timestamp.as_ref(),
            kb,
            b.creation_timestamp.as_ref(),
        )
    });
    let mut tls_routes: Vec<(NamespacedName, TLSRouteState)> = store
        .tls_routes
        .iter()
        .map(|e| (e.key().clone(), e.value().clone()))
        .collect();
    tls_routes.sort_by(|(ka, a), (kb, b)| {
        cmp_route_age(
            ka,
            a.creation_timestamp.as_ref(),
            kb,
            b.creation_timestamp.as_ref(),
        )
    });
    let tcp_routes: Vec<(NamespacedName, L4RouteState)> = store
        .tcp_routes
        .iter()
        .map(|e| (e.key().clone(), e.value().clone()))
        .collect();
    let udp_routes: Vec<(NamespacedName, L4RouteState)> = store
        .udp_routes
        .iter()
        .map(|e| (e.key().clone(), e.value().clone()))
        .collect();

    // Compile Listeners from gateways AND attached ListenerSets. Both feed
    // into the dataplane's listener registry so that ports bound by
    // ListenerSet-contributed listeners are opened.
    // Every emitted listener is attributed to its owning Gateway (ListenerSet
    // listeners to their parent Gateway) so per-Gateway data planes can be
    // given exactly their slice of the config.
    let gateway_listener_iter = gateways.iter().flat_map(|(k, gw)| {
        let gw_owner = (k.namespace.clone(), k.name.clone());
        let listener_owner = ("Gateway", k.namespace.clone());
        gw.listeners
            .iter()
            .map(move |l| (gw_owner.clone(), listener_owner.clone(), l.clone()))
    });
    let listener_set_listener_iter = listener_sets
        .iter()
        .filter_map(|(_k, ls)| {
            if ls.is_attached() && gw_map.contains_key(&ls.parent_gateway) {
                let gw_owner = (
                    ls.parent_gateway.namespace.clone(),
                    ls.parent_gateway.name.clone(),
                );
                let listener_owner = ("ListenerSet", ls.namespace.clone());
                Some((gw_owner, listener_owner, ls.listeners.clone()))
            } else {
                None
            }
        })
        .flat_map(|(gw_owner, listener_owner, listeners)| {
            listeners
                .into_iter()
                .map(move |l| (gw_owner.clone(), listener_owner.clone(), l))
        });
    // Only a rejected listener asks what the accepted ones of its port are.
    let served: LazyCell<HashSet<(&NamespacedName, u16, &str)>, _> = LazyCell::new(|| {
        let of_gateways = gateways
            .iter()
            .map(|(gateway, gw)| (gateway, &gw.listeners));
        let of_sets = listener_sets
            .iter()
            .filter(|(_, ls)| ls.is_attached())
            .map(|(_, ls)| (&ls.parent_gateway, &ls.listeners));
        of_gateways
            .chain(of_sets)
            .flat_map(|(gateway, listeners)| listeners.iter().map(move |l| (gateway, l)))
            .filter(|(_, l)| l.accepted)
            .map(|(gateway, l)| (gateway, l.port, l.protocol.as_str()))
            .collect()
    });
    let mut listener_certs = ListenerCerts::new(store);
    // By Gateway and port, each resolved once so that the listeners on a port
    // agree even if a CA changes during the compilation.
    let mut client_validations: HashMap<(NamespacedName, u16), Option<ClientValidation>> =
        HashMap::new();
    for ((gw_ns, gw_name), (owner_kind, owner_ns), listener) in
        gateway_listener_iter.chain(listener_set_listener_iter)
    {
        {
            let listener = &listener;
            // Some rejected listeners are sent too. They get no routes, but keep
            // their hostname from a less specific listener of the port. That one
            // would serve it without their auth filters, or to whoever can attach
            // a route there. If none of the port is accepted, the port stays closed.
            // One for TLS does not count on a port that serves only plain HTTP: it
            // would turn that into a port for TLS.
            let has_filters = !listener.external_auth_filters.is_empty();
            let gateway = NamespacedName {
                namespace: gw_ns.clone(),
                name: gw_name.clone(),
            };
            let serves = |protocol| served.contains(&(&gateway, listener.port, protocol));
            let serves_tls = || serves("HTTPS") || serves("TLS");
            let denies_its_hostname = !listener.accepted
                && !listener.conflicted
                && match listener.protocol.as_str() {
                    "HTTP" => has_filters,
                    "HTTPS" => serves_tls() || has_filters && !serves("HTTP"),
                    "TLS" => serves_tls(),
                    _ => false,
                };
            #[cfg(all(test, not(coverage)))]
            let denies_its_hostname = denies_its_hostname
                && !crate::esr_model::mutations::rejected_listeners_are_left_out();
            if listener.accepted || denies_its_hostname {
                // For HTTPS/TLS Terminate listeners, resolve cert data from Secrets
                // unless active TLS policy enforce blocks the leaf/chain SPKI.
                let cert = if !listener.tls_cert_blocked
                    && matches!(listener.protocol.as_str(), "HTTPS" | "TLS")
                {
                    listener_certs.get(owner_kind, &owner_ns, listener)
                } else {
                    ListenerCert::Missing
                };
                // A malformed pair denies an HTTPS listener's hostname. For TLS
                // termination the route entries without a certificate do that,
                // and data planes refuse a config with the marker on them.
                let tls_cert_blocked = listener.tls_cert_blocked
                    || (listener.protocol == "HTTPS" && matches!(cert, ListenerCert::Malformed));

                // Frontend client certificate validation (Gateway spec.tls.frontend)
                // for HTTPS listeners.
                let client_validation = if listener.protocol == "HTTPS" {
                    client_validations
                        .entry((gateway, listener.port))
                        .or_insert_with_key(|(gw, port)| {
                            client_validation_for_port(store, gw_map.get(gw)?, *port)
                        })
                        .clone()
                } else {
                    None
                };

                let external_auth_filters: Vec<ExternalAuthConfig> = listener
                    .external_auth_filters
                    .iter()
                    .map(|ea| {
                        compile_external_auth_filter(
                            ea,
                            owner_kind,
                            &owner_ns,
                            store,
                            &mut backend_keys,
                        )
                    })
                    .collect();

                listeners.push(Listener {
                    name: listener.name.clone(),
                    port: listener.port as u32,
                    protocol: listener.protocol.clone(),
                    hostname: listener.hostname.clone().unwrap_or_default(),
                    tls_cert_ref: cert.pair(),
                    gateway_namespace: gw_ns.clone(),
                    gateway_name: gw_name.clone(),
                    client_validation,
                    external_auth_filters,
                    tls_cert_blocked,
                });
            }
        }
    }

    // Compile Routes from HTTP routes.
    //
    // We iterate per (accepted parent_ref, matching listener) so each compiled
    // RouteConfig is tagged with the exact listener_hostname it belongs to.
    // This is required for GatewayHTTPListenerIsolation: the dataplane scopes
    // route lookup to the single most-specific listener claiming the request
    // host, so a route's listener must be authoritatively known at compile time.
    //
    // NOTE: Routes with unresolved backend refs (resolved_refs=false) are still
    // compiled. An invalid backend keeps its weight with an empty target, so the
    // data plane answers its share of the requests with HTTP 500.
    let mut compile_http_route = |route_key: &NamespacedName,
                                  hr: &HTTPRouteState,
                                  routes: &mut Vec<RouteConfig>,
                                  backend_keys: &mut HashSet<ServiceKey>,
                                  budgets: &mut GatewayBudgets| {
        let route_fails_closed = hr.rules.iter().any(rule_fails_closed);
        // Track backend keys and cross-namespace namespace mapping ONCE per
        // HTTPRoute, regardless of how many listeners it binds to. Otherwise
        // we would insert the same keys repeatedly.
        for rule in &hr.rules {
            for backend_ref in rule.backend_refs.iter().filter(|b| !b.name.is_empty()) {
                let is_cross_ns = backend_ref.namespace != hr.namespace;
                let grant_ok = !is_cross_ns
                    || crate::reconcilers::is_reference_allowed(
                        &store.reference_grants,
                        &hr.namespace,
                        "HTTPRoute",
                        &backend_ref.namespace,
                        "Service",
                        Some(&backend_ref.name),
                    );
                if grant_ok {
                    backend_keys.insert(ServiceKey {
                        namespace: backend_ref.namespace.clone(),
                        name: backend_ref.name.clone(),
                        port: backend_ref.port,
                    });
                }
                backend_ns_index.insert(
                    (backend_ref.name.clone(), backend_ref.port),
                    backend_ref.namespace.clone(),
                );
            }
        }

        // Walk every (accepted parent_ref, matching HTTP/HTTPS listener) pair
        // and emit routes tagged with that listener's hostname. Both Gateway
        // and ListenerSet parents contribute listeners; resolution depends on
        // parent_kind. Also compile bound routes rejected due to UnsupportedValue
        // on filters that fail closed so misconfigured rules still block.
        for parent_ref in hr.parent_refs.iter().filter(|pr| {
            pr.accepted
                || (route_fails_closed && pr.reject_reason.as_deref() == Some("UnsupportedValue"))
        }) {
            let parent_key = NamespacedName {
                namespace: parent_ref.gateway_namespace.clone(),
                name: parent_ref.gateway_name.clone(),
            };
            let parent_listeners: Vec<crate::store::ListenerState> = match parent_ref.parent_kind {
                crate::store::ParentKind::Gateway => match gw_map.get(&parent_key) {
                    Some(gw) => gw.listeners.clone(),
                    None => continue,
                },
                crate::store::ParentKind::ListenerSet => match ls_map.get(&parent_key) {
                    Some(ls) if ls.accepted => ls.listeners.clone(),
                    _ => continue,
                },
            };

            for listener in &parent_listeners {
                if !listener.accepted {
                    continue;
                }
                if !listener.admits_kind(RouteKind::Http) {
                    continue;
                }
                if let Some(ref sn) = parent_ref.section_name
                    && listener.name != *sn
                {
                    continue;
                }
                if let Some(p) = parent_ref.port
                    && listener.port != p
                {
                    continue;
                }

                // Per-listener namespace filter. A route bound to the parent
                // may only compile onto listeners whose allowedRoutes permit
                // the route's namespace. Without this, a Same/Selector
                // listener would serve cross-namespace routes that the route
                // reconciler accepted against a sibling All/Selector listener.
                // For a ListenerSet parent, `namespaces.from: Same` means the
                // ListenerSet's own namespace, not its Gateway's (matches the
                // route and ListenerSet reconcilers).
                let gateway_ns = match parent_ref.parent_kind {
                    crate::store::ParentKind::Gateway => parent_ref.gateway_namespace.as_str(),
                    crate::store::ParentKind::ListenerSet => ls_map
                        .get(&parent_key)
                        .map(|ls| ls.namespace.as_str())
                        .unwrap_or(parent_ref.gateway_namespace.as_str()),
                };
                let route_ns_labels = store.cached_namespace_labels(&hr.namespace);
                if !crate::reconcilers::http_route::namespace_allowed(
                    &listener.allowed_routes,
                    &hr.namespace,
                    gateway_ns,
                    route_ns_labels.as_ref(),
                ) {
                    continue;
                }

                let listener_hostname_str = listener.hostname.clone().unwrap_or_default();
                let listener_port = listener.port;
                let listener_name = parent_ref
                    .section_name
                    .clone()
                    .unwrap_or_else(|| listener.name.clone());
                let (owner_ns, owner_name) = owner_gateway(
                    &parent_ref.parent_kind,
                    &parent_ref.gateway_namespace,
                    &parent_ref.gateway_name,
                    &ls_map,
                );

                // Effective hosts for THIS listener only (intersect route
                // hostnames with listener hostname, or default to listener
                // hostname when the route has no hostnames, or "*" when both
                // are unrestricted), paired with the originating route hostname
                // for `GatewayRouteHostnameIntersectionPrecedence`.
                let effective_hosts = effective_hostnames(listener, &hr.hostnames);
                if effective_hosts.is_empty() {
                    continue;
                }

                let first = routes.len();
                for rule in &hr.rules {
                    if !parent_ref.accepted && !rule_fails_closed(rule) {
                        continue;
                    }
                    let placeholder = effective_hosts
                        .first()
                        .map(|(h, _)| h.as_str())
                        .unwrap_or("*");
                    let mut base_configs = compile_http_rule(
                        rule,
                        placeholder,
                        &listener_name,
                        listener_port,
                        &listener_hostname_str,
                        store,
                        &hr.namespace,
                        backend_keys,
                    );
                    for rc in base_configs.iter_mut() {
                        rc.gateway_namespace = owner_ns.clone();
                        rc.gateway_name = owner_name.clone();
                    }

                    // Mirror backends may not have been declared as top-level
                    // backendRefs; enforce ReferenceGrant (including grant
                    // revocation) before emitting the mirror or resolving its
                    // endpoints.
                    for rc in base_configs.iter_mut() {
                        rc.mirror_backends.retain(|mb| {
                            let mb_ns = if !mb.service_namespace.is_empty() {
                                mb.service_namespace.as_str()
                            } else {
                                hr.namespace.as_str()
                            };
                            mb_ns == hr.namespace
                                || crate::reconcilers::is_reference_allowed(
                                    &store.reference_grants,
                                    &hr.namespace,
                                    "HTTPRoute",
                                    mb_ns,
                                    "Service",
                                    Some(&mb.service_name),
                                )
                        });
                        for mb in &rc.mirror_backends {
                            let mb_ns = if !mb.service_namespace.is_empty() {
                                mb.service_namespace.clone()
                            } else {
                                hr.namespace.clone()
                            };
                            backend_keys.insert(ServiceKey {
                                namespace: mb_ns,
                                name: mb.service_name.clone(),
                                port: u16::try_from(mb.port).unwrap_or(0),
                            });
                        }
                    }

                    for (host, route_hostname) in &effective_hosts {
                        for rc in &base_configs {
                            let mut route = rc.clone();
                            route.host = host.clone();
                            route.route_hostname = route_hostname.clone();
                            log::debug!(
                                "compiled route host={} route_hostname={} service={} listener_port={} listener_name={} listener_hostname={}",
                                host,
                                route_hostname,
                                route.service_name,
                                listener_port,
                                listener_name,
                                listener_hostname_str
                            );

                            // Cross-namespace grant revocation check
                            if !route.service_name.is_empty() {
                                let backend_ns = if !route.service_namespace.is_empty() {
                                    route.service_namespace.as_str()
                                } else {
                                    rule.backend_refs
                                        .iter()
                                        .find(|b| {
                                            b.name == route.service_name
                                                && b.port as u32 == route.port
                                        })
                                        .map(|b| b.namespace.as_str())
                                        .unwrap_or(&hr.namespace)
                                };
                                if backend_ns != hr.namespace
                                    && !crate::reconcilers::is_reference_allowed(
                                        &store.reference_grants,
                                        &hr.namespace,
                                        "HTTPRoute",
                                        backend_ns,
                                        "Service",
                                        Some(&route.service_name),
                                    )
                                {
                                    route.service_namespace = String::new();
                                    route.service_name = String::new();
                                    route.port = 0;
                                }
                            }
                            routes.push(route);
                        }
                    }
                }
                let gateway = NamespacedName {
                    namespace: owner_ns,
                    name: owner_name,
                };
                if matches_too_large(&hr.rules) {
                    budgets.close(routes, first, gateway, route_key);
                } else {
                    budgets.add(routes, first, gateway, route_key);
                }
            }
        }
    };

    // Compile Routes from gRPC routes. Same per-(parent_ref, listener) model
    // as HTTP so each compiled RouteConfig carries its listener's hostname.
    let compile_grpc_route = |route_key: &NamespacedName,
                              gr: &GRPCRouteState,
                              routes: &mut Vec<RouteConfig>,
                              backend_keys: &mut HashSet<ServiceKey>,
                              budgets: &mut GatewayBudgets| {
        // Track backend keys ONCE per GRPCRoute
        for rule in &gr.rules {
            if has_unresolved_extension_ref(&rule.filters) {
                continue;
            }
            for backend_ref in &rule.backend_refs {
                if backend_ref.name.is_empty() || has_unresolved_extension_ref(&backend_ref.filters)
                {
                    continue;
                }
                let is_cross_ns = backend_ref.namespace != gr.namespace;
                let grant_ok = !is_cross_ns
                    || crate::reconcilers::is_reference_allowed(
                        &store.reference_grants,
                        &gr.namespace,
                        "GRPCRoute",
                        &backend_ref.namespace,
                        "Service",
                        Some(&backend_ref.name),
                    );
                if grant_ok {
                    backend_keys.insert(ServiceKey {
                        namespace: backend_ref.namespace.clone(),
                        name: backend_ref.name.clone(),
                        port: backend_ref.port,
                    });
                }
            }
        }

        // A route that is too large is not accepted, but its rules still deny.
        for parent_ref in gr
            .parent_refs
            .iter()
            .filter(|pr| pr.accepted || pr.reject_reason.as_deref() == Some("UnsupportedValue"))
        {
            let parent_key = NamespacedName {
                namespace: parent_ref.gateway_namespace.clone(),
                name: parent_ref.gateway_name.clone(),
            };
            let parent_listeners: Vec<crate::store::ListenerState> = match parent_ref.parent_kind {
                crate::store::ParentKind::Gateway => match gw_map.get(&parent_key) {
                    Some(gw) => gw.listeners.clone(),
                    None => continue,
                },
                crate::store::ParentKind::ListenerSet => match ls_map.get(&parent_key) {
                    Some(ls) if ls.accepted => ls.listeners.clone(),
                    _ => continue,
                },
            };

            for listener in &parent_listeners {
                if !listener.accepted {
                    continue;
                }
                if !listener.admits_kind(RouteKind::Grpc) {
                    continue;
                }
                if let Some(ref sn) = parent_ref.section_name
                    && listener.name != *sn
                {
                    continue;
                }
                if let Some(p) = parent_ref.port
                    && listener.port != p
                {
                    continue;
                }

                // Per-listener namespace filter (same as HTTPRoute path).
                // For a ListenerSet parent, `namespaces.from: Same` means the
                // ListenerSet's own namespace, not its Gateway's (matches the
                // route and ListenerSet reconcilers).
                let gateway_ns = match parent_ref.parent_kind {
                    crate::store::ParentKind::Gateway => parent_ref.gateway_namespace.as_str(),
                    crate::store::ParentKind::ListenerSet => ls_map
                        .get(&parent_key)
                        .map(|ls| ls.namespace.as_str())
                        .unwrap_or(parent_ref.gateway_namespace.as_str()),
                };
                let route_ns_labels = store.cached_namespace_labels(&gr.namespace);
                if !crate::reconcilers::http_route::namespace_allowed(
                    &listener.allowed_routes,
                    &gr.namespace,
                    gateway_ns,
                    route_ns_labels.as_ref(),
                ) {
                    continue;
                }

                let listener_hostname: String = listener.hostname.clone().unwrap_or_default();
                let listener_port: u16 = listener.port;
                let listener_name = parent_ref
                    .section_name
                    .clone()
                    .unwrap_or_else(|| listener.name.clone());
                let (owner_ns, owner_name) = owner_gateway(
                    &parent_ref.parent_kind,
                    &parent_ref.gateway_namespace,
                    &parent_ref.gateway_name,
                    &ls_map,
                );

                let effective_hosts = effective_hostnames(listener, &gr.hostnames);
                if effective_hosts.is_empty() {
                    continue;
                }

                let first = routes.len();
                for rule in &gr.rules {
                    let rule_unresolved = has_unresolved_extension_ref(&rule.filters);
                    let request_headers = if rule_unresolved {
                        None
                    } else {
                        filters_to_request_header_mutation(&rule.filters)
                    };
                    let response_headers = if rule_unresolved {
                        None
                    } else {
                        filters_to_response_header_mutation(&rule.filters)
                    };

                    // Build weighted backends list (triggered by multiple backends, non-default
                    // weights, or any per-backend filters — same logic as HTTP).
                    let has_backend_filters =
                        rule.backend_refs.iter().any(|b| !b.filters.is_empty());
                    let weighted_backends: Vec<WeightedBackend> = if !rule_unresolved
                        && (rule.backend_refs.len() > 1
                            || rule.backend_refs.iter().any(|b| b.weight != 1)
                            || has_backend_filters)
                    {
                        rule.backend_refs
                            .iter()
                            .map(|b| {
                                let invalid_backend = b.name.is_empty();
                                let grant_revoked = !invalid_backend
                                    && b.namespace != gr.namespace
                                    && !crate::reconcilers::is_reference_allowed(
                                        &store.reference_grants,
                                        &gr.namespace,
                                        "GRPCRoute",
                                        &b.namespace,
                                        "Service",
                                        Some(&b.name),
                                    );
                                let backend_unresolved = has_unresolved_extension_ref(&b.filters);
                                let (
                                    service_namespace,
                                    service_name,
                                    port,
                                    wb_req_headers,
                                    wb_resp_headers,
                                ) = if invalid_backend || grant_revoked || backend_unresolved {
                                    (String::new(), String::new(), 0u32, None, None)
                                } else {
                                    (
                                        b.namespace.clone(),
                                        b.name.clone(),
                                        b.port as u32,
                                        filters_to_request_header_mutation(&b.filters),
                                        filters_to_response_header_mutation(&b.filters),
                                    )
                                };
                                WeightedBackend {
                                    service_name,
                                    service_namespace,
                                    port,
                                    weight: b.weight,
                                    request_headers: wb_req_headers,
                                    response_headers: wb_resp_headers,
                                    unresolved_filter: backend_unresolved,
                                    url_rewrite: None,
                                }
                            })
                            .collect()
                    } else {
                        vec![]
                    };

                    // Gateway API OR semantics: each match entry produces its own RouteConfig.
                    // If there are no match entries, produce one RouteConfig with no match criteria.
                    let match_entries: Vec<_> = if rule.matches.is_empty() {
                        vec![None]
                    } else {
                        rule.matches.iter().map(Some).collect()
                    };

                    for match_entry in &match_entries {
                        let grpc_match = match_entry.map(|m| GrpcRouteMatch {
                            service: m.service.clone().unwrap_or_default(),
                            method: m.method.clone().unwrap_or_default(),
                            match_type: m.match_type.clone(),
                        });

                        let paths: Vec<PathRule> = match_entry
                            .map(|m| {
                                let (path, match_type) = m.path();
                                PathRule {
                                    path,
                                    match_type: match_type.to_string(),
                                }
                            })
                            .into_iter()
                            .collect();

                        let header_matches: Vec<HeaderMatch> = match_entry
                            .map(|m| {
                                m.headers
                                    .iter()
                                    .map(|(name, value, match_type)| HeaderMatch {
                                        name: name.clone(),
                                        value: value.clone(),
                                        match_type: match_type.clone(),
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();

                        for (host, route_hostname) in &effective_hosts {
                            if rule_unresolved {
                                // Unresolved ExtensionRef filter: emit fail-closed RouteConfig
                                // with empty target so the dataplane returns an error instead
                                // of forwarding or falling through to sibling rules.
                                routes.push(RouteConfig {
                                    host: host.clone(),
                                    route_hostname: route_hostname.clone(),
                                    paths: paths.clone(),
                                    service_namespace: String::new(),
                                    service_name: String::new(),
                                    port: 0,
                                    protocol: "GRPC".to_string(),
                                    grpc_match: grpc_match.clone(),
                                    header_matches: header_matches.clone(),
                                    request_headers: None,
                                    response_headers: None,
                                    listener_name: listener_name.clone(),
                                    listener_port: listener_port as u32,
                                    listener_hostname: listener_hostname.clone(),
                                    gateway_namespace: owner_ns.clone(),
                                    gateway_name: owner_name.clone(),
                                    weighted_backends: vec![],
                                    unresolved_filter: true,
                                    ..Default::default()
                                });
                            } else if !weighted_backends.is_empty() {
                                // Multiple weighted backends (or single backend with per-backend
                                // filters): single RouteConfig with weighted_backends
                                let primary = &weighted_backends[0];
                                routes.push(RouteConfig {
                                    host: host.clone(),
                                    route_hostname: route_hostname.clone(),
                                    paths: paths.clone(),
                                    service_namespace: primary.service_namespace.clone(),
                                    service_name: primary.service_name.clone(),
                                    port: primary.port,
                                    protocol: "GRPC".to_string(),
                                    grpc_match: grpc_match.clone(),
                                    header_matches: header_matches.clone(),
                                    request_headers: request_headers.clone(),
                                    response_headers: response_headers.clone(),
                                    listener_name: listener_name.clone(),
                                    listener_port: listener_port as u32,
                                    listener_hostname: listener_hostname.clone(),
                                    gateway_namespace: owner_ns.clone(),
                                    gateway_name: owner_name.clone(),
                                    weighted_backends: weighted_backends.clone(),
                                    ..Default::default()
                                });
                            } else if rule.backend_refs.is_empty() {
                                // No backends — emit route for matching only
                                routes.push(RouteConfig {
                                    host: host.clone(),
                                    route_hostname: route_hostname.clone(),
                                    paths: paths.clone(),
                                    service_namespace: String::new(),
                                    service_name: String::new(),
                                    port: 0,
                                    protocol: "GRPC".to_string(),
                                    grpc_match: grpc_match.clone(),
                                    header_matches: header_matches.clone(),
                                    request_headers: request_headers.clone(),
                                    response_headers: response_headers.clone(),
                                    listener_name: listener_name.clone(),
                                    listener_port: listener_port as u32,
                                    listener_hostname: listener_hostname.clone(),
                                    gateway_namespace: owner_ns.clone(),
                                    gateway_name: owner_name.clone(),
                                    ..Default::default()
                                });
                            } else {
                                // Single backend
                                let backend_ref = &rule.backend_refs[0];
                                // Invalid backend placeholders or cross-namespace refs without a
                                // grant compile to an empty target so the dataplane returns gRPC
                                // UNAVAILABLE.
                                let (svc_ns, svc_name, svc_port) = if backend_ref.name.is_empty()
                                    || (backend_ref.namespace != gr.namespace
                                        && !crate::reconcilers::is_reference_allowed(
                                            &store.reference_grants,
                                            &gr.namespace,
                                            "GRPCRoute",
                                            &backend_ref.namespace,
                                            "Service",
                                            Some(&backend_ref.name),
                                        )) {
                                    (String::new(), String::new(), 0u32)
                                } else {
                                    (
                                        backend_ref.namespace.clone(),
                                        backend_ref.name.clone(),
                                        backend_ref.port as u32,
                                    )
                                };
                                routes.push(RouteConfig {
                                    host: host.clone(),
                                    route_hostname: route_hostname.clone(),
                                    paths: paths.clone(),
                                    service_namespace: svc_ns,
                                    service_name: svc_name,
                                    port: svc_port,
                                    protocol: "GRPC".to_string(),
                                    grpc_match: grpc_match.clone(),
                                    header_matches: header_matches.clone(),
                                    request_headers: request_headers.clone(),
                                    response_headers: response_headers.clone(),
                                    listener_name: listener_name.clone(),
                                    listener_port: listener_port as u32,
                                    listener_hostname: listener_hostname.clone(),
                                    gateway_namespace: owner_ns.clone(),
                                    gateway_name: owner_name.clone(),
                                    ..Default::default()
                                });
                            }
                        }
                    }
                }
                let gateway = NamespacedName {
                    namespace: owner_ns,
                    name: owner_name,
                };
                if matches_too_large(&gr.rules) {
                    budgets.close(routes, first, gateway, route_key);
                } else {
                    budgets.add(routes, first, gateway, route_key);
                }
            }
        }
    };

    // The budget of a Gateway goes to its oldest routes of both kinds. Where two
    // of them match alike, the HTTPRoute comes first.
    let mut budgets = GatewayBudgets::default();
    let mut routes_of_grpc = Vec::new();
    let mut grpc_routes = grpc_routes.iter().peekable();
    for http in http_routes.iter().map(Some).chain([None]) {
        while let Some((key, route)) = grpc_routes.next_if(|(key, route)| {
            http.is_none_or(|(http_key, http_route)| {
                let created = route.creation_timestamp.as_ref();
                let http_created = http_route.creation_timestamp.as_ref();
                cmp_route_age(key, created, http_key, http_created).is_lt()
            })
        }) {
            compile_grpc_route(
                key,
                route,
                &mut routes_of_grpc,
                &mut backend_keys,
                &mut budgets,
            );
        }
        if let Some((key, route)) = http {
            compile_http_route(key, route, &mut routes, &mut backend_keys, &mut budgets);
        }
    }
    routes.append(&mut routes_of_grpc);
    budgets.close_hostnames(&mut routes);

    // Override backend protocol based on Service appProtocol.
    // This handles kubernetes.io/h2c and kubernetes.io/ws from backendRefs.
    for route in &mut routes {
        if route.service_name.is_empty() || route.protocol == "GRPC" {
            continue;
        }
        let backend_ns = if !route.service_namespace.is_empty() {
            Some(route.service_namespace.clone())
        } else {
            backend_ns_index
                .get(&(
                    route.service_name.clone(),
                    u16::try_from(route.port).unwrap_or(0),
                ))
                .cloned()
        };
        if let Some(ns) = backend_ns {
            let key = ServiceKey {
                namespace: ns,
                name: route.service_name.clone(),
                port: u16::try_from(route.port).unwrap_or(0),
            };
            if let Some(app_proto) = store.service_app_protocols.get(&key) {
                match app_proto.as_str() {
                    "kubernetes.io/h2c" => route.protocol = "H2C".to_string(),
                    "kubernetes.io/ws" => route.protocol = "WS".to_string(),
                    "HTTPS" => {
                        // Service declares HTTPS appProtocol — enable upstream TLS
                        // so the proxy attempts TLS even without BackendTLSPolicy.
                        // With verify_cert=true and no custom CA (system CAs only),
                        // the handshake fails → 502. With a valid BackendTLSPolicy,
                        // the dataplane uses the policy's custom CA certs instead.
                        route.upstream_tls = Some(UpstreamTlsConfig {
                            enabled: true,
                            verify_cert: true,
                            sni: route.service_name.clone(),
                        });
                    }
                    _ => {}
                }
            }
        }
    }

    // Compile TLS routes per (accepted parent_ref, matching accepted TLS listener)
    // attachment so routes targeting multiple listeners compute independent
    // hostname intersections and emit one entry per attachment.
    let mut tls_passthrough_routes = Vec::new();
    for (_key, tr) in &tls_routes {
        // Listener names are unique only within their parent.
        let mut seen_listeners: std::collections::HashSet<(ParentKind, NamespacedName, &str)> =
            std::collections::HashSet::new();
        let route_ns_labels = store.cached_namespace_labels(&tr.namespace);
        let backends = l4_backends(store, RouteKind::Tls, &tr.namespace, &tr.backend_refs);

        for parent_ref in tr.parent_refs.iter().filter(|pr| pr.accepted) {
            let parent_kind = parent_ref.parent_kind;
            let parent_key = NamespacedName {
                namespace: parent_ref.gateway_namespace.clone(),
                name: parent_ref.gateway_name.clone(),
            };
            let (listeners, gateway, owner_kind) = match parent_kind {
                ParentKind::Gateway => match gw_map.get(&parent_key) {
                    Some(gw) => (&gw.listeners, &parent_key, "Gateway"),
                    None => continue,
                },
                ParentKind::ListenerSet => match ls_map.get(&parent_key) {
                    Some(ls) if ls.accepted && gw_map.contains_key(&ls.parent_gateway) => {
                        (&ls.listeners, &ls.parent_gateway, "ListenerSet")
                    }
                    _ => continue,
                },
            };

            for listener in listeners.iter().filter(|l| {
                crate::reconcilers::tls_route::tls_listener_allows_route(
                    l,
                    parent_ref.section_name.as_deref(),
                    parent_ref.port,
                    &tr.namespace,
                    &parent_key.namespace,
                    route_ns_labels.as_ref(),
                    &tr.hostnames,
                )
            }) {
                let Some(entry) = compile_tls_route_entry(
                    tr,
                    &backends,
                    listener,
                    (owner_kind, &parent_key.namespace),
                    gateway,
                    parent_ref.section_name.as_deref(),
                    &mut listener_certs,
                ) else {
                    continue;
                };
                if !seen_listeners.insert((parent_kind, parent_key.clone(), &listener.name)) {
                    continue;
                }
                backend_keys.extend(service_keys(&backends));
                tls_passthrough_routes.push(entry);
            }
        }
    }

    let tcp_proxy_routes = compile_l4_routes(
        RouteKind::Tcp,
        &tcp_routes,
        &gw_map,
        store,
        &mut backend_keys,
    );
    let udp_proxy_routes = compile_l4_routes(
        RouteKind::Udp,
        &udp_routes,
        &gw_map,
        store,
        &mut backend_keys,
    );

    // Compile BackendGroups from endpoints.
    // Service ports (from HTTPRoute backendRefs) may differ from target ports
    // (from EndpointSlice): `backend_endpoints` translates.
    let mut backends = Vec::new();
    // One snapshot, so that all backends are compiled from the same policies.
    let btls_policies: Vec<_> = store
        .backend_tls_policies
        .iter()
        .map(|e| (e.key().clone(), e.value().clone()))
        .collect();
    // A headless Service can be without ports, and has those of its endpoints.
    // Only a key that is no port of its Service asks which ones have ports.
    let services_with_ports: LazyCell<HashSet<(String, String)>, _> = LazyCell::new(|| {
        let ports = store.service_port_map.iter();
        ports
            .map(|port| (port.key().namespace.clone(), port.key().name.clone()))
            .collect()
    });
    for key in &backend_keys {
        let endpoints = store.backend_endpoints(key).or_else(|| {
            let endpoints = store.endpoints.get(key).map(|found| found.clone())?;
            let service = (key.namespace.clone(), key.name.clone());
            (!services_with_ports.contains(&service)).then_some(endpoints)
        });
        let service_exists = endpoints.is_some();

        // Look up the BackendTLSPolicy that has this Service: one with a
        // sectionName that is this port's name before one for the whole
        // Service, then by age (GEP-713). If its CA is missing or not allowed,
        // BackendTlsConfig { invalid: true, .. } makes the dataplane fail closed
        // rather than downgrade to plaintext or fall back to another policy.
        let port_name = store.service_port_names.get(key).map(|v| v.value().clone());
        let policy_for = |section: Option<&str>| {
            btls_policies
                .iter()
                .filter(|(_, policy)| {
                    policy.targets.iter().any(|t| {
                        t.namespace == key.namespace
                            && t.name == key.name
                            && t.section_name.as_deref() == section
                    })
                })
                .reduce(|best, next| {
                    let (a, b) = (&best.1.creation_timestamp, &next.1.creation_timestamp);
                    if is_policy_winner(a, &best.0, b, &next.0) {
                        best
                    } else {
                        next
                    }
                })
        };
        let backend_tls = port_name
            .as_deref()
            .and_then(|name| policy_for(Some(name)))
            .or_else(|| policy_for(None))
            .map(|(_, p)| BackendTlsConfig {
                ca_cert_pem: p.ca_cert_pem.clone(),
                hostname: p.hostname.clone(),
                subject_alt_names: p
                    .subject_alt_names
                    .iter()
                    .map(|san| SubjectAltName {
                        r#type: san.san_type.clone(),
                        value: san.value.clone(),
                    })
                    .collect(),
                invalid: !p.refs_resolved,
            });
        #[cfg(all(test, not(coverage)))]
        let backend_tls = backend_tls.map(|tls| BackendTlsConfig {
            invalid: tls.invalid
                && !crate::esr_model::mutations::policy_with_precedence_counts_as_valid(),
            ..tls
        });

        backends.push(BackendGroup {
            service_name: key.name.clone(),
            port: key.port as u32,
            endpoints: endpoints.unwrap_or_default(),
            backend_tls,
            service_namespace: key.namespace.clone(),
            service_exists,
        });
    }

    // Collect all TLS Passthrough listener hostnames for SNI rejection.
    // If the SNI matches a listener hostname but no passthrough route exists,
    // the connection should be rejected (not forwarded to the HTTPS service for termination).
    let mut tls_passthrough_listener_hostnames = Vec::new();
    for (_key, gw) in &gateways {
        for listener in &gw.listeners {
            if listener.accepted
                && listener.protocol == "TLS"
                && let Some(ref hostname) = listener.hostname
            {
                tls_passthrough_listener_hostnames.push(hostname.clone());
            }
        }
    }

    let (gateway_tls_crypto_policies, snapshot_withheld) =
        compile_gateway_tls_crypto_policies_with_withheld(store, &gateways);
    let config = CompiledConfig {
        schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
        version,
        routes,
        backends,
        listeners,
        tls_passthrough_routes,
        tcp_proxy_routes,
        udp_proxy_routes,
        tls_passthrough_listener_hostnames,
        gateway_backend_tls: compile_gateway_backend_tls(store, &gateways),
        gateway_tls_crypto_policies,
        ..Default::default()
    };
    #[cfg(all(test, not(coverage)))]
    let mut config = config;
    #[cfg(all(test, not(coverage)))]
    if crate::esr_model::mutations::corrupt_compiled_config_on_non_fresh()
        && !crate::esr_model::mutations::compiling_fresh_oracle()
    {
        config.tcp_proxy_routes.clear();
    }
    (config, snapshot_withheld)
}

/// TCPRoutes or UDPRoutes (`route_kind`) into L4 proxy routes: one entry per
/// (accepted parentRef × matching listener that permits the kind and the
/// route's namespace). A parentRef with neither sectionName nor port attaches
/// to every such listener on the Gateway: the reconciler accepts it if one
/// listener admits the route, so each listener is asked here. When several
/// routes bind the same listener only the oldest (creationTimestamp, then
/// name) is programmed — the Gateway API conflict rule — but every backend of
/// every route is still resolved so the winner switches cleanly if the older
/// route disappears. A backend that the route may not use now has no target
/// and keeps its weight.
fn compile_l4_routes(
    route_kind: RouteKind,
    routes: &[(NamespacedName, L4RouteState)],
    gw_map: &HashMap<NamespacedName, GatewayState>,
    store: &ConfigStore,
    backend_keys: &mut std::collections::HashSet<ServiceKey>,
) -> Vec<L4ProxyRoute> {
    struct Candidate<'a> {
        listener_key: (String, String, String),
        listener_port: u32,
        created: Option<Time>,
        route_name: String,
        backends: &'a [WeightedBackend],
    }
    let mut candidates: Vec<Candidate> = Vec::new();
    // The grants are read once for each backend of each route, so that the
    // keys and the targets of one compile agree.
    let backends: Vec<Vec<WeightedBackend>> = routes
        .iter()
        .map(|(_, tr)| l4_backends(store, route_kind, &tr.namespace, &tr.backend_refs))
        .collect();
    for ((key, tr), backends) in routes.iter().zip(&backends) {
        backend_keys.extend(service_keys(backends));
        let route_ns_labels = store.cached_namespace_labels(&tr.namespace);
        for pr in tr.parent_refs.iter().filter(|pr| pr.accepted) {
            let gw_key = NamespacedName {
                namespace: pr.gateway_namespace.clone(),
                name: pr.gateway_name.clone(),
            };
            let Some(gw) = gw_map.get(&gw_key) else {
                continue;
            };
            for l in gw.listeners.iter().filter(|l| {
                let named = l.admits_kind(route_kind)
                    && l.accepted
                    && pr.section_name.as_deref().is_none_or(|sn| sn == l.name)
                    && pr.port.is_none_or(|p| p == l.port);
                if !named {
                    return false;
                }
                #[cfg(all(test, not(coverage)))]
                if crate::esr_model::mutations::l4_compile_ignores_listener_namespaces() {
                    return true;
                }
                crate::reconcilers::http_route::namespace_allowed(
                    &l.allowed_routes,
                    &tr.namespace,
                    &gw.namespace,
                    route_ns_labels.as_ref(),
                )
            }) {
                candidates.push(Candidate {
                    listener_key: (gw.namespace.clone(), gw.name.clone(), l.name.clone()),
                    listener_port: l.port as u32,
                    created: tr.creation_timestamp.clone(),
                    route_name: key.name.clone(),
                    backends,
                });
            }
        }
    }
    // Oldest first; routes without a timestamp sort last.
    candidates.sort_by(|a, b| {
        a.listener_key
            .cmp(&b.listener_key)
            .then_with(|| match (&a.created, &b.created) {
                (Some(x), Some(y)) => x.0.cmp(&y.0),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => std::cmp::Ordering::Equal,
            })
            .then_with(|| a.route_name.cmp(&b.route_name))
    });
    candidates.dedup_by(|later, earlier| later.listener_key == earlier.listener_key);
    candidates
        .into_iter()
        .filter_map(|c| {
            let first = c.backends.first()?;
            let (backend_service, backend_port) = (first.service_name.clone(), first.port);
            c.backends
                .iter()
                .any(|b| !b.service_name.is_empty())
                .then(|| L4ProxyRoute {
                    backend_service,
                    backend_port,
                    listener_name: c.listener_key.2.clone(),
                    listener_port: c.listener_port,
                    gateway_namespace: c.listener_key.0.clone(),
                    gateway_name: c.listener_key.1.clone(),
                    backends: c.backends.to_vec(),
                })
        })
        .collect()
}

/// Compute effective hostnames for an HTTPRoute by intersecting route hostnames
/// with the hostnames of each bound listener. This enforces listener hostname
/// isolation per the Gateway API spec.
///
/// Rules:
/// - Listener `*.example.com` + route `foo.example.com` → `foo.example.com`
/// - Listener `*.example.com` + route `*.sub.example.com` → `*.sub.example.com`
/// - Listener `foo.example.com` + route `*.example.com` → `foo.example.com`
/// - Listener unset + route hostname → route hostname
/// - Listener hostname + route unset → listener hostname
/// - Both unset → `*`
///
/// Shared helper: collect listener hostnames from parent refs, filtered by protocol.
#[cfg(test)]
fn collect_listener_hostnames(
    parent_refs: &[crate::store::ParentRefState],
    gw_map: &HashMap<NamespacedName, GatewayState>,
    protocol_filter: &[&str],
) -> Vec<Option<String>> {
    let mut listener_hostnames: Vec<Option<String>> = Vec::new();
    for pref in parent_refs {
        if !pref.accepted {
            continue;
        }
        let gw_key = NamespacedName {
            namespace: pref.gateway_namespace.clone(),
            name: pref.gateway_name.clone(),
        };
        if let Some(gw) = gw_map.get(&gw_key) {
            for listener in &gw.listeners {
                if !listener.accepted {
                    continue;
                }
                if let Some(ref sn) = pref.section_name
                    && listener.name != *sn
                {
                    continue;
                }
                if let Some(requested_port) = pref.port
                    && listener.port != requested_port
                {
                    continue;
                }
                if !protocol_filter.iter().any(|p| listener.protocol == *p) {
                    continue;
                }
                listener_hostnames.push(listener.hostname.clone());
            }
        }
    }
    listener_hostnames
}

/// Deterministic route age comparator: oldest creationTimestamp first,
/// missing timestamps ordered after populated ones, ties broken by
/// namespace/name ascending.
fn cmp_route_age(
    a_key: &NamespacedName,
    a_ts: Option<&Time>,
    b_key: &NamespacedName,
    b_ts: Option<&Time>,
) -> std::cmp::Ordering {
    match (a_ts, b_ts) {
        (Some(at), Some(bt)) => at.0.cmp(&bt.0),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    }
    .then_with(|| a_key.namespace.cmp(&b_key.namespace))
    .then_with(|| a_key.name.cmp(&b_key.name))
}

/// The hostnames that a listener serves for a route, each with the hostname of
/// the route that it comes from.
pub(crate) fn effective_hostnames(
    listener: &crate::store::ListenerState,
    route_hostnames: &[String],
) -> Vec<(String, String)> {
    compute_effective_hostnames_with_source(
        std::slice::from_ref(&listener.hostname),
        route_hostnames,
    )
}

/// Shared helper: compute effective hostnames by intersecting route hostnames
/// with listener hostnames, tracking the originating (most specific) route
/// hostname for each effective hostname (`GatewayRouteHostnameIntersectionPrecedence`).
fn compute_effective_hostnames_with_source(
    listener_hostnames: &[Option<String>],
    route_hostnames: &[String],
) -> Vec<(String, String)> {
    use crate::reconcilers::intersect_hostnames;

    if listener_hostnames.is_empty() {
        return Vec::new();
    }

    // Ordered BTreeMap preserves deterministic order for config fingerprinting
    // and keeps the most specific originating route hostname when two route
    // hostnames on the same route intersect to the same effective hostname.
    let mut effective: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    let mut insert_candidate = |host: String, source: String| match effective.entry(host) {
        std::collections::btree_map::Entry::Vacant(v) => {
            v.insert(source);
        }
        std::collections::btree_map::Entry::Occupied(mut o) => {
            if minkgw_types::route_hostname_specificity(&source)
                > minkgw_types::route_hostname_specificity(o.get())
            {
                o.insert(source);
            }
        }
    };

    for listener_hostname in listener_hostnames {
        match listener_hostname {
            None => {
                if route_hostnames.is_empty() {
                    insert_candidate("*".to_string(), "*".to_string());
                } else {
                    for rh in route_hostnames {
                        let lc = rh.to_ascii_lowercase();
                        insert_candidate(lc.clone(), lc);
                    }
                }
            }
            Some(lh) => {
                if route_hostnames.is_empty() {
                    insert_candidate(lh.to_ascii_lowercase(), "*".to_string());
                } else {
                    for rh in route_hostnames {
                        if let Some(result) = intersect_hostnames(lh, rh) {
                            insert_candidate(result, rh.to_ascii_lowercase());
                        }
                    }
                }
            }
        }
    }

    effective.into_iter().collect()
}

/// Effective hostnames for an HTTPRoute across all its accepted HTTP/HTTPS
/// parents. The compile path now works per (parent, listener) pair; this
/// aggregate form remains for the hostname-intersection unit tests.
#[cfg(test)]
fn compute_effective_hostnames(
    hr: &HTTPRouteState,
    gw_map: &HashMap<NamespacedName, GatewayState>,
) -> Vec<String> {
    let listener_hostnames =
        collect_listener_hostnames(&hr.parent_refs, gw_map, &["HTTP", "HTTPS"]);
    compute_effective_hostnames_with_source(&listener_hostnames, &hr.hostnames)
        .into_iter()
        .map(|(h, _)| h)
        .collect()
}

fn has_unresolved_extension_ref(filters: &[HTTPFilterState]) -> bool {
    filters.iter().any(|f| {
        matches!(
            f,
            HTTPFilterState::UnresolvedExtensionRef | HTTPFilterState::MatchesTooLarge
        )
    })
}

/// Compile a single HTTPRoute rule into RouteConfig entries.
///
/// Convert a RequestHeaderModifier filter state into a HeaderMutation proto.
fn filters_to_request_header_mutation(filters: &[HTTPFilterState]) -> Option<HeaderMutation> {
    for filter in filters {
        if let HTTPFilterState::RequestHeaderModifier { add, set, remove } = filter {
            return Some(HeaderMutation {
                add: add.iter().cloned().collect(),
                set: set.iter().cloned().collect(),
                remove: remove.clone(),
            });
        }
    }
    None
}

/// Convert a ResponseHeaderModifier filter state into a HeaderMutation proto.
fn filters_to_response_header_mutation(filters: &[HTTPFilterState]) -> Option<HeaderMutation> {
    for filter in filters {
        if let HTTPFilterState::ResponseHeaderModifier { add, set, remove } = filter {
            return Some(HeaderMutation {
                add: add.iter().cloned().collect(),
                set: set.iter().cloned().collect(),
                remove: remove.clone(),
            });
        }
    }
    None
}

/// Convert a URLRewrite filter state into a UrlRewriteFilter proto.
fn filters_to_url_rewrite(filters: &[HTTPFilterState]) -> Option<UrlRewriteFilter> {
    for filter in filters {
        if let HTTPFilterState::URLRewrite {
            hostname,
            path,
            path_type,
        } = filter
        {
            return Some(UrlRewriteFilter {
                hostname: hostname.clone().unwrap_or_default(),
                path: path.clone().unwrap_or_default(),
                path_type: path_type.clone().unwrap_or_default(),
            });
        }
    }
    None
}

fn compile_external_auth_filter(
    ea: &crate::store::ExternalAuthFilterState,
    owner_kind: &str,
    owner_namespace: &str,
    store: &ConfigStore,
    backend_keys: &mut std::collections::HashSet<ServiceKey>,
) -> ExternalAuthConfig {
    if ea.fail_closed_invalid || ea.service_name.is_empty() || ea.port == 0 {
        return ExternalAuthConfig {
            fail_closed_invalid: true,
            ..Default::default()
        };
    }
    if ea.service_namespace != owner_namespace
        && !crate::reconcilers::is_reference_allowed(
            &store.reference_grants,
            owner_namespace,
            owner_kind,
            &ea.service_namespace,
            "Service",
            Some(&ea.service_name),
        )
    {
        return ExternalAuthConfig {
            fail_closed_invalid: true,
            ..Default::default()
        };
    }
    backend_keys.insert(ServiceKey {
        namespace: ea.service_namespace.clone(),
        name: ea.service_name.clone(),
        port: ea.port,
    });
    ExternalAuthConfig {
        protocol: ea.protocol.clone(),
        service_namespace: ea.service_namespace.clone(),
        service_name: ea.service_name.clone(),
        port: ea.port as u32,
        allowed_request_headers: ea.allowed_request_headers.clone(),
        allowed_response_headers: ea.allowed_response_headers.clone(),
        http_path_prefix: ea.http_path_prefix.clone().unwrap_or_default(),
        forward_body_max_size: ea.forward_body_max_size.unwrap_or(0),
        fail_closed_invalid: false,
    }
}

/// Whether a filter of the rule makes the dataplane answer its requests with an error.
fn rule_fails_closed(rule: &HTTPRouteRuleState) -> bool {
    rule.filters.iter().any(|f| match f {
        HTTPFilterState::ExternalAuth(ea) => ea.fail_closed_invalid,
        HTTPFilterState::UnresolvedExtensionRef | HTTPFilterState::MatchesTooLarge => true,
        _ => false,
    }) || rule.backend_refs.iter().any(|b| {
        b.filters
            .iter()
            .any(|f| matches!(f, HTTPFilterState::ExternalAuth(_)))
    })
}

/// Gateway API spec: multiple match entries within a rule's `matches` array
/// are OR'd — each match entry produces its own RouteConfig(s). Multiple
/// fields within a single match entry (path + headers + method + query params)
/// are AND'd within that RouteConfig.
#[allow(clippy::too_many_arguments)]
fn compile_http_rule(
    rule: &HTTPRouteRuleState,
    default_host: &str,
    listener_name: &str,
    listener_port: u16,
    listener_hostname: &str,
    store: &ConfigStore,
    route_namespace: &str,
    backend_keys: &mut std::collections::HashSet<ServiceKey>,
) -> Vec<RouteConfig> {
    let mut result = Vec::new();

    // Process filters (shared across all match entries)
    let mut request_headers: Option<HeaderMutation> = None;
    let mut response_headers: Option<HeaderMutation> = None;
    let mut redirect: Option<RedirectFilter> = None;
    let mut url_rewrite: Option<UrlRewriteFilter> = None;
    let mut mirror_backends: Vec<MirrorBackend> = Vec::new();
    let mut cors: Option<CorsConfig> = None;
    let mut rule_has_unresolved_filter = false;
    let mut external_auth_filters: Vec<ExternalAuthConfig> = Vec::new();

    for filter in &rule.filters {
        match filter {
            HTTPFilterState::RequestHeaderModifier { add, set, remove } => {
                let mut add_map = std::collections::HashMap::new();
                for (k, v) in add.iter() {
                    add_map.insert(k.clone(), v.clone());
                }
                let mut set_map = std::collections::HashMap::new();
                for (k, v) in set.iter() {
                    set_map.insert(k.clone(), v.clone());
                }
                request_headers = Some(HeaderMutation {
                    add: add_map,
                    set: set_map,
                    remove: remove.clone(),
                });
            }
            HTTPFilterState::ResponseHeaderModifier { add, set, remove } => {
                let mut add_map = std::collections::HashMap::new();
                for (k, v) in add.iter() {
                    add_map.insert(k.clone(), v.clone());
                }
                let mut set_map = std::collections::HashMap::new();
                for (k, v) in set.iter() {
                    set_map.insert(k.clone(), v.clone());
                }
                response_headers = Some(HeaderMutation {
                    add: add_map,
                    set: set_map,
                    remove: remove.clone(),
                });
            }
            HTTPFilterState::RequestRedirect {
                scheme,
                hostname,
                port,
                path,
                path_type,
                status_code,
            } => {
                redirect = Some(RedirectFilter {
                    scheme: scheme.clone().unwrap_or_default(),
                    hostname: hostname.clone().unwrap_or_default(),
                    port: port.unwrap_or(0) as u32,
                    path: path.clone().unwrap_or_default(),
                    path_type: path_type.clone().unwrap_or_default(),
                    status_code: *status_code as u32,
                });
            }
            HTTPFilterState::URLRewrite {
                hostname,
                path,
                path_type,
            } => {
                url_rewrite = Some(UrlRewriteFilter {
                    hostname: hostname.clone().unwrap_or_default(),
                    path: path.clone().unwrap_or_default(),
                    path_type: path_type.clone().unwrap_or_default(),
                });
            }
            HTTPFilterState::RequestMirror {
                backend,
                numerator,
                denominator,
            } => {
                mirror_backends.push(MirrorBackend {
                    service_namespace: backend.namespace.clone(),
                    service_name: backend.name.clone(),
                    port: backend.port as u32,
                    numerator: *numerator,
                    denominator: *denominator,
                });
            }
            HTTPFilterState::CORS {
                allow_origins,
                allow_methods,
                allow_headers,
                expose_headers,
                allow_credentials,
                max_age,
            } => {
                cors = Some(CorsConfig {
                    allow_origins: allow_origins.clone(),
                    allow_methods: allow_methods.clone(),
                    allow_headers: allow_headers.clone(),
                    expose_headers: expose_headers.clone(),
                    allow_credentials: *allow_credentials,
                    max_age: max_age.unwrap_or(0),
                });
            }
            HTTPFilterState::UnresolvedExtensionRef | HTTPFilterState::MatchesTooLarge => {
                rule_has_unresolved_filter = true;
            }
            HTTPFilterState::ExternalAuth(ea) => {
                external_auth_filters.push(compile_external_auth_filter(
                    ea,
                    "HTTPRoute",
                    route_namespace,
                    store,
                    backend_keys,
                ));
            }
        }
    }

    if rule.backend_refs.iter().any(|b| {
        b.filters
            .iter()
            .any(|f| matches!(f, HTTPFilterState::ExternalAuth(_)))
    }) && !external_auth_filters.iter().any(|f| f.fail_closed_invalid)
    {
        external_auth_filters.push(ExternalAuthConfig {
            fail_closed_invalid: true,
            ..Default::default()
        });
    }

    // Build weighted backends list (triggered by multiple backends, non-default weights,
    // or any per-backend filters)
    let has_backend_filters = rule.backend_refs.iter().any(|b| !b.filters.is_empty());
    let weighted_backends: Vec<WeightedBackend> = if !rule_has_unresolved_filter
        && (rule.backend_refs.len() > 1
            || rule.backend_refs.iter().any(|b| b.weight != 1)
            || has_backend_filters)
    {
        rule.backend_refs
            .iter()
            .map(|b| {
                if has_unresolved_extension_ref(&b.filters) {
                    WeightedBackend {
                        service_namespace: String::new(),
                        service_name: String::new(),
                        port: 0,
                        weight: b.weight,
                        request_headers: None,
                        response_headers: None,
                        unresolved_filter: true,
                        url_rewrite: None,
                    }
                } else if b.name.is_empty()
                    || (b.namespace != route_namespace
                        && !crate::reconcilers::is_reference_allowed(
                            &store.reference_grants,
                            route_namespace,
                            "HTTPRoute",
                            &b.namespace,
                            "Service",
                            Some(&b.name),
                        ))
                {
                    // Invalid backend: no target, but it keeps its weight.
                    WeightedBackend {
                        weight: b.weight,
                        ..Default::default()
                    }
                } else {
                    WeightedBackend {
                        service_namespace: b.namespace.clone(),
                        service_name: b.name.clone(),
                        port: b.port as u32,
                        weight: b.weight,
                        request_headers: filters_to_request_header_mutation(&b.filters),
                        response_headers: filters_to_response_header_mutation(&b.filters),
                        unresolved_filter: false,
                        url_rewrite: filters_to_url_rewrite(&b.filters),
                    }
                }
            })
            .collect()
    } else {
        vec![]
    };

    // Timeouts from rule state
    let request_timeout_ms = rule.request_timeout_ms.unwrap_or(0);
    let backend_request_timeout_ms = rule.backend_request_timeout_ms.unwrap_or(0);
    // Rule-level retry (`HTTPRouteRetry`): attempts bound the retries, codes
    // say which upstream statuses trigger one.
    let (max_retries, retry_codes): (u32, Vec<u32>) = rule
        .retry
        .as_ref()
        .map(|r| (r.attempts, r.codes.iter().map(|c| u32::from(*c)).collect()))
        .unwrap_or_default();
    let retry_backoff_ms = rule
        .retry
        .as_ref()
        .and_then(|r| r.backoff_ms)
        .unwrap_or_default();

    // Gateway API OR semantics: each match entry produces its own RouteConfig(s).
    // If there are no match entries, produce one RouteConfig with no match criteria.
    let match_entries: Vec<_> = if rule.matches.is_empty() {
        // No matches: single entry with no criteria
        vec![None]
    } else {
        rule.matches.iter().map(Some).collect()
    };

    for match_entry in &match_entries {
        // Extract per-match-entry fields
        let paths: Vec<PathRule> = match_entry
            .and_then(|m| {
                m.path.as_ref().map(|(path, match_type)| PathRule {
                    path: path.clone(),
                    match_type: match_type.clone(),
                })
            })
            .into_iter()
            .collect();

        let header_matches: Vec<HeaderMatch> = match_entry
            .map(|m| {
                m.headers
                    .iter()
                    .map(|(name, value, match_type)| HeaderMatch {
                        name: name.clone(),
                        value: value.clone(),
                        match_type: match_type.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default();

        let method_match = match_entry
            .and_then(|m| m.method.clone())
            .unwrap_or_default();

        let query_param_matches: Vec<QueryParamMatch> = match_entry
            .map(|m| {
                m.query_params
                    .iter()
                    .map(|(name, value, match_type)| QueryParamMatch {
                        name: name.clone(),
                        value: value.clone(),
                        match_type: match_type.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default();

        if rule_has_unresolved_filter {
            result.push(RouteConfig {
                host: default_host.to_string(),
                paths: paths.clone(),
                service_namespace: String::new(),
                service_name: String::new(),
                port: 0,
                protocol: "HTTP".to_string(),
                header_matches: header_matches.clone(),
                method_match: method_match.clone(),
                query_param_matches: query_param_matches.clone(),
                request_headers: None,
                response_headers: None,
                redirect: None,
                url_rewrite: None,
                listener_name: listener_name.to_string(),
                listener_port: listener_port as u32,
                listener_hostname: listener_hostname.to_string(),
                mirror_backends: vec![],
                weighted_backends: vec![],
                request_timeout_ms,
                backend_request_timeout_ms,
                max_retries,
                retry_codes: retry_codes.clone(),
                retry_backoff_ms,
                cors: None,
                unresolved_filter: true,
                external_auth_filters: external_auth_filters.clone(),
                ..Default::default()
            });
            continue;
        }

        // When there are multiple weighted backends, emit a single RouteConfig
        // using the first valid backend as primary. The data plane uses
        // weighted_backends for traffic splitting, but the primary's appProtocol
        // for the transport of the whole rule.
        if let Some(first) = weighted_backends.first() {
            let primary = weighted_backends
                .iter()
                .find(|b| !b.service_name.is_empty())
                .unwrap_or(first);
            result.push(RouteConfig {
                host: default_host.to_string(),
                paths: paths.clone(),
                service_namespace: primary.service_namespace.clone(),
                service_name: primary.service_name.clone(),
                port: primary.port,
                protocol: "HTTP".to_string(),
                header_matches: header_matches.clone(),
                method_match: method_match.clone(),
                query_param_matches: query_param_matches.clone(),
                request_headers: request_headers.clone(),
                response_headers: response_headers.clone(),
                redirect: redirect.clone(),
                url_rewrite: url_rewrite.clone(),
                listener_name: listener_name.to_string(),
                listener_port: listener_port as u32,
                listener_hostname: listener_hostname.to_string(),
                mirror_backends: mirror_backends.clone(),
                weighted_backends: weighted_backends.clone(),
                request_timeout_ms,
                backend_request_timeout_ms,
                max_retries,
                retry_codes: retry_codes.clone(),
                retry_backoff_ms,
                cors: cors.clone(),
                external_auth_filters: external_auth_filters.clone(),
                ..Default::default()
            });
        } else if rule.backend_refs.is_empty() {
            // Redirect-only (or filter-only) rules have no backends.
            // Emit a single RouteConfig with empty service_name so the
            // data plane can still match the route and execute the filter.
            result.push(RouteConfig {
                host: default_host.to_string(),
                paths: paths.clone(),
                service_namespace: String::new(),
                service_name: String::new(),
                port: 0,
                protocol: "HTTP".to_string(),
                header_matches: header_matches.clone(),
                method_match: method_match.clone(),
                query_param_matches: query_param_matches.clone(),
                request_headers: request_headers.clone(),
                response_headers: response_headers.clone(),
                redirect: redirect.clone(),
                url_rewrite: url_rewrite.clone(),
                listener_name: listener_name.to_string(),
                listener_port: listener_port as u32,
                listener_hostname: listener_hostname.to_string(),
                mirror_backends: mirror_backends.clone(),
                weighted_backends: vec![],
                request_timeout_ms,
                backend_request_timeout_ms,
                max_retries,
                retry_codes: retry_codes.clone(),
                retry_backoff_ms,
                cors: cors.clone(),
                external_auth_filters: external_auth_filters.clone(),
                ..Default::default()
            });
        } else {
            for backend_ref in &rule.backend_refs {
                result.push(RouteConfig {
                    host: default_host.to_string(),
                    paths: paths.clone(),
                    service_namespace: backend_ref.namespace.clone(),
                    service_name: backend_ref.name.clone(),
                    port: backend_ref.port as u32,
                    protocol: "HTTP".to_string(),
                    header_matches: header_matches.clone(),
                    method_match: method_match.clone(),
                    query_param_matches: query_param_matches.clone(),
                    request_headers: request_headers.clone(),
                    response_headers: response_headers.clone(),
                    redirect: redirect.clone(),
                    url_rewrite: url_rewrite.clone(),
                    listener_name: listener_name.to_string(),
                    listener_port: listener_port as u32,
                    listener_hostname: listener_hostname.to_string(),
                    mirror_backends: mirror_backends.clone(),
                    weighted_backends: vec![],
                    request_timeout_ms,
                    backend_request_timeout_ms,
                    max_retries,
                    retry_codes: retry_codes.clone(),
                    retry_backoff_ms,
                    cors: cors.clone(),
                    external_auth_filters: external_auth_filters.clone(),
                    ..Default::default()
                });
            }
        }
    }

    result
}

/// Compute a fingerprint for a CompiledConfig.
///
/// Order-sensitive for precedence-ordered route collections (`routes` and
/// `tls_passthrough_routes`) so creationTimestamp/tie-break flips always publish
/// an updated config. So are the HTTPS listeners on one port of a Gateway, where
/// the first of two with the same hostname provides the certificate. It remains
/// order-independent (wrapping-add) for unordered collections (`backends`, all
/// other `listeners`, `tcp_proxy_routes`,
/// `udp_proxy_routes`, `tls_passthrough_listener_hostnames`,
/// `gateway_backend_tls`).
pub(crate) fn config_fingerprint(config: &CompiledConfig) -> u64 {
    use prost::Message;
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    fn hash_bytes(bytes: &[u8]) -> u64 {
        let mut h = DefaultHasher::new();
        bytes.hash(&mut h);
        h.finish()
    }

    fn hash_msg<M: Message>(msg: &M) -> u64 {
        hash_bytes(&msg.encode_to_vec())
    }

    fn hash_ordered_msgs<M: Message>(tag: &[u8], msgs: &[M]) -> u64 {
        let mut h = DefaultHasher::new();
        tag.hash(&mut h);
        msgs.len().hash(&mut h);
        for msg in msgs {
            msg.encode_to_vec().hash(&mut h);
        }
        h.finish()
    }

    let mut fp: u64 = 0;
    fp = fp.wrapping_add(hash_ordered_msgs(b"routes", &config.routes));
    for b in &config.backends {
        fp = fp.wrapping_add(hash_msg(b));
    }
    let mut https_ports: BTreeMap<_, DefaultHasher> = BTreeMap::new();
    for l in &config.listeners {
        if l.protocol == "HTTPS" {
            l.encode_to_vec().hash(
                https_ports
                    .entry((&l.gateway_namespace, &l.gateway_name, l.port))
                    .or_default(),
            );
        } else {
            fp = fp.wrapping_add(hash_msg(l));
        }
    }
    for port in https_ports.values() {
        fp = fp.wrapping_add(port.finish());
    }
    fp = fp.wrapping_add(hash_ordered_msgs(
        b"tls_passthrough_routes",
        &config.tls_passthrough_routes,
    ));
    for t in &config.tcp_proxy_routes {
        fp = fp.wrapping_add(hash_msg(t));
    }
    for t in &config.udp_proxy_routes {
        fp = fp.wrapping_add(hash_msg(t));
    }
    for h in &config.tls_passthrough_listener_hostnames {
        fp = fp.wrapping_add(hash_bytes(h.as_bytes()));
    }
    for g in &config.gateway_backend_tls {
        fp = fp.wrapping_add(hash_msg(g));
    }
    for p in &config.gateway_tls_crypto_policies {
        fp = fp.wrapping_add(hash_msg(p));
    }
    fp
}

/// Quiet period: after a write the loop waits this long for more writes before
/// compiling, so a burst arriving a few milliseconds apart compiles once while a
/// single change still propagates in about this time.
pub const COMPILE_QUIET: Duration = Duration::from_millis(2);
/// Cap on how long writes can keep extending the quiet period: under
/// continuous churn the loop compiles at least this often.
pub const COMPILE_DEBOUNCE: Duration = Duration::from_millis(100);

/// Compilation loop: wakes on `change_notify`, waits until writes have been
/// quiet for `COMPILE_QUIET` (at most `COMPILE_DEBOUNCE` after the first
/// one), compiles once. `Notify::notify_one` stores a permit when no waiter is
/// parked, so a notification sent between two iterations is never lost; there
/// is no timer. Panics inside compile_config are caught and logged — the loop
/// never dies silently.
pub async fn compilation_loop(store: Arc<ConfigStore>, tx: watch::Sender<CompiledConfig>) {
    compilation_loop_until(store, tx, std::future::pending()).await;
}

/// Interruptible compilation loop for controlled leadership shutdown/fencing.
pub async fn compilation_loop_until<F>(
    store: Arc<ConfigStore>,
    tx: watch::Sender<CompiledConfig>,
    shutdown: F,
) where
    F: std::future::Future<Output = ()> + Send,
{
    let clock = store.clock();
    tokio::pin!(shutdown);
    let mut version: u64 = 0;
    let mut last_fingerprint: u64 = 0;
    let mut iterations: u64 = 0;
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => return,
            _ = store.change_notify.notified() => {}
        }
        let deadline = clock.now() + COMPILE_DEBOUNCE;
        loop {
            let quiet = clock.sleep(COMPILE_QUIET);
            tokio::select! {
                biased;
                _ = &mut shutdown => return,
                _ = store.change_notify.notified() => {
                    if clock.now() < deadline {
                        continue;
                    }
                    break;
                }
                _ = quiet => break,
            }
        }
        // Clear the dirty flag *before* compiling so writes that race with this
        // compilation are picked up by the next wake.
        if !store.take_dirty() {
            continue;
        }
        let ack_seq = store
            .compile_requested
            .load(std::sync::atomic::Ordering::Acquire);
        iterations += 1;

        // Catch panics in compile_config so the loop never dies silently
        let (config, snapshot_withheld) = {
            let store_ref = &store;
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                compile_config_with_withheld(store_ref)
            })) {
                Ok(res) => res,
                Err(e) => {
                    let msg = if let Some(s) = e.downcast_ref::<&str>() {
                        s.to_string()
                    } else if let Some(s) = e.downcast_ref::<String>() {
                        s.clone()
                    } else {
                        "unknown panic".to_string()
                    };
                    log::error!(
                        "PANIC in compile_config (iteration {}): {} — loop continues with last good config",
                        iterations,
                        msg
                    );
                    continue;
                }
            }
        };

        // Fingerprint for change detection. No clone needed —
        // wrapping-add of per-element hashes is immune to DashMap iteration order.
        let fp = config_fingerprint(&config);
        for gw_key in &snapshot_withheld {
            store.withheld_gateways.insert(gw_key.clone(), ());
        }

        // Refresh per-Gateway slice fingerprints on every compile, not only
        // when the global config changed. A Gateway that contributes nothing to
        // the compiled config (all listeners invalid, or its content identical
        // to what a departing Gateway contributed) would otherwise never get an
        // entry here, and `is_programmed_for` would report it unprogrammed for
        // ever. The store publishes `Programmed` only when a Gateway's answer
        // moves; a data plane still on the previous slice keeps it Programmed
        // for `PROGRAMMED_GRACE`, after which the scheduled check reports a
        // data plane that never caught up.
        {
            let live: Vec<NamespacedName> =
                store.gateways.iter().map(|e| e.key().clone()).collect();
            let departed: Vec<NamespacedName> = store
                .compiled_gateway_fingerprints
                .iter()
                .map(|e| e.key().clone())
                .filter(|k| !live.contains(k))
                .collect();
            for key in departed {
                store.remove_compiled_slice(&key);
            }
            for key in live {
                let scoped = scope_config(&config, &key.namespace, &key.name);
                let digests = scoped
                    .gateway_tls_crypto_policies
                    .first()
                    .map(|p| {
                        (
                            p.enforce_policy_digest.clone(),
                            p.audit_policy_digest.clone(),
                        )
                    })
                    .unwrap_or_else(|| {
                        (
                            minkgw_types::DIGEST_DEFAULT.to_string(),
                            minkgw_types::DIGEST_NONE.to_string(),
                        )
                    });
                store
                    .compiled_gateway_policy_digests
                    .insert(key.clone(), digests);
                let slice_fp = scoped.fingerprint;
                if store.set_compiled_slice(&key, slice_fp) {
                    let store = Arc::clone(&store);
                    let grace_sleep = clock.sleep(crate::store::PROGRAMMED_GRACE);
                    tokio::spawn(async move {
                        grace_sleep.await;
                        store.expire_programmed_grace(&key);
                    });
                }
            }
            store.refresh_policy_pending_pods();
        }

        if fp == last_fingerprint && version > 0 {
            store.commit_compiled_withheld(&snapshot_withheld);
            store.mark_compile_completed(ack_seq);
            continue;
        }

        version += 1;
        last_fingerprint = fp;
        let route_count = config.routes.len();
        let backend_count = config.backends.len();
        let tls_passthrough_count = config.tls_passthrough_routes.len();
        let listener_count = config.listeners.len();
        log::info!(
            "compiled config v{}: {} routes, {} backends, {} listeners, {} tls_passthrough",
            version,
            route_count,
            backend_count,
            listener_count,
            tls_passthrough_count,
        );
        // Publish version and fingerprint BEFORE sending so that when a data
        // plane applies this config and reports back, is_programmed() already
        // compares against it.
        store
            .compiled_version
            .store(version, std::sync::atomic::Ordering::Release);
        store
            .compiled_fingerprint
            .store(fp, std::sync::atomic::Ordering::Release);
        let mut broadcast = config;
        broadcast.version = version;
        broadcast.fingerprint = fp;
        let _ = tx.send(broadcast);
        store.commit_compiled_withheld(&snapshot_withheld);
        store.mark_compile_completed(ack_seq);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reconcilers::intersect_hostnames;
    use crate::store::*;

    fn empty_store() -> ConfigStore {
        ConfigStore::new()
    }

    /// Build a gateway map from the store (for compute_effective_hostnames tests)
    fn gw_map_from_store(store: &ConfigStore) -> HashMap<NamespacedName, GatewayState> {
        store
            .gateways
            .iter()
            .map(|e| (e.key().clone(), e.value().clone()))
            .collect()
    }

    /// Add a default gateway with an accepted HTTP listener (no hostname restriction)
    /// and return the ParentRefState to use in HTTPRoutes.
    fn setup_default_gateway(store: &ConfigStore) -> ParentRefState {
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "test-gw".to_string(),
        };
        store.gateways.insert(
            key,
            GatewayState {
                name: "test-gw".to_string(),
                namespace: "default".to_string(),
                listeners: vec![ListenerState {
                    name: "http".to_string(),
                    port: 80,
                    protocol: "HTTP".to_string(),
                    hostname: None, // no hostname restriction
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "Same".to_string(),
                        namespace_selector: None,
                        kinds: None,
                    },
                    tls_cert_refs: vec![],
                    tls_mode: None,
                    external_auth_filters: vec![],
                    tls_cert_blocked: false,
                }],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,
                ..Default::default()
            },
        );
        ParentRefState {
            parent_kind: ParentKind::Gateway,
            gateway_namespace: "default".to_string(),
            gateway_name: "test-gw".to_string(),
            section_name: None,
            port: None,
            accepted: true,
            resolved_refs: true,
            reject_reason: None,
        }
    }

    #[test]
    fn test_compile_empty_store() {
        let store = empty_store();
        let config = compile_config(&store);
        assert_eq!(config.schema_version, minkgw_types::SCHEMA_VERSION);
        assert_eq!(config.version, 0); // version is set by compilation_loop, not compile_config
        assert!(config.routes.is_empty());
        assert!(config.backends.is_empty());
        assert!(config.listeners.is_empty());
    }

    #[test]
    fn test_compile_one_http_route() {
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "my-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["api.example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/v1".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "backend-svc".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1);
        let route = &config.routes[0];
        assert_eq!(route.host, "api.example.com");
        assert_eq!(route.paths.len(), 1);
        assert_eq!(route.paths[0].path, "/v1");
        assert_eq!(route.paths[0].match_type, "Prefix");
        assert_eq!(route.service_name, "backend-svc");
        assert_eq!(route.port, 8080);
        assert_eq!(route.protocol, "HTTP");
    }

    #[test]
    fn test_compile_http_route_with_header_matches() {
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "header-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["api.example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/".to_string(), "Prefix".to_string())),
                        headers: vec![(
                            "X-Version".to_string(),
                            "v2".to_string(),
                            "Exact".to_string(),
                        )],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "v2-svc".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1);
        let route = &config.routes[0];
        assert_eq!(route.header_matches.len(), 1);
        assert_eq!(route.header_matches[0].name, "X-Version");
        assert_eq!(route.header_matches[0].value, "v2");
        assert_eq!(route.header_matches[0].match_type, "Exact");
    }

    #[test]
    fn test_compile_http_route_with_redirect() {
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "redirect-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["old.example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![HTTPFilterState::RequestRedirect {
                        scheme: Some("https".to_string()),
                        hostname: Some("new.example.com".to_string()),
                        port: Some(443),
                        path: None,
                        path_type: None,
                        status_code: 301,
                    }],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "placeholder".to_string(),
                        port: 80,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1);
        let route = &config.routes[0];
        let redir = route.redirect.as_ref().unwrap();
        assert_eq!(redir.scheme, "https");
        assert_eq!(redir.hostname, "new.example.com");
        assert_eq!(redir.port, 443);
        assert_eq!(redir.status_code, 301);
    }

    #[test]
    fn test_compile_http_route_with_url_rewrite() {
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "rewrite-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["api.example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/old".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![HTTPFilterState::URLRewrite {
                        hostname: Some("internal.svc".to_string()),
                        path: Some("/new".to_string()),
                        path_type: Some("ReplaceFullPath".to_string()),
                    }],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "backend".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1);
        let route = &config.routes[0];
        let rewrite = route.url_rewrite.as_ref().unwrap();
        assert_eq!(rewrite.hostname, "internal.svc");
        assert_eq!(rewrite.path, "/new");
        assert_eq!(rewrite.path_type, "ReplaceFullPath");
    }

    #[test]
    fn test_compile_http_route_with_request_header_modifier() {
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "header-mod-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["api.example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![HTTPFilterState::RequestHeaderModifier {
                        add: vec![("X-Added".to_string(), "yes".to_string())],
                        set: vec![("X-Set".to_string(), "val".to_string())],
                        remove: vec!["X-Remove".to_string()],
                    }],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "backend".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1);
        let route = &config.routes[0];
        let req_headers = route.request_headers.as_ref().unwrap();
        assert!(req_headers.add.contains_key("X-Added"));
        assert!(req_headers.set.contains_key("X-Set"));
        assert!(req_headers.remove.contains(&"X-Remove".to_string()));
    }

    #[test]
    fn test_compile_grpc_route() {
        let store = empty_store();
        let parent = setup_default_gateway(&store);
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "grpc-route".to_string(),
        };
        store.grpc_routes.insert(
            key,
            GRPCRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["grpc.example.com".to_string()],
                parent_refs: vec![parent],
                rules: vec![GRPCRouteRuleState {
                    matches: vec![GRPCRouteMatchState {
                        service: Some("mypackage.MyService".to_string()),
                        method: Some("DoThing".to_string()),
                        match_type: "Exact".to_string(),
                        headers: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "grpc-backend".to_string(),
                        port: 50051,
                        weight: 1,
                        filters: vec![],
                    }],
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1);
        let route = &config.routes[0];
        assert_eq!(route.protocol, "GRPC");
        assert_eq!(route.host, "grpc.example.com");
        assert_eq!(route.service_name, "grpc-backend");
        assert_eq!(route.port, 50051);
        let gm = route.grpc_match.as_ref().unwrap();
        assert_eq!(gm.service, "mypackage.MyService");
        assert_eq!(gm.method, "DoThing");
        assert_eq!(gm.match_type, "Exact");
        // Path derived from gRPC service/method
        assert_eq!(route.paths[0].path, "/mypackage.MyService/DoThing");
    }

    /// Listener names are unique only within their parent, and a ListenerSet may
    /// be called like its Gateway.
    #[test]
    fn test_compile_grpc_route_on_listener_sets_scoped_to_the_owning_gateways() {
        let store = empty_store();
        let key = |namespace: &str, name: &str| NamespacedName {
            namespace: namespace.to_string(),
            name: name.to_string(),
        };
        let listener =
            |hostname: &str, port: u16| make_listener_on_port("grpc", Some(hostname), port);
        for (name, hostname) in [("gw", "gw.test"), ("other", "other.test")] {
            store.gateways.insert(
                key("infra", name),
                GatewayState {
                    name: name.to_string(),
                    namespace: "infra".to_string(),
                    listeners: vec![listener(hostname, 80)],
                    generation: 1,
                    ..Default::default()
                },
            );
        }
        // Lost its hostname to another listener.
        let mut conflicted = listener("conflicted.test", 8080);
        conflicted.name = "conflicted".to_string();
        conflicted.accepted = false;
        for (namespace, name, gateway, listeners) in [
            (
                "apps",
                "a",
                "gw",
                vec![listener("a.test", 8080), conflicted],
            ),
            ("infra", "gw", "other", vec![listener("b.test", 8080)]),
        ] {
            store.listener_sets.insert(
                key(namespace, name),
                crate::store::ListenerSetState {
                    name: name.to_string(),
                    namespace: namespace.to_string(),
                    parent_gateway: key("infra", gateway),
                    listeners,
                    accepted: true,
                    generation: 1,
                    not_accepted_reason: None,
                    creation_timestamp: 0,
                },
            );
        }
        let parent = |namespace: &str, name: &str| ParentRefState {
            parent_kind: ParentKind::ListenerSet,
            gateway_namespace: namespace.to_string(),
            gateway_name: name.to_string(),
            section_name: None,
            port: None,
            accepted: true,
            resolved_refs: true,
            reject_reason: None,
        };
        // The listeners admit only the routes of their set's namespace, so
        // `infra/route` is not on `apps/a`, although its Gateway is in `infra`.
        for namespace in ["apps", "infra"] {
            store.grpc_routes.insert(
                key(namespace, "route"),
                GRPCRouteState {
                    namespace: namespace.to_string(),
                    hostnames: vec![],
                    parent_refs: vec![parent("apps", "a"), parent("infra", "gw")],
                    rules: vec![GRPCRouteRuleState {
                        matches: vec![],
                        filters: vec![],
                        backend_refs: vec![BackendRefState {
                            namespace: "backends".to_string(),
                            name: format!("{namespace}-backend"),
                            port: 80,
                            weight: 1,
                            filters: vec![],
                        }],
                    }],
                    generation: 1,
                    creation_timestamp: None,
                },
            );
        }
        let grant = crate::store::ReferenceGrantState {
            namespace: "backends".to_string(),
            from: ["apps", "infra"]
                .map(|namespace| crate::store::ReferenceGrantFrom {
                    group: "gateway.networking.k8s.io".to_string(),
                    kind: "GRPCRoute".to_string(),
                    namespace: namespace.to_string(),
                })
                .to_vec(),
            to: vec![crate::store::ReferenceGrantTo {
                group: String::new(),
                kind: "Service".to_string(),
                name: None,
            }],
        };
        store.reference_grants.insert(key("backends", "g"), grant);
        let entries = |gateway: &str| -> Vec<(String, u32, String)> {
            let slice = scope_config(&compile_config(&store), "infra", gateway);
            assert!(slice.routes.iter().all(|r| r.protocol == "GRPC"));
            slice
                .routes
                .into_iter()
                .map(|r| (r.host, r.listener_port, r.service_name))
                .collect()
        };
        let entry = |host: &str, backend: &str| (host.to_string(), 8080, backend.to_string());
        assert_eq!(entries("gw"), [entry("a.test", "apps-backend")]);
        assert_eq!(entries("other"), [entry("b.test", "infra-backend")]);

        // Revoked, and the route has not reconciled.
        store.reference_grants.clear();
        assert_eq!(entries("gw"), [entry("a.test", "")]);

        // The Gateway stops admitting the set. The route has not reconciled.
        let set = key("apps", "a");
        store.listener_sets.get_mut(&set).unwrap().accepted = false;
        assert_eq!(entries("gw"), []);
    }

    /// Until a ListenerSet that lost a hostname or a port's protocol reconciles,
    /// its listener is still accepted. Its routes must not get the winner's
    /// requests.
    #[test]
    fn test_compile_grpc_routes_only_for_the_listener_set_with_precedence() {
        let store = empty_store();
        let key = |name: &str| NamespacedName {
            namespace: "infra".to_string(),
            name: name.to_string(),
        };
        let listener = |protocol: &str, hostname: &str, port: u16| ListenerState {
            protocol: protocol.to_string(),
            ..make_listener_on_port(&format!("{hostname}-{port}"), Some(hostname), port)
        };
        store.gateways.insert(
            key("gw"),
            GatewayState {
                name: "gw".to_string(),
                namespace: "infra".to_string(),
                listeners: vec![listener("HTTP", "gw.test", 80)],
                generation: 1,
                ..Default::default()
            },
        );
        // The older set comes last by name.
        for (name, creation_timestamp, listeners) in [
            (
                "older",
                1,
                vec![
                    listener("HTTP", "gw.test", 80),
                    listener("HTTPS", "tls.test", 80),
                    listener("HTTP", "a.test", 80),
                    listener("HTTPS", "a.test", 8443),
                ],
            ),
            (
                "newer",
                2,
                vec![
                    listener("HTTP", "a.test", 80),
                    listener("HTTP", "b.test", 80),
                    listener("HTTP", "b.test", 8443),
                    listener("HTTPS", "c.test", 8443),
                    // The older set lost this one, so it claims nothing.
                    listener("HTTP", "tls.test", 80),
                ],
            ),
        ] {
            store.listener_sets.insert(
                key(name),
                crate::store::ListenerSetState {
                    name: name.to_string(),
                    namespace: "infra".to_string(),
                    parent_gateway: key("gw"),
                    listeners,
                    accepted: true,
                    generation: 1,
                    not_accepted_reason: None,
                    creation_timestamp,
                },
            );
            store.grpc_routes.insert(
                key(name),
                GRPCRouteState {
                    namespace: "infra".to_string(),
                    hostnames: vec![],
                    parent_refs: vec![ParentRefState {
                        parent_kind: ParentKind::ListenerSet,
                        gateway_namespace: "infra".to_string(),
                        gateway_name: name.to_string(),
                        section_name: None,
                        port: None,
                        accepted: true,
                        resolved_refs: true,
                        reject_reason: None,
                    }],
                    rules: vec![GRPCRouteRuleState {
                        matches: vec![],
                        filters: vec![],
                        backend_refs: vec![BackendRefState {
                            namespace: "infra".to_string(),
                            name: name.to_string(),
                            port: 80,
                            weight: 1,
                            filters: vec![],
                        }],
                    }],
                    generation: 1,
                    creation_timestamp: None,
                },
            );
        }
        let served: Vec<_> = compile_config(&store)
            .routes
            .into_iter()
            .map(|r| (r.service_name, r.host, r.listener_port))
            .collect();
        let on = |set: &str, host: &str, port: u32| (set.to_string(), host.to_string(), port);
        assert_eq!(
            served,
            [
                on("newer", "b.test", 80),
                on("newer", "c.test", 8443),
                on("newer", "tls.test", 80),
                on("older", "a.test", 80),
                on("older", "a.test", 8443),
            ]
        );
    }

    #[test]
    fn test_compile_listeners_from_gateways() {
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "my-gw".to_string(),
        };
        store.gateways.insert(
            key,
            GatewayState {
                name: "my-gw".to_string(),
                namespace: "default".to_string(),
                listeners: vec![
                    ListenerState {
                        name: "http".to_string(),
                        port: 80,
                        protocol: "HTTP".to_string(),
                        hostname: Some("example.com".to_string()),
                        accepted: true,
                        conflicted: false,
                        resolved_refs: true,
                        allowed_routes: AllowedRoutesState {
                            namespaces_from: "Same".to_string(),
                            namespace_selector: None,
                            kinds: None,
                        },
                        tls_cert_refs: vec![],
                        tls_mode: None,
                        external_auth_filters: vec![],
                        tls_cert_blocked: false,
                    },
                    ListenerState {
                        name: "https".to_string(),
                        port: 443,
                        protocol: "HTTPS".to_string(),
                        hostname: None,
                        accepted: false, // not accepted - should be excluded
                        conflicted: false,
                        resolved_refs: true,
                        allowed_routes: AllowedRoutesState {
                            namespaces_from: "Same".to_string(),
                            namespace_selector: None,
                            kinds: None,
                        },
                        tls_cert_refs: vec![],
                        tls_mode: None,
                        external_auth_filters: vec![],
                        tls_cert_blocked: false,
                    },
                ],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,
                ..Default::default()
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.listeners.len(), 1);
        assert_eq!(config.listeners[0].name, "http");
        assert_eq!(config.listeners[0].port, 80);
        assert_eq!(config.listeners[0].protocol, "HTTP");
        assert_eq!(config.listeners[0].hostname, "example.com");
    }

    #[test]
    fn test_compile_backend_groups_from_endpoints() {
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "ep-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["api.example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "my-svc".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        // Add endpoints for the backend
        let svc_key = ServiceKey {
            namespace: "default".to_string(),
            name: "my-svc".to_string(),
            port: 8080,
        };
        store.endpoints.insert(
            svc_key,
            vec![
                BackendEndpoint {
                    address: "10.0.0.1".to_string(),
                    port: 8080,
                },
                BackendEndpoint {
                    address: "10.0.0.2".to_string(),
                    port: 8080,
                },
            ],
        );

        let config = compile_config(&store);
        assert_eq!(config.backends.len(), 1);
        assert_eq!(config.backends[0].service_name, "my-svc");
        assert_eq!(config.backends[0].port, 8080);
        assert_eq!(config.backends[0].endpoints.len(), 2);
    }

    /// Without endpoints, the dataplane needs to know whether the backend waits
    /// for them or does not exist.
    #[test]
    fn test_compile_backend_without_endpoints_says_whether_its_service_exists() {
        let store = empty_store();
        let parent = setup_default_gateway(&store);
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "route".to_string(),
        };
        let route = make_http_route("default", vec!["a.example.com"], vec![parent], "/", "web");
        store.http_routes.insert(key, route);
        let exists = || {
            let config = compile_config(&store);
            assert_eq!(config.backends.len(), 1);
            assert!(config.backends[0].endpoints.is_empty());
            config.backends[0].service_exists
        };
        assert!(!exists());

        let port = |port| ServiceKey {
            namespace: "default".to_string(),
            name: "web".to_string(),
            port,
        };
        store.service_port_map.insert(port(9090), 9090);
        assert!(!exists(), "the Service has only another port");
        store.service_port_map.insert(port(8080), 9090);
        assert!(exists());
    }

    /// The Service has port 80 for the port 8080 of its pods. A `backendRef` to
    /// 8080 is invalid and has no backend, whether a pod is ready or not.
    #[test]
    fn a_target_port_is_no_port_of_the_service() {
        use minkgw_dataplane_core::config_receiver::build_namespaced_lb_map_from_proto;

        let store = empty_store();
        let parent = setup_default_gateway(&store);
        let port = |port| ServiceKey {
            namespace: "default".to_string(),
            name: "web".to_string(),
            port,
        };
        for wanted in [80, 8080] {
            let key = NamespacedName {
                namespace: "default".to_string(),
                name: format!("route-{wanted}"),
            };
            let host = format!("p{wanted}.example.com");
            let parents = vec![parent.clone()];
            let mut route = make_http_route("default", vec![&host], parents, "/", "web");
            route.rules[0].backend_refs[0].port = wanted;
            store.http_routes.insert(key, route);
        }
        store.service_port_map.insert(port(80), 8080);
        // The number of endpoints in the pool of a port, if it has one.
        let pools = || {
            let pools = build_namespaced_lb_map_from_proto(&compile_config(&store).backends);
            [80, 8080].map(|port| {
                let pool = pools.get(&("default".into(), "web".into(), port))?;
                Some(pool.endpoints().len())
            })
        };
        assert_eq!(pools(), [Some(0), None]);
        let pod = BackendEndpoint {
            address: "10.0.0.1".to_string(),
            port: 8080,
        };
        store.endpoints.insert(port(8080), vec![pod.clone()]);
        assert_eq!(pools(), [Some(1), None]);
        store.endpoints.remove(&port(8080));
        assert_eq!(pools(), [Some(0), None]);

        // A headless Service can be without ports, and has those of its pods.
        store.service_port_map.remove(&port(80));
        assert_eq!(pools(), [None, None]);
        store.endpoints.insert(port(8080), vec![pod]);
        assert_eq!(pools(), [None, Some(1)]);
    }

    // --- Phase 8: Mirror backend tests ---

    #[test]
    fn test_compile_http_route_with_multiple_mirrors() {
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "multi-mirror-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["api.example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/multi-mirror".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![
                        HTTPFilterState::RequestMirror {
                            backend: BackendRefState {
                                namespace: "default".to_string(),
                                name: "mirror-svc-v2".to_string(),
                                port: 8080,
                                weight: 1,
                                filters: vec![],
                            },
                            numerator: 100,
                            denominator: 100,
                        },
                        HTTPFilterState::RequestMirror {
                            backend: BackendRefState {
                                namespace: "default".to_string(),
                                name: "mirror-svc-v3".to_string(),
                                port: 8080,
                                weight: 1,
                                filters: vec![],
                            },
                            numerator: 0,
                            denominator: 100,
                        },
                    ],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "primary-svc".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1);
        let route = &config.routes[0];
        assert_eq!(route.mirror_backends.len(), 2);
        assert_eq!(route.mirror_backends[0].service_name, "mirror-svc-v2");
        assert_eq!(
            (
                route.mirror_backends[0].numerator,
                route.mirror_backends[0].denominator
            ),
            (100, 100)
        );
        assert_eq!(route.mirror_backends[1].service_name, "mirror-svc-v3");
        assert_eq!(
            (
                route.mirror_backends[1].numerator,
                route.mirror_backends[1].denominator
            ),
            (0, 100)
        );
    }

    #[test]
    fn test_compile_http_route_with_percentage_mirror() {
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "pct-mirror-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["api.example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/percent-mirror".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![
                        HTTPFilterState::RequestMirror {
                            backend: BackendRefState {
                                namespace: "default".to_string(),
                                name: "mirror-svc".to_string(),
                                port: 8080,
                                weight: 1,
                                filters: vec![],
                            },
                            numerator: 20,
                            denominator: 100,
                        },
                        HTTPFilterState::RequestMirror {
                            backend: BackendRefState {
                                namespace: "default".to_string(),
                                name: "mirror-subpct".to_string(),
                                port: 8080,
                                weight: 1,
                                filters: vec![],
                            },
                            numerator: 1,
                            denominator: 1000,
                        },
                    ],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "primary-svc".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1);
        let route = &config.routes[0];
        assert_eq!(route.mirror_backends.len(), 2);
        assert_eq!(route.mirror_backends[0].service_name, "mirror-svc");
        assert_eq!(
            (
                route.mirror_backends[0].numerator,
                route.mirror_backends[0].denominator
            ),
            (20, 100)
        );
        assert_eq!(route.mirror_backends[1].service_name, "mirror-subpct");
        assert_eq!(
            (
                route.mirror_backends[1].numerator,
                route.mirror_backends[1].denominator
            ),
            (1, 1000)
        );
    }

    // --- Phase 8: Weighted backends tests ---

    #[test]
    fn test_compile_http_route_with_weighted_backends() {
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "weighted-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["api.example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![
                        BackendRefState {
                            namespace: "default".to_string(),
                            name: "svc-a".to_string(),
                            port: 8080,
                            weight: 80,
                            filters: vec![],
                        },
                        BackendRefState {
                            namespace: "default".to_string(),
                            name: "svc-b".to_string(),
                            port: 8080,
                            weight: 20,
                            filters: vec![],
                        },
                    ],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        // Multiple weighted backends should produce a single RouteConfig
        assert_eq!(config.routes.len(), 1);
        let route = &config.routes[0];
        assert_eq!(route.service_name, "svc-a"); // primary backend
        assert_eq!(route.weighted_backends.len(), 2);
        assert_eq!(route.weighted_backends[0].service_name, "svc-a");
        assert_eq!(route.weighted_backends[0].weight, 80);
        assert_eq!(route.weighted_backends[1].service_name, "svc-b");
        assert_eq!(route.weighted_backends[1].weight, 20);
    }

    /// Backends of weight 0 are sent to the dataplane with their weight, also a
    /// single one: as an ordinary backend it would get all the traffic.
    #[test]
    fn test_compile_keeps_zero_weights_of_http_and_grpc_routes() {
        for weights in [&[0][..], &[0, 0]] {
            let store = empty_store();
            let parent = setup_default_gateway(&store);
            let backend_refs: Vec<_> = weights
                .iter()
                .enumerate()
                .map(|(n, weight)| BackendRefState {
                    namespace: "default".to_string(),
                    name: format!("svc-{n}"),
                    port: 8080,
                    weight: *weight,
                    filters: vec![],
                })
                .collect();
            let key = |name: &str| NamespacedName {
                namespace: "default".to_string(),
                name: name.to_string(),
            };
            store.http_routes.insert(
                key("http"),
                HTTPRouteState {
                    namespace: "default".to_string(),
                    hostnames: vec!["http.example.com".to_string()],
                    parent_refs: vec![parent.clone()],
                    rules: vec![HTTPRouteRuleState {
                        matches: vec![],
                        filters: vec![],
                        backend_refs: backend_refs.clone(),
                        request_timeout_ms: None,
                        backend_request_timeout_ms: None,
                        retry: None,
                    }],
                    generation: 1,
                    creation_timestamp: None,
                },
            );
            store.grpc_routes.insert(
                key("grpc"),
                GRPCRouteState {
                    namespace: "default".to_string(),
                    hostnames: vec!["grpc.example.com".to_string()],
                    parent_refs: vec![parent],
                    rules: vec![GRPCRouteRuleState {
                        matches: vec![],
                        filters: vec![],
                        backend_refs,
                    }],
                    generation: 1,
                    creation_timestamp: None,
                },
            );
            let config = compile_config(&store);
            assert_eq!(config.routes.len(), 2);
            for route in &config.routes {
                let compiled: Vec<u32> = route.weighted_backends.iter().map(|b| b.weight).collect();
                assert_eq!(compiled, weights, "{}", route.host);
            }
        }
    }

    // --- Phase 8: Timeout tests ---

    #[test]
    fn test_compile_http_route_with_request_timeout() {
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "timeout-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["api.example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "svc".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: Some(5000),
                    backend_request_timeout_ms: Some(3000),
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1);
        let route = &config.routes[0];
        assert_eq!(route.request_timeout_ms, 5000);
        assert_eq!(route.backend_request_timeout_ms, 3000);
    }

    // --- Phase 8: RegularExpression header match tests ---

    #[test]
    fn test_compile_http_route_with_regex_header_match() {
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "regex-header-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["api.example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/".to_string(), "Prefix".to_string())),
                        headers: vec![(
                            "X-Version".to_string(),
                            "v[0-9]+".to_string(),
                            "RegularExpression".to_string(),
                        )],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "svc".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1);
        let route = &config.routes[0];
        assert_eq!(route.header_matches.len(), 1);
        assert_eq!(route.header_matches[0].name, "X-Version");
        assert_eq!(route.header_matches[0].value, "v[0-9]+");
        assert_eq!(route.header_matches[0].match_type, "RegularExpression");
    }

    // --- Phase 8: TLS passthrough route tests ---

    /// Helper: add a TLS Passthrough gateway with a single listener
    fn setup_tls_gateway(
        store: &ConfigStore,
        ns: &str,
        name: &str,
        listener_name: &str,
        hostname: Option<&str>,
    ) {
        setup_gateway_with_listeners(
            store,
            ns,
            name,
            vec![ListenerState {
                name: listener_name.to_string(),
                port: 443,
                protocol: "TLS".to_string(),
                hostname: hostname.map(|s| s.to_string()),
                accepted: true,
                conflicted: false,
                resolved_refs: true,
                allowed_routes: AllowedRoutesState {
                    namespaces_from: "Same".to_string(),
                    namespace_selector: None,
                    kinds: None,
                },
                tls_cert_refs: vec![],
                tls_mode: Some("Passthrough".to_string()),
                external_auth_filters: vec![],
                tls_cert_blocked: false,
            }],
        );
    }

    #[test]
    fn test_compile_tls_passthrough_route() {
        let store = empty_store();
        setup_tls_gateway(&store, "default", "my-gw", "tls-listener", None);
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "tls-route".to_string(),
        };
        store.tls_routes.insert(
            key,
            TLSRouteState {
                namespace: "default".to_string(),
                hostnames: vec![
                    "secure.example.com".to_string(),
                    "api.example.com".to_string(),
                ],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "default".to_string(),
                    gateway_name: "my-gw".to_string(),
                    section_name: Some("tls-listener".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![BackendRefState {
                    namespace: "default".to_string(),
                    name: "tls-backend".to_string(),
                    port: 8443,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                creation_timestamp: None,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.tls_passthrough_routes.len(), 1);
        let tls = &config.tls_passthrough_routes[0];
        let mut hostnames = tls.sni_hostnames.clone();
        hostnames.sort();
        assert_eq!(hostnames, vec!["api.example.com", "secure.example.com"]);
        assert_eq!(tls.backend_service, "tls-backend");
        assert_eq!(tls.backend_port, 8443);
        assert_eq!(tls.listener_name, "tls-listener");
        // Backend should be in backend groups
        assert!(
            config
                .backends
                .iter()
                .any(|b| b.service_name == "tls-backend" && b.port == 8443)
        );
    }

    #[test]
    fn test_compile_tls_passthrough_route_no_backends_still_registers_sni() {
        // When a TLSRoute is accepted but has no valid backends (e.g., InvalidKind,
        // BackendNotFound), the SNI hostnames should still be registered in the
        // passthrough map so the SNI mux rejects the connection instead of
        // forwarding to the HTTPS service (which would complete a TLS handshake).
        let store = empty_store();
        setup_tls_gateway(&store, "default", "my-gw", "tls-listener", None);
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "tls-no-backend".to_string(),
        };
        store.tls_routes.insert(
            key,
            TLSRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "default".to_string(),
                    gateway_name: "my-gw".to_string(),
                    section_name: None,
                    port: None,
                    accepted: true,
                    resolved_refs: false,
                    reject_reason: None,
                }],
                backend_refs: vec![], // No valid backends
                generation: 1,
                creation_timestamp: None,
                resolved_reason: "InvalidKind".to_string(),
            },
        );

        let config = compile_config(&store);
        assert_eq!(
            config.tls_passthrough_routes.len(),
            1,
            "accepted route with no backends should still register SNI"
        );
        let tls = &config.tls_passthrough_routes[0];
        assert_eq!(tls.sni_hostnames, vec!["example.com"]);
        assert!(
            tls.backend_service.is_empty(),
            "backend_service should be empty"
        );
        assert_eq!(tls.backend_port, 0);
    }

    /// The share of a backend that the route may not use must fail, not move to
    /// the others.
    #[test]
    fn a_tls_route_keeps_the_weights_of_its_backends() {
        let store = empty_store();
        let mut listener = make_listener_on_port("tls", None, 443);
        listener.protocol = "TLS".to_string();
        setup_gateway_with_listeners(&store, "default", "my-gw", vec![listener]);
        let backend = |namespace: &str, name: &str, weight| BackendRefState {
            namespace: namespace.to_string(),
            name: name.to_string(),
            port: 443,
            weight,
            filters: vec![],
        };
        let refs = vec![
            backend("default", "drained", 0),
            backend("other", "no-grant", 2),
            BackendRefState::invalid(1),
            backend("default", "blue", 3),
            backend("default", "green", 1),
        ];
        let service = |b: &BackendRefState| ServiceKey {
            namespace: b.namespace.clone(),
            name: b.name.clone(),
            port: b.port,
        };
        for backend in &refs {
            let address = BackendEndpoint {
                address: "10.0.0.1".to_string(),
                port: 443,
            };
            store.endpoints.insert(service(backend), vec![address]);
        }
        store.tls_routes.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "split".to_string(),
            },
            TLSRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["app.example.com".to_string()],
                parent_refs: vec![make_parent_ref("default", "my-gw", None)],
                backend_refs: refs,
                generation: 1,
                creation_timestamp: None,
                resolved_reason: "RefNotPermitted".to_string(),
            },
        );

        let config = scope_config(&compile_config(&store), "default", "my-gw");
        let [route] = config.tls_passthrough_routes.as_slice() else {
            panic!("one entry: {:?}", config.tls_passthrough_routes);
        };
        let weights: Vec<(&str, u32)> = route
            .backends
            .iter()
            .map(|b| (b.service_name.as_str(), b.weight))
            .collect();
        assert_eq!(
            weights,
            [("drained", 0), ("", 2), ("", 1), ("blue", 3), ("green", 1)]
        );
        // For a dataplane that knows only one.
        assert_eq!(route.backend_service, "blue");
        let mut served: Vec<&str> = config
            .backends
            .iter()
            .map(|group| group.service_name.as_str())
            .collect();
        served.sort_unstable();
        assert_eq!(served, ["blue", "drained", "green"]);
    }

    #[test]
    fn test_compile_tls_passthrough_route_not_accepted_not_registered() {
        // When a TLSRoute is NOT accepted, it should NOT register SNI hostnames.
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "tls-rejected".to_string(),
        };
        store.tls_routes.insert(
            key,
            TLSRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["rejected.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "default".to_string(),
                    gateway_name: "my-gw".to_string(),
                    section_name: None,
                    port: None,
                    accepted: false,
                    resolved_refs: false,
                    reject_reason: Some("NotAllowedByListeners".to_string()),
                }],
                backend_refs: vec![],
                generation: 1,
                creation_timestamp: None,
                resolved_reason: "BackendNotFound".to_string(),
            },
        );

        let config = compile_config(&store);
        assert_eq!(
            config.tls_passthrough_routes.len(),
            0,
            "rejected route should NOT register SNI"
        );
    }

    #[test]
    fn test_compile_tcp_proxy_route() {
        let store = empty_store();

        // Need a gateway for listener port lookup
        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "my-gw".to_string(),
        };
        store.gateways.insert(
            gw_key,
            GatewayState {
                name: "my-gw".to_string(),
                namespace: "default".to_string(),
                listeners: vec![ListenerState {
                    name: "tcp-db".to_string(),
                    port: 5432,
                    protocol: "TCP".to_string(),
                    hostname: None,
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "All".to_string(),
                        namespace_selector: None,
                        kinds: None,
                    },
                    tls_cert_refs: vec![],
                    tls_mode: None,
                    external_auth_filters: vec![],
                    tls_cert_blocked: false,
                }],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,
                ..Default::default()
            },
        );

        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "tcp-route".to_string(),
        };
        store.tcp_routes.insert(
            key,
            L4RouteState {
                namespace: "default".to_string(),
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "default".to_string(),
                    gateway_name: "my-gw".to_string(),
                    section_name: Some("tcp-db".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![BackendRefState {
                    namespace: "default".to_string(),
                    name: "postgres-svc".to_string(),
                    port: 5432,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                creation_timestamp: None,
                resolved_refs_reason: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.tcp_proxy_routes.len(), 1);
        let tcp = &config.tcp_proxy_routes[0];
        assert_eq!(tcp.backend_service, "postgres-svc");
        assert_eq!(tcp.backend_port, 5432);
        assert_eq!(tcp.listener_name, "tcp-db");
        assert_eq!(tcp.listener_port, 5432);
        assert_eq!(tcp.backends.len(), 1);
        assert_eq!(tcp.backends[0].weight, 1);
        // Backend should be in backend groups
        assert!(
            config
                .backends
                .iter()
                .any(|b| b.service_name == "postgres-svc" && b.port == 5432)
        );
    }

    /// Helper for the TCP conformance-shaped tests below.
    fn tcp_gateway(store: &ConfigStore, name: &str, listeners: &[(&str, u16)]) {
        l4_gateway(store, name, "TCP", listeners);
    }

    /// A Gateway whose listeners all speak `protocol` ("TCP" or "UDP").
    fn l4_gateway(store: &ConfigStore, name: &str, protocol: &str, listeners: &[(&str, u16)]) {
        store.gateways.insert(
            NamespacedName {
                namespace: "default".into(),
                name: name.into(),
            },
            GatewayState {
                name: name.into(),
                namespace: "default".into(),
                listeners: listeners
                    .iter()
                    .map(|(ln, port)| ListenerState {
                        name: (*ln).into(),
                        port: *port,
                        protocol: protocol.into(),
                        hostname: None,
                        accepted: true,
                        conflicted: false,
                        resolved_refs: true,
                        allowed_routes: AllowedRoutesState {
                            namespaces_from: "Same".into(),
                            namespace_selector: None,
                            kinds: None,
                        },
                        tls_cert_refs: vec![],
                        tls_mode: None,
                        external_auth_filters: vec![],
                        tls_cert_blocked: false,
                    })
                    .collect(),
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,
                ..Default::default()
            },
        );
    }

    fn tcp_route(
        store: &ConfigStore,
        name: &str,
        gw: &str,
        section: Option<&str>,
        port: Option<u16>,
        backends: &[(&str, u16, u32)],
        created_secs: Option<i64>,
    ) {
        l4_route(
            &store.tcp_routes,
            name,
            gw,
            section,
            port,
            backends,
            created_secs,
        );
    }

    fn l4_route(
        routes: &dashmap::DashMap<NamespacedName, L4RouteState>,
        name: &str,
        gw: &str,
        section: Option<&str>,
        port: Option<u16>,
        backends: &[(&str, u16, u32)],
        created_secs: Option<i64>,
    ) {
        routes.insert(
            NamespacedName {
                namespace: "default".into(),
                name: name.into(),
            },
            L4RouteState {
                namespace: "default".into(),
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "default".into(),
                    gateway_name: gw.into(),
                    section_name: section.map(Into::into),
                    port,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: backends
                    .iter()
                    .map(|(svc, p, w)| BackendRefState {
                        namespace: "default".into(),
                        name: (*svc).into(),
                        port: *p,
                        weight: *w,
                        filters: vec![],
                    })
                    .collect(),
                generation: 1,
                creation_timestamp: created_secs.map(|s| {
                    Time(k8s_openapi::jiff::Timestamp::from_second(s).expect("valid timestamp"))
                }),
                resolved_refs_reason: None,
            },
        );
    }

    #[test]
    fn test_compile_tcp_weighted_backends_all_emitted() {
        // tcproute-weighted-routing: 70 / 30 / 0
        let store = empty_store();
        tcp_gateway(&store, "tcp-weighted-gateway", &[("tcp", 9300)]);
        tcp_route(
            &store,
            "tcp-weighted-route",
            "tcp-weighted-gateway",
            Some("tcp"),
            None,
            &[
                ("tcp-backend-v1", 3000, 70),
                ("tcp-backend-v2", 3000, 30),
                ("tcp-backend-v3", 3000, 0),
            ],
            Some(1),
        );
        let config = compile_config(&store);
        assert_eq!(config.tcp_proxy_routes.len(), 1);
        let r = &config.tcp_proxy_routes[0];
        assert_eq!(r.listener_port, 9300);
        let weights: Vec<(String, u32)> = r
            .backends
            .iter()
            .map(|b| (b.service_name.clone(), b.weight))
            .collect();
        assert_eq!(
            weights,
            vec![
                ("tcp-backend-v1".into(), 70),
                ("tcp-backend-v2".into(), 30),
                ("tcp-backend-v3".into(), 0)
            ]
        );
        for svc in ["tcp-backend-v1", "tcp-backend-v2", "tcp-backend-v3"] {
            assert!(
                config
                    .backends
                    .iter()
                    .any(|b| b.service_name == svc && b.port == 3000),
                "{svc} backend group missing"
            );
        }
    }

    #[test]
    fn test_compile_tcp_parentref_by_port_section_and_both() {
        // tcproute-parentref-port-and-section-name
        let store = empty_store();
        tcp_gateway(
            &store,
            "gw",
            &[("one", 9300), ("two", 9301), ("three", 9302)],
        );
        tcp_route(
            &store,
            "by-port",
            "gw",
            None,
            Some(9300),
            &[("tcp-echo-one", 3000, 1)],
            Some(1),
        );
        tcp_route(
            &store,
            "by-section",
            "gw",
            Some("two"),
            None,
            &[("tcp-echo-two", 3000, 1)],
            Some(2),
        );
        tcp_route(
            &store,
            "by-both",
            "gw",
            Some("three"),
            Some(9302),
            &[("tcp-echo-three", 3000, 1)],
            Some(3),
        );
        let config = compile_config(&store);
        let mut got: Vec<(u32, String, String)> = config
            .tcp_proxy_routes
            .iter()
            .map(|r| {
                (
                    r.listener_port,
                    r.listener_name.clone(),
                    r.backend_service.clone(),
                )
            })
            .collect();
        got.sort();
        assert_eq!(
            got,
            vec![
                (9300, "one".into(), "tcp-echo-one".into()),
                (9301, "two".into(), "tcp-echo-two".into()),
                (9302, "three".into(), "tcp-echo-three".into()),
            ]
        );
    }

    #[test]
    fn test_compile_tcp_bare_parentref_attaches_to_every_tcp_listener() {
        // tcproute-parentref-attach-all: four TCP listeners, one route, no section/port
        let store = empty_store();
        tcp_gateway(
            &store,
            "gw",
            &[
                ("one", 9310),
                ("two", 9311),
                ("three", 9312),
                ("four", 9313),
            ],
        );
        tcp_route(
            &store,
            "attach-all",
            "gw",
            None,
            None,
            &[("tcp-echo-attach-all", 3000, 1)],
            Some(1),
        );
        let config = compile_config(&store);
        let mut ports: Vec<u32> = config
            .tcp_proxy_routes
            .iter()
            .map(|r| r.listener_port)
            .collect();
        ports.sort();
        assert_eq!(ports, vec![9310, 9311, 9312, 9313]);
        assert!(
            config
                .tcp_proxy_routes
                .iter()
                .all(|r| r.backend_service == "tcp-echo-attach-all")
        );
    }

    #[test]
    fn test_compile_tcp_conflict_oldest_route_wins() {
        // tcproute-multiple-routes-attachment: both Accepted, only the oldest programmed
        let store = empty_store();
        tcp_gateway(&store, "gw", &[("tcp", 9310)]);
        tcp_route(
            &store,
            "tcproute-attach-newer",
            "gw",
            Some("tcp"),
            None,
            &[("tcp-attach-backend-2", 3000, 1)],
            Some(200),
        );
        tcp_route(
            &store,
            "tcproute-attach-older",
            "gw",
            Some("tcp"),
            None,
            &[("tcp-attach-backend-1", 3000, 1)],
            Some(100),
        );
        let config = compile_config(&store);
        assert_eq!(
            config.tcp_proxy_routes.len(),
            1,
            "one programmed route per listener"
        );
        assert_eq!(
            config.tcp_proxy_routes[0].backend_service,
            "tcp-attach-backend-1"
        );
        // Both backends are still resolved into backend groups.
        assert!(
            config
                .backends
                .iter()
                .any(|b| b.service_name == "tcp-attach-backend-2")
        );
    }

    #[test]
    fn test_compile_tcp_conflict_tie_breaks_by_name_and_missing_timestamp_loses() {
        let store = empty_store();
        tcp_gateway(&store, "gw", &[("tcp", 9310)]);
        tcp_route(
            &store,
            "b-route",
            "gw",
            Some("tcp"),
            None,
            &[("svc-b", 3000, 1)],
            Some(100),
        );
        tcp_route(
            &store,
            "a-route",
            "gw",
            Some("tcp"),
            None,
            &[("svc-a", 3000, 1)],
            Some(100),
        );
        tcp_route(
            &store,
            "no-ts",
            "gw",
            Some("tcp"),
            None,
            &[("svc-none", 3000, 1)],
            None,
        );
        let config = compile_config(&store);
        assert_eq!(config.tcp_proxy_routes.len(), 1);
        assert_eq!(config.tcp_proxy_routes[0].backend_service, "svc-a");
    }

    #[test]
    fn test_compile_empty_tls_tcp_routes() {
        let store = empty_store();
        let config = compile_config(&store);
        assert!(config.tls_passthrough_routes.is_empty());
        assert!(config.tcp_proxy_routes.is_empty());
        assert!(config.udp_proxy_routes.is_empty());
    }

    // --- UDPRoute: the same L4 compile keyed on UDP listeners ---

    #[test]
    fn test_compile_udp_route_targets_udp_listeners_only() {
        // udproute-simple: listener coredns/UDP/5300 -> coredns:53. A TCP
        // listener on the same Gateway is never a UDPRoute parent, and a
        // TCPRoute never binds a UDP listener.
        let store = empty_store();
        store.gateways.insert(
            NamespacedName {
                namespace: "default".into(),
                name: "udp-gateway".into(),
            },
            GatewayState {
                name: "udp-gateway".into(),
                namespace: "default".into(),
                listeners: vec![
                    ListenerState {
                        name: "coredns".into(),
                        port: 5300,
                        protocol: "UDP".into(),
                        hostname: None,
                        accepted: true,
                        conflicted: false,
                        resolved_refs: true,
                        allowed_routes: AllowedRoutesState {
                            namespaces_from: "Same".into(),
                            namespace_selector: None,
                            kinds: None,
                        },
                        tls_cert_refs: vec![],
                        tls_mode: None,
                        external_auth_filters: vec![],
                        tls_cert_blocked: false,
                    },
                    ListenerState {
                        name: "tcp".into(),
                        port: 5300,
                        protocol: "TCP".into(),
                        hostname: None,
                        accepted: true,
                        conflicted: false,
                        resolved_refs: true,
                        allowed_routes: AllowedRoutesState {
                            namespaces_from: "Same".into(),
                            namespace_selector: None,
                            kinds: None,
                        },
                        tls_cert_refs: vec![],
                        tls_mode: None,
                        external_auth_filters: vec![],
                        tls_cert_blocked: false,
                    },
                ],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,
                ..Default::default()
            },
        );
        l4_route(
            &store.udp_routes,
            "udp-coredns",
            "udp-gateway",
            None,
            None,
            &[("coredns", 53, 1)],
            Some(1),
        );
        l4_route(
            &store.tcp_routes,
            "tcp-echo",
            "udp-gateway",
            None,
            None,
            &[("tcp-echo", 3000, 1)],
            Some(1),
        );
        let config = compile_config(&store);

        assert_eq!(config.udp_proxy_routes.len(), 1);
        let udp = &config.udp_proxy_routes[0];
        assert_eq!(
            (udp.listener_name.as_str(), udp.listener_port),
            ("coredns", 5300)
        );
        assert_eq!(
            (udp.backend_service.as_str(), udp.backend_port),
            ("coredns", 53)
        );
        assert_eq!(
            (udp.gateway_namespace.as_str(), udp.gateway_name.as_str()),
            ("default", "udp-gateway")
        );
        assert_eq!(config.tcp_proxy_routes.len(), 1);
        assert_eq!(config.tcp_proxy_routes[0].listener_name, "tcp");
        assert!(
            config
                .backends
                .iter()
                .any(|b| b.service_name == "coredns" && b.port == 53),
            "UDP backends get backend groups"
        );
    }

    #[test]
    fn test_compile_udp_weighted_and_conflict_rules_match_tcp() {
        // udproute-weighted-routing (70/30/0) and udproute-multiple-routes-attachment (oldest wins).
        let store = empty_store();
        l4_gateway(&store, "udp-weighted-gateway", "UDP", &[("udp", 5300)]);
        l4_route(
            &store.udp_routes,
            "newer",
            "udp-weighted-gateway",
            Some("udp"),
            None,
            &[("udp-attach-backend-2", 8080, 1)],
            Some(200),
        );
        l4_route(
            &store.udp_routes,
            "older",
            "udp-weighted-gateway",
            Some("udp"),
            None,
            &[
                ("udp-backend-v1", 8080, 70),
                ("udp-backend-v2", 8080, 30),
                ("udp-backend-v3", 8080, 0),
            ],
            Some(100),
        );
        let config = compile_config(&store);
        assert_eq!(
            config.udp_proxy_routes.len(),
            1,
            "one programmed route per UDP listener"
        );
        let weights: Vec<(String, u32)> = config.udp_proxy_routes[0]
            .backends
            .iter()
            .map(|b| (b.service_name.clone(), b.weight))
            .collect();
        assert_eq!(
            weights,
            vec![
                ("udp-backend-v1".into(), 70),
                ("udp-backend-v2".into(), 30),
                ("udp-backend-v3".into(), 0)
            ]
        );
        assert!(
            config
                .backends
                .iter()
                .any(|b| b.service_name == "udp-attach-backend-2"),
            "the loser's backend stays resolved"
        );
    }

    #[test]
    fn test_compile_udp_bare_parentref_and_port_section_binding() {
        // udproute-parentref-attach-all-listeners + udproute-parentref-port-and-section-name
        let store = empty_store();
        l4_gateway(
            &store,
            "gw",
            "UDP",
            &[("udp-1", 5310), ("udp-2", 5311), ("udp-3", 5312)],
        );
        l4_route(
            &store.udp_routes,
            "attach-all",
            "gw",
            None,
            None,
            &[("udp-echo-attach-all", 8080, 1)],
            Some(1),
        );
        let config = compile_config(&store);
        let mut ports: Vec<u32> = config
            .udp_proxy_routes
            .iter()
            .map(|r| r.listener_port)
            .collect();
        ports.sort();
        assert_eq!(ports, vec![5310, 5311, 5312]);

        let store = empty_store();
        l4_gateway(
            &store,
            "gw",
            "UDP",
            &[
                ("by-port", 5300),
                ("by-section", 5301),
                ("by-section-and-port", 5302),
            ],
        );
        l4_route(
            &store.udp_routes,
            "by-port",
            "gw",
            None,
            Some(5300),
            &[("udp-echo-by-port", 8080, 1)],
            Some(1),
        );
        l4_route(
            &store.udp_routes,
            "by-section",
            "gw",
            Some("by-section"),
            None,
            &[("udp-echo-by-section", 8080, 1)],
            Some(1),
        );
        l4_route(
            &store.udp_routes,
            "both",
            "gw",
            Some("by-section-and-port"),
            Some(5302),
            &[("udp-echo-both", 8080, 1)],
            Some(1),
        );
        let config = compile_config(&store);
        let mut got: Vec<(u32, String)> = config
            .udp_proxy_routes
            .iter()
            .map(|r| (r.listener_port, r.backend_service.clone()))
            .collect();
        got.sort();
        assert_eq!(
            got,
            vec![
                (5300, "udp-echo-by-port".into()),
                (5301, "udp-echo-by-section".into()),
                (5302, "udp-echo-both".into())
            ]
        );
    }

    #[test]
    fn test_scope_and_fingerprint_include_udp_routes() {
        let store = empty_store();
        l4_gateway(&store, "a", "UDP", &[("udp", 5300)]);
        l4_gateway(&store, "b", "UDP", &[("udp", 5301)]);
        l4_route(
            &store.udp_routes,
            "ra",
            "a",
            None,
            None,
            &[("svc-a", 53, 1)],
            Some(1),
        );
        l4_route(
            &store.udp_routes,
            "rb",
            "b",
            None,
            None,
            &[("svc-b", 53, 1)],
            Some(1),
        );
        let config = compile_config(&store);
        let a = scope_config(&config, "default", "a");
        assert_eq!(a.udp_proxy_routes.len(), 1);
        assert_eq!(a.udp_proxy_routes[0].backend_service, "svc-a");
        assert!(a.backends.iter().any(|b| b.service_name == "svc-a"));
        assert!(
            !a.backends.iter().any(|b| b.service_name == "svc-b"),
            "only the scoped Gateway's UDP backends"
        );
        let b = scope_config(&config, "default", "b");
        assert_ne!(a.fingerprint, b.fingerprint);

        let mut without = config.clone();
        without.udp_proxy_routes.clear();
        assert_ne!(
            config_fingerprint(&config),
            config_fingerprint(&without),
            "UDP routes are part of the fingerprint"
        );
    }

    #[test]
    fn test_compile_tls_tcp_backends_in_backend_keys() {
        let store = empty_store();
        setup_tls_gateway(&store, "default", "gw", "tls", None);

        // Add TLS route with endpoint data
        let tls_key = NamespacedName {
            namespace: "default".to_string(),
            name: "tls-route".to_string(),
        };
        store.tls_routes.insert(
            tls_key,
            TLSRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["tls.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "default".to_string(),
                    gateway_name: "gw".to_string(),
                    section_name: Some("tls".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![BackendRefState {
                    namespace: "default".to_string(),
                    name: "tls-svc".to_string(),
                    port: 443,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                creation_timestamp: None,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        // Add endpoints for the TLS backend
        let svc_key = ServiceKey {
            namespace: "default".to_string(),
            name: "tls-svc".to_string(),
            port: 443,
        };
        store.endpoints.insert(
            svc_key,
            vec![BackendEndpoint {
                address: "10.0.0.1".to_string(),
                port: 443,
            }],
        );

        let config = compile_config(&store);
        assert_eq!(config.tls_passthrough_routes.len(), 1);
        // Backend should have endpoints compiled
        let backend = config
            .backends
            .iter()
            .find(|b| b.service_name == "tls-svc")
            .unwrap();
        assert_eq!(backend.endpoints.len(), 1);
        assert_eq!(backend.endpoints[0].address, "10.0.0.1");
    }

    #[tokio::test]
    async fn test_compilation_loop_debounce_and_broadcast() {
        let store = Arc::new(ConfigStore::new());
        let (tx, mut rx) = watch::channel::<CompiledConfig>(CompiledConfig::default());

        let store_clone = Arc::clone(&store);
        let handle = tokio::spawn(async move {
            compilation_loop(store_clone, tx).await;
        });

        // Signal a change
        store.notify_change();

        // Should receive compiled config after ~100ms debounce
        tokio::time::timeout(Duration::from_secs(2), rx.changed())
            .await
            .expect("timeout waiting for compiled config")
            .expect("watch closed");
        let config = rx.borrow_and_update().clone();

        assert_eq!(config.version, 1);
        assert_eq!(config.schema_version, minkgw_types::SCHEMA_VERSION);
        assert_eq!(
            store
                .compiled_version
                .load(std::sync::atomic::Ordering::Acquire),
            1
        );

        handle.abort();
    }

    fn bench_gateway(ports: &[u16]) -> GatewayState {
        GatewayState {
            name: "gw".into(),
            namespace: "default".into(),
            listeners: ports
                .iter()
                .map(|port| ListenerState {
                    name: format!("l{port}"),
                    port: *port,
                    protocol: "HTTP".into(),
                    hostname: None,
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "Same".into(),
                        namespace_selector: None,
                        kinds: None,
                    },
                    tls_cert_refs: vec![],
                    tls_mode: None,
                    external_auth_filters: vec![],
                    tls_cert_blocked: false,
                })
                .collect(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn compilation_loop_compiles_after_a_short_quiet_period_and_batches_a_burst() {
        // PERF-CP-2: a single write compiles after COMPILE_QUIET, not after the
        // full window; writes closer together than that coalesce into one
        // compile; back-to-back single writes each propagate quickly.
        let store = Arc::new(ConfigStore::new());
        let (tx, mut rx) = watch::channel::<CompiledConfig>(CompiledConfig::default());
        let handle = tokio::spawn(compilation_loop(Arc::clone(&store), tx));
        tokio::time::sleep(COMPILE_QUIET * 2).await;
        let gw_key = NamespacedName {
            namespace: "default".into(),
            name: "gw".into(),
        };

        let started = std::time::Instant::now();
        store.insert_and_notify(&store.gateways, gw_key.clone(), bench_gateway(&[80]));
        tokio::time::timeout(Duration::from_secs(2), rx.changed())
            .await
            .expect("first compile")
            .unwrap();
        let first = started.elapsed();
        assert!(
            first < COMPILE_DEBOUNCE / 2,
            "a lone write must not wait out the debounce cap: took {first:?}"
        );
        assert_eq!(rx.borrow_and_update().listeners.len(), 1);

        // Sequential changes, each after the previous one landed: each is quick.
        let started = std::time::Instant::now();
        store.insert_and_notify(&store.gateways, gw_key.clone(), bench_gateway(&[80, 81]));
        tokio::time::timeout(Duration::from_secs(2), rx.changed())
            .await
            .expect("second compile")
            .unwrap();
        let second = started.elapsed();
        assert!(
            second < COMPILE_DEBOUNCE / 2,
            "a write right after a compile must not be rate limited: took {second:?}"
        );
        assert_eq!(rx.borrow_and_update().version, 2);

        // A burst inside the quiet period: exactly one more compile.
        for ports in [&[80, 81, 82][..], &[80, 81, 82, 83], &[80, 81, 82, 83, 84]] {
            store.insert_and_notify(&store.gateways, gw_key.clone(), bench_gateway(ports));
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        tokio::time::timeout(Duration::from_secs(2), rx.changed())
            .await
            .expect("burst compile")
            .unwrap();
        assert_eq!(
            rx.borrow_and_update().listeners.len(),
            5,
            "the burst compiled as one"
        );
        assert_eq!(rx.borrow().version, 3);
        assert!(
            tokio::time::timeout(COMPILE_DEBOUNCE * 2, rx.changed())
                .await
                .is_err(),
            "no fourth compile"
        );
        handle.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn compilation_loop_still_compiles_under_continuous_churn() {
        let store = Arc::new(ConfigStore::new());
        let (tx, rx) = watch::channel(CompiledConfig::default());
        let mut worker = std::pin::pin!(compilation_loop(Arc::clone(&store), tx));
        let key = NamespacedName {
            namespace: "default".into(),
            name: "gw".into(),
        };
        let mut port: u16 = 8000;
        let tick = COMPILE_QUIET / 2;

        for window in 1..=3 {
            let deadline = Instant::now() + COMPILE_DEBOUNCE;
            loop {
                // Each write has a distinct fingerprint. Poll the real loop after
                // every notification so the test controls time and task ordering.
                port += 1;
                store.insert_and_notify(&store.gateways, key.clone(), bench_gateway(&[port]));
                assert!(futures::poll!(&mut worker).is_pending());
                if Instant::now() == deadline {
                    break;
                }
                assert_eq!(rx.borrow().version, window - 1, "burst should coalesce");
                tokio::time::advance(tick.min(deadline - Instant::now())).await;
            }
            let published = rx.borrow();
            assert_eq!(
                published.version, window,
                "continuous writes must not starve publication"
            );
            assert_eq!(published.listeners[0].port, u32::from(port));
        }
    }

    #[tokio::test]
    async fn compilation_loop_with_test_clock_debounce_and_grace_expiry() {
        use crate::clock::MonotonicClock;
        let clock = Arc::new(crate::clock::TestClock::new());
        let store = Arc::new(ConfigStore::with_clock(clock.clone()));
        let (tx, rx) = watch::channel(CompiledConfig::default());
        let mut worker = std::pin::pin!(compilation_loop(Arc::clone(&store), tx));
        let key = NamespacedName {
            namespace: "default".into(),
            name: "gw".into(),
        };

        // 1. Quiet period: stays uncompiled at COMPILE_QUIET - 1ms, compiles at COMPILE_QUIET.
        store.insert_and_notify(&store.gateways, key.clone(), bench_gateway(&[80]));
        assert!(futures::poll!(&mut worker).is_pending());
        clock.advance(COMPILE_QUIET - Duration::from_millis(1));
        assert!(futures::poll!(&mut worker).is_pending());
        assert_eq!(rx.borrow().version, 0);
        clock.advance(Duration::from_millis(1));
        assert!(futures::poll!(&mut worker).is_pending());
        assert_eq!(rx.borrow().version, 1);

        // Acknowledge v1 slice on a dataplane.
        let v1_fp = store
            .compiled_gateway_fingerprints
            .get(&key)
            .map(|e| *e)
            .expect("v1 slice fp");
        store.record_applied("dp-1", key.clone(), v1_fp);
        assert!(store.is_programmed_for(&key));

        // 2. Continuous churn inside quiet windows coalesces until COMPILE_DEBOUNCE.
        let mut ev_rx = store.events.subscribe();
        let deadline = clock.now() + COMPILE_DEBOUNCE;
        let tick = COMPILE_QUIET / 2;
        let mut port = 9000u16;
        loop {
            port += 1;
            store.insert_and_notify(&store.gateways, key.clone(), bench_gateway(&[port]));
            assert!(futures::poll!(&mut worker).is_pending());
            if clock.now() >= deadline {
                break;
            }
            assert_eq!(rx.borrow().version, 1, "writes inside debounce coalesce");
            let step = tick.min(deadline.saturating_duration_since(clock.now()));
            clock.advance(step);
        }
        assert_eq!(rx.borrow().version, 2);
        assert_eq!(rx.borrow().listeners[0].port, u32::from(port));

        // Let the spawned grace expiry task poll once to capture the v2 deadline.
        tokio::task::yield_now().await;
        assert!(store.is_programmed_for(&key));

        // 3. Spawned grace expiry stays active at PROGRAMMED_GRACE - 1ms and
        //    fires immediately once the TestClock reaches PROGRAMMED_GRACE.
        clock.advance(crate::store::PROGRAMMED_GRACE - Duration::from_millis(1));
        tokio::task::yield_now().await;
        assert!(store.is_programmed_for(&key));
        assert!(ev_rx.try_recv().is_err());

        clock.advance(Duration::from_millis(1));
        let mut saw_programmed = false;
        for _ in 0..10 {
            tokio::task::yield_now().await;
            while let Ok((_, ev)) = ev_rx.try_recv() {
                if ev == crate::store::Event::Programmed(key.clone()) {
                    saw_programmed = true;
                }
            }
            if saw_programmed {
                break;
            }
        }
        assert!(!store.is_programmed_for(&key));
        assert!(
            saw_programmed,
            "spawned grace expiry must emit Event::Programmed"
        );
    }

    #[tokio::test]
    async fn test_compilation_loop_route_deletion_pushes_update() {
        // Verify the full lifecycle: add route → compile → delete route → compile
        // The dataplane must receive a config with 0 routes after deletion.
        let store = Arc::new(ConfigStore::new());
        let (tx, mut rx) = watch::channel::<CompiledConfig>(CompiledConfig::default());

        // Set up a gateway so routes compile
        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "test-gw".to_string(),
        };
        store.gateways.insert(
            gw_key,
            GatewayState {
                name: "test-gw".to_string(),
                namespace: "default".to_string(),
                listeners: vec![ListenerState {
                    name: "http".to_string(),
                    port: 80,
                    protocol: "HTTP".to_string(),
                    hostname: None,
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "Same".to_string(),
                        namespace_selector: None,
                        kinds: None,
                    },
                    tls_cert_refs: vec![],
                    tls_mode: None,
                    external_auth_filters: vec![],
                    tls_cert_blocked: false,
                }],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,
                ..Default::default()
            },
        );

        let store_clone = Arc::clone(&store);
        let handle = tokio::spawn(async move {
            compilation_loop(store_clone, tx).await;
        });

        // Step 1: Add an HTTPRoute
        let route_key = NamespacedName {
            namespace: "default".to_string(),
            name: "test-route".to_string(),
        };
        store.http_routes.insert(
            route_key.clone(),
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["test.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "default".to_string(),
                    gateway_name: "test-gw".to_string(),
                    section_name: None,
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/test".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "backend".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );
        store.notify_change();

        // Should receive config with 1 route
        tokio::time::timeout(Duration::from_secs(2), rx.changed())
            .await
            .expect("timeout waiting for config after add")
            .expect("watch closed");
        let config = rx.borrow_and_update().clone();
        assert_eq!(config.routes.len(), 1, "should have 1 route after add");
        assert_eq!(config.version, 1);

        // Step 2: Delete the HTTPRoute (simulating what reconciler does on deletion)
        store.http_routes.remove(&route_key);
        store.notify_change();

        // Should receive config with 0 routes
        tokio::time::timeout(Duration::from_secs(2), rx.changed())
            .await
            .expect("timeout waiting for config after delete")
            .expect("watch closed");
        let config2 = rx.borrow_and_update().clone();
        assert_eq!(
            config2.routes.len(),
            0,
            "should have 0 routes after deletion"
        );
        assert!(config2.version > 1, "version should increment");

        handle.abort();
    }

    #[tokio::test]
    async fn test_compilation_loop_unchanged_config_not_broadcast() {
        // Verify that notify_change without actual store changes doesn't
        // send a new config (prevents unnecessary dataplane churn).
        let store = Arc::new(ConfigStore::new());
        let (tx, mut rx) = watch::channel::<CompiledConfig>(CompiledConfig::default());

        let store_clone = Arc::clone(&store);
        let handle = tokio::spawn(async move {
            compilation_loop(store_clone, tx).await;
        });

        // First notify: empty store → version 1
        store.notify_change();
        tokio::time::timeout(Duration::from_secs(2), rx.changed())
            .await
            .expect("timeout")
            .expect("watch closed");
        let config = rx.borrow_and_update().clone();
        assert_eq!(config.version, 1);

        // Second notify: store hasn't changed → should NOT send
        store.notify_change();
        let result = tokio::time::timeout(Duration::from_millis(300), rx.changed()).await;
        assert!(
            result.is_err(),
            "should NOT receive update when config unchanged"
        );

        handle.abort();
    }

    // --- OR match semantics tests (Gateway API conformance) ---

    #[test]
    fn test_compile_or_match_produces_multiple_routes() {
        // Gateway API spec: multiple match entries within a rule are OR'd.
        // A rule with 2 match entries (different headers, no paths) should
        // produce 2 RouteConfigs per backend.
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "or-match-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["api.example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![
                        HTTPRouteMatchState {
                            path: None,
                            headers: vec![(
                                "color".to_string(),
                                "blue".to_string(),
                                "Exact".to_string(),
                            )],
                            method: None,
                            query_params: vec![],
                        },
                        HTTPRouteMatchState {
                            path: None,
                            headers: vec![(
                                "color".to_string(),
                                "green".to_string(),
                                "Exact".to_string(),
                            )],
                            method: None,
                            query_params: vec![],
                        },
                    ],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "backend-svc".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        // Should produce 2 routes (one per match entry), not 1 flattened route
        assert_eq!(
            config.routes.len(),
            2,
            "expected 2 routes for OR match semantics"
        );
        // First route: color=blue
        let r0 = &config.routes[0];
        assert_eq!(r0.header_matches.len(), 1);
        assert_eq!(r0.header_matches[0].name, "color");
        assert_eq!(r0.header_matches[0].value, "blue");
        // Second route: color=green
        let r1 = &config.routes[1];
        assert_eq!(r1.header_matches.len(), 1);
        assert_eq!(r1.header_matches[0].name, "color");
        assert_eq!(r1.header_matches[0].value, "green");
        // Both should point to same backend
        assert_eq!(r0.service_name, "backend-svc");
        assert_eq!(r1.service_name, "backend-svc");
    }

    #[test]
    fn test_compile_and_match_within_single_entry() {
        // Multiple headers within a single match entry are AND'd.
        // Should produce 1 RouteConfig with both headers.
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "and-match-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["api.example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: None,
                        headers: vec![
                            ("color".to_string(), "blue".to_string(), "Exact".to_string()),
                            ("animal".to_string(), "cat".to_string(), "Exact".to_string()),
                        ],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "backend-svc".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1, "single match entry -> 1 route");
        let route = &config.routes[0];
        assert_eq!(
            route.header_matches.len(),
            2,
            "both headers should be in the same route"
        );
        let names: Vec<&str> = route
            .header_matches
            .iter()
            .map(|h| h.name.as_str())
            .collect();
        assert!(names.contains(&"color"));
        assert!(names.contains(&"animal"));
    }

    #[test]
    fn test_compile_match_with_path_and_headers() {
        // A match entry with both path AND header should produce 1 RouteConfig with both.
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "path-header-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["api.example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/api".to_string(), "Prefix".to_string())),
                        headers: vec![(
                            "version".to_string(),
                            "v2".to_string(),
                            "Exact".to_string(),
                        )],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "backend-svc".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1);
        let route = &config.routes[0];
        assert_eq!(route.paths.len(), 1);
        assert_eq!(route.paths[0].path, "/api");
        assert_eq!(route.header_matches.len(), 1);
        assert_eq!(route.header_matches[0].name, "version");
    }

    #[test]
    fn test_compile_multiple_matches_different_paths() {
        // 2 match entries with different paths -> 2 RouteConfigs with different paths
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "multi-path-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["api.example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![
                        HTTPRouteMatchState {
                            path: Some(("/foo".to_string(), "Prefix".to_string())),
                            headers: vec![],
                            method: None,
                            query_params: vec![],
                        },
                        HTTPRouteMatchState {
                            path: Some(("/bar".to_string(), "Exact".to_string())),
                            headers: vec![],
                            method: None,
                            query_params: vec![],
                        },
                    ],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "backend-svc".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 2, "2 match entries -> 2 routes");
        let paths: Vec<&str> = config
            .routes
            .iter()
            .flat_map(|r| r.paths.iter().map(|p| p.path.as_str()))
            .collect();
        assert!(paths.contains(&"/foo"));
        assert!(paths.contains(&"/bar"));
        // Each route should have exactly 1 path
        assert_eq!(config.routes[0].paths.len(), 1);
        assert_eq!(config.routes[1].paths.len(), 1);
    }

    #[test]
    fn test_compile_or_match_with_methods() {
        // 2 match entries with different methods -> 2 RouteConfigs
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "method-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["api.example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![
                        HTTPRouteMatchState {
                            path: Some(("/api".to_string(), "Prefix".to_string())),
                            headers: vec![],
                            method: Some("GET".to_string()),
                            query_params: vec![],
                        },
                        HTTPRouteMatchState {
                            path: Some(("/api".to_string(), "Prefix".to_string())),
                            headers: vec![],
                            method: Some("POST".to_string()),
                            query_params: vec![],
                        },
                    ],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "backend-svc".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(
            config.routes.len(),
            2,
            "2 match entries with different methods -> 2 routes"
        );
        let methods: Vec<&str> = config
            .routes
            .iter()
            .map(|r| r.method_match.as_str())
            .collect();
        assert!(methods.contains(&"GET"));
        assert!(methods.contains(&"POST"));
    }

    // -----------------------------------------------------------------------
    // intersect_hostnames unit tests (Issue 3)
    // -----------------------------------------------------------------------

    #[test]
    fn test_intersect_hostnames_wildcard_with_multi_level_subdomain() {
        // *.bar.com + multiple.prefixes.bar.com → MATCH (intersection allows multi-level)
        // Gateway API intersection semantics: a wildcard intersects with any hostname
        // under that domain, including multi-level subdomains.
        let result = intersect_hostnames("*.bar.com", "multiple.prefixes.bar.com");
        assert_eq!(
            result,
            Some("multiple.prefixes.bar.com".to_string()),
            "wildcard *.bar.com should intersect with multi-level multiple.prefixes.bar.com"
        );
    }

    #[test]
    fn test_intersect_hostnames_wildcard_with_apex_no_match() {
        // *.bar.com + bar.com → should NOT match (apex doesn't match wildcard)
        let result = intersect_hostnames("*.bar.com", "bar.com");
        assert_eq!(
            result, None,
            "wildcard *.bar.com should NOT match apex bar.com"
        );
    }

    #[test]
    fn test_intersect_hostnames_exact_match() {
        // bar.com + bar.com → exact match
        let result = intersect_hostnames("bar.com", "bar.com");
        assert_eq!(result, Some("bar.com".to_string()));
    }

    #[test]
    fn test_intersect_hostnames_exact_mismatch() {
        // foo.com + bar.com → no match
        let result = intersect_hostnames("foo.com", "bar.com");
        assert_eq!(result, None);
    }

    #[test]
    fn test_intersect_hostnames_both_wildcards_same_domain() {
        // *.bar.com + *.bar.com → match
        let result = intersect_hostnames("*.bar.com", "*.bar.com");
        assert_eq!(result, Some("*.bar.com".to_string()));
    }

    #[test]
    fn test_intersect_hostnames_both_wildcards_more_specific() {
        // *.bar.com + *.sub.bar.com → *.sub.bar.com (more specific)
        let result = intersect_hostnames("*.bar.com", "*.sub.bar.com");
        assert_eq!(
            result,
            Some("*.sub.bar.com".to_string()),
            "more specific wildcard should win"
        );
    }

    #[test]
    fn test_intersect_hostnames_both_wildcards_reversed() {
        // *.sub.bar.com + *.bar.com → *.sub.bar.com (listener is more specific)
        let result = intersect_hostnames("*.sub.bar.com", "*.bar.com");
        assert_eq!(
            result,
            Some("*.sub.bar.com".to_string()),
            "more specific wildcard should win regardless of order"
        );
    }

    #[test]
    fn test_intersect_hostnames_wildcard_listener_exact_route() {
        // *.bar.com + foo.bar.com → foo.bar.com (route is more specific)
        let result = intersect_hostnames("*.bar.com", "foo.bar.com");
        assert_eq!(result, Some("foo.bar.com".to_string()));
    }

    #[test]
    fn test_intersect_hostnames_exact_listener_wildcard_route() {
        // foo.bar.com + *.bar.com → foo.bar.com (listener is more specific)
        let result = intersect_hostnames("foo.bar.com", "*.bar.com");
        assert_eq!(result, Some("foo.bar.com".to_string()));
    }

    #[test]
    fn test_intersect_hostnames_case_insensitive_exact() {
        // Bar.Com + bar.com → match (case insensitive, result is lowercase)
        let result = intersect_hostnames("Bar.Com", "bar.com");
        assert_eq!(result, Some("bar.com".to_string()));
    }

    #[test]
    fn test_intersect_hostnames_disjoint_wildcards() {
        // *.foo.com + *.bar.com → no match (different domains)
        let result = intersect_hostnames("*.foo.com", "*.bar.com");
        assert_eq!(result, None);
    }

    // -----------------------------------------------------------------------
    // Redirect-only rules (no backendRefs) — Gateway API conformance
    // -----------------------------------------------------------------------

    #[test]
    fn test_compile_redirect_only_rule_no_backend() {
        // A rule with a redirect filter and NO backendRefs should still produce a RouteConfig.
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "redirect-only".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/hostname-redirect".to_string(), "Exact".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![HTTPFilterState::RequestRedirect {
                        scheme: None,
                        hostname: Some("example.org".to_string()),
                        port: None,
                        path: None,
                        path_type: None,
                        status_code: 302,
                    }],
                    backend_refs: vec![], // NO backends — redirect only
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(
            config.routes.len(),
            1,
            "redirect-only rule must produce a RouteConfig"
        );
        let route = &config.routes[0];
        let redir = route
            .redirect
            .as_ref()
            .expect("route must have redirect filter");
        assert_eq!(redir.hostname, "example.org");
        assert_eq!(redir.status_code, 302);
        assert!(
            route.service_name.is_empty(),
            "redirect route should have empty service_name"
        );
    }

    #[test]
    fn test_compile_redirect_with_path_replacement() {
        // A redirect-only rule with ReplacePrefixMatch path replacement
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "redirect-path".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/original-prefix".to_string(), "PathPrefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![HTTPFilterState::RequestRedirect {
                        scheme: None,
                        hostname: None,
                        port: None,
                        path: Some("/replacement-prefix".to_string()),
                        path_type: Some("ReplacePrefixMatch".to_string()),
                        status_code: 302,
                    }],
                    backend_refs: vec![], // NO backends
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(
            config.routes.len(),
            1,
            "redirect-only rule with path must produce a RouteConfig"
        );
        let route = &config.routes[0];
        let redir = route
            .redirect
            .as_ref()
            .expect("route must have redirect filter");
        assert_eq!(redir.path, "/replacement-prefix");
        assert_eq!(redir.path_type, "ReplacePrefixMatch");
        assert_eq!(redir.status_code, 302);
    }

    #[test]
    fn test_compile_redirect_multiple_matches_no_backend() {
        // Multiple match entries in a redirect-only rule should each produce a RouteConfig
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "multi-redirect".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![
                        HTTPRouteMatchState {
                            path: Some(("/a".to_string(), "Exact".to_string())),
                            headers: vec![],
                            method: None,
                            query_params: vec![],
                        },
                        HTTPRouteMatchState {
                            path: Some(("/b".to_string(), "Exact".to_string())),
                            headers: vec![],
                            method: None,
                            query_params: vec![],
                        },
                    ],
                    filters: vec![HTTPFilterState::RequestRedirect {
                        scheme: Some("https".to_string()),
                        hostname: None,
                        port: None,
                        path: None,
                        path_type: None,
                        status_code: 301,
                    }],
                    backend_refs: vec![],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(
            config.routes.len(),
            2,
            "each match entry must produce its own RouteConfig"
        );
        for route in &config.routes {
            let redir = route.redirect.as_ref().expect("must have redirect");
            assert_eq!(redir.scheme, "https");
            assert_eq!(redir.status_code, 301);
        }
    }

    // -----------------------------------------------------------------------
    // HTTPRouteHostnameIntersection conformance tests
    // (mirrors sigs.k8s.io/gateway-api/conformance/tests/httproute-hostname-intersection)
    // -----------------------------------------------------------------------

    /// Helper: create a gateway with the given listeners and insert into store.
    fn setup_gateway_with_listeners(
        store: &ConfigStore,
        ns: &str,
        name: &str,
        listeners: Vec<ListenerState>,
    ) {
        let key = NamespacedName {
            namespace: ns.to_string(),
            name: name.to_string(),
        };
        store.gateways.insert(
            key,
            GatewayState {
                name: name.to_string(),
                namespace: ns.to_string(),
                listeners,
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,
                ..Default::default()
            },
        );
    }

    fn make_listener(name: &str, hostname: Option<&str>) -> ListenerState {
        ListenerState {
            name: name.to_string(),
            port: 80,
            protocol: "HTTP".to_string(),
            hostname: hostname.map(|s| s.to_string()),
            accepted: true,
            conflicted: false,
            resolved_refs: true,
            allowed_routes: AllowedRoutesState {
                namespaces_from: "Same".to_string(),
                namespace_selector: None,
                kinds: None,
            },
            tls_cert_refs: vec![],
            tls_mode: None,
            external_auth_filters: vec![],
            tls_cert_blocked: false,
        }
    }

    fn make_listener_on_port(name: &str, hostname: Option<&str>, port: u16) -> ListenerState {
        ListenerState {
            port,
            ..make_listener(name, hostname)
        }
    }

    fn make_parent_ref(ns: &str, gw_name: &str, section: Option<&str>) -> ParentRefState {
        ParentRefState {
            parent_kind: ParentKind::Gateway,
            gateway_namespace: ns.to_string(),
            gateway_name: gw_name.to_string(),
            section_name: section.map(|s| s.to_string()),
            port: None,
            accepted: true,
            resolved_refs: true,
            reject_reason: None,
        }
    }

    fn make_parent_ref_with_port(
        ns: &str,
        gw_name: &str,
        section: Option<&str>,
        port: u16,
    ) -> ParentRefState {
        ParentRefState {
            port: Some(port),
            ..make_parent_ref(ns, gw_name, section)
        }
    }

    fn make_http_route(
        ns: &str,
        hostnames: Vec<&str>,
        parent_refs: Vec<ParentRefState>,
        path: &str,
        backend: &str,
    ) -> HTTPRouteState {
        HTTPRouteState {
            namespace: ns.to_string(),
            hostnames: hostnames.into_iter().map(|s| s.to_string()).collect(),
            parent_refs,
            rules: vec![HTTPRouteRuleState {
                matches: vec![HTTPRouteMatchState {
                    path: Some((path.to_string(), "Prefix".to_string())),
                    headers: vec![],
                    method: None,
                    query_params: vec![],
                }],
                filters: vec![],
                backend_refs: vec![BackendRefState {
                    namespace: ns.to_string(),
                    name: backend.to_string(),
                    port: 8080,
                    weight: 1,
                    filters: vec![],
                }],
                request_timeout_ms: None,
                backend_request_timeout_ms: None,
                retry: None,
            }],
            generation: 1,
            creation_timestamp: None,
        }
    }

    #[test]
    fn compile_is_deterministic_for_multi_hostname_routes() {
        // The fingerprint is how "nothing changed" is decided all the way to the
        // data plane. Effective hostnames used to come out of a HashSet, so a
        // route with several hostnames produced a different fingerprint on every
        // compile; each "new" config flipped Programmed, the Gateway reconcile
        // woke the compiler again, and the controller spun at 30 reconciles/s.
        let store = empty_store();
        let parent = setup_default_gateway(&store);
        for i in 0..4 {
            store.http_routes.insert(
                NamespacedName {
                    namespace: "default".into(),
                    name: format!("r{i}"),
                },
                make_http_route(
                    "default",
                    vec![
                        "a.example.com",
                        "b.example.com",
                        "c.example.com",
                        "d.example.com",
                    ],
                    vec![parent.clone()],
                    &format!("/p{i}"),
                    "svc",
                ),
            );
        }
        store.endpoints.insert(
            ServiceKey {
                namespace: "default".into(),
                name: "svc".into(),
                port: 8080,
            },
            vec![
                BackendEndpoint {
                    address: "10.0.0.1".into(),
                    port: 8080,
                },
                BackendEndpoint {
                    address: "10.0.0.2".into(),
                    port: 8080,
                },
            ],
        );
        let first = config_fingerprint(&compile_config(&store));
        for _ in 0..50 {
            assert_eq!(
                config_fingerprint(&compile_config(&store)),
                first,
                "same store, same fingerprint"
            );
        }
    }

    // --- Unit tests for compute_effective_hostnames ---

    #[test]
    fn test_hostname_intersection_specific_route_matches_specific_listener() {
        // Route hostnames ["non.matching.com", "*.nonmatchingwildcard.io", "very.specific.com"]
        // Listener hostname: "very.specific.com"
        // Expected effective: ["very.specific.com"]
        let store = empty_store();
        setup_gateway_with_listeners(
            &store,
            "default",
            "gw",
            vec![make_listener("listener-1", Some("very.specific.com"))],
        );

        let hr = make_http_route(
            "default",
            vec![
                "non.matching.com",
                "*.nonmatchingwildcard.io",
                "very.specific.com",
            ],
            vec![make_parent_ref("default", "gw", None)],
            "/s1",
            "backend-v1",
        );

        let effective = compute_effective_hostnames(&hr, &gw_map_from_store(&store));
        assert_eq!(effective.len(), 1);
        assert!(effective.contains(&"very.specific.com".to_string()));
    }

    #[test]
    fn test_hostname_intersection_specific_routes_match_wildcard_listener() {
        // Route hostnames: ["non.matching.com", "wildcard.io", "foo.wildcard.io", "bar.wildcard.io", "foo.bar.wildcard.io"]
        // Listener hostname: "*.wildcard.io"
        // Expected: foo.wildcard.io, bar.wildcard.io, foo.bar.wildcard.io (multi-level allowed in intersection)
        // NOT wildcard.io (apex) or non.matching.com
        let store = empty_store();
        setup_gateway_with_listeners(
            &store,
            "default",
            "gw",
            vec![make_listener("listener-2", Some("*.wildcard.io"))],
        );

        let hr = make_http_route(
            "default",
            vec![
                "non.matching.com",
                "wildcard.io",
                "foo.wildcard.io",
                "bar.wildcard.io",
                "foo.bar.wildcard.io",
            ],
            vec![make_parent_ref("default", "gw", None)],
            "/s2",
            "backend-v2",
        );

        let effective = compute_effective_hostnames(&hr, &gw_map_from_store(&store));
        assert_eq!(
            effective.len(),
            3,
            "expected 3 matching hosts (multi-level allowed in intersection), got: {:?}",
            effective
        );
        assert!(effective.contains(&"foo.wildcard.io".to_string()));
        assert!(effective.contains(&"bar.wildcard.io".to_string()));
        assert!(effective.contains(&"foo.bar.wildcard.io".to_string()));
        // Must NOT contain apex or non-matching
        assert!(!effective.contains(&"wildcard.io".to_string()));
        assert!(!effective.contains(&"non.matching.com".to_string()));
    }

    #[test]
    fn test_hostname_intersection_wildcard_route_matches_specific_listener() {
        // Route hostnames: ["non.matching.com", "*.specific.com"]
        // Listener hostname: "very.specific.com"
        // Expected: ["very.specific.com"] (wildcard intersected with exact → exact)
        let store = empty_store();
        setup_gateway_with_listeners(
            &store,
            "default",
            "gw",
            vec![make_listener("listener-1", Some("very.specific.com"))],
        );

        let hr = make_http_route(
            "default",
            vec!["non.matching.com", "*.specific.com"],
            vec![make_parent_ref("default", "gw", None)],
            "/s3",
            "backend-v3",
        );

        let effective = compute_effective_hostnames(&hr, &gw_map_from_store(&store));
        assert_eq!(
            effective.len(),
            1,
            "expected 1 matching host, got: {:?}",
            effective
        );
        assert!(effective.contains(&"very.specific.com".to_string()));
        // *.specific.com ∩ very.specific.com = very.specific.com ONLY
        // foo.specific.com must NOT be in the output
    }

    #[test]
    fn test_hostname_intersection_wildcard_route_matches_wildcard_listener() {
        // Route hostnames: ["*.anotherwildcard.io"]
        // Listener hostname: "*.anotherwildcard.io"
        // Expected: ["*.anotherwildcard.io"]
        let store = empty_store();
        setup_gateway_with_listeners(
            &store,
            "default",
            "gw",
            vec![make_listener("listener-3", Some("*.anotherwildcard.io"))],
        );

        let hr = make_http_route(
            "default",
            vec!["*.anotherwildcard.io"],
            vec![make_parent_ref("default", "gw", None)],
            "/s4",
            "backend-v1",
        );

        let effective = compute_effective_hostnames(&hr, &gw_map_from_store(&store));
        assert_eq!(
            effective.len(),
            1,
            "expected 1 matching host, got: {:?}",
            effective
        );
        assert!(effective.contains(&"*.anotherwildcard.io".to_string()));
    }

    #[test]
    fn test_hostname_intersection_no_intersection() {
        // Route hostnames: ["specific.but.wrong.com", "wildcard.io"]
        // Gateway listeners: "very.specific.com", "*.wildcard.io", "*.anotherwildcard.io"
        // Expected: empty (no intersection)
        // "wildcard.io" does NOT match "*.wildcard.io" (apex doesn't match wildcard)
        // "specific.but.wrong.com" doesn't match any listener
        let store = empty_store();
        setup_gateway_with_listeners(
            &store,
            "default",
            "gw",
            vec![
                make_listener("listener-1", Some("very.specific.com")),
                make_listener("listener-2", Some("*.wildcard.io")),
                make_listener("listener-3", Some("*.anotherwildcard.io")),
            ],
        );

        let hr = make_http_route(
            "default",
            vec!["specific.but.wrong.com", "wildcard.io"],
            vec![make_parent_ref("default", "gw", None)],
            "/s5",
            "backend-v2",
        );

        let effective = compute_effective_hostnames(&hr, &gw_map_from_store(&store));
        assert!(
            effective.is_empty(),
            "expected no intersection, got: {:?}",
            effective
        );
    }

    #[test]
    fn test_hostname_intersection_no_hostname_listener_uses_route_hostnames() {
        // Listener has no hostname restriction.
        // Route hostnames: ["first.com", "sub.first.com", "second.com", "sub.second.com"]
        // Expected: all route hostnames
        let store = empty_store();
        setup_gateway_with_listeners(
            &store,
            "default",
            "gw-all",
            vec![make_listener("listener-1", None)],
        );

        let hr = make_http_route(
            "default",
            vec!["first.com", "sub.first.com", "second.com", "sub.second.com"],
            vec![make_parent_ref("default", "gw-all", None)],
            "/",
            "backend-v2",
        );

        let effective = compute_effective_hostnames(&hr, &gw_map_from_store(&store));
        assert_eq!(
            effective.len(),
            4,
            "expected all 4 route hostnames, got: {:?}",
            effective
        );
        assert!(effective.contains(&"first.com".to_string()));
        assert!(effective.contains(&"sub.first.com".to_string()));
        assert!(effective.contains(&"second.com".to_string()));
        assert!(effective.contains(&"sub.second.com".to_string()));
    }

    // --- Full end-to-end compile_config test for hostname intersection ---

    #[test]
    fn test_compile_hostname_intersection_full_scenario() {
        // Mirrors the full httproute-hostname-intersection.yaml conformance test.
        // Sets up gateways and routes exactly as in the YAML and verifies the
        // compiled output has the correct host assignments.
        let store = empty_store();
        let ns = "gateway-conformance-infra";

        // Gateway: httproute-hostname-intersection with 3 listeners
        setup_gateway_with_listeners(
            &store,
            ns,
            "httproute-hostname-intersection",
            vec![
                make_listener("listener-1", Some("very.specific.com")),
                make_listener("listener-2", Some("*.wildcard.io")),
                make_listener("listener-3", Some("*.anotherwildcard.io")),
            ],
        );

        // Gateway: httproute-hostname-intersection-all with 1 listener (no hostname)
        setup_gateway_with_listeners(
            &store,
            ns,
            "httproute-hostname-intersection-all",
            vec![make_listener("listener-1", None)],
        );

        // Route 1: specific-host-matches-listener-specific-host
        store.http_routes.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: "specific-host-matches-listener-specific-host".to_string(),
            },
            make_http_route(
                ns,
                vec![
                    "non.matching.com",
                    "*.nonmatchingwildcard.io",
                    "very.specific.com",
                ],
                vec![make_parent_ref(ns, "httproute-hostname-intersection", None)],
                "/s1",
                "infra-backend-v1",
            ),
        );

        // Route 2: specific-host-matches-listener-wildcard-host
        store.http_routes.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: "specific-host-matches-listener-wildcard-host".to_string(),
            },
            make_http_route(
                ns,
                vec![
                    "non.matching.com",
                    "wildcard.io",
                    "foo.wildcard.io",
                    "bar.wildcard.io",
                    "foo.bar.wildcard.io",
                ],
                vec![make_parent_ref(ns, "httproute-hostname-intersection", None)],
                "/s2",
                "infra-backend-v2",
            ),
        );

        // Route 3: wildcard-host-matches-listener-specific-host
        store.http_routes.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: "wildcard-host-matches-listener-specific-host".to_string(),
            },
            make_http_route(
                ns,
                vec!["non.matching.com", "*.specific.com"],
                vec![make_parent_ref(ns, "httproute-hostname-intersection", None)],
                "/s3",
                "infra-backend-v3",
            ),
        );

        // Route 4: wildcard-host-matches-listener-wildcard-host
        store.http_routes.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: "wildcard-host-matches-listener-wildcard-host".to_string(),
            },
            make_http_route(
                ns,
                vec!["*.anotherwildcard.io"],
                vec![make_parent_ref(ns, "httproute-hostname-intersection", None)],
                "/s4",
                "infra-backend-v1",
            ),
        );

        // Route 5: no-intersecting-hosts (should produce NO routes)
        store.http_routes.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: "no-intersecting-hosts".to_string(),
            },
            make_http_route(
                ns,
                vec!["specific.but.wrong.com", "wildcard.io"],
                vec![make_parent_ref(ns, "httproute-hostname-intersection", None)],
                "/s5",
                "infra-backend-v2",
            ),
        );

        // Route 6: httproute-hostname-intersection-all (no-hostname listener)
        store.http_routes.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: "httproute-hostname-intersection-all".to_string(),
            },
            make_http_route(
                ns,
                vec!["first.com", "sub.first.com", "second.com", "sub.second.com"],
                vec![make_parent_ref(
                    ns,
                    "httproute-hostname-intersection-all",
                    None,
                )],
                "/",
                "infra-backend-v2",
            ),
        );

        let config = compile_config(&store);

        // Collect routes by (host, path) → service_name for easy assertion
        let route_map: std::collections::HashMap<(String, String), String> = config
            .routes
            .iter()
            .map(|r| {
                (
                    (r.host.clone(), r.paths[0].path.clone()),
                    r.service_name.clone(),
                )
            })
            .collect();

        // Route 1: very.specific.com/s1 → infra-backend-v1
        assert_eq!(
            route_map.get(&("very.specific.com".to_string(), "/s1".to_string())),
            Some(&"infra-backend-v1".to_string()),
            "very.specific.com/s1 should route to infra-backend-v1"
        );

        // Route 2: foo.wildcard.io/s2, bar.wildcard.io/s2, foo.bar.wildcard.io/s2 → infra-backend-v2
        // (intersection allows multi-level: *.wildcard.io intersects foo.bar.wildcard.io)
        assert_eq!(
            route_map.get(&("foo.wildcard.io".to_string(), "/s2".to_string())),
            Some(&"infra-backend-v2".to_string()),
        );
        assert_eq!(
            route_map.get(&("bar.wildcard.io".to_string(), "/s2".to_string())),
            Some(&"infra-backend-v2".to_string()),
        );
        assert_eq!(
            route_map.get(&("foo.bar.wildcard.io".to_string(), "/s2".to_string())),
            Some(&"infra-backend-v2".to_string()),
        );

        // Route 2 MUST NOT have apex or non-matching
        assert!(
            !route_map.contains_key(&("non.matching.com".to_string(), "/s2".to_string())),
            "non.matching.com/s2 must not exist"
        );
        assert!(
            !route_map.contains_key(&("wildcard.io".to_string(), "/s2".to_string())),
            "wildcard.io/s2 must not exist (apex doesn't match *.wildcard.io)"
        );

        // Route 3: very.specific.com/s3 → infra-backend-v3
        // (wildcard *.specific.com ∩ exact very.specific.com = very.specific.com)
        assert_eq!(
            route_map.get(&("very.specific.com".to_string(), "/s3".to_string())),
            Some(&"infra-backend-v3".to_string()),
        );
        // foo.specific.com/s3 must NOT exist
        assert!(
            !route_map.contains_key(&("foo.specific.com".to_string(), "/s3".to_string())),
            "foo.specific.com/s3 must not exist"
        );

        // Route 4: *.anotherwildcard.io/s4 → infra-backend-v1
        assert_eq!(
            route_map.get(&("*.anotherwildcard.io".to_string(), "/s4".to_string())),
            Some(&"infra-backend-v1".to_string()),
        );

        // Route 5: no routes should exist for /s5
        assert!(
            !route_map.contains_key(&("specific.but.wrong.com".to_string(), "/s5".to_string())),
            "no-intersecting-hosts route must not produce any compiled routes"
        );
        assert!(
            !route_map.contains_key(&("wildcard.io".to_string(), "/s5".to_string())),
            "wildcard.io/s5 must not exist"
        );

        // Route 6 (no-hostname listener): all route hostnames should be present
        assert_eq!(
            route_map.get(&("first.com".to_string(), "/".to_string())),
            Some(&"infra-backend-v2".to_string()),
        );
        assert_eq!(
            route_map.get(&("sub.first.com".to_string(), "/".to_string())),
            Some(&"infra-backend-v2".to_string()),
        );
        assert_eq!(
            route_map.get(&("second.com".to_string(), "/".to_string())),
            Some(&"infra-backend-v2".to_string()),
        );
        assert_eq!(
            route_map.get(&("sub.second.com".to_string(), "/".to_string())),
            Some(&"infra-backend-v2".to_string()),
        );

        // "third.com" must NOT have a route (not in route hostnames)
        assert!(
            !route_map.contains_key(&("third.com".to_string(), "/".to_string())),
            "third.com must not match — not in route hostnames even with no-hostname listener"
        );

        // non.matching.com/s1 must NOT exist (not in intersection)
        assert!(
            !route_map.contains_key(&("non.matching.com".to_string(), "/s1".to_string())),
            "non.matching.com/s1 must not exist"
        );

        // anotherwildcard.io/s4 apex must NOT be routable
        // (the compiled route uses *.anotherwildcard.io, NOT the apex)
        assert!(
            !route_map.contains_key(&("anotherwildcard.io".to_string(), "/s4".to_string())),
            "anotherwildcard.io/s4 must not exist (apex doesn't match wildcard)"
        );
    }

    // --- Unit tests for intersect_hostnames helper ---

    #[test]
    fn test_intersect_hostnames_both_exact_match() {
        assert_eq!(
            intersect_hostnames("very.specific.com", "very.specific.com"),
            Some("very.specific.com".to_string()),
        );
    }

    #[test]
    fn test_intersect_hostnames_both_exact_no_match() {
        assert_eq!(
            intersect_hostnames("very.specific.com", "non.matching.com"),
            None,
        );
    }

    #[test]
    fn test_intersect_hostnames_listener_wildcard_route_exact_match() {
        assert_eq!(
            intersect_hostnames("*.wildcard.io", "foo.wildcard.io"),
            Some("foo.wildcard.io".to_string()),
        );
    }

    #[test]
    fn test_intersect_hostnames_listener_wildcard_route_exact_multi_level() {
        // Gateway API intersection allows multi-level: *.wildcard.io intersects foo.bar.wildcard.io
        assert_eq!(
            intersect_hostnames("*.wildcard.io", "foo.bar.wildcard.io"),
            Some("foo.bar.wildcard.io".to_string()),
        );
    }

    #[test]
    fn test_intersect_hostnames_listener_wildcard_route_apex_no_match() {
        // Apex domain "wildcard.io" does NOT match "*.wildcard.io"
        assert_eq!(intersect_hostnames("*.wildcard.io", "wildcard.io"), None,);
    }

    #[test]
    fn test_intersect_hostnames_listener_exact_route_wildcard_match() {
        // *.specific.com ∩ very.specific.com = very.specific.com
        assert_eq!(
            intersect_hostnames("very.specific.com", "*.specific.com"),
            Some("very.specific.com".to_string()),
        );
    }

    #[test]
    fn test_intersect_hostnames_listener_exact_route_wildcard_no_match() {
        assert_eq!(
            intersect_hostnames("very.specific.com", "*.nonmatchingwildcard.io"),
            None,
        );
    }

    #[test]
    fn test_intersect_hostnames_both_wildcard_same_domain() {
        assert_eq!(
            intersect_hostnames("*.anotherwildcard.io", "*.anotherwildcard.io"),
            Some("*.anotherwildcard.io".to_string()),
        );
    }

    #[test]
    fn test_intersect_hostnames_both_wildcard_different_domains() {
        assert_eq!(
            intersect_hostnames("*.wildcard.io", "*.anotherwildcard.io"),
            None,
        );
    }

    #[test]
    fn test_intersect_hostnames_both_wildcard_more_specific() {
        // *.example.com ∩ *.sub.example.com = *.sub.example.com (more specific)
        assert_eq!(
            intersect_hostnames("*.example.com", "*.sub.example.com"),
            Some("*.sub.example.com".to_string()),
        );
        assert_eq!(
            intersect_hostnames("*.sub.example.com", "*.example.com"),
            Some("*.sub.example.com".to_string()),
        );
    }

    // --- Issue 3: Routes with unresolved refs should not be compiled ---

    #[test]
    fn test_compile_includes_routes_with_unresolved_refs() {
        // Conformance: HTTPRouteInvalidReferenceGrant
        // A route with accepted=true but resolved_refs=false should still compile.
        // The invalid backends are omitted from the BackendGroup (empty backend_refs),
        // so the data plane returns HTTP 500 naturally. The status shows ResolvedRefs=False.
        let store = empty_store();
        let parent = setup_default_gateway(&store);

        // Route with unresolved refs (RefNotPermitted)
        let mut unresolved_parent = parent.clone();
        unresolved_parent.resolved_refs = false;

        store.http_routes.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "ref-not-permitted".to_string(),
            },
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec![],
                parent_refs: vec![unresolved_parent],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![], // empty because cross-ns ref was rejected
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);

        // Route should still be compiled (with empty service_name / no backend)
        assert_eq!(
            config.routes.len(),
            1,
            "routes with unresolved refs should still be compiled, got {} routes",
            config.routes.len()
        );
        // The route has no backend — data plane will return 500
        assert!(
            config.routes[0].service_name.is_empty(),
            "route with unresolved refs should have empty service_name"
        );
    }

    #[test]
    fn test_compile_includes_routes_with_resolved_refs() {
        // Control test: routes with resolved refs should still compile normally
        let store = empty_store();
        let parent = setup_default_gateway(&store);

        store.http_routes.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "good-route".to_string(),
            },
            make_http_route("default", vec![], vec![parent], "/", "my-svc"),
        );
        // Populate endpoint so backend lookup succeeds
        store.endpoints.insert(
            ServiceKey {
                namespace: "default".to_string(),
                name: "my-svc".to_string(),
                port: 8080,
            },
            vec![minkgw_types::BackendEndpoint {
                address: "10.0.0.1".to_string(),
                port: 8080,
            }],
        );

        let config = compile_config(&store);

        assert!(
            !config.routes.is_empty(),
            "routes with resolved refs should be compiled"
        );
    }

    // --- ReferenceGrant revocation at compile time ---

    #[test]
    fn test_compile_cross_ns_backend_with_grant_has_service_name() {
        // Cross-namespace backend WITH a valid ReferenceGrant should compile
        // with the backend's service_name intact.
        let store = empty_store();
        let parent = setup_default_gateway(&store);

        // Add a ReferenceGrant in the backend's namespace
        store.reference_grants.insert(
            NamespacedName {
                namespace: "backend-ns".to_string(),
                name: "allow-it".to_string(),
            },
            ReferenceGrantState {
                namespace: "backend-ns".to_string(),
                from: vec![ReferenceGrantFrom {
                    group: "gateway.networking.k8s.io".to_string(),
                    kind: "HTTPRoute".to_string(),
                    namespace: "default".to_string(),
                }],
                to: vec![ReferenceGrantTo {
                    group: "".to_string(),
                    kind: "Service".to_string(),
                    name: None,
                }],
            },
        );

        // Add endpoints in the backend namespace
        store.endpoints.insert(
            ServiceKey {
                namespace: "backend-ns".to_string(),
                name: "cross-svc".to_string(),
                port: 8080,
            },
            vec![minkgw_types::BackendEndpoint {
                address: "10.0.0.1".to_string(),
                port: 8080,
            }],
        );

        store.http_routes.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "cross-ns-route".to_string(),
            },
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec![],
                parent_refs: vec![parent],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "backend-ns".to_string(),
                        name: "cross-svc".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1);
        assert_eq!(
            config.routes[0].service_name, "cross-svc",
            "grant exists → service_name intact"
        );
        assert_eq!(config.backends.len(), 1, "backend should be compiled");
        assert!(
            !config.backends[0].endpoints.is_empty(),
            "backend should have endpoints"
        );
    }

    #[test]
    fn test_compile_cross_ns_backend_without_grant_clears_service_name() {
        // Cross-namespace backend WITHOUT a ReferenceGrant should compile
        // but with service_name cleared → dataplane returns 500.
        let store = empty_store();
        let parent = setup_default_gateway(&store);

        // NO ReferenceGrant — cross-namespace ref is not permitted

        store.http_routes.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "no-grant-route".to_string(),
            },
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec![],
                parent_refs: vec![parent],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "other-ns".to_string(),
                        name: "forbidden-svc".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1, "route should still compile");
        assert!(
            config.routes[0].service_name.is_empty(),
            "service_name must be cleared when grant missing"
        );
        assert_eq!(
            config.routes[0].port, 0,
            "port must be cleared when grant missing"
        );
    }

    #[test]
    fn test_compile_grant_revocation_clears_backend() {
        // Simulates the HTTPRouteReferenceGrant conformance test:
        // 1. Compile with grant → backend has service_name
        // 2. Remove grant from store → recompile → service_name cleared
        let store = empty_store();
        let parent = setup_default_gateway(&store);

        let grant_key = NamespacedName {
            namespace: "backend-ns".to_string(),
            name: "temp-grant".to_string(),
        };
        store.reference_grants.insert(
            grant_key.clone(),
            ReferenceGrantState {
                namespace: "backend-ns".to_string(),
                from: vec![ReferenceGrantFrom {
                    group: "gateway.networking.k8s.io".to_string(),
                    kind: "HTTPRoute".to_string(),
                    namespace: "default".to_string(),
                }],
                to: vec![ReferenceGrantTo {
                    group: "".to_string(),
                    kind: "Service".to_string(),
                    name: Some("web-backend".to_string()),
                }],
            },
        );
        store.endpoints.insert(
            ServiceKey {
                namespace: "backend-ns".to_string(),
                name: "web-backend".to_string(),
                port: 8080,
            },
            vec![minkgw_types::BackendEndpoint {
                address: "10.0.0.1".to_string(),
                port: 8080,
            }],
        );

        store.http_routes.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "ref-grant-route".to_string(),
            },
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec![],
                parent_refs: vec![parent],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "backend-ns".to_string(),
                        name: "web-backend".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        // Step 1: compile with grant → backend present
        let config1 = compile_config(&store);
        assert_eq!(
            config1.routes[0].service_name, "web-backend",
            "with grant: backend intact"
        );
        assert!(!config1.backends.is_empty(), "with grant: backend compiled");

        // Step 2: revoke grant → recompile → backend cleared
        store.reference_grants.remove(&grant_key);
        let config2 = compile_config(&store);
        assert!(
            config2.routes[0].service_name.is_empty(),
            "after revocation: service_name cleared"
        );
        assert_eq!(config2.routes[0].port, 0, "after revocation: port cleared");
    }

    // --- HTTPS listener TLS cert compilation tests ---

    #[test]
    fn test_compile_https_listener_includes_tls_cert() {
        // When a gateway has an HTTPS listener with tls_cert_refs pointing to a Secret
        // in the store, the compiled Listener should have tls_cert_ref populated with
        // the actual cert/key PEM from the Secret.
        let store = empty_store();

        // Insert a TLS secret with cert and key data
        store.secrets.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "my-tls-secret".to_string(),
            },
            crate::test_support::server_pair_secret(),
        );

        // Create a gateway with an HTTPS listener referencing the secret
        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "https-gw".to_string(),
        };
        store.gateways.insert(
            gw_key,
            GatewayState {
                name: "https-gw".to_string(),
                namespace: "default".to_string(),
                listeners: vec![ListenerState {
                    name: "https".to_string(),
                    port: 443,
                    protocol: "HTTPS".to_string(),
                    hostname: Some("example.com".to_string()),
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "Same".to_string(),
                        namespace_selector: None,
                        kinds: None,
                    },
                    tls_cert_refs: vec![("default".to_string(), "my-tls-secret".to_string())],
                    tls_mode: None,
                    external_auth_filters: vec![],
                    tls_cert_blocked: false,
                }],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,
                ..Default::default()
            },
        );

        let config = compile_config(&store);

        assert_eq!(config.listeners.len(), 1, "should have one HTTPS listener");
        let listener = &config.listeners[0];
        assert_eq!(listener.name, "https");
        assert_eq!(listener.protocol, "HTTPS");

        let tls_ref = listener
            .tls_cert_ref
            .as_ref()
            .expect("tls_cert_ref should be populated");
        assert!(tls_ref.cert_pem == crate::reconcilers::gateway::tests::TEST_CERT_PEM);
        assert!(tls_ref.key_pem == crate::reconcilers::gateway::tests::TEST_KEY_PEM);
    }

    #[test]
    fn test_compile_https_listener_without_secret_has_no_tls_cert() {
        // When the referenced secret is missing from the store, tls_cert_ref should be None.
        let store = empty_store();

        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "https-gw".to_string(),
        };
        store.gateways.insert(
            gw_key,
            GatewayState {
                name: "https-gw".to_string(),
                namespace: "default".to_string(),
                listeners: vec![ListenerState {
                    name: "https".to_string(),
                    port: 443,
                    protocol: "HTTPS".to_string(),
                    hostname: None,
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "Same".to_string(),
                        namespace_selector: None,
                        kinds: None,
                    },
                    // Reference to a secret that doesn't exist in the store
                    tls_cert_refs: vec![("default".to_string(), "missing-secret".to_string())],
                    tls_mode: None,
                    external_auth_filters: vec![],
                    tls_cert_blocked: false,
                }],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,
                ..Default::default()
            },
        );

        let config = compile_config(&store);

        assert_eq!(config.listeners.len(), 1);
        assert!(
            config.listeners[0].tls_cert_ref.is_none(),
            "tls_cert_ref should be None when secret is missing"
        );
    }

    #[test]
    fn test_compile_http_listener_has_no_tls_cert() {
        // HTTP listeners should never have tls_cert_ref regardless of tls_cert_refs field.
        let store = empty_store();
        setup_default_gateway(&store);

        let config = compile_config(&store);

        for listener in &config.listeners {
            if listener.protocol == "HTTP" {
                assert!(
                    listener.tls_cert_ref.is_none(),
                    "HTTP listener should not have tls_cert_ref"
                );
            }
        }
    }

    // -----------------------------------------------------------------------
    // Listener port matching tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_compile_listener_port_matching_separate_routes() {
        // 3 routes on ports 80/8080/8090 with same hostname foo.com.
        // Each compiled RouteConfig must have correct listener_port and host.
        let store = empty_store();
        setup_gateway_with_listeners(
            &store,
            "default",
            "port-gw",
            vec![
                make_listener_on_port("listener-1", Some("foo.com"), 80),
                make_listener_on_port("listener-2", Some("foo.com"), 8080),
                make_listener_on_port("listener-3", Some("foo.com"), 8090),
            ],
        );

        // Route 1: port 80 → v1
        let key1 = NamespacedName {
            namespace: "default".to_string(),
            name: "route-port-80".to_string(),
        };
        store.http_routes.insert(
            key1,
            make_http_route(
                "default",
                vec!["foo.com"],
                vec![make_parent_ref_with_port(
                    "default",
                    "port-gw",
                    Some("listener-1"),
                    80,
                )],
                "/",
                "infra-backend-v1",
            ),
        );

        // Route 2: port 8080 → v2
        let key2 = NamespacedName {
            namespace: "default".to_string(),
            name: "route-port-8080".to_string(),
        };
        store.http_routes.insert(
            key2,
            make_http_route(
                "default",
                vec!["foo.com"],
                vec![make_parent_ref_with_port(
                    "default",
                    "port-gw",
                    Some("listener-2"),
                    8080,
                )],
                "/",
                "infra-backend-v2",
            ),
        );

        // Route 3: port 8090 → v3
        let key3 = NamespacedName {
            namespace: "default".to_string(),
            name: "route-port-8090".to_string(),
        };
        store.http_routes.insert(
            key3,
            make_http_route(
                "default",
                vec!["foo.com"],
                vec![make_parent_ref_with_port(
                    "default",
                    "port-gw",
                    Some("listener-3"),
                    8090,
                )],
                "/",
                "infra-backend-v3",
            ),
        );

        let config = compile_config(&store);

        // Should have 3 routes, each with foo.com and different listener_port
        assert!(
            config.routes.len() >= 3,
            "expected at least 3 routes, got {}",
            config.routes.len()
        );

        let v1_routes: Vec<_> = config
            .routes
            .iter()
            .filter(|r| r.service_name == "infra-backend-v1")
            .collect();
        let v2_routes: Vec<_> = config
            .routes
            .iter()
            .filter(|r| r.service_name == "infra-backend-v2")
            .collect();
        let v3_routes: Vec<_> = config
            .routes
            .iter()
            .filter(|r| r.service_name == "infra-backend-v3")
            .collect();

        assert!(!v1_routes.is_empty(), "v1 route missing");
        assert!(!v2_routes.is_empty(), "v2 route missing");
        assert!(!v3_routes.is_empty(), "v3 route missing");

        assert_eq!(v1_routes[0].host, "foo.com");
        assert_eq!(v1_routes[0].listener_port, 80);

        assert_eq!(v2_routes[0].host, "foo.com");
        assert_eq!(v2_routes[0].listener_port, 8080);

        assert_eq!(v3_routes[0].host, "foo.com");
        assert_eq!(v3_routes[0].listener_port, 8090);
    }

    #[test]
    fn test_compute_effective_hostnames_filters_by_port() {
        // Gateway with 5 listeners on different ports/hostnames.
        // Route with parentRef port=8080 should only get hostnames from port-8080 listeners.
        let store = empty_store();
        setup_gateway_with_listeners(
            &store,
            "default",
            "multi-gw",
            vec![
                make_listener_on_port("listener-1", Some("foo.com"), 80),
                make_listener_on_port("listener-2", Some("bar.com"), 80),
                make_listener_on_port("listener-3", Some("foo.com"), 8080),
                make_listener_on_port("listener-4", Some("bar.com"), 8080),
                make_listener_on_port("listener-5", Some("baz.com"), 8090),
            ],
        );

        // Route bound to port 8080 only
        let hr = HTTPRouteState {
            namespace: "default".to_string(),
            hostnames: vec![], // no hostname restriction on route
            parent_refs: vec![ParentRefState {
                parent_kind: ParentKind::Gateway,
                gateway_namespace: "default".to_string(),
                gateway_name: "multi-gw".to_string(),
                section_name: None,
                port: Some(8080),
                accepted: true,
                resolved_refs: true,
                reject_reason: None,
            }],
            rules: vec![],
            generation: 1,
            creation_timestamp: None,
        };

        let effective = compute_effective_hostnames(&hr, &gw_map_from_store(&store));

        // Should only include foo.com and bar.com (from port 8080 listeners)
        assert_eq!(
            effective.len(),
            2,
            "expected 2 hostnames, got {:?}",
            effective
        );
        assert!(effective.contains(&"foo.com".to_string()));
        assert!(effective.contains(&"bar.com".to_string()));
        // Should NOT include baz.com (port 8090)
        assert!(!effective.contains(&"baz.com".to_string()));
    }

    #[test]
    fn test_scope_config_gives_each_gateway_its_own_root_route() {
        // HTTPRouteMultipleGateways: two Gateways with an HTTP listener on :80
        // and a dedicated `/` route each. Shared, both compile into one config
        // and conflict; per-Gateway slices must each carry exactly their own
        // route and only the backends it references.
        let store = empty_store();
        setup_gateway_with_listeners(
            &store,
            "infra",
            "same-namespace",
            vec![make_listener("http", None)],
        );
        setup_gateway_with_listeners(
            &store,
            "infra",
            "all-namespaces",
            vec![make_listener("http", None)],
        );
        store.http_routes.insert(
            NamespacedName {
                namespace: "infra".into(),
                name: "same-dedicated".into(),
            },
            make_http_route(
                "infra",
                vec![],
                vec![make_parent_ref("infra", "same-namespace", None)],
                "/",
                "infra-backend-v2",
            ),
        );
        store.http_routes.insert(
            NamespacedName {
                namespace: "infra".into(),
                name: "all-dedicated".into(),
            },
            make_http_route(
                "infra",
                vec![],
                vec![make_parent_ref("infra", "all-namespaces", None)],
                "/",
                "infra-backend-v3",
            ),
        );
        store.http_routes.insert(
            NamespacedName {
                namespace: "infra".into(),
                name: "shared".into(),
            },
            make_http_route(
                "infra",
                vec![],
                vec![
                    make_parent_ref("infra", "same-namespace", None),
                    make_parent_ref("infra", "all-namespaces", None),
                ],
                "/shared",
                "infra-backend-v1",
            ),
        );

        let config = compile_config(&store);
        // Every emitted item is attributed to a Gateway.
        assert!(config.routes.iter().all(|r| !r.gateway_name.is_empty()));
        assert!(config.listeners.iter().all(|l| !l.gateway_name.is_empty()));
        assert_eq!(config.routes.len(), 4, "2 dedicated + shared on 2 parents");

        let same = scope_config(&config, "infra", "same-namespace");
        let all = scope_config(&config, "infra", "all-namespaces");

        let root = |c: &CompiledConfig| -> Vec<String> {
            c.routes
                .iter()
                .filter(|r| r.paths.iter().any(|p| p.path == "/"))
                .map(|r| r.service_name.clone())
                .collect()
        };
        assert_eq!(root(&same), vec!["infra-backend-v2".to_string()]);
        assert_eq!(root(&all), vec!["infra-backend-v3".to_string()]);
        assert_eq!(same.listeners.len(), 1);
        assert_eq!(all.listeners.len(), 1);
        assert!(
            same.routes
                .iter()
                .any(|r| r.service_name == "infra-backend-v1"),
            "shared route present"
        );
        assert!(
            all.routes
                .iter()
                .any(|r| r.service_name == "infra-backend-v1")
        );

        // Backends are pruned to what each slice references.
        let backend_names = |c: &CompiledConfig| -> std::collections::BTreeSet<String> {
            c.backends.iter().map(|b| b.service_name.clone()).collect()
        };
        assert!(!backend_names(&same).contains("infra-backend-v3"));
        assert!(!backend_names(&all).contains("infra-backend-v2"));

        // Slice fingerprints are their own and differ from each other and the
        // global one; a Gateway nobody owns scopes to nothing.
        assert_ne!(same.fingerprint, 0);
        assert_ne!(same.fingerprint, all.fingerprint);
        assert_ne!(same.fingerprint, config_fingerprint(&config));
        let none = scope_config(&config, "infra", "missing");
        assert!(none.routes.is_empty() && none.listeners.is_empty() && none.backends.is_empty());

        // Recompiling identical content yields identical slice fingerprints.
        let again = compile_config(&store);
        assert_eq!(
            scope_config(&again, "infra", "same-namespace").fingerprint,
            same.fingerprint
        );
    }

    #[test]
    fn test_compile_listener_port_matching_no_cross_contamination() {
        // Route bound to port 8090 with sectionName=listener-4 should only get
        // foo.com, NOT bar.com (which is on a different listener at same port).
        let store = empty_store();
        setup_gateway_with_listeners(
            &store,
            "default",
            "cross-gw",
            vec![
                make_listener_on_port("listener-3", Some("bar.com"), 8080),
                make_listener_on_port("listener-4", Some("foo.com"), 8090),
                make_listener_on_port("listener-5", Some("bar.com"), 8090),
            ],
        );

        // Route bound specifically to listener-4 on port 8090
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "route-listener-4".to_string(),
        };
        store.http_routes.insert(
            key,
            make_http_route(
                "default",
                vec!["foo.com"],
                vec![make_parent_ref_with_port(
                    "default",
                    "cross-gw",
                    Some("listener-4"),
                    8090,
                )],
                "/",
                "infra-backend-v3",
            ),
        );

        let config = compile_config(&store);

        let v3_routes: Vec<_> = config
            .routes
            .iter()
            .filter(|r| r.service_name == "infra-backend-v3")
            .collect();

        assert_eq!(v3_routes.len(), 1, "expected exactly 1 route for v3");
        assert_eq!(v3_routes[0].host, "foo.com");
        assert_eq!(v3_routes[0].listener_port, 8090);

        // No route should have bar.com with v3 backend
        let bar_v3: Vec<_> = config
            .routes
            .iter()
            .filter(|r| r.service_name == "infra-backend-v3" && r.host == "bar.com")
            .collect();
        assert!(bar_v3.is_empty(), "v3 should not have bar.com route");
    }

    // -----------------------------------------------------------------------
    // GRPC route compiler tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_compile_grpc_route_listener_port() {
        // GRPC route with sectionName should resolve the correct listener_port
        let store = empty_store();
        setup_gateway_with_listeners(
            &store,
            "default",
            "grpc-gw",
            vec![make_listener_on_port("grpc-listener", None, 8080)],
        );
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "grpc-route".to_string(),
        };
        store.grpc_routes.insert(
            key,
            GRPCRouteState {
                namespace: "default".to_string(),
                hostnames: vec![],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "default".to_string(),
                    gateway_name: "grpc-gw".to_string(),
                    section_name: Some("grpc-listener".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                rules: vec![GRPCRouteRuleState {
                    matches: vec![GRPCRouteMatchState {
                        service: Some("pkg.Svc".to_string()),
                        method: Some("Call".to_string()),
                        match_type: "Exact".to_string(),
                        headers: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "grpc-backend".to_string(),
                        port: 50051,
                        weight: 1,
                        filters: vec![],
                    }],
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1);
        assert_eq!(config.routes[0].listener_port, 8080);
        assert_eq!(config.routes[0].listener_name, "grpc-listener");
    }

    #[test]
    fn test_compile_grpc_route_header_matching() {
        // GRPC route with headers produces RouteConfig with header_matches
        let store = empty_store();
        let parent = setup_default_gateway(&store);
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "grpc-headers".to_string(),
        };
        store.grpc_routes.insert(
            key,
            GRPCRouteState {
                namespace: "default".to_string(),
                hostnames: vec![],
                parent_refs: vec![parent],
                rules: vec![GRPCRouteRuleState {
                    matches: vec![GRPCRouteMatchState {
                        service: Some("pkg.Svc".to_string()),
                        method: None,
                        match_type: "Exact".to_string(),
                        headers: vec![(
                            "version".to_string(),
                            "one".to_string(),
                            "Exact".to_string(),
                        )],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "grpc-backend-v1".to_string(),
                        port: 50051,
                        weight: 1,
                        filters: vec![],
                    }],
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1);
        assert_eq!(config.routes[0].header_matches.len(), 1);
        assert_eq!(config.routes[0].header_matches[0].name, "version");
        assert_eq!(config.routes[0].header_matches[0].value, "one");
        assert_eq!(config.routes[0].header_matches[0].match_type, "Exact");
    }

    #[test]
    fn test_compile_grpc_route_or_semantics() {
        // GRPC rule with 2 match entries produces 2 RouteConfigs (OR semantics)
        let store = empty_store();
        let parent = setup_default_gateway(&store);
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "grpc-or".to_string(),
        };
        store.grpc_routes.insert(
            key,
            GRPCRouteState {
                namespace: "default".to_string(),
                hostnames: vec![],
                parent_refs: vec![parent],
                rules: vec![GRPCRouteRuleState {
                    matches: vec![
                        GRPCRouteMatchState {
                            service: Some("pkg.Svc".to_string()),
                            method: Some("Echo".to_string()),
                            match_type: "Exact".to_string(),
                            headers: vec![],
                        },
                        GRPCRouteMatchState {
                            service: Some("pkg.Svc".to_string()),
                            method: Some("EchoTwo".to_string()),
                            match_type: "Exact".to_string(),
                            headers: vec![],
                        },
                    ],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "grpc-backend".to_string(),
                        port: 50051,
                        weight: 1,
                        filters: vec![],
                    }],
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(
            config.routes.len(),
            2,
            "2 match entries should produce 2 routes"
        );
        // Both routes should point to the same backend
        assert!(
            config
                .routes
                .iter()
                .all(|r| r.service_name == "grpc-backend")
        );
        // Paths should be different
        let paths: Vec<String> = config
            .routes
            .iter()
            .map(|r| r.paths[0].path.clone())
            .collect();
        assert!(paths.contains(&"/pkg.Svc/Echo".to_string()));
        assert!(paths.contains(&"/pkg.Svc/EchoTwo".to_string()));
    }

    #[test]
    fn test_compile_grpc_route_weighted_backends() {
        // GRPC rule with 3 backends produces 1 RouteConfig with weighted_backends
        let store = empty_store();
        let parent = setup_default_gateway(&store);
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "grpc-weighted".to_string(),
        };
        store.grpc_routes.insert(
            key,
            GRPCRouteState {
                namespace: "default".to_string(),
                hostnames: vec![],
                parent_refs: vec![parent],
                rules: vec![GRPCRouteRuleState {
                    matches: vec![GRPCRouteMatchState {
                        service: Some("pkg.Svc".to_string()),
                        method: None,
                        match_type: "Exact".to_string(),
                        headers: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![
                        BackendRefState {
                            namespace: "default".to_string(),
                            name: "grpc-v1".to_string(),
                            port: 50051,
                            weight: 70,
                            filters: vec![],
                        },
                        BackendRefState {
                            namespace: "default".to_string(),
                            name: "grpc-v2".to_string(),
                            port: 50051,
                            weight: 30,
                            filters: vec![],
                        },
                        BackendRefState {
                            namespace: "default".to_string(),
                            name: "grpc-v3".to_string(),
                            port: 50051,
                            weight: 0,
                            filters: vec![],
                        },
                    ],
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        // Should produce 1 route with weighted_backends (not 3 separate routes)
        assert_eq!(
            config.routes.len(),
            1,
            "weighted backends should produce 1 route"
        );
        let route = &config.routes[0];
        assert_eq!(route.service_name, "grpc-v1"); // primary backend
        assert_eq!(route.weighted_backends.len(), 3);
        assert_eq!(route.weighted_backends[0].service_name, "grpc-v1");
        assert_eq!(route.weighted_backends[0].weight, 70);
        assert_eq!(route.weighted_backends[1].service_name, "grpc-v2");
        assert_eq!(route.weighted_backends[1].weight, 30);
        assert_eq!(route.weighted_backends[2].service_name, "grpc-v3");
        assert_eq!(route.weighted_backends[2].weight, 0);
    }

    fn backend(namespace: &str, name: &str, port: u16, weight: u32) -> BackendRefState {
        BackendRefState {
            namespace: namespace.to_string(),
            name: name.to_string(),
            port,
            weight,
            filters: vec![],
        }
    }

    #[test]
    fn test_compile_http_route_invalid_backends_keep_their_weight() {
        let store = empty_store();
        let parent = setup_default_gateway(&store);
        let mut route = make_http_route("default", vec![], vec![parent], "/", "ok");
        route.rules[0].backend_refs = vec![
            // Placeholder for an unsupported kind or a missing ReferenceGrant.
            backend("", "", 0, 30),
            backend("default", "ok", 8080, 50),
            // The ReferenceGrant was revoked after the route was reconciled.
            backend("other-ns", "revoked", 8080, 20),
        ];
        // A rule whose only backend is invalid still matches, without a target.
        let mut only_invalid = route.rules[0].clone();
        only_invalid.matches[0].path = Some(("/invalid".to_string(), "Prefix".to_string()));
        only_invalid.backend_refs = vec![backend("", "", 0, 1)];
        route.rules.push(only_invalid);
        store.http_routes.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "split".to_string(),
            },
            route,
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 2);
        let compiled = |path: &str| {
            config
                .routes
                .iter()
                .find(|r| r.paths[0].path == path)
                .unwrap()
        };
        let split: Vec<_> = compiled("/")
            .weighted_backends
            .iter()
            .map(|w| {
                (
                    w.service_namespace.as_str(),
                    w.service_name.as_str(),
                    w.port,
                    w.weight,
                )
            })
            .collect();
        assert_eq!(
            split,
            [
                ("", "", 0, 30),
                ("default", "ok", 8080, 50),
                ("", "", 0, 20)
            ]
        );
        assert!(compiled("/invalid").service_name.is_empty());
        let groups: Vec<_> = config
            .backends
            .iter()
            .map(|b| b.service_name.as_str())
            .collect();
        assert_eq!(groups, ["ok"], "invalid backends have no BackendGroup");
    }

    #[test]
    fn test_compile_http_route_transport_ignores_invalid_backends() {
        let store = empty_store();
        let parent = setup_default_gateway(&store);
        for (name, app_protocol) in [("tls", "HTTPS"), ("h2c", "kubernetes.io/h2c")] {
            store.service_app_protocols.insert(
                ServiceKey {
                    namespace: "default".to_string(),
                    name: name.to_string(),
                    port: 8080,
                },
                app_protocol.to_string(),
            );
            let valid = backend("default", name, 8080, 3);
            for invalid in [
                backend("", "", 0, 1),
                backend("other-ns", "revoked", 8080, 1),
            ] {
                for refs in [
                    [valid.clone(), invalid.clone()],
                    [invalid.clone(), valid.clone()],
                ] {
                    let mut route =
                        make_http_route("default", vec![], vec![parent.clone()], "/", name);
                    let invalid_at = usize::from(refs[0] == valid);
                    route.rules[0].backend_refs = refs.to_vec();
                    store.http_routes.insert(
                        NamespacedName {
                            namespace: "default".to_string(),
                            name: "split".to_string(),
                        },
                        route,
                    );

                    let config = compile_config(&store);
                    assert_eq!(config.routes.len(), 1);
                    let route = &config.routes[0];
                    let rejected = &route.weighted_backends[invalid_at];
                    assert_eq!((rejected.service_name.as_str(), rejected.weight), ("", 1));
                    let healthy = &route.weighted_backends[1 - invalid_at];
                    assert_eq!((healthy.service_name.as_str(), healthy.weight), (name, 3));
                    let sni = route.upstream_tls.as_ref().map(|t| t.sni.as_str());
                    if name == "tls" {
                        assert_eq!((route.protocol.as_str(), sni), ("HTTP", Some("tls")));
                    } else {
                        assert_eq!((route.protocol.as_str(), sni), ("H2C", None));
                    }
                }
            }
        }
    }

    #[test]
    fn test_compile_l4_routes_invalid_backends_keep_their_weight() {
        for protocol in ["TCP", "UDP"] {
            let store = empty_store();
            setup_gateway_with_listeners(
                &store,
                "default",
                "gw",
                vec![ListenerState {
                    protocol: protocol.to_string(),
                    ..make_listener_on_port("l4", None, 5432)
                }],
            );
            let routes = if protocol == "TCP" {
                &store.tcp_routes
            } else {
                &store.udp_routes
            };
            let key = NamespacedName {
                namespace: "default".to_string(),
                name: "split".to_string(),
            };
            let mut state = L4RouteState {
                namespace: "default".to_string(),
                parent_refs: vec![make_parent_ref("default", "gw", None)],
                backend_refs: vec![backend("", "", 0, 80), backend("default", "ok", 5432, 20)],
                generation: 1,
                creation_timestamp: None,
                resolved_refs_reason: Some("RefNotPermitted".to_string()),
            };
            routes.insert(key.clone(), state.clone());

            let config = compile_config(&store);
            let compiled = if protocol == "TCP" {
                &config.tcp_proxy_routes
            } else {
                &config.udp_proxy_routes
            };
            assert_eq!(compiled.len(), 1);
            let split: Vec<_> = compiled[0]
                .backends
                .iter()
                .map(|b| (b.service_name.as_str(), b.weight))
                .collect();
            assert_eq!(split, [("", 80), ("ok", 20)], "{protocol}");
            assert_eq!(config.backends.len(), 1);
            assert_eq!(config.backends[0].service_name, "ok");

            // Without any valid backend the listener has no route to serve.
            state.backend_refs.pop();
            routes.insert(key, state);
            let config = compile_config(&store);
            assert!(config.tcp_proxy_routes.is_empty() && config.udp_proxy_routes.is_empty());
            assert!(config.backends.is_empty());
        }
    }

    #[test]
    fn test_compile_tls_effective_hostnames() {
        // Route hostname `*.com` on listener hostname `*.example.com`
        // → effective hostname should be `*.example.com` (more specific wildcard wins)
        let store = empty_store();

        // Set up gateway with TLS Passthrough listener with hostname `*.example.com`
        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "tls-gw".to_string(),
        };
        store.gateways.insert(
            gw_key,
            GatewayState {
                name: "tls-gw".to_string(),
                namespace: "default".to_string(),
                listeners: vec![ListenerState {
                    name: "tls-pass".to_string(),
                    port: 443,
                    protocol: "TLS".to_string(),
                    hostname: Some("*.example.com".to_string()),
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "Same".to_string(),
                        namespace_selector: None,
                        kinds: None,
                    },
                    tls_cert_refs: vec![],
                    tls_mode: None,
                    external_auth_filters: vec![],
                    tls_cert_blocked: false,
                }],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,
                ..Default::default()
            },
        );

        // TLS route with wildcard hostname `*.com` attached to that listener
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "tls-route".to_string(),
        };
        store.tls_routes.insert(
            key,
            TLSRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["*.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "default".to_string(),
                    gateway_name: "tls-gw".to_string(),
                    section_name: Some("tls-pass".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![BackendRefState {
                    namespace: "default".to_string(),
                    name: "tls-backend".to_string(),
                    port: 8443,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                creation_timestamp: None,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.tls_passthrough_routes.len(), 1);
        let tls = &config.tls_passthrough_routes[0];
        // The effective hostname should be the intersection: *.example.com (more specific)
        assert_eq!(
            tls.sni_hostnames,
            vec!["*.example.com"],
            "expected effective hostname *.example.com from intersection of *.com and *.example.com"
        );
    }

    #[test]
    fn test_compile_tls_effective_hostname_exact_intersection() {
        // Route hostname `abc.example.com` on listener hostname `*.example.com`
        // → effective hostname should be `abc.example.com`
        let store = empty_store();

        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "tls-gw".to_string(),
        };
        store.gateways.insert(
            gw_key,
            GatewayState {
                name: "tls-gw".to_string(),
                namespace: "default".to_string(),
                listeners: vec![ListenerState {
                    name: "tls-pass".to_string(),
                    port: 443,
                    protocol: "TLS".to_string(),
                    hostname: Some("*.example.com".to_string()),
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "Same".to_string(),
                        namespace_selector: None,
                        kinds: None,
                    },
                    tls_cert_refs: vec![],
                    tls_mode: None,
                    external_auth_filters: vec![],
                    tls_cert_blocked: false,
                }],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,
                ..Default::default()
            },
        );

        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "tls-route".to_string(),
        };
        store.tls_routes.insert(
            key,
            TLSRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["abc.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "default".to_string(),
                    gateway_name: "tls-gw".to_string(),
                    section_name: Some("tls-pass".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![BackendRefState {
                    namespace: "default".to_string(),
                    name: "tls-backend".to_string(),
                    port: 8443,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                creation_timestamp: None,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.tls_passthrough_routes.len(), 1);
        let tls = &config.tls_passthrough_routes[0];
        assert_eq!(
            tls.sni_hostnames,
            vec!["abc.example.com"],
            "expected effective hostname abc.example.com from intersection of *.example.com and abc.example.com"
        );
    }

    // --- TLS Terminate mode tests ---

    #[test]
    fn test_compile_tls_terminate_route_with_cert() {
        // When a TLSRoute is bound to a Terminate-mode listener with a cert,
        // the compiled route should include tls_mode="Terminate", cert_pem,
        // key_pem, and listener_port.
        let store = empty_store();

        // Add a Secret for the cert
        store.secrets.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "tls-secret".to_string(),
            },
            crate::test_support::server_pair_secret(),
        );

        // Add a gateway with a TLS Terminate listener on port 8443
        store.gateways.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "tls-gw".to_string(),
            },
            GatewayState {
                name: "tls-gw".to_string(),
                namespace: "default".to_string(),
                listeners: vec![ListenerState {
                    name: "tls-terminate".to_string(),
                    port: 8443,
                    protocol: "TLS".to_string(),
                    hostname: Some("terminate.example.com".to_string()),
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "Same".to_string(),
                        namespace_selector: None,
                        kinds: None,
                    },
                    tls_cert_refs: vec![("default".to_string(), "tls-secret".to_string())],
                    tls_mode: Some("Terminate".to_string()),
                    external_auth_filters: vec![],
                    tls_cert_blocked: false,
                }],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,
                ..Default::default()
            },
        );

        // Add a TLSRoute bound to the Terminate listener
        store.tls_routes.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "tls-terminate-route".to_string(),
            },
            TLSRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["terminate.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "default".to_string(),
                    gateway_name: "tls-gw".to_string(),
                    section_name: Some("tls-terminate".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![BackendRefState {
                    namespace: "default".to_string(),
                    name: "backend-svc".to_string(),
                    port: 9443,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                creation_timestamp: None,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.tls_passthrough_routes.len(), 1);
        let tls = &config.tls_passthrough_routes[0];
        assert_eq!(tls.tls_mode, "Terminate");
        assert!(tls.cert_pem == crate::reconcilers::gateway::tests::TEST_CERT_PEM);
        assert!(tls.key_pem == crate::reconcilers::gateway::tests::TEST_KEY_PEM);
        assert_eq!(tls.listener_port, 8443);
        assert_eq!(tls.backend_service, "backend-svc");
        assert_eq!(tls.backend_port, 9443);
        assert_eq!(tls.sni_hostnames, vec!["terminate.example.com"]);
    }

    #[test]
    fn test_compile_tls_passthrough_route_has_passthrough_mode() {
        // Passthrough routes should have tls_mode="Passthrough" and no cert data.
        let store = empty_store();
        store.gateways.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "tls-gw".to_string(),
            },
            GatewayState {
                name: "tls-gw".to_string(),
                namespace: "default".to_string(),
                listeners: vec![ListenerState {
                    name: "tls-passthrough".to_string(),
                    port: 443,
                    protocol: "TLS".to_string(),
                    hostname: Some("*.example.com".to_string()),
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "Same".to_string(),
                        namespace_selector: None,
                        kinds: None,
                    },
                    tls_cert_refs: vec![],
                    tls_mode: Some("Passthrough".to_string()),
                    external_auth_filters: vec![],
                    tls_cert_blocked: false,
                }],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,
                ..Default::default()
            },
        );

        store.tls_routes.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "tls-pt-route".to_string(),
            },
            TLSRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["app.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "default".to_string(),
                    gateway_name: "tls-gw".to_string(),
                    section_name: Some("tls-passthrough".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![BackendRefState {
                    namespace: "default".to_string(),
                    name: "pt-backend".to_string(),
                    port: 443,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                creation_timestamp: None,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.tls_passthrough_routes.len(), 1);
        let tls = &config.tls_passthrough_routes[0];
        assert_eq!(tls.tls_mode, "Passthrough");
        assert!(tls.cert_pem.is_empty());
        assert!(tls.key_pem.is_empty());
        assert_eq!(tls.listener_port, 443);
    }

    /// Conformance: TLSRouteMixedTerminationSameNamespace
    /// Gateway with 2 TLS listeners (Terminate + Passthrough) on port 8883.
    /// 2 TLS routes with no sectionName, binding by hostname.
    /// Verifies compiled config produces 2 TlsPassthroughRoute entries with
    /// correct tls_mode, cert data, listener_port, and effective hostnames.
    #[test]
    fn test_compile_tls_mixed_termination_routes() {
        let store = empty_store();

        // Add a Secret for the Terminate listener's cert
        store.secrets.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "tls-terminate-checks-certificate".to_string(),
            },
            crate::test_support::server_pair_secret(),
        );

        // Gateway with 2 TLS listeners on port 8883
        store.gateways.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "gateway-tlsroute-mixed-termination".to_string(),
            },
            GatewayState {
                name: "gateway-tlsroute-mixed-termination".to_string(),
                namespace: "default".to_string(),
                listeners: vec![
                    ListenerState {
                        name: "tls-terminate".to_string(),
                        port: 8883,
                        protocol: "TLS".to_string(),
                        hostname: Some("tls.example.com".to_string()),
                        accepted: true,
                        conflicted: false,
                        resolved_refs: true,
                        allowed_routes: AllowedRoutesState {
                            namespaces_from: "Same".to_string(),
                            namespace_selector: None,
                            kinds: None,
                        },
                        tls_cert_refs: vec![(
                            "default".to_string(),
                            "tls-terminate-checks-certificate".to_string(),
                        )],
                        tls_mode: Some("Terminate".to_string()),
                        external_auth_filters: vec![],
                        tls_cert_blocked: false,
                    },
                    ListenerState {
                        name: "tls-passthrough".to_string(),
                        port: 8883,
                        protocol: "TLS".to_string(),
                        hostname: Some("abc.example.com".to_string()),
                        accepted: true,
                        conflicted: false,
                        resolved_refs: true,
                        allowed_routes: AllowedRoutesState {
                            namespaces_from: "Same".to_string(),
                            namespace_selector: None,
                            kinds: None,
                        },
                        tls_cert_refs: vec![],
                        tls_mode: Some("Passthrough".to_string()),
                        external_auth_filters: vec![],
                        tls_cert_blocked: false,
                    },
                ],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,
                ..Default::default()
            },
        );

        // TLSRoute for Terminate: tls.example.com → tcp-backend:3000
        // No sectionName — binds by hostname match
        store.tls_routes.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "gateway-conformance-mixed-terminateroute".to_string(),
            },
            TLSRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["tls.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "default".to_string(),
                    gateway_name: "gateway-tlsroute-mixed-termination".to_string(),
                    section_name: None,
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![BackendRefState {
                    namespace: "default".to_string(),
                    name: "tcp-backend".to_string(),
                    port: 3000,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                creation_timestamp: None,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        // TLSRoute for Passthrough: abc.example.com → tcp-backend:8443
        // No sectionName — binds by hostname match
        store.tls_routes.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "gateway-conformance-mixed-passthroughroute".to_string(),
            },
            TLSRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["abc.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "default".to_string(),
                    gateway_name: "gateway-tlsroute-mixed-termination".to_string(),
                    section_name: None,
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![BackendRefState {
                    namespace: "default".to_string(),
                    name: "tcp-backend".to_string(),
                    port: 8443,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                creation_timestamp: None,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        let config = compile_config(&store);

        // Should produce exactly 2 TLS passthrough route entries
        assert_eq!(
            config.tls_passthrough_routes.len(),
            2,
            "expected 2 TLS routes, got {}",
            config.tls_passthrough_routes.len()
        );

        // Find the Terminate route (tls.example.com)
        let terminate_route = config
            .tls_passthrough_routes
            .iter()
            .find(|r| r.sni_hostnames.contains(&"tls.example.com".to_string()));
        assert!(
            terminate_route.is_some(),
            "should have a route with sni_hostname tls.example.com"
        );
        let terminate_route = terminate_route.unwrap();
        assert_eq!(terminate_route.tls_mode, "Terminate");
        assert!(terminate_route.cert_pem == crate::reconcilers::gateway::tests::TEST_CERT_PEM);
        assert!(terminate_route.key_pem == crate::reconcilers::gateway::tests::TEST_KEY_PEM);
        assert_eq!(terminate_route.listener_port, 8883);
        assert_eq!(terminate_route.backend_service, "tcp-backend");
        assert_eq!(terminate_route.backend_port, 3000);
        assert_eq!(
            terminate_route.listener_hostname, "tls.example.com",
            "terminate route should have listener_hostname=tls.example.com"
        );

        // Find the Passthrough route (abc.example.com)
        let passthrough_route = config
            .tls_passthrough_routes
            .iter()
            .find(|r| r.sni_hostnames.contains(&"abc.example.com".to_string()));
        assert!(
            passthrough_route.is_some(),
            "should have a route with sni_hostname abc.example.com"
        );
        let passthrough_route = passthrough_route.unwrap();
        assert_eq!(passthrough_route.tls_mode, "Passthrough");
        assert!(
            passthrough_route.cert_pem.is_empty(),
            "passthrough route should have no cert_pem"
        );
        assert!(
            passthrough_route.key_pem.is_empty(),
            "passthrough route should have no key_pem"
        );
        assert_eq!(passthrough_route.listener_port, 8883);
        assert_eq!(passthrough_route.backend_service, "tcp-backend");
        assert_eq!(passthrough_route.backend_port, 8443);
        assert_eq!(
            passthrough_route.listener_hostname, "abc.example.com",
            "passthrough route should have listener_hostname=abc.example.com"
        );
    }

    /// Reproduce the TLSRouteHostnameIntersection conformance test scenario.
    /// 4 gateways on port 443, 7 TLS routes — verifies compilation produces
    /// all passthrough routes with correct effective hostnames.
    #[test]
    fn test_compile_tls_hostname_intersection_conformance() {
        let store = empty_store();
        let ns = "gateway-conformance-infra";

        // Helper to make a TLS Passthrough listener on port 443
        fn make_tls_listener(name: &str, hostname: Option<&str>) -> ListenerState {
            ListenerState {
                name: name.to_string(),
                port: 443,
                protocol: "TLS".to_string(),
                hostname: hostname.map(|s| s.to_string()),
                accepted: true,
                conflicted: false,
                resolved_refs: true,
                allowed_routes: AllowedRoutesState {
                    namespaces_from: "Same".to_string(),
                    namespace_selector: None,
                    kinds: None,
                },
                tls_cert_refs: vec![],
                tls_mode: Some("Passthrough".to_string()),
                external_auth_filters: vec![],
                tls_cert_blocked: false,
            }
        }

        // Gateway 1: exact hostname "abc.example.com"
        setup_gateway_with_listeners(
            &store,
            ns,
            "gw-tlsroute-exact-hostname-x-1",
            vec![make_tls_listener(
                "listener-exact-hostname",
                Some("abc.example.com"),
            )],
        );
        // Gateway 2: wildcard "*.example.com"
        setup_gateway_with_listeners(
            &store,
            ns,
            "gw-tlsroute-more-specific-wc-hostname-x-2",
            vec![make_tls_listener(
                "listener-more-specific-wc-hostname",
                Some("*.example.com"),
            )],
        );
        // Gateway 3: wildcard "*.com"
        setup_gateway_with_listeners(
            &store,
            ns,
            "gw-tlsroute-less-specific-wc-hostname-x-3",
            vec![make_tls_listener(
                "listener-less-specific-wc-hostname",
                Some("*.com"),
            )],
        );
        // Gateway 4: no hostname (matches all)
        setup_gateway_with_listeners(
            &store,
            ns,
            "gw-tlsroute-empty-hostname-x-4",
            vec![make_tls_listener("listener-empty-hostname", None)],
        );

        // TLS Route 1: *.example.com → gw1 (exact "abc.example.com")
        // Intersection: abc.example.com (exact wins over wildcard)
        store.tls_routes.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: "tlsroute-more-specific-wc-hostname-x-1".to_string(),
            },
            TLSRouteState {
                namespace: ns.to_string(),
                hostnames: vec!["*.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: ns.to_string(),
                    gateway_name: "gw-tlsroute-exact-hostname-x-1".to_string(),
                    section_name: Some("listener-exact-hostname".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![BackendRefState {
                    namespace: ns.to_string(),
                    name: "tls-backend".to_string(),
                    port: 443,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                creation_timestamp: None,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        // TLS Route 2: abc.example.com → gw2 (wildcard "*.example.com")
        // Intersection: abc.example.com
        store.tls_routes.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: "tlsroute-exact-hostname-x-2".to_string(),
            },
            TLSRouteState {
                namespace: ns.to_string(),
                hostnames: vec!["abc.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: ns.to_string(),
                    gateway_name: "gw-tlsroute-more-specific-wc-hostname-x-2".to_string(),
                    section_name: Some("listener-more-specific-wc-hostname".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![BackendRefState {
                    namespace: ns.to_string(),
                    name: "tls-backend".to_string(),
                    port: 443,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                creation_timestamp: None,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        // TLS Route 3: *.com → gw2 (wildcard "*.example.com")
        // Intersection: *.example.com (more specific wildcard)
        store.tls_routes.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: "tlsroute-less-specific-wc-hostname-x-2".to_string(),
            },
            TLSRouteState {
                namespace: ns.to_string(),
                hostnames: vec!["*.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: ns.to_string(),
                    gateway_name: "gw-tlsroute-more-specific-wc-hostname-x-2".to_string(),
                    section_name: Some("listener-more-specific-wc-hostname".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![BackendRefState {
                    namespace: ns.to_string(),
                    name: "tls-backend-2".to_string(),
                    port: 443,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                creation_timestamp: None,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        // TLS Route 4: abc.example.com → gw3 (wildcard "*.com")
        // Intersection: abc.example.com
        store.tls_routes.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: "tlsroute-exact-hostname-x-3".to_string(),
            },
            TLSRouteState {
                namespace: ns.to_string(),
                hostnames: vec!["abc.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: ns.to_string(),
                    gateway_name: "gw-tlsroute-less-specific-wc-hostname-x-3".to_string(),
                    section_name: Some("listener-less-specific-wc-hostname".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![BackendRefState {
                    namespace: ns.to_string(),
                    name: "tls-backend".to_string(),
                    port: 443,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                creation_timestamp: None,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        // TLS Route 5: *.example.com → gw3 (wildcard "*.com")
        // Intersection: *.example.com
        store.tls_routes.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: "tlsroute-more-specific-wc-hostname-x-3".to_string(),
            },
            TLSRouteState {
                namespace: ns.to_string(),
                hostnames: vec!["*.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: ns.to_string(),
                    gateway_name: "gw-tlsroute-less-specific-wc-hostname-x-3".to_string(),
                    section_name: Some("listener-less-specific-wc-hostname".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![BackendRefState {
                    namespace: ns.to_string(),
                    name: "tls-backend-2".to_string(),
                    port: 443,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                creation_timestamp: None,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        // TLS Route 6: abc.example.com → gw4 (no hostname)
        // Intersection: abc.example.com
        store.tls_routes.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: "tlsroute-exact-hostname-x-4".to_string(),
            },
            TLSRouteState {
                namespace: ns.to_string(),
                hostnames: vec!["abc.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: ns.to_string(),
                    gateway_name: "gw-tlsroute-empty-hostname-x-4".to_string(),
                    section_name: Some("listener-empty-hostname".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![BackendRefState {
                    namespace: ns.to_string(),
                    name: "tls-backend".to_string(),
                    port: 443,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                creation_timestamp: None,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        // TLS Route 7: *.com → gw4 (no hostname)
        // Intersection: *.com (route hostname preserved)
        store.tls_routes.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: "tlsroute-less-specific-wc-hostname-x-4".to_string(),
            },
            TLSRouteState {
                namespace: ns.to_string(),
                hostnames: vec!["*.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: ns.to_string(),
                    gateway_name: "gw-tlsroute-empty-hostname-x-4".to_string(),
                    section_name: Some("listener-empty-hostname".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![BackendRefState {
                    namespace: ns.to_string(),
                    name: "tls-backend-2".to_string(),
                    port: 443,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                creation_timestamp: None,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        // Add endpoints for both backends
        store.endpoints.insert(
            ServiceKey {
                namespace: ns.to_string(),
                name: "tls-backend".to_string(),
                port: 443,
            },
            vec![BackendEndpoint {
                address: "10.0.0.1".to_string(),
                port: 443,
            }],
        );
        store.endpoints.insert(
            ServiceKey {
                namespace: ns.to_string(),
                name: "tls-backend-2".to_string(),
                port: 443,
            },
            vec![BackendEndpoint {
                address: "10.0.0.2".to_string(),
                port: 443,
            }],
        );

        let config = compile_config(&store);

        // Should produce 7 TLS passthrough routes
        assert_eq!(
            config.tls_passthrough_routes.len(),
            7,
            "expected 7 TLS passthrough routes, got {}. Routes: {:?}",
            config.tls_passthrough_routes.len(),
            config
                .tls_passthrough_routes
                .iter()
                .map(|r| (&r.sni_hostnames, &r.listener_name))
                .collect::<Vec<_>>()
        );

        // Verify key intersection results by checking effective hostnames
        // Route 1: *.example.com on exact "abc.example.com" → intersection = abc.example.com
        let r1 = config
            .tls_passthrough_routes
            .iter()
            .find(|r| {
                r.listener_name == "listener-exact-hostname" && r.backend_service == "tls-backend"
            })
            .expect("route 1 should exist");
        assert!(
            r1.sni_hostnames.contains(&"abc.example.com".to_string()),
            "route 1 should intersect to abc.example.com, got {:?}",
            r1.sni_hostnames
        );

        // All routes should be Passthrough mode on port 443
        for r in &config.tls_passthrough_routes {
            assert_eq!(
                r.tls_mode, "Passthrough",
                "all routes should be Passthrough"
            );
            assert_eq!(r.listener_port, 443, "all routes should be on port 443");
        }
    }

    /// Verify the full compilation loop pipeline delivers TLS passthrough routes
    /// through the watch channel. This tests the exact path that was failing in
    /// production: store update → notify_change → compilation_loop → watch → receiver.
    #[tokio::test]
    async fn test_compilation_loop_tls_passthrough_through_watch() {
        let store = Arc::new(ConfigStore::new());
        let (tx, mut rx) = watch::channel::<CompiledConfig>(CompiledConfig::default());

        // Clone tx like main.rs does (compilation loop gets the clone, gRPC server gets the original)
        let comp_tx = tx.clone();
        let store_clone = Arc::clone(&store);
        let handle = tokio::spawn(async move {
            compilation_loop(store_clone, comp_tx).await;
        });

        // Simulate what reconcilers do: add gateway + TLS route + endpoints
        let ns = "default";
        store.gateways.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: "tls-gw".to_string(),
            },
            GatewayState {
                name: "tls-gw".to_string(),
                namespace: ns.to_string(),
                listeners: vec![ListenerState {
                    name: "tls-listener".to_string(),
                    port: 443,
                    protocol: "TLS".to_string(),
                    hostname: Some("secure.example.com".to_string()),
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "Same".to_string(),
                        namespace_selector: None,
                        kinds: None,
                    },
                    tls_cert_refs: vec![],
                    tls_mode: Some("Passthrough".to_string()),
                    external_auth_filters: vec![],
                    tls_cert_blocked: false,
                }],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,
                ..Default::default()
            },
        );
        store.tls_routes.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: "tls-route".to_string(),
            },
            TLSRouteState {
                namespace: ns.to_string(),
                hostnames: vec!["secure.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: ns.to_string(),
                    gateway_name: "tls-gw".to_string(),
                    section_name: Some("tls-listener".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![BackendRefState {
                    namespace: ns.to_string(),
                    name: "tls-backend".to_string(),
                    port: 443,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                creation_timestamp: None,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );
        store.endpoints.insert(
            ServiceKey {
                namespace: ns.to_string(),
                name: "tls-backend".to_string(),
                port: 443,
            },
            vec![BackendEndpoint {
                address: "10.0.0.1".to_string(),
                port: 443,
            }],
        );

        // Trigger compilation
        store.notify_change();

        // Wait for compiled config through watch channel
        tokio::time::timeout(Duration::from_secs(2), rx.changed())
            .await
            .expect("timeout waiting for compiled config")
            .expect("watch closed");
        let config = rx.borrow_and_update().clone();

        assert_eq!(config.version, 1);
        assert_eq!(
            config.tls_passthrough_routes.len(),
            1,
            "should have 1 TLS passthrough route, got {}",
            config.tls_passthrough_routes.len()
        );
        let tls = &config.tls_passthrough_routes[0];
        assert_eq!(tls.sni_hostnames, vec!["secure.example.com"]);
        assert_eq!(tls.backend_service, "tls-backend");
        assert_eq!(tls.tls_mode, "Passthrough");
        assert_eq!(tls.listener_port, 443);

        // Now verify that the ORIGINAL tx (held by gRPC server) also reflects the update
        // by subscribing a new receiver from it
        let mut rx2 = tx.subscribe();
        let latest = rx2.borrow_and_update().clone();
        assert_eq!(
            latest.version, 1,
            "original tx should also have the latest config"
        );
        assert_eq!(latest.tls_passthrough_routes.len(), 1);

        handle.abort();
    }

    /// Reproduce HTTPRouteHTTPSListener conformance test:
    /// Gateway with multiple HTTPS listeners (port 443), one with hostname restriction.
    /// HTTPRoute with no hostname attaches to hostname-specific listener via sectionName.
    /// The route should inherit the listener's hostname and compile with listener_port=443.
    #[test]
    fn test_compile_httproute_https_listener_hostname_inheritance() {
        let store = empty_store();
        let ns = "gateway-conformance-infra";

        // Gateway: same-namespace-with-https-listener
        // 2 HTTPS listeners on port 443
        setup_gateway_with_listeners(
            &store,
            ns,
            "same-namespace-with-https-listener",
            vec![
                ListenerState {
                    name: "https".to_string(),
                    port: 443,
                    protocol: "HTTPS".to_string(),
                    hostname: None, // matches all
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "Same".to_string(),
                        namespace_selector: None,
                        kinds: None,
                    },
                    tls_cert_refs: vec![],
                    tls_mode: Some("Terminate".to_string()),
                    external_auth_filters: vec![],
                    tls_cert_blocked: false,
                },
                ListenerState {
                    name: "https-with-hostname".to_string(),
                    port: 443,
                    protocol: "HTTPS".to_string(),
                    hostname: Some("second-example.org".to_string()),
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "Same".to_string(),
                        namespace_selector: None,
                        kinds: None,
                    },
                    tls_cert_refs: vec![],
                    tls_mode: Some("Terminate".to_string()),
                    external_auth_filters: vec![],
                    tls_cert_blocked: false,
                },
            ],
        );

        // HTTPRoute 1: hostname "example.org" on "https" listener
        store.http_routes.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: "httproute-https-test".to_string(),
            },
            HTTPRouteState {
                namespace: ns.to_string(),
                hostnames: vec!["example.org".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: ns.to_string(),
                    gateway_name: "same-namespace-with-https-listener".to_string(),
                    section_name: Some("https".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: ns.to_string(),
                        name: "infra-backend-v1".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        // HTTPRoute 2: NO hostname, attaches to "https-with-hostname" listener
        // Should inherit listener's hostname "second-example.org"
        store.http_routes.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: "httproute-https-test-no-hostname".to_string(),
            },
            HTTPRouteState {
                namespace: ns.to_string(),
                hostnames: vec![], // no hostname — inherits from listener
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: ns.to_string(),
                    gateway_name: "same-namespace-with-https-listener".to_string(),
                    section_name: Some("https-with-hostname".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: ns.to_string(),
                        name: "infra-backend-v2".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);

        // Should have routes for both hostnames
        let v1_route = config
            .routes
            .iter()
            .find(|r| r.service_name == "infra-backend-v1");
        let v2_route = config
            .routes
            .iter()
            .find(|r| r.service_name == "infra-backend-v2");

        assert!(v1_route.is_some(), "should have route for infra-backend-v1");
        assert!(
            v2_route.is_some(),
            "should have route for infra-backend-v2, routes: {:?}",
            config
                .routes
                .iter()
                .map(|r| (&r.host, &r.service_name, r.listener_port))
                .collect::<Vec<_>>()
        );

        let v1 = v1_route.unwrap();
        assert_eq!(v1.host, "example.org");
        assert_eq!(
            v1.listener_port, 443,
            "HTTPS listener route should have listener_port=443"
        );

        let v2 = v2_route.unwrap();
        assert_eq!(
            v2.host, "second-example.org",
            "route with no hostname should inherit listener hostname"
        );
        assert_eq!(
            v2.listener_port, 443,
            "HTTPS listener route should have listener_port=443"
        );
    }

    // ========================================================================
    // HTTPRoute rule retry
    // ========================================================================

    /// Helper: insert an HTTPRoute named `route_name` in namespace `ns` with a
    /// single backend named `backend`, attached to the default gateway.
    fn setup_route_with_backend(store: &ConfigStore, ns: &str, route_name: &str, backend: &str) {
        let parent = setup_default_gateway(store);
        store.http_routes.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: route_name.to_string(),
            },
            make_http_route(ns, vec!["example.com"], vec![parent], "/", backend),
        );
    }

    #[test]
    fn test_httproute_rule_retry_compiles_to_max_retries_and_codes() {
        // httproute-retry.yaml
        let store = empty_store();
        setup_route_with_backend(&store, "default", "retries", "infra-backend-v3");
        {
            let key = NamespacedName {
                namespace: "default".into(),
                name: "retries".into(),
            };
            let mut route = store.http_routes.get(&key).unwrap().clone();
            route.rules[0].retry = Some(crate::store::RouteRetryState {
                codes: vec![500, 502, 503, 504],
                attempts: 2,
                backoff_ms: None,
            });
            store.http_routes.insert(key, route);
        }
        let config = compile_config(&store);
        let route = config
            .routes
            .iter()
            .find(|r| r.service_name == "infra-backend-v3")
            .unwrap();
        assert_eq!(route.max_retries, 2);
        assert_eq!(route.retry_codes, vec![500, 502, 503, 504]);

        // Without a rule-level retry nothing is retried.
        let store = empty_store();
        setup_route_with_backend(&store, "default", "plain", "backend-v1");
        let config = compile_config(&store);
        let route = config
            .routes
            .iter()
            .find(|r| r.service_name == "backend-v1")
            .unwrap();
        assert_eq!(route.max_retries, 0);
        assert!(route.retry_codes.is_empty());
    }

    // --- Gateway spec.tls: frontend client validation / backend client cert ---

    fn tls_gateway_store() -> ConfigStore {
        let store = empty_store();
        setup_gateway_with_listeners(
            &store,
            "default",
            "mtls-gw",
            vec![
                ListenerState {
                    protocol: "HTTPS".to_string(),
                    ..make_listener_on_port("https", None, 443)
                },
                ListenerState {
                    protocol: "HTTPS".to_string(),
                    ..make_listener_on_port("https-with-hostname", Some("second-example.org"), 8443)
                },
                make_listener_on_port("http", None, 80),
            ],
        );
        store.config_maps.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "default-ca".to_string(),
            },
            crate::store::SecretState::from_config_map(HashMap::from([(
                "ca.crt".to_string(),
                "DEFAULT-CA-PEM".to_string(),
            )])),
        );
        store.config_maps.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "per-port-ca".to_string(),
            },
            crate::store::SecretState::from_config_map(HashMap::from([(
                "ca.crt".to_string(),
                "PER-PORT-CA-PEM".to_string(),
            )])),
        );
        store
    }

    fn valid_refs(cm: &str, mode: &str) -> crate::store::ClientValidationOutcome {
        crate::store::ClientValidationOutcome::Valid(crate::store::ClientValidationRefs {
            ca_config_maps: vec![NamespacedName {
                namespace: "default".to_string(),
                name: cm.to_string(),
            }],
            mode: mode.to_string(),
            ref_error: None,
        })
    }

    #[test]
    fn test_compile_listener_client_validation_default_and_per_port() {
        let store = tls_gateway_store();
        store.set_gateway_tls(
            &NamespacedName {
                namespace: "default".to_string(),
                name: "mtls-gw".to_string(),
            },
            crate::store::GatewayTlsState {
                frontend_default: Some(valid_refs("default-ca", "AllowValidOnly")),
                frontend_per_port: std::collections::BTreeMap::from([(
                    8443u16,
                    valid_refs("per-port-ca", "AllowInsecureFallback"),
                )]),
                backend_client_cert_ref: None,
                backend_client_cert_blocked: false,
            },
        );

        let config = compile_config(&store);
        let by_name = |n: &str| config.listeners.iter().find(|l| l.name == n).unwrap();

        let https = by_name("https")
            .client_validation
            .as_ref()
            .expect("443 gets the default validation");
        assert_eq!(https.ca_cert_pems, vec!["DEFAULT-CA-PEM".to_string()]);
        assert_eq!(https.mode, "AllowValidOnly");

        let per_port = by_name("https-with-hostname")
            .client_validation
            .as_ref()
            .expect("8443 gets the override");
        assert_eq!(per_port.ca_cert_pems, vec!["PER-PORT-CA-PEM".to_string()]);
        assert_eq!(per_port.mode, "AllowInsecureFallback");

        assert!(
            by_name("http").client_validation.is_none(),
            "HTTP listeners never ask for client certs"
        );
    }

    #[test]
    fn test_compile_listener_client_validation_absent_without_gateway_tls() {
        let store = tls_gateway_store();
        let config = compile_config(&store);
        assert!(
            config
                .listeners
                .iter()
                .all(|l| l.client_validation.is_none())
        );
        assert!(config.gateway_backend_tls.is_empty());
    }

    #[test]
    fn test_compile_listener_client_validation_skips_missing_config_map_and_invalid_outcome() {
        let store = tls_gateway_store();
        store.set_gateway_tls(
            &NamespacedName {
                namespace: "default".to_string(),
                name: "mtls-gw".to_string(),
            },
            crate::store::GatewayTlsState {
                frontend_default: Some(crate::store::ClientValidationOutcome::Valid(
                    crate::store::ClientValidationRefs {
                        ca_config_maps: vec![
                            NamespacedName {
                                namespace: "default".to_string(),
                                name: "default-ca".to_string(),
                            },
                            NamespacedName {
                                namespace: "default".to_string(),
                                name: "gone".to_string(),
                            },
                        ],
                        mode: "AllowValidOnly".to_string(),
                        ref_error: None,
                    },
                )),
                frontend_per_port: std::collections::BTreeMap::from([(
                    8443u16,
                    crate::store::ClientValidationOutcome::Invalid {
                        mode: "AllowValidOnly".to_string(),
                        reason: "InvalidCACertificateRef".to_string(),
                        message: "gone".to_string(),
                    },
                )]),
                backend_client_cert_ref: None,
                backend_client_cert_blocked: false,
            },
        );
        let config = compile_config(&store);
        let https = config.listeners.iter().find(|l| l.name == "https").unwrap();
        assert_eq!(
            https.client_validation.as_ref().unwrap().ca_cert_pems,
            vec!["DEFAULT-CA-PEM".to_string()]
        );
        let invalid = config
            .listeners
            .iter()
            .find(|l| l.name == "https-with-hostname")
            .unwrap();
        assert_eq!(
            invalid.client_validation,
            Some(ClientValidation {
                ca_cert_pems: vec![],
                mode: "AllowValidOnly".to_string(),
            }),
            "an invalid block still configures validation"
        );
    }

    fn key(namespace: &str, name: &str) -> NamespacedName {
        NamespacedName {
            namespace: namespace.to_string(),
            name: name.to_string(),
        }
    }

    /// [`tls_gateway_store`] with `mode` and the CA `ca` on 443 only, a
    /// ListenerSet that adds a second listener there, a server certificate for
    /// both and a route on the whole Gateway.
    fn client_validation_store(ca: NamespacedName, mode: &str) -> ConfigStore {
        let store = tls_gateway_store();
        let gw = key("default", "mtls-gw");
        let cert = key("default", "server-cert");
        store
            .secrets
            .insert(cert.clone(), crate::test_support::server_pair_secret());
        let https = |name: &str, hostname| ListenerState {
            protocol: "HTTPS".to_string(),
            tls_cert_refs: vec![(cert.namespace.clone(), cert.name.clone())],
            ..make_listener_on_port(name, hostname, 443)
        };
        store.gateways.get_mut(&gw).unwrap().listeners[0] = https("https", None);
        store.listener_sets.insert(
            key("default", "extra"),
            crate::store::ListenerSetState {
                name: "extra".to_string(),
                namespace: "default".to_string(),
                parent_gateway: gw.clone(),
                listeners: vec![https("ls-https", Some("ls.example.org"))],
                accepted: true,
                generation: 1,
                not_accepted_reason: None,
                creation_timestamp: 0,
            },
        );
        store.http_routes.insert(
            key("default", "route"),
            make_http_route(
                "default",
                vec![],
                vec![make_parent_ref("default", "mtls-gw", None)],
                "/",
                "app",
            ),
        );
        store.set_gateway_tls(
            &gw,
            crate::store::GatewayTlsState {
                frontend_per_port: std::collections::BTreeMap::from([(
                    443u16,
                    crate::store::ClientValidationOutcome::Valid(
                        crate::store::ClientValidationRefs {
                            ca_config_maps: vec![ca],
                            mode: mode.to_string(),
                            ref_error: None,
                        },
                    ),
                )]),
                ..Default::default()
            },
        );
        store
    }

    /// For the full config and the Gateway's slice: the listeners on 443 as
    /// `(name, has certificate, CA bundles)`. The other ports must be intact,
    /// and the route follows the Gateway's own listener.
    fn listeners_on_443(store: &ConfigStore) -> Vec<(String, bool, Option<usize>)> {
        let gw = store.gateways.get(&key("default", "mtls-gw")).unwrap();
        let accepted = gw.listeners[0].accepted;
        drop(gw);
        let full = compile_config(store);
        let [full, scoped] = [&full, &scope_config(&full, "default", "mtls-gw")].map(|config| {
            for port in [80, 8443] {
                assert!(config.listeners.iter().any(|l| l.port == port), "{port}");
            }
            assert_eq!(
                config.routes.iter().any(|r| r.listener_port == 443),
                accepted,
                "routes on 443"
            );
            let mut on_443: Vec<_> = config
                .listeners
                .iter()
                .filter(|l| l.port == 443)
                .map(|l| {
                    let cas = l.client_validation.as_ref().map(|cv| cv.ca_cert_pems.len());
                    (l.name.clone(), l.tls_cert_ref.is_some(), cas)
                })
                .collect();
            on_443.sort();
            on_443
        });
        assert_eq!(full, scoped);
        full
    }

    fn both_on_443(has_cert: bool, cas: Option<usize>) -> Vec<(String, bool, Option<usize>)> {
        ["https", "ls-https"]
            .map(|name| (name.to_string(), has_cert, cas))
            .to_vec()
    }

    #[test]
    fn test_compile_https_listeners_keep_their_policy_when_the_client_ca_is_gone() {
        let ca = key("default", "default-ca");
        let store = client_validation_store(ca.clone(), "AllowValidOnly");
        assert_eq!(listeners_on_443(&store), both_on_443(true, Some(1)));

        // Server certificate first, then the client CA, with neither owner
        // reconciled yet.
        store.secrets.remove(&key("default", "server-cert"));
        assert_eq!(listeners_on_443(&store), both_on_443(false, Some(1)));
        store.config_maps.remove(&ca);
        assert_eq!(listeners_on_443(&store), both_on_443(false, Some(0)));

        // The Gateway's outcome is invalid; both listeners still say accepted.
        store
            .gateways
            .get_mut(&key("default", "mtls-gw"))
            .unwrap()
            .tls
            .frontend_per_port
            .insert(
                443,
                crate::store::ClientValidationOutcome::Invalid {
                    mode: "AllowValidOnly".to_string(),
                    reason: "InvalidCACertificateRef".to_string(),
                    message: "gone".to_string(),
                },
            );
        assert_eq!(listeners_on_443(&store), both_on_443(false, Some(0)));

        // The Gateway rejected its listener, the ListenerSet has not yet. The
        // rejected one keeps its hostname, but not without its policy.
        let gw = key("default", "mtls-gw");
        store.gateways.get_mut(&gw).unwrap().listeners[0].accepted = false;
        assert_eq!(listeners_on_443(&store), both_on_443(false, Some(0)));

        // Both are rejected, so the port closes, unless one has a fail-closed
        // ExternalAuth filter.
        let set = key("default", "extra");
        store.listener_sets.get_mut(&set).unwrap().listeners[0].accepted = false;
        assert_eq!(listeners_on_443(&store), []);
        store.gateways.get_mut(&gw).unwrap().listeners[0].external_auth_filters =
            vec![crate::store::ExternalAuthFilterState::fail_closed_sentinel()];
        let kept = ("https".to_string(), false, Some(0));
        assert_eq!(listeners_on_443(&store), [kept]);
    }

    /// The compiler does not rely on the reconcilers' verdict: listeners stored
    /// as accepted by an earlier controller version are left out as well, with
    /// their routes and SNI hostnames.
    #[test]
    fn test_compile_omits_accepted_listeners_on_reserved_ports() {
        let store = empty_store();
        let on = |name: &str, protocol: &str, port| ListenerState {
            protocol: protocol.to_string(),
            tls_mode: (protocol == "TLS").then(|| "Passthrough".to_string()),
            ..make_listener_on_port(name, Some(&format!("{name}.example.com")), port)
        };
        let listeners = |prefix: &str| {
            [8000, 8081, 9090]
                .into_iter()
                .flat_map(|port| {
                    ["HTTP", "TLS", "TCP", "UDP"].map(|protocol| {
                        let name = format!("{prefix}-{}-{port}", protocol.to_lowercase());
                        on(&name, protocol, port)
                    })
                })
                .collect::<Vec<_>>()
        };
        setup_gateway_with_listeners(&store, "default", "gw", listeners("gw"));
        // A ListenerSet and Gateway for each protocol, so that none conflict.
        for protocol in ["HTTP", "TLS", "TCP", "UDP"] {
            let gateway = format!("gw-{protocol}");
            setup_gateway_with_listeners(&store, "default", &gateway, vec![]);
            let name = format!("ls-{protocol}");
            store.listener_sets.insert(
                key("default", &name),
                crate::store::ListenerSetState {
                    name,
                    namespace: "default".to_string(),
                    parent_gateway: key("default", &gateway),
                    listeners: listeners("ls")
                        .into_iter()
                        .filter(|l| l.protocol == protocol)
                        .collect(),
                    accepted: true,
                    generation: 1,
                    not_accepted_reason: None,
                    creation_timestamp: 0,
                },
            );
        }
        store.http_routes.insert(
            key("default", "route"),
            make_http_route(
                "default",
                vec![],
                vec![
                    make_parent_ref("default", "gw", None),
                    ParentRefState {
                        parent_kind: crate::store::ParentKind::ListenerSet,
                        ..make_parent_ref("default", "ls-HTTP", None)
                    },
                ],
                "/",
                "app",
            ),
        );

        let config = compile_config(&store);
        let mut names: Vec<_> = config.listeners.iter().map(|l| l.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "gw-http-8000",
                "gw-tcp-8000",
                "gw-tls-8000",
                "gw-udp-8000",
                "ls-http-8000",
                "ls-tcp-8000",
                "ls-tls-8000",
                "ls-udp-8000",
            ]
        );
        let mut hosts: Vec<_> = config.routes.iter().map(|r| r.host.as_str()).collect();
        hosts.sort_unstable();
        assert_eq!(
            hosts,
            ["gw-http-8000.example.com", "ls-http-8000.example.com"]
        );
        assert_eq!(
            config.tls_passthrough_listener_hostnames,
            ["gw-tls-8000.example.com"]
        );
    }

    #[test]
    fn test_compile_keeps_insecure_fallback_listeners_whose_client_ca_is_gone() {
        let ca = key("default", "default-ca");
        let store = client_validation_store(ca.clone(), "AllowInsecureFallback");
        assert_eq!(listeners_on_443(&store), both_on_443(true, Some(1)));
        store.config_maps.remove(&ca);
        assert_eq!(listeners_on_443(&store), both_on_443(true, Some(0)));
        for l in compile_config(&store).listeners {
            if let Some(policy) = l.client_validation {
                assert_eq!(policy.mode, "AllowInsecureFallback");
            }
        }
    }

    #[test]
    fn test_compile_rechecks_the_grant_for_a_cross_namespace_client_ca() {
        let ca = key("ca-ns", "shared-ca");
        let store = client_validation_store(ca.clone(), "AllowValidOnly");
        store.config_maps.insert(
            ca,
            crate::store::SecretState::from_config_map(HashMap::from([(
                "ca.crt".to_string(),
                "SHARED-CA-PEM".to_string(),
            )])),
        );
        let grant = |from_kind: &str, to_name: &str| {
            store.reference_grants.insert(
                key("ca-ns", "grant"),
                ReferenceGrantState {
                    namespace: "ca-ns".to_string(),
                    from: vec![ReferenceGrantFrom {
                        group: "gateway.networking.k8s.io".to_string(),
                        kind: from_kind.to_string(),
                        namespace: "default".to_string(),
                    }],
                    to: vec![ReferenceGrantTo {
                        group: String::new(),
                        kind: "ConfigMap".to_string(),
                        name: Some(to_name.to_string()),
                    }],
                },
            );
        };
        let unusable = both_on_443(true, Some(0));
        assert_eq!(listeners_on_443(&store), unusable, "never granted");
        grant("Gateway", "shared-ca");
        assert_eq!(listeners_on_443(&store), both_on_443(true, Some(1)));
        // The policy belongs to the Gateway, so its grant is what counts.
        for (from_kind, to_name) in [("ListenerSet", "shared-ca"), ("Gateway", "other-ca")] {
            grant(from_kind, to_name);
            assert_eq!(
                listeners_on_443(&store),
                unusable,
                "{from_kind} -> {to_name}"
            );
        }
        grant("Gateway", "shared-ca");
        store.reference_grants.remove(&key("ca-ns", "grant"));
        assert_eq!(listeners_on_443(&store), unusable, "revoked");
    }

    /// Losing the server certificate keeps a listener, denying or not, but
    /// never without its client policy.
    #[test]
    fn test_compile_revoked_listener_cert_keeps_client_validation() {
        let ca = key("default", "default-ca");
        let store = client_validation_store(ca.clone(), "AllowValidOnly");
        let cert = key("certs", "server-cert");
        let (_, secret) = store
            .secrets
            .remove(&key("default", "server-cert"))
            .unwrap();
        store.secrets.insert(cert.clone(), secret);
        let cert_refs = vec![(cert.namespace, cert.name)];
        let gw = key("default", "mtls-gw");
        store.gateways.get_mut(&gw).unwrap().listeners[0].tls_cert_refs = cert_refs.clone();
        store
            .listener_sets
            .get_mut(&key("default", "extra"))
            .unwrap()
            .listeners[0]
            .tls_cert_refs = cert_refs;
        let from = |kind: &str| ReferenceGrantFrom {
            group: "gateway.networking.k8s.io".to_string(),
            kind: kind.to_string(),
            namespace: "default".to_string(),
        };
        store.reference_grants.insert(
            key("certs", "grant"),
            ReferenceGrantState {
                namespace: "certs".to_string(),
                from: vec![from("Gateway"), from("ListenerSet")],
                to: vec![ReferenceGrantTo {
                    group: String::new(),
                    kind: "Secret".to_string(),
                    name: None,
                }],
            },
        );
        assert_eq!(listeners_on_443(&store), both_on_443(true, Some(1)));

        store.reference_grants.remove(&key("certs", "grant"));
        assert_eq!(listeners_on_443(&store), both_on_443(false, Some(1)));

        {
            let mut gateway = store.gateways.get_mut(&gw).unwrap();
            gateway.listeners[0].accepted = false;
            gateway.listeners[0].external_auth_filters =
                vec![crate::store::ExternalAuthFilterState::fail_closed_sentinel()];
        }
        // Not accepted, so without routes: compiled only to deny.
        let config = compile_config(&store);
        let denying = config.listeners.iter().find(|l| l.name == "https").unwrap();
        assert!(denying.external_auth_filters[0].fail_closed_invalid);
        assert!(denying.tls_cert_ref.is_none());
        assert!(denying.client_validation.is_some());

        store.config_maps.remove(&ca);
        assert_eq!(listeners_on_443(&store), both_on_443(false, Some(0)));
    }

    /// CA counts of the HTTPS listeners on 443 that `parents` compiles to.
    fn cas_on_443(store: &ConfigStore, parents: Parents) -> Vec<Option<usize>> {
        let (config, _) = compile_parents(store, parents);
        config
            .listeners
            .iter()
            .filter(|l| l.port == 443)
            .map(|l| l.client_validation.as_ref().map(|cv| cv.ca_cert_pems.len()))
            .collect()
    }

    #[test]
    fn test_compile_listeners_keep_the_client_validation_they_were_read_with() {
        let gw = key("default", "mtls-gw");
        let ca = key("default", "default-ca");

        // The Gateway goes away during a compilation.
        let store = client_validation_store(ca.clone(), "AllowValidOnly");
        let parents = Parents::snapshot(&store, |_| {});
        store.evict_gateway(&gw);
        assert_eq!(cas_on_443(&store, parents), [Some(1); 2]);

        // One edit removes its policy and its listener on the port.
        let store = client_validation_store(ca, "AllowValidOnly");
        let parents = Parents::snapshot(&store, |_| {});
        store.gateways.get_mut(&gw).unwrap().listeners.remove(0);
        store.set_gateway_tls(&gw, Default::default());
        assert_eq!(cas_on_443(&store, parents), [Some(1); 2]);
    }

    #[test]
    fn test_compile_listener_set_added_with_client_validation_is_not_sent_without_it() {
        let gw = key("default", "mtls-gw");
        let set = key("default", "extra");
        let store = client_validation_store(key("default", "default-ca"), "AllowValidOnly");
        let (_, added_set) = store.listener_sets.remove(&set).unwrap();
        let policy = store.gateway_tls_state(&gw);
        store.set_gateway_tls(&gw, Default::default());

        // Both are stored between the reads of the Gateways and the ListenerSets.
        let parents = Parents::snapshot(&store, |read| {
            if read == SnapshotRead::ItsListenerSets {
                return;
            }
            store.set_gateway_tls(&gw, policy.clone());
            store.listener_sets.insert(set.clone(), added_set.clone());
        });
        assert_eq!(cas_on_443(&store, parents), [Some(1); 2]);
    }

    /// A Gateway whose `spec.tls` never stops changing does not hold up the
    /// others.
    #[test]
    fn test_compile_finishes_while_a_client_validation_policy_keeps_changing() {
        let gw = key("default", "mtls-gw");
        let store = client_validation_store(key("default", "default-ca"), "AllowValidOnly");
        let strict = store.gateway_tls_state(&gw);
        setup_gateway_with_listeners(
            &store,
            "other",
            "plain-gw",
            vec![make_listener_on_port("new", None, 8080)],
        );

        let mut calls = 0;
        let parents = Parents::snapshot(&store, |read| {
            if read == SnapshotRead::ItsListenerSets {
                return;
            }
            calls += 1;
            assert!(calls <= 10, "the snapshot starts over on every change");
            let policy = if calls % 2 == 1 {
                Default::default()
            } else {
                strict.clone()
            };
            store.set_gateway_tls(&gw, policy);
        });
        let (config, _) = compile_parents(&store, parents);
        assert!(
            config
                .listeners
                .iter()
                .any(|l| l.gateway_name == "plain-gw" && l.port == 8080),
            "the other Gateway's update"
        );
        let on_443: Vec<_> = config.listeners.iter().filter(|l| l.port == 443).collect();
        assert_eq!(on_443.len(), 2);
        assert_eq!(on_443[0].client_validation, on_443[1].client_validation);
    }

    /// A ListenerSet and the policy it relies on, stored between the reads of
    /// the Gateway and of its ListenerSets, must not end up with the Gateway
    /// as it was before.
    #[test]
    fn test_snapshot_reads_a_gateway_and_its_listener_sets_under_one_guard() {
        use dashmap::try_result::TryResult;

        let gw = key("default", "mtls-gw");
        let set = key("default", "extra");
        let store = client_validation_store(key("default", "default-ca"), "AllowValidOnly");
        let strict = store.gateway_tls_state(&gw);
        let mut extra = None;
        let mut gateway_was_locked = None;

        let parents = Parents::snapshot(&store, |read| match read {
            SnapshotRead::ListenerSetKeys => {}
            SnapshotRead::Gateway => {
                extra = store.listener_sets.remove(&set);
                store.set_gateway_tls(&gw, Default::default());
            }
            // Writes only if that does not block, which it would forever here.
            SnapshotRead::ItsListenerSets => {
                let locked = match store.gateways.try_get_mut(&gw) {
                    TryResult::Present(mut gateway) => {
                        gateway.tls = strict.clone();
                        false
                    }
                    TryResult::Absent => panic!("the Gateway is stored"),
                    TryResult::Locked => true,
                };
                if !locked {
                    let (set, state) = extra.take().unwrap();
                    store.listener_sets.insert(set, state);
                }
                gateway_was_locked = Some(locked);
            }
        });
        assert_eq!(gateway_was_locked, Some(true));
        assert!(parents.listener_sets.is_empty());
        assert_eq!(parents.gateways[0].1.tls, Default::default());
        assert_eq!(cas_on_443(&store, parents), [None]);
    }

    /// Also before the ListenerSets that lost a hostname reconcile, only the one
    /// the ListenerSet reconciler gives precedence is sent: the older, then the
    /// first by name.
    #[test]
    fn test_compile_only_the_sibling_listener_set_with_precedence() {
        let names = [("a", "z"), ("b", "a"), ("b", "b")];
        for (created, expected) in [([3, 2, 1], 2), ([2, 1, 2], 1), ([1, 1, 1], 0)] {
            let store = tls_gateway_store();
            let certs = names.map(|(namespace, name)| {
                let pair = rcgen::generate_simple_self_signed(vec!["a.test".into()]).unwrap();
                let cert = pair.cert.pem();
                store.secrets.insert(
                    key(namespace, name),
                    SecretState::from_secret(
                        HashMap::from([
                            ("tls.crt".to_string(), cert.clone()),
                            ("tls.key".to_string(), pair.signing_key.serialize_pem()),
                        ]),
                        None,
                    ),
                );
                cert
            });
            for ((namespace, name), creation_timestamp) in names.into_iter().zip(created) {
                store.listener_sets.insert(
                    key(namespace, name),
                    crate::store::ListenerSetState {
                        name: name.to_string(),
                        namespace: namespace.to_string(),
                        parent_gateway: key("default", "mtls-gw"),
                        listeners: vec![ListenerState {
                            protocol: "HTTPS".to_string(),
                            tls_cert_refs: vec![(namespace.to_string(), name.to_string())],
                            ..make_listener_on_port("https", Some("a.test"), 9443)
                        }],
                        accepted: true,
                        generation: 1,
                        not_accepted_reason: None,
                        creation_timestamp,
                    },
                );
            }
            let config = compile_config(&store);
            let sent: Vec<_> = config
                .listeners
                .iter()
                .filter(|l| l.port == 9443)
                .map(|l| {
                    let cert = &l.tls_cert_ref.as_ref().unwrap().cert_pem;
                    certs.iter().position(|c| c == cert).unwrap()
                })
                .collect();
            assert_eq!(sent, [expected], "created {created:?}");

            // Of two listeners for a hostname, data planes serve the first one's
            // certificate, so they must be sent the config when the order
            // changes. Other ports do not matter.
            let fingerprints = |config: &CompiledConfig| {
                let slice = scope_config(config, "default", "mtls-gw");
                [config_fingerprint(config), slice.fingerprint]
            };
            let (mut siblings, others): (Vec<_>, Vec<_>) = config
                .listeners
                .iter()
                .cloned()
                .partition(|l| l.port == 9443);
            siblings.push(Listener {
                name: "second".to_string(),
                ..siblings[0].clone()
            });
            let with_listeners = |listeners: Vec<Listener>| CompiledConfig {
                listeners,
                ..config.clone()
            };
            let config = with_listeners([others.clone(), siblings.clone()].concat());
            let moved = with_listeners([siblings.clone(), others.clone()].concat());
            assert_ne!(moved.listeners, config.listeners);
            assert_eq!(fingerprints(&moved), fingerprints(&config));
            let reversed: Vec<_> = siblings.into_iter().rev().collect();
            let reordered = with_listeners([others, reversed].concat());
            for (before, after) in fingerprints(&config).iter().zip(fingerprints(&reordered)) {
                assert_ne!(*before, after, "created {created:?}");
            }
        }
    }

    fn tls_key(namespace: &str, name: &str) -> NamespacedName {
        NamespacedName {
            namespace: namespace.to_string(),
            name: name.to_string(),
        }
    }

    /// A passthrough listener that admits only routes of its owner's namespace.
    fn tls_listener(hostname: &str, port: u16) -> ListenerState {
        ListenerState {
            protocol: "TLS".to_string(),
            tls_mode: Some("Passthrough".to_string()),
            ..make_listener_on_port("tls", Some(hostname), port)
        }
    }

    fn insert_tls_gateway(store: &ConfigStore, name: &str, listeners: Vec<ListenerState>) {
        store.gateways.insert(
            tls_key("infra", name),
            GatewayState {
                name: name.to_string(),
                namespace: "infra".to_string(),
                listeners,
                generation: 1,
                ..Default::default()
            },
        );
    }

    fn insert_tls_listener_set(
        store: &ConfigStore,
        (namespace, name): (&str, &str),
        gateway: &str,
        listeners: Vec<ListenerState>,
    ) {
        store.listener_sets.insert(
            tls_key(namespace, name),
            crate::store::ListenerSetState {
                name: name.to_string(),
                namespace: namespace.to_string(),
                parent_gateway: tls_key("infra", gateway),
                listeners,
                accepted: true,
                generation: 1,
                not_accepted_reason: None,
                creation_timestamp: 0,
            },
        );
    }

    /// A route in `namespace` accepted by each `(kind, namespace, name)`. Its
    /// backend is named like the route.
    fn insert_tls_route(
        store: &ConfigStore,
        (namespace, name): (&str, &str),
        parents: &[(ParentKind, &str, &str)],
        hostnames: &[&str],
    ) {
        store.tls_routes.insert(
            tls_key(namespace, name),
            TLSRouteState {
                namespace: namespace.to_string(),
                hostnames: hostnames.iter().map(ToString::to_string).collect(),
                parent_refs: parents
                    .iter()
                    .map(|(kind, namespace, name)| ParentRefState {
                        parent_kind: *kind,
                        gateway_namespace: namespace.to_string(),
                        gateway_name: name.to_string(),
                        section_name: None,
                        port: None,
                        accepted: true,
                        resolved_refs: true,
                        reject_reason: None,
                    })
                    .collect(),
                backend_refs: vec![BackendRefState {
                    namespace: namespace.to_string(),
                    name: name.to_string(),
                    port: 9443,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                creation_timestamp: None,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );
    }

    /// `(SNI, port, backend)` of each entry in the slice of Gateway `infra/name`.
    fn tls_entries(store: &ConfigStore, name: &str) -> Vec<(String, u32, String)> {
        let slice = scope_config(&compile_config(store), "infra", name);
        let mut entries: Vec<_> = slice
            .tls_passthrough_routes
            .iter()
            .map(|r| {
                let [sni] = r.sni_hostnames.as_slice() else {
                    panic!("one SNI hostname");
                };
                let backend = (r.backend_service.as_str(), r.backend_port);
                assert!(
                    slice
                        .backends
                        .iter()
                        .any(|b| (b.service_name.as_str(), b.port) == backend),
                    "the backend is in the slice"
                );
                (sni.clone(), r.listener_port, r.backend_service.clone())
            })
            .collect();
        entries.sort();
        entries
    }

    /// Listener names are unique only within their parent, so listeners of the
    /// same name on a Gateway and its ListenerSets each get an entry.
    #[test]
    fn test_compile_tls_route_on_listener_sets_scoped_to_the_owning_gateways() {
        let store = empty_store();
        insert_tls_gateway(&store, "gw", vec![tls_listener("gw.test", 8443)]);
        insert_tls_gateway(&store, "other", vec![]);
        let set = |namespace, name, gateway, hostname, port| {
            let listeners = vec![tls_listener(hostname, port)];
            insert_tls_listener_set(&store, (namespace, name), gateway, listeners);
        };
        set("infra", "a", "gw", "a.test", 8443);
        set("infra", "b", "gw", "b.test", 8444);
        set("infra", "c", "other", "c.test", 8443);
        // A ListenerSet may be called like a Gateway.
        set("infra", "gw", "other", "d.test", 8443);
        insert_tls_route(
            &store,
            ("infra", "route"),
            &[
                (ParentKind::Gateway, "infra", "gw"),
                (ParentKind::ListenerSet, "infra", "a"),
                (ParentKind::ListenerSet, "infra", "b"),
                (ParentKind::ListenerSet, "infra", "c"),
            ],
            &[],
        );
        insert_tls_route(
            &store,
            ("infra", "same-name"),
            &[(ParentKind::ListenerSet, "infra", "gw")],
            &[],
        );
        let entry = |sni: &str, port: u32, backend: &str| (sni.into(), port, backend.into());
        assert_eq!(
            tls_entries(&store, "gw"),
            [
                entry("a.test", 8443, "route"),
                entry("b.test", 8444, "route"),
                entry("gw.test", 8443, "route"),
            ]
        );
        assert_eq!(
            tls_entries(&store, "other"),
            [
                entry("c.test", 8443, "route"),
                entry("d.test", 8443, "same-name"),
            ]
        );
    }

    #[test]
    fn test_compile_tls_route_only_on_listeners_of_the_set_that_admit_it() {
        let store = empty_store();
        insert_tls_gateway(&store, "gw", vec![]);
        let mut open = tls_listener("open.test", 8444);
        open.name = "open".to_string();
        open.allowed_routes.namespaces_from = "All".to_string();
        let mut rejected = tls_listener("rejected.test", 8445);
        rejected.name = "rejected".to_string();
        rejected.allowed_routes.namespaces_from = "All".to_string();
        rejected.accepted = false;
        let listeners = vec![tls_listener("same.test", 8443), open, rejected];
        insert_tls_listener_set(&store, ("apps", "ls"), "gw", listeners);
        let parents = [(ParentKind::ListenerSet, "apps", "ls")];
        insert_tls_route(&store, ("apps", "inside"), &parents, &[]);
        // The Gateway's namespace, which `Same` does not mean here.
        insert_tls_route(&store, ("infra", "outside"), &parents, &[]);
        let entry = |sni: &str, port: u32, backend: &str| (sni.into(), port, backend.into());
        assert_eq!(
            tls_entries(&store, "gw"),
            [
                entry("open.test", 8444, "inside"),
                entry("open.test", 8444, "outside"),
                entry("same.test", 8443, "inside"),
            ]
        );

        // The Gateway stops admitting the set. The route has not reconciled.
        store
            .listener_sets
            .get_mut(&tls_key("apps", "ls"))
            .unwrap()
            .accepted = false;
        assert_eq!(tls_entries(&store, "gw"), []);
    }

    /// A listener that takes a port or hostname from an attached ListenerSet can
    /// be compiled before that set and its TLSRoute reconcile. Connections must
    /// then go where they go afterwards.
    #[test]
    fn test_compile_leaves_out_listener_set_listeners_that_lost_a_conflict() {
        use crate::reconcilers::{listener_set, tls_route};
        use minkgw_dataplane_core::config_receiver::build_l4_config_from_proto;
        use minkgw_dataplane_core::l4_proxy::sni_mux_decision_for_port;
        use serde_json::json;

        let https = |hostname: &str| ListenerState {
            protocol: "HTTPS".to_string(),
            tls_mode: None,
            ..tls_listener(hostname, 443)
        };
        let to_gateway = |store: &ConfigStore, listener: ListenerState| {
            let mut gw = store.gateways.get_mut(&tls_key("infra", "gw")).unwrap();
            gw.listeners.push(listener);
        };
        let to_older_set = |store: &ConfigStore, listener: ListenerState| {
            insert_tls_listener_set(store, ("infra", "older"), "gw", vec![listener]);
        };
        type Add<'a> = &'a dyn Fn(&ConfigStore, ListenerState);
        let cases: [(&str, Add, ListenerState); 4] = [
            ("Gateway, protocol", &to_gateway, https("*.example.com")),
            (
                "Gateway, hostname",
                &to_gateway,
                tls_listener("app.example.com", 443),
            ),
            ("older set, protocol", &to_older_set, https("*.example.com")),
            (
                "older set, hostname",
                &to_older_set,
                tls_listener("app.example.com", 443),
            ),
        ];
        for (case, add, listener) in cases {
            let store = empty_store();
            insert_tls_gateway(&store, "gw", vec![make_listener("http", None)]);
            store
                .gateways
                .get_mut(&tls_key("infra", "gw"))
                .unwrap()
                .allowed_listener_namespaces_from = Some("All".to_string());
            let set = serde_json::from_value(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "ListenerSet",
                "metadata": {
                    "name": "ls", "namespace": "infra", "generation": 1,
                    "creationTimestamp": "2026-01-01T00:00:00Z",
                },
                "spec": {
                    "parentRef": { "name": "gw" },
                    "listeners": [
                        {
                            "name": "app", "port": 443, "protocol": "TLS",
                            "hostname": "app.example.com", "tls": { "mode": "Passthrough" },
                        },
                        {
                            "name": "other", "port": 8443, "protocol": "TLS",
                            "hostname": "other.example.com", "tls": { "mode": "Passthrough" },
                        },
                    ],
                },
            }))
            .unwrap();
            let route = serde_json::from_value(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "TLSRoute",
                "metadata": { "name": "route", "namespace": "infra", "generation": 1 },
                "spec": {
                    "parentRefs": [{ "kind": "ListenerSet", "name": "ls" }],
                    "hostnames": ["app.example.com", "other.example.com"],
                    "rules": [{ "backendRefs": [{ "name": "backend", "port": 9443 }] }],
                },
            }))
            .unwrap();
            let reconcile = || {
                let (state, _, _) = listener_set::evaluate_listener_set(&set, &store, None);
                store.listener_sets.insert(tls_key("infra", "ls"), state);
                tls_route::reconcile_tls_route_inner(&route, &store).unwrap();
            };
            let observe = || {
                let slice = scope_config(&compile_config(&store), "infra", "gw");
                let l4 = build_l4_config_from_proto(&slice).unwrap();
                let decide =
                    |host, port| format!("{:?}", sni_mux_decision_for_port(&l4, Some(host), port));
                let decisions = [
                    decide("app.example.com", 443),
                    decide("other.example.com", 8443),
                ];
                (decisions, slice.listeners, slice.tls_passthrough_routes)
            };
            reconcile();
            let (attached, _, _) = observe();
            assert!(attached.iter().all(|d| d.starts_with("Passthrough")));

            add(&store, listener);
            let before = observe();
            reconcile();
            assert_eq!(before, observe(), "{case}");
            assert_ne!(before.0[0], attached[0], "{case}");
            assert_eq!(before.0[1], attached[1], "{case}: no conflict");
        }
    }

    /// A listener that is rejected for its certificates keeps its hostname from
    /// the less specific listener of the port. Whoever can attach a route to that
    /// one would get the connections otherwise.
    #[tokio::test]
    async fn a_rejected_listener_leaves_its_hostname_to_no_other() {
        use crate::gateway_types::{Gateway, ListenerSet};
        use crate::reconcilers::{gateway, http_route, listener_set, tls_route};
        use minkgw_dataplane_core::config_receiver::{
            build_l4_config_from_proto, build_listener_buckets_from_proto_with_listeners,
        };
        use minkgw_dataplane_core::l4_proxy::{MuxDecision, sni_mux_decision_for_port};
        use minkgw_dataplane_core::router::select_listener_bucket;
        use serde_json::json;

        let listener = |name: &str, port: u16, protocol: &str, hostname: &str, tls| {
            json!({
                "name": name, "port": port, "protocol": protocol, "hostname": hostname,
                "tls": tls, "allowedRoutes": {"namespaces": {"from": "All"}}
            })
        };
        let own_cert = json!({"certificateRefs": [{"name": "cert"}]});
        let foreign_cert = json!({"certificateRefs": [{"name": "cert", "namespace": "certs"}]});
        let passthrough = json!({"mode": "Passthrough"});
        let missing_ca = json!({"frontend": {"default": {"validation": {
            "caCertificateRefs": [{"group": "", "kind": "ConfigMap", "name": "missing"}]
        }}}});
        let shop = |protocol, tls| listener("shop", 443, protocol, "shop.example.com", tls);
        let shared = |protocol, tls| listener("shared", 443, protocol, "*.example.com", tls);
        // The listeners of the Gateway and its TLS settings, and that of its
        // ListenerSet. The one for the shop is rejected.
        let cases = [
            (
                "the CA for clients is missing",
                vec![shop("HTTPS", &own_cert), shared("TLS", &passthrough)],
                missing_ca,
                None,
            ),
            (
                "HTTPS, no permission for the certificate",
                vec![shared("HTTPS", &own_cert)],
                json!(null),
                Some(shop("HTTPS", &foreign_cert)),
            ),
            (
                "TLS, no permission for the certificate",
                vec![shared("TLS", &passthrough)],
                json!(null),
                Some(shop("TLS", &foreign_cert)),
            ),
        ];
        for (case, listeners, tls, in_set) in cases {
            let store = std::sync::Arc::new(empty_store());
            store.gateway_classes.insert(
                "minkgw".into(),
                crate::store::GatewayClassState {
                    accepted: true,
                    ..Default::default()
                },
            );
            for namespace in ["infra", "certs"] {
                let pair = crate::test_support::server_pair_secret();
                store.secrets.insert(tls_key(namespace, "cert"), pair);
            }
            // A port of its own, where nobody could take the hostname.
            let alone = listener("alone", 8443, "HTTPS", "shop.example.com", &foreign_cert);
            let set_listeners: Vec<_> = in_set.into_iter().chain([alone]).collect();
            let gw: Gateway = serde_json::from_value(json!({
                "apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway",
                "metadata": {"name": "gw", "namespace": "infra"},
                "spec": {
                    "gatewayClassName": "minkgw", "listeners": listeners, "tls": tls,
                    "allowedListeners": {"namespaces": {"from": "All"}}
                }
            }))
            .unwrap();
            let (state, _, _) = gateway::evaluate_gateway(
                "gw",
                "infra",
                1,
                "minkgw",
                &gw.spec.listeners,
                &gateway::resolve_gateway_tls(gw.spec.tls.as_ref(), "infra", &store).0,
                Some("All".into()),
                None,
                &store,
            );
            store.gateways.insert(tls_key("infra", "gw"), state);
            let set: ListenerSet = serde_json::from_value(json!({
                "apiVersion": "gateway.networking.k8s.io/v1", "kind": "ListenerSet",
                "metadata": {
                    "name": "set", "namespace": "infra", "generation": 1,
                    "creationTimestamp": "2026-01-01T00:00:00Z"
                },
                "spec": {"parentRef": {"name": "gw"}, "listeners": set_listeners}
            }))
            .unwrap();
            let (state, _, _) = listener_set::evaluate_listener_set(&set, &store, None);
            store.listener_sets.insert(tls_key("infra", "set"), state);
            let route = |kind: &str| {
                json!({
                    "apiVersion": "gateway.networking.k8s.io/v1", "kind": kind,
                    "metadata": {"name": "route", "namespace": "tenant", "generation": 1},
                    "spec": {
                        "parentRefs": [
                            {"name": "gw", "namespace": "infra", "sectionName": "shared"}
                        ],
                        "hostnames": ["shop.example.com", "tenant.example.com"],
                        "rules": [{"backendRefs": [{"name": "tenant", "port": 443}]}]
                    }
                })
            };
            let tls = serde_json::from_value(route("TLSRoute")).unwrap();
            tls_route::reconcile_tls_route_inner(&tls, &store).unwrap();
            let http = route("HTTPRoute");
            let ctx = crate::reconcilers::ReconcileContext {
                store: std::sync::Arc::clone(&store),
                client: crate::test_support::recording_status_patch_client(
                    std::sync::Arc::new(std::sync::Mutex::new(http.clone())),
                    Default::default(),
                ),
            };
            let http = std::sync::Arc::new(serde_json::from_value(http).unwrap());
            http_route::reconcile_http_route(http, std::sync::Arc::new(ctx))
                .await
                .unwrap();

            let slice = scope_config(&compile_config(&store), "infra", "gw");
            let l4 = build_l4_config_from_proto(&slice).unwrap();
            let (buckets, _) =
                build_listener_buckets_from_proto_with_listeners(&slice.routes, &slice.listeners);
            let backend = |host: &str| match sni_mux_decision_for_port(&l4, Some(host), 443) {
                MuxDecision::Passthrough { service, .. } => Some(service),
                MuxDecision::Terminate => {
                    let bucket = select_listener_bucket(host, buckets.get(&443)?)?;
                    let route =
                        bucket.match_request(host, "/", "GET", &http::HeaderMap::new(), None)?;
                    Some(route.service_name.to_string())
                }
                _ => None,
            };
            assert_eq!(
                backend("tenant.example.com").as_deref(),
                Some("tenant"),
                "{case}"
            );
            assert_eq!(backend("shop.example.com"), None, "{case}");
            assert!(slice.listeners.iter().all(|l| l.port == 443), "{case}");
        }
    }

    /// The Gateway API does not allow HTTP and HTTPS on one port, but the
    /// reconciler accepts both. A rejected HTTPS listener must not turn the port
    /// into one for TLS only, with or without an auth filter.
    #[test]
    fn a_rejected_https_listener_leaves_plain_http_on_its_port() {
        use minkgw_dataplane_core::config_receiver::build_l4_config_from_proto;
        use minkgw_dataplane_core::l4_proxy::{PortRole, port_role};

        let role = |secure_is_accepted: bool, filters: Vec<_>| {
            let store = empty_store();
            let plain = make_listener_on_port("plain", Some("shop.example.com"), 8080);
            let secure = ListenerState {
                protocol: "HTTPS".into(),
                accepted: secure_is_accepted,
                external_auth_filters: filters,
                ..make_listener_on_port("secure", Some("shop.example.com"), 8080)
            };
            setup_gateway_with_listeners(&store, "infra", "gw", vec![plain, secure]);
            port_role(
                &build_l4_config_from_proto(&compile_config(&store)).unwrap(),
                8080,
            )
        };
        let filter = || vec![crate::store::ExternalAuthFilterState::fail_closed_sentinel()];
        assert_eq!(role(false, vec![]), PortRole::Http);
        assert_eq!(role(false, filter()), PortRole::Http);
        assert_eq!(role(true, vec![]), PortRole::Tls);
    }

    /// A ListenerSet that its Gateway does not admit takes nothing from younger
    /// siblings. An admitted one does, even if none of its listeners is valid.
    #[test]
    fn test_only_attached_listener_sets_take_precedence_over_siblings() {
        use crate::reconcilers::{listener_set, tls_route};
        use minkgw_dataplane_core::config_receiver::build_l4_config_from_proto;
        use minkgw_dataplane_core::l4_proxy::{MuxDecision, sni_mux_decision_for_port};
        use serde_json::json;

        let tls = json!({
            "name": "app", "port": 443, "protocol": "TLS", "hostname": "app.example.com",
            "tls": { "mode": "Passthrough" },
        });
        let mut invalid = tls.clone();
        invalid["allowedRoutes"] = json!({ "kinds": [{ "kind": "HTTPRoute" }] });
        let tcp = json!({ "name": "app", "port": 443, "protocol": "TCP" });
        // Namespace and listener of the older set, why it is not accepted, and
        // whether the younger one serves.
        let cases = [
            ("apps", &tls, "NotAllowed", true),
            ("apps", &tcp, "NotAllowed", true),
            ("infra", &invalid, "ListenersNotValid", false),
        ];
        for (namespace, listener, reason, serves) in cases {
            let store = empty_store();
            insert_tls_gateway(&store, "gw", vec![make_listener("http", None)]);
            store
                .gateways
                .get_mut(&tls_key("infra", "gw"))
                .unwrap()
                .allowed_listener_namespaces_from = Some("Same".to_string());
            let reconcile = |namespace: &str, name: &str, year: u16, listener| {
                let set = serde_json::from_value(json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "ListenerSet",
                    "metadata": {
                        "name": name, "namespace": namespace, "generation": 1,
                        "creationTimestamp": format!("{year}-01-01T00:00:00Z"),
                    },
                    "spec": {
                        "parentRef": { "name": "gw", "namespace": "infra" },
                        "listeners": [listener],
                    },
                }))
                .unwrap();
                let route = serde_json::from_value(json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "TLSRoute",
                    "metadata": { "name": name, "namespace": namespace, "generation": 1 },
                    "spec": {
                        "parentRefs": [{ "kind": "ListenerSet", "name": name }],
                        "hostnames": ["app.example.com"],
                        "rules": [{ "backendRefs": [{ "name": name, "port": 9443 }] }],
                    },
                }))
                .unwrap();
                let (state, _, _) = listener_set::evaluate_listener_set(&set, &store, None);
                let reason = state.not_accepted_reason.clone();
                store.listener_sets.insert(tls_key(namespace, name), state);
                tls_route::reconcile_tls_route_inner(&route, &store).unwrap();
                reason
            };
            let served = || {
                let slice = scope_config(&compile_config(&store), "infra", "gw");
                let l4 = build_l4_config_from_proto(&slice).unwrap();
                match sni_mux_decision_for_port(&l4, Some("app.example.com"), 443) {
                    MuxDecision::Passthrough { service, .. } => Some(service),
                    _ => None,
                }
            };
            let case = format!("{namespace}, {listener}");
            assert_eq!(reconcile("infra", "younger", 2026, &tls), None);
            assert_eq!(served().as_deref(), Some("younger"));

            let older = reconcile(namespace, "older", 2025, listener);
            assert_eq!(older.as_deref(), Some(reason), "{case}");
            let expected = serves.then_some("younger");
            assert_eq!(served().as_deref(), expected, "{case}, before");
            let younger = reconcile("infra", "younger", 2026, &tls);
            assert_eq!(younger.is_none(), serves, "{case}");
            assert_eq!(served().as_deref(), expected, "{case}, after");
        }
    }

    /// Until a ListenerSet that lost a hostname reconciles, its listener is
    /// still accepted. Data planes merge the entries of one port and hostname,
    /// so its routes must not get the winner's connections or certificate.
    #[test]
    fn test_compile_tls_routes_only_for_the_listener_that_owns_a_hostname() {
        let store = empty_store();
        insert_tls_gateway(&store, "gw", vec![tls_listener("a.test", 8443)]);
        for name in ["first", "second"] {
            let listeners = vec![tls_listener("a.test", 8443), tls_listener("b.test", 8443)];
            let names = ["tls-a", "tls-b"].map(String::from);
            let listeners = listeners
                .into_iter()
                .zip(names)
                .map(|(l, name)| ListenerState { name, ..l })
                .collect();
            insert_tls_listener_set(&store, ("infra", name), "gw", listeners);
            let parents = [(ParentKind::ListenerSet, "infra", name)];
            insert_tls_route(&store, ("infra", name), &parents, &[]);
        }
        let entry = |sni: &str, backend: &str| (sni.into(), 8443, backend.into());
        // The Gateway's own listener wins even without a route.
        assert_eq!(tls_entries(&store, "gw"), [entry("b.test", "first")]);
        let parents = [(ParentKind::Gateway, "infra", "gw")];
        insert_tls_route(&store, ("infra", "z"), &parents, &[]);
        assert_eq!(
            tls_entries(&store, "gw"),
            [entry("a.test", "z"), entry("b.test", "first")]
        );
    }

    /// The compiler can run after a ReferenceGrant is revoked but before the
    /// Gateway reconciles, while its state still names the Secret.
    #[test]
    fn test_compile_gateway_backend_tls_rechecks_reference_grant() {
        use crate::gateway_types::{GatewayBackendTLS, GatewayTLS, SecretObjectReference};
        use crate::reconcilers::gateway::{resolve_gateway_tls, tests as gateway_tests};
        use prost::Message;

        let store = tls_gateway_store();
        let secret_key = NamespacedName {
            namespace: "certs".to_string(),
            name: "client-cert".to_string(),
        };
        store.secrets.insert(
            secret_key.clone(),
            SecretState::from_secret(
                HashMap::from([
                    (
                        "tls.crt".to_string(),
                        gateway_tests::TEST_CERT_PEM.to_string(),
                    ),
                    (
                        "tls.key".to_string(),
                        gateway_tests::TEST_KEY_PEM.to_string(),
                    ),
                ]),
                None,
            ),
        );
        let grant_key = NamespacedName {
            namespace: "certs".to_string(),
            name: "allow-client-cert".to_string(),
        };
        store.reference_grants.insert(
            grant_key.clone(),
            ReferenceGrantState {
                namespace: "certs".to_string(),
                from: vec![ReferenceGrantFrom {
                    group: "gateway.networking.k8s.io".to_string(),
                    kind: "Gateway".to_string(),
                    namespace: "default".to_string(),
                }],
                to: vec![ReferenceGrantTo {
                    group: String::new(),
                    kind: "Secret".to_string(),
                    name: Some("client-cert".to_string()),
                }],
            },
        );
        let spec = GatewayTLS {
            backend: Some(GatewayBackendTLS {
                client_certificate_ref: Some(SecretObjectReference {
                    group: None,
                    kind: None,
                    name: "client-cert".to_string(),
                    namespace: Some("certs".to_string()),
                }),
            }),
            frontend: None,
        };
        let gateway_key = NamespacedName {
            namespace: "default".to_string(),
            name: "mtls-gw".to_string(),
        };
        let reconcile = || {
            let (state, _) = resolve_gateway_tls(Some(&spec), "default", &store);
            store.set_gateway_tls(&gateway_key, state);
        };
        let outputs = || {
            let full = compile_config(&store);
            let slice = scope_config(&full, "default", "mtls-gw");
            [full, slice]
        };
        // Plain `assert!`s, so a failure never prints key material.
        let assert_absent = || {
            for config in outputs() {
                assert!(config.gateway_backend_tls.is_empty());
                let bytes = config.encode_to_vec();
                for pem in [gateway_tests::TEST_CERT_PEM, gateway_tests::TEST_KEY_PEM] {
                    assert!(!bytes.windows(pem.len()).any(|w| w == pem.as_bytes()));
                }
            }
        };

        reconcile();
        for config in outputs() {
            assert_eq!(config.gateway_backend_tls.len(), 1);
            let entry = &config.gateway_backend_tls[0];
            assert!(entry.cert_pem == gateway_tests::TEST_CERT_PEM);
            assert!(entry.key_pem == gateway_tests::TEST_KEY_PEM);
        }

        assert!(store.evict_reference_grant(&grant_key));
        assert!(
            store
                .gateway_tls_state(&gateway_key)
                .backend_client_cert_ref
                == Some(secret_key)
        );
        assert_absent();

        reconcile();
        assert_absent();
    }

    /// Lets routes of `kind` in namespace `from` use every Service in `other`.
    fn insert_backend_grant(store: &ConfigStore, kind: &str, from: &str) -> NamespacedName {
        let key = tls_key("other", &format!("allow-{}", kind.to_lowercase()));
        store.reference_grants.insert(
            key.clone(),
            ReferenceGrantState {
                namespace: "other".to_string(),
                from: vec![ReferenceGrantFrom {
                    group: "gateway.networking.k8s.io".to_string(),
                    kind: kind.to_string(),
                    namespace: from.to_string(),
                }],
                to: vec![ReferenceGrantTo {
                    group: String::new(),
                    kind: "Service".to_string(),
                    name: None,
                }],
            },
        );
        key
    }

    fn insert_endpoint(store: &ConfigStore, namespace: &str, name: &str, port: u16) {
        store.endpoints.insert(
            ServiceKey {
                namespace: namespace.to_string(),
                name: name.to_string(),
                port,
            },
            vec![minkgw_types::BackendEndpoint {
                address: "10.0.0.1".to_string(),
                port: port.into(),
            }],
        );
    }

    /// The compiler can run after a ReferenceGrant is revoked but before the
    /// route reconciles, while its state still names the Service.
    #[test]
    fn test_compile_l4_routes_recheck_the_grant_for_a_cross_namespace_backend() {
        for (kind, protocol) in [("TCPRoute", "TCP"), ("UDPRoute", "UDP")] {
            let store = empty_store();
            l4_gateway(&store, "gw", protocol, &[("l4", 9000)]);
            let routes = match kind {
                "TCPRoute" => &store.tcp_routes,
                _ => &store.udp_routes,
            };
            let backends = [("theirs", 5432, 3), ("ours", 5432, 1)];
            l4_route(routes, "route", "gw", Some("l4"), None, &backends, Some(1));
            let route_key = tls_key("default", "route");
            routes.get_mut(&route_key).expect("route").backend_refs[0].namespace = "other".into();
            insert_endpoint(&store, "other", "theirs", 5432);
            insert_endpoint(&store, "default", "ours", 5432);
            let grant = insert_backend_grant(&store, kind, "default");

            // `(namespace, service, port, weight)` of the route's backends, the
            // first backend's name, and the Services whose endpoints are sent.
            let compiled = || {
                let config = scope_config(&compile_config(&store), "default", "gw");
                let l4 = match kind {
                    "TCPRoute" => &config.tcp_proxy_routes,
                    _ => &config.udp_proxy_routes,
                };
                let [route] = l4.as_slice() else {
                    panic!("{kind}: one route, got {}", l4.len());
                };
                let targets: Vec<_> = route
                    .backends
                    .iter()
                    .map(|b| {
                        let service = (b.service_namespace.clone(), b.service_name.clone());
                        (service, b.port, b.weight)
                    })
                    .collect();
                let mut groups: Vec<_> = config
                    .backends
                    .iter()
                    .map(|b| (b.service_namespace.clone(), b.service_name.clone()))
                    .collect();
                groups.sort();
                (targets, route.backend_service.clone(), groups)
            };
            let service = |namespace: &str, name: &str| (namespace.to_string(), name.to_string());
            let theirs = service("other", "theirs");
            let ours = service("default", "ours");

            let (targets, first, groups) = compiled();
            assert_eq!(
                targets,
                [(theirs.clone(), 5432, 3), (ours.clone(), 5432, 1)],
                "{kind}: with the grant"
            );
            assert_eq!(first, "theirs", "{kind}");
            assert_eq!(groups, [ours.clone(), theirs.clone()], "{kind}");

            assert!(store.evict_reference_grant(&grant));
            // A grant for another kind of route does not count.
            insert_backend_grant(&store, "HTTPRoute", "default");
            assert_eq!(
                routes.get(&route_key).expect("route").backend_refs[0].name,
                "theirs",
                "{kind}: the route has not reconciled"
            );
            let (targets, first, groups) = compiled();
            // The forbidden backend has no target but keeps its share.
            assert_eq!(
                targets,
                [(service("", ""), 0, 3), (ours.clone(), 5432, 1)],
                "{kind}: without the grant"
            );
            assert_eq!(first, "", "{kind}");
            assert_eq!(
                groups,
                [ours],
                "{kind}: no endpoints of the other namespace"
            );
        }
    }

    /// A parentRef without sectionName and port is accepted if one listener
    /// admits the route's namespace. The other listeners of the Gateway must
    /// still not serve the route.
    #[test]
    fn test_compile_l4_bare_parentref_binds_only_listeners_that_admit_the_route_namespace() {
        for protocol in ["TCP", "UDP"] {
            let store = empty_store();
            l4_gateway(&store, "gw", protocol, &[("open", 9310), ("private", 9311)]);
            let gateway_key = tls_key("default", "gw");
            let allow = |listener: usize, from: &str, selector: Option<(&str, &str)>| {
                let mut gateway = store.gateways.get_mut(&gateway_key).expect("gateway");
                gateway.listeners[listener].allowed_routes = AllowedRoutesState {
                    namespaces_from: from.to_string(),
                    namespace_selector: selector.map(|(key, value)| {
                        k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector {
                            match_labels: Some([(key.to_string(), value.to_string())].into()),
                            match_expressions: None,
                        }
                    }),
                    kinds: None,
                };
            };
            allow(0, "All", None);
            let routes = match protocol {
                "TCP" => &store.tcp_routes,
                _ => &store.udp_routes,
            };
            // The same route in the Gateway's namespace and in a tenant's.
            for namespace in ["default", "tenant"] {
                l4_route(
                    routes,
                    "route",
                    "gw",
                    None,
                    None,
                    &[("svc", 3000, 1)],
                    Some(1),
                );
                let (_, mut route) = routes.remove(&tls_key("default", "route")).expect("route");
                route.namespace = namespace.to_string();
                route.backend_refs[0].namespace = namespace.to_string();
                routes.insert(tls_key(namespace, "route"), route);

                let ports = || {
                    let config = compile_config(&store);
                    let l4 = match protocol {
                        "TCP" => config.tcp_proxy_routes,
                        _ => config.udp_proxy_routes,
                    };
                    let mut ports: Vec<_> = l4
                        .iter()
                        .map(|r| (r.listener_port, r.backends[0].service_namespace.clone()))
                        .collect();
                    ports.sort();
                    ports
                };
                let on = |port: u32| (port, namespace.to_string());
                if namespace == "default" {
                    assert_eq!(ports(), [on(9310), on(9311)], "{protocol}: same namespace");
                } else {
                    assert_eq!(
                        ports(),
                        [on(9310)],
                        "{protocol}: `private` admits Same only"
                    );

                    // A selector counts with the labels the namespace has now.
                    allow(1, "Selector", Some(("team", "a")));
                    assert_eq!(ports(), [on(9310)], "{protocol}: labels unknown");
                    let label = |team: &str| {
                        let labels = [("team".to_string(), team.to_string())].into();
                        store.namespace_labels.insert("tenant".to_string(), labels);
                    };
                    label("b");
                    assert_eq!(ports(), [on(9310)], "{protocol}: other label");
                    label("a");
                    assert_eq!(ports(), [on(9310), on(9311)], "{protocol}: label matches");
                }
                routes.remove(&tls_key(namespace, "route"));
            }
        }
    }

    /// As above for a TLSRoute, whose reconciler leaves a forbidden backend out.
    #[test]
    fn test_compile_tls_route_rechecks_the_grant_for_a_cross_namespace_backend() {
        let store = empty_store();
        insert_tls_gateway(&store, "gw", vec![tls_listener("a.test", 8443)]);
        let parents = [(ParentKind::Gateway, "infra", "gw")];
        insert_tls_route(&store, ("infra", "route"), &parents, &[]);
        let route_key = tls_key("infra", "route");
        store
            .tls_routes
            .get_mut(&route_key)
            .expect("route")
            .backend_refs[0]
            .namespace = "other".into();
        insert_endpoint(&store, "other", "route", 9443);
        let grant = insert_backend_grant(&store, "TLSRoute", "infra");

        // `(SNI, backend namespace, backend, port)` and the number of Services
        // whose endpoints are sent.
        let compiled = || {
            let config = scope_config(&compile_config(&store), "infra", "gw");
            let [entry] = config.tls_passthrough_routes.as_slice() else {
                panic!("one entry, got {}", config.tls_passthrough_routes.len());
            };
            let backend = (
                entry.sni_hostnames.join(","),
                entry.backend_namespace.clone(),
                entry.backend_service.clone(),
                entry.backend_port,
            );
            (backend, config.backends.len())
        };
        let entry = |namespace: &str, name: &str, port: u32| {
            (
                "a.test".to_string(),
                namespace.to_string(),
                name.to_string(),
                port,
            )
        };

        assert_eq!(compiled(), (entry("other", "route", 9443), 1));

        assert!(store.evict_reference_grant(&grant));
        insert_backend_grant(&store, "TCPRoute", "infra");
        assert_eq!(
            store
                .tls_routes
                .get(&route_key)
                .expect("route")
                .backend_refs[0]
                .namespace,
            "other",
            "the route has not reconciled"
        );
        // The hostname stays registered, so its connections are refused.
        assert_eq!(compiled(), (entry("", "", 0), 0));

        // A backend that the route may still use takes over, as after a reconcile.
        store
            .tls_routes
            .get_mut(&route_key)
            .expect("route")
            .backend_refs
            .push(BackendRefState {
                namespace: "infra".to_string(),
                name: "local".to_string(),
                port: 9443,
                weight: 1,
                filters: vec![],
            });
        assert_eq!(compiled(), (entry("infra", "local", 9443), 1));
    }

    #[test]
    fn test_compile_gateway_backend_tls_and_scope() {
        let store = tls_gateway_store();
        setup_gateway_with_listeners(
            &store,
            "other",
            "plain-gw",
            vec![make_listener_on_port("http", None, 80)],
        );
        store.secrets.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "client-cert".to_string(),
            },
            crate::store::SecretState::from_secret(
                HashMap::from([
                    ("tls.crt".to_string(), "CLIENT-CERT".to_string()),
                    ("tls.key".to_string(), "CLIENT-KEY".to_string()),
                ]),
                None,
            ),
        );
        store.set_gateway_tls(
            &NamespacedName {
                namespace: "default".to_string(),
                name: "mtls-gw".to_string(),
            },
            crate::store::GatewayTlsState {
                backend_client_cert_ref: Some(NamespacedName {
                    namespace: "default".to_string(),
                    name: "client-cert".to_string(),
                }),
                ..Default::default()
            },
        );
        // A Gateway whose Secret is gone contributes nothing.
        store.set_gateway_tls(
            &NamespacedName {
                namespace: "other".to_string(),
                name: "plain-gw".to_string(),
            },
            crate::store::GatewayTlsState {
                backend_client_cert_ref: Some(NamespacedName {
                    namespace: "other".to_string(),
                    name: "missing".to_string(),
                }),
                ..Default::default()
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.gateway_backend_tls.len(), 1);
        let entry = &config.gateway_backend_tls[0];
        assert_eq!(
            (
                entry.gateway_namespace.as_str(),
                entry.gateway_name.as_str()
            ),
            ("default", "mtls-gw")
        );
        assert_eq!(entry.cert_pem, "CLIENT-CERT");
        assert_eq!(entry.key_pem, "CLIENT-KEY");

        let own = scope_config(&config, "default", "mtls-gw");
        assert_eq!(own.gateway_backend_tls.len(), 1);
        let other = scope_config(&config, "other", "plain-gw");
        assert!(other.gateway_backend_tls.is_empty());
        assert_ne!(own.fingerprint, other.fingerprint);

        // The fingerprint follows the client certificate content.
        store.secrets.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "client-cert".to_string(),
            },
            crate::store::SecretState::from_secret(
                HashMap::from([
                    ("tls.crt".to_string(), "CLIENT-CERT-ROTATED".to_string()),
                    ("tls.key".to_string(), "CLIENT-KEY-ROTATED".to_string()),
                ]),
                None,
            ),
        );
        let rotated = compile_config(&store);
        assert_ne!(config_fingerprint(&config), config_fingerprint(&rotated));
        assert_ne!(
            own.fingerprint,
            scope_config(&rotated, "default", "mtls-gw").fingerprint
        );
    }

    #[test]
    fn test_compile_backend_tls_policy_invalid_and_disappearing_ca_fails_closed() {
        let store = empty_store();
        let parent = setup_default_gateway(&store);
        store.http_routes.insert(
            NamespacedName {
                namespace: "default".into(),
                name: "r".into(),
            },
            HTTPRouteState {
                namespace: "default".into(),
                hostnames: vec!["app.example.com".into()],
                parent_refs: vec![parent],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".into(),
                        name: "svc".into(),
                        port: 443,
                        weight: 1,
                        filters: vec![],
                    }],
                    filters: vec![],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let target = crate::store::PolicyTargetKey {
            namespace: "default".into(),
            name: "svc".into(),
            section_name: None,
        };

        // 1. Valid policy initially accepted.
        let policy_key = NamespacedName {
            namespace: "default".into(),
            name: "btls".into(),
        };
        store.backend_tls_policies.insert(
            policy_key.clone(),
            crate::store::BackendTLSPolicyState {
                targets: vec![target.clone()],
                refs_resolved: true,
                ca_cert_pem: "VALID-CA-PEM".into(),
                hostname: "svc.example.com".into(),
                subject_alt_names: vec![],
                generation: 1,
                creation_timestamp: None,
            },
        );
        let valid_cfg = compile_config(&store);
        let valid_tls = valid_cfg
            .backends
            .iter()
            .find(|b| b.service_namespace == "default" && b.service_name == "svc")
            .and_then(|b| b.backend_tls.as_ref())
            .expect("valid policy should compile");
        assert!(!valid_tls.invalid);
        assert_eq!(valid_tls.ca_cert_pem, "VALID-CA-PEM");

        // 2. An invalid policy on the same scope that does not have precedence (the
        //    names decide) must NOT override the valid one.
        let conflict_key = NamespacedName {
            namespace: "default".into(),
            name: "btls-bad".into(),
        };
        store.backend_tls_policies.insert(
            conflict_key.clone(),
            crate::store::BackendTLSPolicyState {
                targets: vec![target.clone()],
                refs_resolved: false,
                ca_cert_pem: String::new(),
                hostname: "other.example.com".into(),
                subject_alt_names: vec![],
                generation: 1,
                creation_timestamp: None,
            },
        );
        let with_conflict = compile_config(&store);
        let tls = with_conflict
            .backends
            .iter()
            .find(|b| b.service_namespace == "default" && b.service_name == "svc")
            .and_then(|b| b.backend_tls.as_ref())
            .expect("the policy with precedence should still apply");
        assert!(!tls.invalid);
        assert_eq!(tls.ca_cert_pem, "VALID-CA-PEM");

        // 3. Referenced CA ConfigMap disappears -> reconciler marks the policy
        //    unresolved, with empty CA PEM. Compiler must emit invalid=true
        //    with a distinct fingerprint (never omitting backend_tls).
        store.backend_tls_policies.remove(&conflict_key);
        store.backend_tls_policies.insert(
            policy_key,
            crate::store::BackendTLSPolicyState {
                targets: vec![target],
                refs_resolved: false,
                ca_cert_pem: String::new(),
                hostname: "svc.example.com".into(),
                subject_alt_names: vec![],
                generation: 1,
                creation_timestamp: None,
            },
        );
        let invalid_cfg = compile_config(&store);
        assert_ne!(
            config_fingerprint(&valid_cfg),
            config_fingerprint(&invalid_cfg),
            "transition to invalid BackendTLSPolicy must change config fingerprint"
        );
        let invalid_tls = invalid_cfg
            .backends
            .iter()
            .find(|b| b.service_namespace == "default" && b.service_name == "svc")
            .and_then(|b| b.backend_tls.as_ref())
            .expect("invalid policy must emit explicit invalid marker");
        assert!(invalid_tls.invalid);
        assert!(invalid_tls.ca_cert_pem.is_empty());
    }

    /// The oldest BackendTLSPolicy keeps its targets while its CA is missing.
    /// They fail closed, whichever policy reconciles last, and get TLS again
    /// with the CA; the newer policy says why it does not apply.
    #[test]
    fn test_compile_backend_tls_policy_invalid_winner_fails_closed_in_every_order() {
        let policy = |name: &str, created: &str, services: &[&str]| {
            let targets = services
                .iter()
                .map(|s| serde_json::json!({"group": "", "kind": "Service", "name": s}));
            serde_json::from_value::<crate::gateway_types::BackendTLSPolicy>(serde_json::json!({
                "apiVersion": "gateway.networking.k8s.io/v1", "kind": "BackendTLSPolicy",
                "metadata": {
                    "name": name, "namespace": "default", "generation": 1,
                    "creationTimestamp": created
                },
                "spec": {
                    "targetRefs": targets.collect::<Vec<_>>(),
                    "validation": {
                        "hostname": format!("{name}.example.com"),
                        "caCertificateRefs": [
                            {"group": "", "kind": "ConfigMap", "name": format!("{name}-ca")}
                        ]
                    }
                }
            }))
            .unwrap()
        };
        // The names would decide the other way.
        let old = policy("old", "2026-01-01T00:00:00Z", &["svc-a", "svc-b"]);
        let new = policy("new", "2026-01-02T00:00:00Z", &["svc-a"]);
        for order in [[&old, &new], [&new, &old]] {
            let store = empty_store();
            let parent = setup_default_gateway(&store);
            store.http_routes.insert(
                NamespacedName {
                    namespace: "default".into(),
                    name: "r".into(),
                },
                HTTPRouteState {
                    namespace: "default".into(),
                    hostnames: vec!["app.example.com".into()],
                    parent_refs: vec![parent],
                    rules: vec![HTTPRouteRuleState {
                        matches: vec![],
                        backend_refs: ["svc-a", "svc-b"]
                            .map(|name| BackendRefState {
                                namespace: "default".into(),
                                name: name.into(),
                                port: 443,
                                weight: 1,
                                filters: vec![],
                            })
                            .to_vec(),
                        filters: vec![],
                        request_timeout_ms: None,
                        backend_request_timeout_ms: None,
                        retry: None,
                    }],
                    generation: 1,
                    creation_timestamp: None,
                },
            );
            let ca_key = |name: &str| NamespacedName {
                namespace: "default".into(),
                name: name.into(),
            };
            let ca = |pem: &str| {
                let data = HashMap::from([("ca.crt".to_string(), pem.to_string())]);
                crate::store::SecretState::from_config_map(data)
            };
            store.config_maps.insert(ca_key("new-ca"), ca("NEW-CA"));
            let reconcile = |policy| {
                let conditions =
                    crate::reconcilers::backend_tls_policy::reconcile_inner(policy, &store);
                conditions.unwrap().remove(0)
            };
            let compiled = || {
                let backends = compile_config(&store).backends;
                ["svc-a", "svc-b"].map(|name| {
                    let backend = backends.iter().find(|b| b.service_name == name).unwrap();
                    let tls = backend.backend_tls.clone().expect("a policy names it");
                    (tls.hostname, tls.ca_cert_pem, tls.invalid)
                })
            };
            for policy in order {
                reconcile(policy);
            }
            for valid in [false, true, false] {
                if valid {
                    store.config_maps.insert(ca_key("old-ca"), ca("OLD-CA"));
                } else {
                    store.config_maps.remove(&ca_key("old-ca"));
                }
                // `old` reads its CA, and then each reconciles once more.
                reconcile(&old);
                for policy in order {
                    let accepted = reconcile(policy);
                    let pem = if valid { "OLD-CA" } else { "" };
                    let expected = ("old.example.com".to_string(), pem.to_string(), !valid);
                    assert_eq!(compiled(), [expected.clone(), expected]);
                    if std::ptr::eq(policy, &old) {
                        let reason = if valid {
                            "Accepted"
                        } else {
                            "NoValidCACertificate"
                        };
                        assert_eq!(accepted.reason, reason);
                    } else {
                        let message = if valid {
                            "Older BackendTLSPolicy default/old takes precedence"
                        } else {
                            "Older BackendTLSPolicy default/old takes precedence, \
                             but has no valid CA certificate, so connections fail"
                        };
                        assert_eq!(accepted.reason, "Conflicted");
                        assert_eq!(accepted.message, message);
                    }
                }
            }
        }
    }

    /// An older policy for another kind of object with the name of the Service
    /// (in another API group, or in the core group) has no say over the
    /// Service, in either order and whether or not that policy has a CA.
    #[test]
    fn test_compile_backend_tls_policy_for_another_kind_leaves_the_service_alone() {
        let policy = |name: &str, day: u8, group: &str, kind: &str| {
            serde_json::from_value::<crate::gateway_types::BackendTLSPolicy>(serde_json::json!({
                "apiVersion": "gateway.networking.k8s.io/v1", "kind": "BackendTLSPolicy",
                "metadata": {
                    "name": name, "namespace": "default", "generation": 1,
                    "creationTimestamp": format!("2026-01-0{day}T00:00:00Z")
                },
                "spec": {
                    "targetRefs": [{"group": group, "kind": kind, "name": "svc-a"}],
                    "validation": {
                        "hostname": format!("{name}.example.com"),
                        "caCertificateRefs": [
                            {"group": "", "kind": "ConfigMap", "name": format!("{name}-ca")}
                        ]
                    }
                }
            }))
            .unwrap()
        };
        let core = policy("core", 2, "", "Service");
        for (group, kind) in [("example.org", "Service"), ("", "Pod")] {
            let other = policy("other", 1, group, kind);
            for order in [[&other, &core], [&core, &other]] {
                let store = empty_store();
                let parent = setup_default_gateway(&store);
                store.http_routes.insert(
                    NamespacedName {
                        namespace: "default".into(),
                        name: "r".into(),
                    },
                    make_http_route(
                        "default",
                        vec!["app.example.com"],
                        vec![parent],
                        "/",
                        "svc-a",
                    ),
                );
                let ca_key = |name: &str| NamespacedName {
                    namespace: "default".into(),
                    name: name.into(),
                };
                let ca = |pem: &str| {
                    let data = HashMap::from([("ca.crt".to_string(), pem.to_string())]);
                    crate::store::SecretState::from_config_map(data)
                };
                store.config_maps.insert(ca_key("core-ca"), ca("CORE-CA"));
                for other_has_ca in [true, false] {
                    if other_has_ca {
                        store.config_maps.insert(ca_key("other-ca"), ca("OTHER-CA"));
                    } else {
                        store.config_maps.remove(&ca_key("other-ca"));
                    }
                    for policy in order {
                        crate::reconcilers::backend_tls_policy::reconcile_inner(policy, &store)
                            .unwrap();
                    }
                    let backends = compile_config(&store).backends;
                    let backend = backends.iter().find(|b| b.service_name == "svc-a");
                    let tls = backend.unwrap().backend_tls.clone().unwrap();
                    assert_eq!(
                        (&*tls.hostname, &*tls.ca_cert_pem, tls.invalid),
                        ("core.example.com", "CORE-CA", false),
                        "{group}/{kind}, other CA present: {other_has_ca}"
                    );
                }
                // Without the core policy, the Service has none.
                store.backend_tls_policies.remove(&ca_key("core"));
                assert!(compile_config(&store).backends[0].backend_tls.is_none());
            }
        }
    }

    #[test]
    fn test_compile_and_scope_same_named_tls_backends_in_two_namespaces() {
        let store = empty_store();

        let mk_tls_gw = |ns: &str, name: &str| {
            store.gateways.insert(
                NamespacedName {
                    namespace: ns.into(),
                    name: name.into(),
                },
                GatewayState {
                    name: name.into(),
                    namespace: ns.into(),
                    listeners: vec![ListenerState {
                        name: "tls-term".into(),
                        port: 8443,
                        protocol: "TLS".into(),
                        hostname: None,
                        tls_cert_refs: vec![(ns.into(), "gw-cert".into())],
                        tls_mode: Some("Terminate".into()),
                        allowed_routes: AllowedRoutesState {
                            namespaces_from: "All".into(),
                            namespace_selector: None,
                            kinds: None,
                        },
                        accepted: true,
                        resolved_refs: true,
                        conflicted: false,
                        external_auth_filters: vec![],
                        tls_cert_blocked: false,
                    }],
                    generation: 1,
                    allowed_listener_namespaces_from: None,
                    allowed_listener_selector: None,
                    ..Default::default()
                },
            );
            store.secrets.insert(
                NamespacedName {
                    namespace: ns.into(),
                    name: "gw-cert".into(),
                },
                crate::store::SecretState::from_secret(
                    HashMap::from([
                        ("tls.crt".into(), "GW-CERT".into()),
                        ("tls.key".into(), "GW-KEY".into()),
                    ]),
                    None,
                ),
            );
        };
        mk_tls_gw("default", "gw-shared");
        mk_tls_gw("ns-a", "gw-only-a");

        // Endpoints for same-named Service `backend:8443` in two namespaces.
        store.endpoints.insert(
            ServiceKey {
                namespace: "ns-a".into(),
                name: "backend".into(),
                port: 8443,
            },
            vec![BackendEndpoint {
                address: "10.0.1.1".into(),
                port: 8443,
            }],
        );
        store.endpoints.insert(
            ServiceKey {
                namespace: "ns-b".into(),
                name: "backend".into(),
                port: 8443,
            },
            vec![BackendEndpoint {
                address: "10.0.2.1".into(),
                port: 8443,
            }],
        );

        // Distinct BackendTLSPolicy per namespace.
        store.backend_tls_policies.insert(
            NamespacedName {
                namespace: "ns-a".into(),
                name: "btls-a".into(),
            },
            crate::store::BackendTLSPolicyState {
                targets: vec![crate::store::PolicyTargetKey {
                    namespace: "ns-a".into(),
                    name: "backend".into(),
                    section_name: None,
                }],
                refs_resolved: true,
                ca_cert_pem: "CA-A".into(),
                hostname: "a.internal".into(),
                subject_alt_names: vec![],
                generation: 1,
                creation_timestamp: None,
            },
        );
        store.backend_tls_policies.insert(
            NamespacedName {
                namespace: "ns-b".into(),
                name: "btls-b".into(),
            },
            crate::store::BackendTLSPolicyState {
                targets: vec![crate::store::PolicyTargetKey {
                    namespace: "ns-b".into(),
                    name: "backend".into(),
                    section_name: None,
                }],
                refs_resolved: true,
                ca_cert_pem: "CA-B".into(),
                hostname: "b.internal".into(),
                subject_alt_names: vec![],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let mk_parent = |gw_ns: &str, gw_name: &str| ParentRefState {
            parent_kind: ParentKind::Gateway,
            gateway_namespace: gw_ns.into(),
            gateway_name: gw_name.into(),
            section_name: Some("tls-term".into()),
            port: None,
            accepted: true,
            resolved_refs: true,
            reject_reason: None,
        };

        // Route A and Route B both attach to gw-shared (same Service name in two namespaces);
        // route-a-only attaches to gw-only-a to verify per-Gateway namespace scoping.
        store.tls_routes.insert(
            NamespacedName {
                namespace: "ns-a".into(),
                name: "route-a".into(),
            },
            TLSRouteState {
                namespace: "ns-a".into(),
                hostnames: vec!["a.example.com".into()],
                parent_refs: vec![mk_parent("default", "gw-shared")],
                backend_refs: vec![BackendRefState {
                    namespace: "ns-a".into(),
                    name: "backend".into(),
                    port: 8443,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                creation_timestamp: None,
                resolved_reason: "ResolvedRefs".into(),
            },
        );
        store.tls_routes.insert(
            NamespacedName {
                namespace: "ns-a".into(),
                name: "route-a-only".into(),
            },
            TLSRouteState {
                namespace: "ns-a".into(),
                hostnames: vec!["a-only.example.com".into()],
                parent_refs: vec![mk_parent("ns-a", "gw-only-a")],
                backend_refs: vec![BackendRefState {
                    namespace: "ns-a".into(),
                    name: "backend".into(),
                    port: 8443,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                creation_timestamp: None,
                resolved_reason: "ResolvedRefs".into(),
            },
        );
        store.tls_routes.insert(
            NamespacedName {
                namespace: "ns-b".into(),
                name: "route-b".into(),
            },
            TLSRouteState {
                namespace: "ns-b".into(),
                hostnames: vec!["b.example.com".into()],
                parent_refs: vec![mk_parent("default", "gw-shared")],
                backend_refs: vec![BackendRefState {
                    namespace: "ns-b".into(),
                    name: "backend".into(),
                    port: 8443,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                creation_timestamp: None,
                resolved_reason: "ResolvedRefs".into(),
            },
        );

        let config = compile_config(&store);

        // Shared Gateway gets both routes and both namespaced BackendGroups.
        let shared = scope_config(&config, "default", "gw-shared");
        assert_eq!(shared.tls_passthrough_routes.len(), 2);
        assert_eq!(shared.backends.len(), 2);
        let bg_a = shared
            .backends
            .iter()
            .find(|b| b.service_namespace == "ns-a")
            .expect("ns-a backend");
        let bg_b = shared
            .backends
            .iter()
            .find(|b| b.service_namespace == "ns-b")
            .expect("ns-b backend");
        assert_eq!(bg_a.endpoints[0].address, "10.0.1.1");
        assert_eq!(bg_a.backend_tls.as_ref().unwrap().ca_cert_pem, "CA-A");
        assert_eq!(bg_a.backend_tls.as_ref().unwrap().hostname, "a.internal");
        assert_eq!(bg_b.endpoints[0].address, "10.0.2.1");
        assert_eq!(bg_b.backend_tls.as_ref().unwrap().ca_cert_pem, "CA-B");
        assert_eq!(bg_b.backend_tls.as_ref().unwrap().hostname, "b.internal");

        // gw-only-a gets ONLY ns-a/backend:8443, never ns-b/backend:8443.
        let only_a = scope_config(&config, "ns-a", "gw-only-a");
        assert_eq!(only_a.tls_passthrough_routes.len(), 1);
        assert_eq!(only_a.tls_passthrough_routes[0].backend_namespace, "ns-a");
        assert_eq!(only_a.backends.len(), 1);
        assert_eq!(only_a.backends[0].service_namespace, "ns-a");
        assert_eq!(
            only_a.backends[0].backend_tls.as_ref().unwrap().ca_cert_pem,
            "CA-A"
        );
    }

    #[test]
    fn test_compile_and_scope_same_named_http_and_grpc_backends_in_multiple_namespaces() {
        let store = empty_store();

        let mk_http_gw = |ns: &str, name: &str| {
            store.gateways.insert(
                NamespacedName {
                    namespace: ns.into(),
                    name: name.into(),
                },
                GatewayState {
                    name: name.into(),
                    namespace: ns.into(),
                    listeners: vec![ListenerState {
                        name: "http".into(),
                        port: 80,
                        protocol: "HTTP".into(),
                        hostname: None,
                        tls_cert_refs: vec![],
                        tls_mode: None,
                        allowed_routes: AllowedRoutesState {
                            namespaces_from: "All".into(),
                            namespace_selector: None,
                            kinds: None,
                        },
                        accepted: true,
                        resolved_refs: true,
                        conflicted: false,
                        external_auth_filters: vec![],
                        tls_cert_blocked: false,
                    }],
                    generation: 1,
                    allowed_listener_namespaces_from: None,
                    allowed_listener_selector: None,
                    ..Default::default()
                },
            );
        };
        mk_http_gw("default", "gw-shared");
        mk_http_gw("ns-c", "gw-only-c");

        for (ns, ip) in [
            ("ns-a", "10.1.0.1"),
            ("ns-b", "10.2.0.1"),
            ("ns-c", "10.3.0.1"),
        ] {
            store.endpoints.insert(
                ServiceKey {
                    namespace: ns.into(),
                    name: "api".into(),
                    port: 443,
                },
                vec![BackendEndpoint {
                    address: ip.into(),
                    port: 8443,
                }],
            );
        }

        // ns-a/api:443 valid policy; ns-b/api:443 invalid policy; ns-c/api:443 no policy.
        store.backend_tls_policies.insert(
            NamespacedName {
                namespace: "ns-a".into(),
                name: "btls-a".into(),
            },
            crate::store::BackendTLSPolicyState {
                targets: vec![crate::store::PolicyTargetKey {
                    namespace: "ns-a".into(),
                    name: "api".into(),
                    section_name: None,
                }],
                refs_resolved: true,
                ca_cert_pem: "CA-A".into(),
                hostname: "a.internal".into(),
                subject_alt_names: vec![],
                generation: 1,
                creation_timestamp: None,
            },
        );
        store.backend_tls_policies.insert(
            NamespacedName {
                namespace: "ns-b".into(),
                name: "btls-b".into(),
            },
            crate::store::BackendTLSPolicyState {
                targets: vec![crate::store::PolicyTargetKey {
                    namespace: "ns-b".into(),
                    name: "api".into(),
                    section_name: None,
                }],
                refs_resolved: false,
                ca_cert_pem: String::new(),
                hostname: "b.internal".into(),
                subject_alt_names: vec![],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let mk_parent = |gw_ns: &str, gw_name: &str| ParentRefState {
            parent_kind: ParentKind::Gateway,
            gateway_namespace: gw_ns.into(),
            gateway_name: gw_name.into(),
            section_name: Some("http".into()),
            port: None,
            accepted: true,
            resolved_refs: true,
            reject_reason: None,
        };

        // Allow cross-namespace reference from ns-a HTTPRoute to ns-c/api for weighted split test.
        store.reference_grants.insert(
            NamespacedName {
                namespace: "ns-c".into(),
                name: "allow-ns-a".into(),
            },
            crate::store::ReferenceGrantState {
                namespace: "ns-c".into(),
                from: vec![crate::store::ReferenceGrantFrom {
                    group: "gateway.networking.k8s.io".into(),
                    kind: "HTTPRoute".into(),
                    namespace: "ns-a".into(),
                }],
                to: vec![crate::store::ReferenceGrantTo {
                    group: String::new(),
                    kind: "Service".into(),
                    name: Some("api".into()),
                }],
            },
        );

        // Weighted HTTP route in ns-a splitting between ns-a/api:443 and ns-c/api:443 on gw-shared.
        store.http_routes.insert(
            NamespacedName {
                namespace: "ns-a".into(),
                name: "route-a".into(),
            },
            HTTPRouteState {
                namespace: "ns-a".into(),
                hostnames: vec!["a.example.com".into()],
                parent_refs: vec![mk_parent("default", "gw-shared")],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![],
                    filters: vec![],
                    backend_refs: vec![
                        BackendRefState {
                            namespace: "ns-a".into(),
                            name: "api".into(),
                            port: 443,
                            weight: 1,
                            filters: vec![],
                        },
                        BackendRefState {
                            namespace: "ns-c".into(),
                            name: "api".into(),
                            port: 443,
                            weight: 1,
                            filters: vec![],
                        },
                    ],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        // gRPC route in ns-b targeting ns-b/api:443 on gw-shared.
        store.grpc_routes.insert(
            NamespacedName {
                namespace: "ns-b".into(),
                name: "grpc-b".into(),
            },
            crate::store::GRPCRouteState {
                namespace: "ns-b".into(),
                hostnames: vec!["b.example.com".into()],
                parent_refs: vec![mk_parent("default", "gw-shared")],
                rules: vec![crate::store::GRPCRouteRuleState {
                    matches: vec![],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "ns-b".into(),
                        name: "api".into(),
                        port: 443,
                        weight: 1,
                        filters: vec![],
                    }],
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        // HTTP route in ns-c targeting ns-c/api:443 on gw-only-c (no policy on ns-c).
        store.http_routes.insert(
            NamespacedName {
                namespace: "ns-c".into(),
                name: "route-c".into(),
            },
            HTTPRouteState {
                namespace: "ns-c".into(),
                hostnames: vec!["c.example.com".into()],
                parent_refs: vec![mk_parent("ns-c", "gw-only-c")],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "ns-c".into(),
                        name: "api".into(),
                        port: 443,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);

        // gw-shared gets all three namespaced api:443 groups and preserves exact namespaces on routes.
        let shared = scope_config(&config, "default", "gw-shared");
        assert_eq!(shared.backends.len(), 3);
        let http_route = shared
            .routes
            .iter()
            .find(|r| r.host == "a.example.com")
            .expect("weighted HTTP route");
        assert_eq!(http_route.service_namespace, "ns-a");
        assert_eq!(http_route.weighted_backends.len(), 2);
        assert_eq!(http_route.weighted_backends[0].service_namespace, "ns-a");
        assert_eq!(http_route.weighted_backends[1].service_namespace, "ns-c");
        let grpc_route = shared
            .routes
            .iter()
            .find(|r| r.host == "b.example.com")
            .expect("gRPC route");
        assert_eq!(grpc_route.service_namespace, "ns-b");

        // gw-only-c must include ONLY ns-c/api:443 (no BackendTLSPolicy), excluding ns-a's valid
        // policy and ns-b's invalid policy despite identical service_name and port.
        let only_c = scope_config(&config, "ns-c", "gw-only-c");
        assert_eq!(only_c.routes.len(), 1);
        assert_eq!(only_c.routes[0].service_namespace, "ns-c");
        assert_eq!(only_c.backends.len(), 1);
        assert_eq!(only_c.backends[0].service_namespace, "ns-c");
        assert_eq!(only_c.backends[0].endpoints[0].address, "10.3.0.1");
        assert!(only_c.backends[0].backend_tls.is_none());
    }

    #[test]
    fn test_compile_mirror_enforces_reference_grant_and_revocation() {
        let store = empty_store();

        store.gateways.insert(
            NamespacedName {
                namespace: "ns-app".into(),
                name: "gw".into(),
            },
            GatewayState {
                name: "gw".into(),
                namespace: "ns-app".into(),
                listeners: vec![ListenerState {
                    name: "http".into(),
                    port: 80,
                    protocol: "HTTP".into(),
                    hostname: None,
                    tls_cert_refs: vec![],
                    tls_mode: None,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "Same".into(),
                        namespace_selector: None,
                        kinds: None,
                    },
                    accepted: true,
                    resolved_refs: true,
                    conflicted: false,
                    external_auth_filters: vec![],
                    tls_cert_blocked: false,
                }],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,
                ..Default::default()
            },
        );
        store.endpoints.insert(
            ServiceKey {
                namespace: "ns-app".into(),
                name: "primary".into(),
                port: 8080,
            },
            vec![BackendEndpoint {
                address: "10.0.0.1".into(),
                port: 8080,
            }],
        );
        store.endpoints.insert(
            ServiceKey {
                namespace: "ns-mirror".into(),
                name: "shadow".into(),
                port: 8443,
            },
            vec![BackendEndpoint {
                address: "10.0.9.1".into(),
                port: 8443,
            }],
        );

        store.http_routes.insert(
            NamespacedName {
                namespace: "ns-app".into(),
                name: "rt".into(),
            },
            HTTPRouteState {
                namespace: "ns-app".into(),
                hostnames: vec!["app.example.com".into()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "ns-app".into(),
                    gateway_name: "gw".into(),
                    section_name: Some("http".into()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![],
                    filters: vec![HTTPFilterState::RequestMirror {
                        backend: BackendRefState {
                            namespace: "ns-mirror".into(),
                            name: "shadow".into(),
                            port: 8443,
                            weight: 1,
                            filters: vec![],
                        },
                        numerator: 100,
                        denominator: 100,
                    }],
                    backend_refs: vec![BackendRefState {
                        namespace: "ns-app".into(),
                        name: "primary".into(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        // Absent ReferenceGrant: mirror is omitted from route and backends.
        let ungranted = compile_config(&store);
        assert_eq!(ungranted.routes.len(), 1);
        assert!(
            ungranted.routes[0].mirror_backends.is_empty(),
            "ungranted cross-ns mirror must be omitted from compiled route"
        );
        assert!(
            !ungranted
                .backends
                .iter()
                .any(|b| b.service_namespace == "ns-mirror"),
            "ungranted cross-ns mirror must not be added to compiled backends"
        );

        // With ReferenceGrant: mirror is included with exact service_namespace and backend endpoints.
        let grant_key = NamespacedName {
            namespace: "ns-mirror".into(),
            name: "allow-mirror".into(),
        };
        store.reference_grants.insert(
            grant_key.clone(),
            crate::store::ReferenceGrantState {
                namespace: "ns-mirror".into(),
                from: vec![crate::store::ReferenceGrantFrom {
                    group: "gateway.networking.k8s.io".into(),
                    kind: "HTTPRoute".into(),
                    namespace: "ns-app".into(),
                }],
                to: vec![crate::store::ReferenceGrantTo {
                    group: String::new(),
                    kind: "Service".into(),
                    name: Some("shadow".into()),
                }],
            },
        );
        let granted = compile_config(&store);
        assert_eq!(granted.routes[0].mirror_backends.len(), 1);
        assert_eq!(
            granted.routes[0].mirror_backends[0].service_namespace,
            "ns-mirror"
        );
        assert_eq!(granted.routes[0].mirror_backends[0].service_name, "shadow");
        assert!(
            granted
                .backends
                .iter()
                .any(|b| b.service_namespace == "ns-mirror" && b.service_name == "shadow"),
            "granted mirror backend must be compiled into backends"
        );

        // Revoking the ReferenceGrant immediately drops the mirror even before route re-reconciles.
        store.reference_grants.remove(&grant_key);
        let revoked = compile_config(&store);
        assert!(revoked.routes[0].mirror_backends.is_empty());
        assert!(
            !revoked
                .backends
                .iter()
                .any(|b| b.service_namespace == "ns-mirror")
        );
    }

    #[test]
    fn test_compile_grpc_route_header_modifiers_all_backend_shapes() {
        let store = empty_store();
        let parent = setup_default_gateway(&store);

        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "grpc-hdr-mod".to_string(),
        };
        store.grpc_routes.insert(
            key.clone(),
            GRPCRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["grpc.example.com".to_string()],
                parent_refs: vec![parent.clone()],
                rules: vec![
                    // Rule 1: single backend + rule request & response header modifiers
                    GRPCRouteRuleState {
                        matches: vec![GRPCRouteMatchState {
                            service: Some("pkg.Echo".to_string()),
                            method: Some("One".to_string()),
                            match_type: "Exact".to_string(),
                            headers: vec![],
                        }],
                        filters: vec![
                            HTTPFilterState::RequestHeaderModifier {
                                add: vec![("X-Add".into(), "a1".into())],
                                set: vec![("X-Set".into(), "s1".into())],
                                remove: vec!["X-Drop".into()],
                            },
                            HTTPFilterState::ResponseHeaderModifier {
                                add: vec![],
                                set: vec![("X-Resp".into(), "r1".into())],
                                remove: vec!["X-Resp-Drop".into()],
                            },
                        ],
                        backend_refs: vec![BackendRefState {
                            namespace: "default".to_string(),
                            name: "svc-single".to_string(),
                            port: 8080,
                            weight: 1,
                            filters: vec![],
                        }],
                    },
                    // Rule 2: weighted backends + rule & per-backend header modifiers
                    GRPCRouteRuleState {
                        matches: vec![GRPCRouteMatchState {
                            service: Some("pkg.Echo".to_string()),
                            method: Some("Two".to_string()),
                            match_type: "Exact".to_string(),
                            headers: vec![],
                        }],
                        filters: vec![HTTPFilterState::RequestHeaderModifier {
                            add: vec![],
                            set: vec![("X-Rule".into(), "rule-val".into())],
                            remove: vec![],
                        }],
                        backend_refs: vec![
                            BackendRefState {
                                namespace: "default".to_string(),
                                name: "svc-w1".to_string(),
                                port: 8080,
                                weight: 80,
                                filters: vec![HTTPFilterState::RequestHeaderModifier {
                                    add: vec![("X-Backend".into(), "w1".into())],
                                    set: vec![],
                                    remove: vec![],
                                }],
                            },
                            BackendRefState {
                                namespace: "default".to_string(),
                                name: "svc-w2".to_string(),
                                port: 8080,
                                weight: 20,
                                filters: vec![],
                            },
                        ],
                    },
                    // Rule 3: no backends + rule header modifier
                    GRPCRouteRuleState {
                        matches: vec![GRPCRouteMatchState {
                            service: Some("pkg.Echo".to_string()),
                            method: Some("None".to_string()),
                            match_type: "Exact".to_string(),
                            headers: vec![],
                        }],
                        filters: vec![HTTPFilterState::RequestHeaderModifier {
                            add: vec![],
                            set: vec![("X-No-Backend".into(), "1".into())],
                            remove: vec![],
                        }],
                        backend_refs: vec![],
                    },
                ],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 3);

        let r_single = config
            .routes
            .iter()
            .find(|r| r.paths[0].path == "/pkg.Echo/One")
            .expect("single-backend gRPC route");
        let req_h = r_single.request_headers.as_ref().expect("request_headers");
        assert_eq!(req_h.add.get("X-Add").map(String::as_str), Some("a1"));
        assert_eq!(req_h.set.get("X-Set").map(String::as_str), Some("s1"));
        assert_eq!(req_h.remove, vec!["X-Drop"]);
        let resp_h = r_single
            .response_headers
            .as_ref()
            .expect("response_headers");
        assert_eq!(resp_h.set.get("X-Resp").map(String::as_str), Some("r1"));
        assert_eq!(resp_h.remove, vec!["X-Resp-Drop"]);
        assert!(r_single.weighted_backends.is_empty());

        let r_weighted = config
            .routes
            .iter()
            .find(|r| r.paths[0].path == "/pkg.Echo/Two")
            .expect("weighted gRPC route");
        assert_eq!(
            r_weighted
                .request_headers
                .as_ref()
                .expect("rule request_headers")
                .set
                .get("X-Rule")
                .map(String::as_str),
            Some("rule-val")
        );
        assert_eq!(r_weighted.weighted_backends.len(), 2);
        assert_eq!(
            r_weighted.weighted_backends[0]
                .request_headers
                .as_ref()
                .expect("per-backend request_headers")
                .add
                .get("X-Backend")
                .map(String::as_str),
            Some("w1")
        );
        assert!(r_weighted.weighted_backends[1].request_headers.is_none());

        let r_empty = config
            .routes
            .iter()
            .find(|r| r.paths[0].path == "/pkg.Echo/None")
            .expect("no-backend gRPC route");
        assert!(r_empty.service_name.is_empty());
        assert_eq!(
            r_empty
                .request_headers
                .as_ref()
                .expect("request_headers")
                .set
                .get("X-No-Backend")
                .map(String::as_str),
            Some("1")
        );

        // Changing a GRPCRoute filter must change config_fingerprint so dataplanes update.
        let fp_before = config_fingerprint(&config);
        store.grpc_routes.get_mut(&key).unwrap().rules[0].filters[0] =
            HTTPFilterState::RequestHeaderModifier {
                add: vec![("X-Add".into(), "a2".into())],
                set: vec![("X-Set".into(), "s1".into())],
                remove: vec!["X-Drop".into()],
            };
        let fp_after = config_fingerprint(&compile_config(&store));
        assert_ne!(
            fp_before, fp_after,
            "modifying GRPCRoute header filter must change compiled config fingerprint"
        );
    }

    #[test]
    fn test_compile_grpc_single_backend_filter_respects_revoked_reference_grant() {
        let store = empty_store();
        let parent = setup_default_gateway(&store);

        // Single cross-namespace backend WITH a per-backend filter (which triggers
        // weighted_backends compilation) but WITHOUT a ReferenceGrant must still
        // compile to an empty service name/namespace/port (500 at dataplane).
        store.grpc_routes.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "grpc-xns-filter".to_string(),
            },
            GRPCRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["grpc.example.com".to_string()],
                parent_refs: vec![parent],
                rules: vec![GRPCRouteRuleState {
                    matches: vec![GRPCRouteMatchState {
                        service: Some("pkg.Echo".to_string()),
                        method: Some("Call".to_string()),
                        match_type: "Exact".to_string(),
                        headers: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "other-ns".to_string(),
                        name: "secret-svc".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![HTTPFilterState::RequestHeaderModifier {
                            add: vec![("X-Tag".into(), "backend".into())],
                            set: vec![],
                            remove: vec![],
                        }],
                    }],
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1);
        let r = &config.routes[0];
        assert!(
            r.service_name.is_empty() && r.service_namespace.is_empty() && r.port == 0,
            "revoked cross-ns single backend must not retain primary target"
        );
        assert_eq!(r.weighted_backends.len(), 1);
        assert!(
            r.weighted_backends[0].service_name.is_empty()
                && r.weighted_backends[0].service_namespace.is_empty()
                && r.weighted_backends[0].port == 0,
            "revoked cross-ns weighted backend must not bypass ReferenceGrant"
        );
    }

    #[test]
    fn test_compile_per_backend_response_header_modifier_grpc_and_http() {
        let store = empty_store();
        let parent = setup_default_gateway(&store);

        // GRPCRoute with:
        // - Rule 1: single backend carrying ONLY a ResponseHeaderModifier (must trigger
        //   weighted_backends and populate response_headers on that WeightedBackend).
        // - Rule 2: two weighted backends where backend 0 has ResponseHeaderModifier and
        //   backend 1 does not (backend 1 response_headers stays None).
        let grpc_key = NamespacedName {
            namespace: "default".to_string(),
            name: "grpc-backend-resp-hdr".to_string(),
        };
        store.grpc_routes.insert(
            grpc_key.clone(),
            GRPCRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["grpc.example.com".to_string()],
                parent_refs: vec![parent.clone()],
                rules: vec![
                    GRPCRouteRuleState {
                        matches: vec![GRPCRouteMatchState {
                            service: Some("pkg.Echo".to_string()),
                            method: Some("SingleBackendResp".to_string()),
                            match_type: "Exact".to_string(),
                            headers: vec![],
                        }],
                        filters: vec![],
                        backend_refs: vec![BackendRefState {
                            namespace: "default".to_string(),
                            name: "grpc-only-resp".to_string(),
                            port: 8080,
                            weight: 1,
                            filters: vec![HTTPFilterState::ResponseHeaderModifier {
                                add: vec![("X-Resp-Add".into(), "b1".into())],
                                set: vec![("X-Resp-Set".into(), "only-b1".into())],
                                remove: vec!["X-Resp-Drop".into()],
                            }],
                        }],
                    },
                    GRPCRouteRuleState {
                        matches: vec![GRPCRouteMatchState {
                            service: Some("pkg.Echo".to_string()),
                            method: Some("MultiBackendResp".to_string()),
                            match_type: "Exact".to_string(),
                            headers: vec![],
                        }],
                        filters: vec![HTTPFilterState::ResponseHeaderModifier {
                            add: vec![],
                            set: vec![("X-Rule-Resp".into(), "from-rule".into())],
                            remove: vec![],
                        }],
                        backend_refs: vec![
                            BackendRefState {
                                namespace: "default".to_string(),
                                name: "grpc-w1".to_string(),
                                port: 8080,
                                weight: 1,
                                filters: vec![HTTPFilterState::ResponseHeaderModifier {
                                    add: vec![],
                                    set: vec![("X-Backend-Resp".into(), "w1".into())],
                                    remove: vec![],
                                }],
                            },
                            BackendRefState {
                                namespace: "default".to_string(),
                                name: "grpc-w2".to_string(),
                                port: 8080,
                                weight: 1,
                                filters: vec![],
                            },
                        ],
                    },
                ],
                generation: 1,
                creation_timestamp: None,
            },
        );

        // HTTPRoute regression guard for per-backend ResponseHeaderModifier.
        store.http_routes.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "http-backend-resp-hdr".to_string(),
            },
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["app.example.com".to_string()],
                parent_refs: vec![parent],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/resp".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![
                        BackendRefState {
                            namespace: "default".to_string(),
                            name: "http-w1".to_string(),
                            port: 8080,
                            weight: 1,
                            filters: vec![HTTPFilterState::ResponseHeaderModifier {
                                add: vec![],
                                set: vec![("X-Http-Backend-Resp".into(), "w1".into())],
                                remove: vec![],
                            }],
                        },
                        BackendRefState {
                            namespace: "default".to_string(),
                            name: "http-w2".to_string(),
                            port: 8080,
                            weight: 1,
                            filters: vec![],
                        },
                    ],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);

        let grpc_single = config
            .routes
            .iter()
            .find(|r| {
                r.paths
                    .first()
                    .is_some_and(|p| p.path == "/pkg.Echo/SingleBackendResp")
            })
            .expect("single backend gRPC route");
        assert_eq!(grpc_single.weighted_backends.len(), 1);
        let resp = grpc_single.weighted_backends[0]
            .response_headers
            .as_ref()
            .expect("single backend response_headers must compile");
        assert_eq!(resp.add.get("X-Resp-Add").map(String::as_str), Some("b1"));
        assert_eq!(
            resp.set.get("X-Resp-Set").map(String::as_str),
            Some("only-b1")
        );
        assert_eq!(resp.remove, vec!["X-Resp-Drop"]);

        let grpc_multi = config
            .routes
            .iter()
            .find(|r| {
                r.paths
                    .first()
                    .is_some_and(|p| p.path == "/pkg.Echo/MultiBackendResp")
            })
            .expect("multi backend gRPC route");
        assert_eq!(
            grpc_multi
                .response_headers
                .as_ref()
                .expect("rule response_headers")
                .set
                .get("X-Rule-Resp")
                .map(String::as_str),
            Some("from-rule")
        );
        assert_eq!(grpc_multi.weighted_backends.len(), 2);
        assert_eq!(
            grpc_multi.weighted_backends[0]
                .response_headers
                .as_ref()
                .expect("backend 0 response_headers")
                .set
                .get("X-Backend-Resp")
                .map(String::as_str),
            Some("w1")
        );
        assert!(grpc_multi.weighted_backends[1].response_headers.is_none());

        let http_multi = config
            .routes
            .iter()
            .find(|r| r.paths.first().is_some_and(|p| p.path == "/resp"))
            .expect("multi backend HTTP route");
        assert_eq!(http_multi.weighted_backends.len(), 2);
        assert_eq!(
            http_multi.weighted_backends[0]
                .response_headers
                .as_ref()
                .expect("HTTP backend 0 response_headers")
                .set
                .get("X-Http-Backend-Resp")
                .map(String::as_str),
            Some("w1")
        );
        assert!(http_multi.weighted_backends[1].response_headers.is_none());

        // Modifying a backend ResponseHeaderModifier must change config_fingerprint.
        let fp_before = config_fingerprint(&config);
        store.grpc_routes.get_mut(&grpc_key).unwrap().rules[0].backend_refs[0].filters[0] =
            HTTPFilterState::ResponseHeaderModifier {
                add: vec![("X-Resp-Add".into(), "b2".into())],
                set: vec![("X-Resp-Set".into(), "only-b1".into())],
                remove: vec!["X-Resp-Drop".into()],
            };
        let fp_after = config_fingerprint(&compile_config(&store));
        assert_ne!(
            fp_before, fp_after,
            "modifying per-backend ResponseHeaderModifier must change compiled config fingerprint"
        );
    }

    #[test]
    fn test_compile_grpc_route_unresolved_extension_ref_fails_closed() {
        let store = empty_store();
        let parent = setup_default_gateway(&store);

        store.grpc_routes.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "grpc-ext-ref".to_string(),
            },
            GRPCRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["grpc.example.com".to_string()],
                parent_refs: vec![parent],
                rules: vec![
                    // Rule 1: unresolved rule-level ExtensionRef alongside valid filter -> fails closed
                    GRPCRouteRuleState {
                        matches: vec![GRPCRouteMatchState {
                            service: Some("pkg.Echo".to_string()),
                            method: Some("BrokenRule".to_string()),
                            match_type: "Exact".to_string(),
                            headers: vec![],
                        }],
                        filters: vec![
                            HTTPFilterState::RequestHeaderModifier {
                                add: vec![("X-Should-Not-Forward".into(), "1".into())],
                                set: vec![],
                                remove: vec![],
                            },
                            HTTPFilterState::UnresolvedExtensionRef,
                        ],
                        backend_refs: vec![BackendRefState {
                            namespace: "default".to_string(),
                            name: "svc-broken".to_string(),
                            port: 8080,
                            weight: 1,
                            filters: vec![],
                        }],
                    },
                    // Rule 2: healthy sibling rule -> forwards with headers intact
                    GRPCRouteRuleState {
                        matches: vec![GRPCRouteMatchState {
                            service: Some("pkg.Echo".to_string()),
                            method: Some("HealthySibling".to_string()),
                            match_type: "Exact".to_string(),
                            headers: vec![],
                        }],
                        filters: vec![HTTPFilterState::RequestHeaderModifier {
                            add: vec![("X-Healthy".into(), "yes".into())],
                            set: vec![],
                            remove: vec![],
                        }],
                        backend_refs: vec![BackendRefState {
                            namespace: "default".to_string(),
                            name: "svc-healthy".to_string(),
                            port: 8080,
                            weight: 1,
                            filters: vec![],
                        }],
                    },
                    // Rule 3: weighted backends where backend 0 has ExtensionRef and backend 1 is valid
                    GRPCRouteRuleState {
                        matches: vec![GRPCRouteMatchState {
                            service: Some("pkg.Echo".to_string()),
                            method: Some("SplitBackendExtRef".to_string()),
                            match_type: "Exact".to_string(),
                            headers: vec![],
                        }],
                        filters: vec![],
                        backend_refs: vec![
                            BackendRefState {
                                namespace: "default".to_string(),
                                name: "svc-split-bad".to_string(),
                                port: 8080,
                                weight: 1,
                                filters: vec![
                                    HTTPFilterState::RequestHeaderModifier {
                                        add: vec![("X-Dropped".into(), "bad".into())],
                                        set: vec![],
                                        remove: vec![],
                                    },
                                    HTTPFilterState::UnresolvedExtensionRef,
                                ],
                            },
                            BackendRefState {
                                namespace: "default".to_string(),
                                name: "svc-split-good".to_string(),
                                port: 8080,
                                weight: 1,
                                filters: vec![HTTPFilterState::RequestHeaderModifier {
                                    add: vec![("X-Good-Backend".into(), "ok".into())],
                                    set: vec![],
                                    remove: vec![],
                                }],
                            },
                        ],
                    },
                ],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 3);

        let broken = config
            .routes
            .iter()
            .find(|r| r.paths[0].path == "/pkg.Echo/BrokenRule")
            .expect("broken rule must still emit a fail-closed RouteConfig");
        assert!(broken.unresolved_filter);
        assert!(broken.service_name.is_empty());
        assert!(broken.service_namespace.is_empty());
        assert_eq!(broken.port, 0);
        assert!(broken.weighted_backends.is_empty());
        assert!(broken.request_headers.is_none());

        let healthy = config
            .routes
            .iter()
            .find(|r| r.paths[0].path == "/pkg.Echo/HealthySibling")
            .expect("healthy sibling rule");
        assert!(!healthy.unresolved_filter);
        assert_eq!(healthy.service_name, "svc-healthy");
        assert_eq!(healthy.port, 8080);
        assert_eq!(
            healthy
                .request_headers
                .as_ref()
                .expect("healthy headers")
                .add
                .get("X-Healthy")
                .map(String::as_str),
            Some("yes")
        );

        let split = config
            .routes
            .iter()
            .find(|r| r.paths[0].path == "/pkg.Echo/SplitBackendExtRef")
            .expect("split route");
        assert!(!split.unresolved_filter);
        assert_eq!(split.weighted_backends.len(), 2);
        assert!(split.weighted_backends[0].service_name.is_empty());
        assert_eq!(split.weighted_backends[0].port, 0);
        assert!(split.weighted_backends[0].unresolved_filter);
        assert!(split.weighted_backends[0].request_headers.is_none());
        assert!(split.weighted_backends[0].response_headers.is_none());
        assert_eq!(split.weighted_backends[1].service_name, "svc-split-good");
        assert_eq!(split.weighted_backends[1].port, 8080);
        assert!(!split.weighted_backends[1].unresolved_filter);
        assert_eq!(
            split.weighted_backends[1]
                .request_headers
                .as_ref()
                .expect("healthy backend headers")
                .add
                .get("X-Good-Backend")
                .map(String::as_str),
            Some("ok")
        );
    }

    #[test]
    fn test_config_fingerprint_reflects_route_precedence_order_and_keeps_unordered_collections_independent()
     {
        let ts = |secs: i64| {
            Some(k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
                k8s_openapi::jiff::Timestamp::from_second(secs).unwrap(),
            ))
        };

        // 1. Two equally specific HTTPRoutes: recreating the older route with a later
        // creationTimestamp flips the winner (svc-a -> svc-b) and must change both
        // global config_fingerprint and Gateway-scoped fingerprint.
        let http_store = empty_store();
        let http_parent = setup_default_gateway(&http_store);
        let mk_http = |ns: &str, svc: &str, secs: i64| HTTPRouteState {
            namespace: ns.to_string(),
            hostnames: vec!["same.example.com".to_string()],
            parent_refs: vec![http_parent.clone()],
            rules: vec![HTTPRouteRuleState {
                matches: vec![HTTPRouteMatchState {
                    path: Some(("/path".to_string(), "Prefix".to_string())),
                    headers: vec![],
                    method: None,
                    query_params: vec![],
                }],
                filters: vec![],
                backend_refs: vec![BackendRefState {
                    namespace: ns.to_string(),
                    name: svc.to_string(),
                    port: 8080,
                    weight: 1,
                    filters: vec![],
                }],
                request_timeout_ms: None,
                backend_request_timeout_ms: None,
                retry: None,
            }],
            generation: 1,
            creation_timestamp: ts(secs),
        };
        let http_a_key = NamespacedName {
            namespace: "default".into(),
            name: "route-a".into(),
        };
        let http_b_key = NamespacedName {
            namespace: "default".into(),
            name: "route-b".into(),
        };
        http_store
            .http_routes
            .insert(http_a_key.clone(), mk_http("default", "svc-a", 100));
        http_store
            .http_routes
            .insert(http_b_key.clone(), mk_http("default", "svc-b", 200));

        let cfg_before = compile_config(&http_store);
        assert_eq!(cfg_before.routes.len(), 2);
        assert_eq!(cfg_before.routes[0].service_name, "svc-a");
        let fp_before = config_fingerprint(&cfg_before);
        let slice_before = scope_config(&cfg_before, "default", "test-gw").fingerprint;

        // Recreate route-a with a later timestamp than route-b -> svc-b moves first.
        http_store
            .http_routes
            .insert(http_a_key, mk_http("default", "svc-a", 300));
        let cfg_after = compile_config(&http_store);
        assert_eq!(cfg_after.routes.len(), 2);
        assert_eq!(cfg_after.routes[0].service_name, "svc-b");
        let fp_after = config_fingerprint(&cfg_after);
        let slice_after = scope_config(&cfg_after, "default", "test-gw").fingerprint;
        assert_ne!(
            fp_before, fp_after,
            "swapping HTTPRoute precedence order must change config_fingerprint"
        );
        assert_ne!(
            slice_before, slice_after,
            "swapping HTTPRoute precedence order must change Gateway slice fingerprint"
        );

        // 2. Two equally specific TLSRoutes: recreating the older route with a later
        // timestamp flips tls_passthrough_routes order and must change config_fingerprint.
        let tls_store = empty_store();
        setup_tls_gateway(
            &tls_store,
            "default",
            "tls-gw",
            "tls",
            Some("abc.example.com"),
        );
        let mk_tls = |svc: &str, secs: i64| TLSRouteState {
            namespace: "default".into(),
            hostnames: vec!["*.example.com".into()],
            parent_refs: vec![ParentRefState {
                parent_kind: ParentKind::Gateway,
                gateway_namespace: "default".into(),
                gateway_name: "tls-gw".into(),
                section_name: Some("tls".into()),
                port: None,
                accepted: true,
                resolved_refs: true,
                reject_reason: None,
            }],
            backend_refs: vec![BackendRefState {
                namespace: "default".into(),
                name: svc.into(),
                port: 443,
                weight: 1,
                filters: vec![],
            }],
            generation: 1,
            creation_timestamp: ts(secs),
            resolved_reason: "ResolvedRefs".into(),
        };
        let tls_a_key = NamespacedName {
            namespace: "default".into(),
            name: "tls-a".into(),
        };
        let tls_b_key = NamespacedName {
            namespace: "default".into(),
            name: "tls-b".into(),
        };
        tls_store
            .tls_routes
            .insert(tls_a_key.clone(), mk_tls("tls-svc-a", 100));
        tls_store
            .tls_routes
            .insert(tls_b_key, mk_tls("tls-svc-b", 200));

        let tls_before = compile_config(&tls_store);
        assert_eq!(
            tls_before.tls_passthrough_routes[0].backend_service,
            "tls-svc-a"
        );
        let tls_fp_before = config_fingerprint(&tls_before);

        tls_store
            .tls_routes
            .insert(tls_a_key, mk_tls("tls-svc-a", 300));
        let tls_after = compile_config(&tls_store);
        assert_eq!(
            tls_after.tls_passthrough_routes[0].backend_service,
            "tls-svc-b"
        );
        let tls_fp_after = config_fingerprint(&tls_after);
        assert_ne!(
            tls_fp_before, tls_fp_after,
            "swapping TLSRoute precedence order must change config_fingerprint"
        );

        // 3. Permuting unordered collections (backends, listeners) keeps the same fingerprint.
        let mut permuted = cfg_after.clone();
        permuted.backends.push(BackendGroup {
            service_namespace: "ns".into(),
            service_name: "svc-x".into(),
            port: 8080,
            ..Default::default()
        });
        permuted.backends.push(BackendGroup {
            service_namespace: "ns".into(),
            service_name: "svc-y".into(),
            port: 8080,
            ..Default::default()
        });
        permuted.listeners.push(Listener {
            name: "l1".into(),
            port: 81,
            protocol: "HTTP".into(),
            ..Default::default()
        });
        permuted.listeners.push(Listener {
            name: "l2".into(),
            port: 82,
            protocol: "HTTP".into(),
            ..Default::default()
        });
        let fp_orig = config_fingerprint(&permuted);
        permuted.backends.reverse();
        permuted.listeners.reverse();
        let fp_rev = config_fingerprint(&permuted);
        assert_eq!(
            fp_orig, fp_rev,
            "permuting unordered backends/listeners must preserve config_fingerprint"
        );
    }

    #[test]
    fn test_compile_tls_route_multiple_listeners_computes_per_attachment_hostnames() {
        let store = empty_store();
        let mk_listener = |name: &str, port: u16, hostname: &str| ListenerState {
            name: name.to_string(),
            port,
            protocol: "TLS".to_string(),
            hostname: Some(hostname.to_string()),
            accepted: true,
            conflicted: false,
            resolved_refs: true,
            allowed_routes: AllowedRoutesState {
                namespaces_from: "Same".to_string(),
                namespace_selector: None,
                kinds: None,
            },
            tls_cert_refs: vec![],
            tls_mode: Some("Passthrough".to_string()),
            external_auth_filters: vec![],
            tls_cert_blocked: false,
        };
        store.gateways.insert(
            NamespacedName {
                namespace: "default".into(),
                name: "multi-tls-gw".into(),
            },
            GatewayState {
                name: "multi-tls-gw".into(),
                namespace: "default".into(),
                listeners: vec![
                    mk_listener("tls-wc-443", 443, "*.example.com"),
                    mk_listener("tls-exact-8443", 8443, "abc.example.com"),
                    mk_listener("tls-other-9443", 9443, "*.other.com"),
                ],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,
                ..Default::default()
            },
        );

        store.tls_routes.insert(
            NamespacedName {
                namespace: "default".into(),
                name: "multi-attach-tls".into(),
            },
            TLSRouteState {
                namespace: "default".into(),
                hostnames: vec!["*.example.com".into(), "foo.other.com".into()],
                parent_refs: vec![
                    ParentRefState {
                        parent_kind: ParentKind::Gateway,
                        gateway_namespace: "default".into(),
                        gateway_name: "multi-tls-gw".into(),
                        section_name: Some("tls-wc-443".into()),
                        port: None,
                        accepted: true,
                        resolved_refs: true,
                        reject_reason: None,
                    },
                    ParentRefState {
                        parent_kind: ParentKind::Gateway,
                        gateway_namespace: "default".into(),
                        gateway_name: "multi-tls-gw".into(),
                        section_name: Some("tls-exact-8443".into()),
                        port: None,
                        accepted: true,
                        resolved_refs: true,
                        reject_reason: None,
                    },
                ],
                backend_refs: vec![BackendRefState {
                    namespace: "default".into(),
                    name: "tls-backend".into(),
                    port: 443,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                creation_timestamp: None,
                resolved_reason: "ResolvedRefs".into(),
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.tls_passthrough_routes.len(), 2);

        let r443 = config
            .tls_passthrough_routes
            .iter()
            .find(|r| r.listener_port == 443)
            .expect("route on port 443");
        assert_eq!(r443.listener_name, "tls-wc-443");
        assert_eq!(r443.listener_hostname, "*.example.com");
        assert_eq!(r443.sni_hostnames, vec!["*.example.com"]);
        assert_eq!(r443.route_hostnames, vec!["*.example.com"]);

        let r8443 = config
            .tls_passthrough_routes
            .iter()
            .find(|r| r.listener_port == 8443)
            .expect("route on port 8443");
        assert_eq!(r8443.listener_name, "tls-exact-8443");
        assert_eq!(r8443.listener_hostname, "abc.example.com");
        assert_eq!(r8443.sni_hostnames, vec!["abc.example.com"]);
        assert_eq!(r8443.route_hostnames, vec!["*.example.com"]);
    }

    #[test]
    fn test_compile_http_backend_ref_url_rewrite() {
        let store = ConfigStore::new();
        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "gw".to_string(),
        };
        store.gateways.insert(
            gw_key,
            GatewayState {
                name: "gw".to_string(),
                namespace: "default".to_string(),
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,
                listeners: vec![ListenerState {
                    name: "http".to_string(),
                    port: 80,
                    protocol: "HTTP".to_string(),
                    hostname: None,
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "Same".to_string(),
                        namespace_selector: None,
                        kinds: None,
                    },
                    tls_cert_refs: vec![],
                    tls_mode: None,
                    external_auth_filters: vec![],
                    tls_cert_blocked: false,
                }],
                ..Default::default()
            },
        );

        let parent_ref = ParentRefState {
            parent_kind: crate::store::ParentKind::Gateway,
            gateway_namespace: "default".to_string(),
            gateway_name: "gw".to_string(),
            section_name: Some("http".to_string()),
            port: None,
            accepted: true,
            resolved_refs: true,
            reject_reason: None,
        };

        store.http_routes.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "backend-url-rewrite".to_string(),
            },
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["example.com".to_string()],
                parent_refs: vec![parent_ref],
                rules: vec![
                    // Single backendRef with ReplaceFullPath
                    HTTPRouteRuleState {
                        matches: vec![HTTPRouteMatchState {
                            path: Some(("/full".to_string(), "Prefix".to_string())),
                            headers: vec![],
                            method: None,
                            query_params: vec![],
                        }],
                        filters: vec![],
                        backend_refs: vec![BackendRefState {
                            namespace: "default".to_string(),
                            name: "svc-full".to_string(),
                            port: 8080,
                            weight: 1,
                            filters: vec![HTTPFilterState::URLRewrite {
                                hostname: None,
                                path: Some("/rewritten-full".to_string()),
                                path_type: Some("ReplaceFullPath".to_string()),
                            }],
                        }],
                        request_timeout_ms: None,
                        backend_request_timeout_ms: None,
                        retry: None,
                    },
                    // Single backendRef with ReplacePrefixMatch + hostname
                    HTTPRouteRuleState {
                        matches: vec![HTTPRouteMatchState {
                            path: Some(("/prefix".to_string(), "Prefix".to_string())),
                            headers: vec![],
                            method: None,
                            query_params: vec![],
                        }],
                        filters: vec![],
                        backend_refs: vec![BackendRefState {
                            namespace: "default".to_string(),
                            name: "svc-prefix".to_string(),
                            port: 8080,
                            weight: 1,
                            filters: vec![HTTPFilterState::URLRewrite {
                                hostname: Some("backend.internal".to_string()),
                                path: Some("/rewritten-prefix".to_string()),
                                path_type: Some("ReplacePrefixMatch".to_string()),
                            }],
                        }],
                        request_timeout_ms: None,
                        backend_request_timeout_ms: None,
                        retry: None,
                    },
                    // Weighted split with distinct per-backend rewrites + unresolved custom filter
                    HTTPRouteRuleState {
                        matches: vec![HTTPRouteMatchState {
                            path: Some(("/split".to_string(), "Prefix".to_string())),
                            headers: vec![],
                            method: None,
                            query_params: vec![],
                        }],
                        filters: vec![],
                        backend_refs: vec![
                            BackendRefState {
                                namespace: "default".to_string(),
                                name: "svc-a".to_string(),
                                port: 8080,
                                weight: 1,
                                filters: vec![HTTPFilterState::URLRewrite {
                                    hostname: Some("a.internal".to_string()),
                                    path: Some("/v1".to_string()),
                                    path_type: Some("ReplacePrefixMatch".to_string()),
                                }],
                            },
                            BackendRefState {
                                namespace: "default".to_string(),
                                name: "svc-b".to_string(),
                                port: 8080,
                                weight: 2,
                                filters: vec![HTTPFilterState::URLRewrite {
                                    hostname: Some("b.internal".to_string()),
                                    path: Some("/v2".to_string()),
                                    path_type: Some("ReplaceFullPath".to_string()),
                                }],
                            },
                            BackendRefState {
                                namespace: "default".to_string(),
                                name: "svc-bad".to_string(),
                                port: 8080,
                                weight: 1,
                                filters: vec![
                                    HTTPFilterState::URLRewrite {
                                        hostname: Some("bad.internal".to_string()),
                                        path: Some("/bad".to_string()),
                                        path_type: Some("ReplaceFullPath".to_string()),
                                    },
                                    HTTPFilterState::UnresolvedExtensionRef,
                                ],
                            },
                        ],
                        request_timeout_ms: None,
                        backend_request_timeout_ms: None,
                        retry: None,
                    },
                ],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 3);

        let full = config
            .routes
            .iter()
            .find(|r| r.paths[0].path == "/full")
            .expect("/full route");
        assert_eq!(full.weighted_backends.len(), 1);
        let rw_full = full.weighted_backends[0]
            .url_rewrite
            .as_ref()
            .expect("full rewrite");
        assert_eq!(rw_full.path, "/rewritten-full");
        assert_eq!(rw_full.path_type, "ReplaceFullPath");
        assert!(rw_full.hostname.is_empty());

        let prefix = config
            .routes
            .iter()
            .find(|r| r.paths[0].path == "/prefix")
            .expect("/prefix route");
        assert_eq!(prefix.weighted_backends.len(), 1);
        let rw_prefix = prefix.weighted_backends[0]
            .url_rewrite
            .as_ref()
            .expect("prefix rewrite");
        assert_eq!(rw_prefix.hostname, "backend.internal");
        assert_eq!(rw_prefix.path, "/rewritten-prefix");
        assert_eq!(rw_prefix.path_type, "ReplacePrefixMatch");

        let split = config
            .routes
            .iter()
            .find(|r| r.paths[0].path == "/split")
            .expect("/split route");
        assert_eq!(split.weighted_backends.len(), 3);
        assert_eq!(
            split.weighted_backends[0]
                .url_rewrite
                .as_ref()
                .expect("svc-a rewrite")
                .hostname,
            "a.internal"
        );
        assert_eq!(
            split.weighted_backends[1]
                .url_rewrite
                .as_ref()
                .expect("svc-b rewrite")
                .path,
            "/v2"
        );
        assert!(split.weighted_backends[2].unresolved_filter);
        assert!(
            split.weighted_backends[2].url_rewrite.is_none(),
            "unresolved ExtensionRef backend must clear url_rewrite"
        );
    }

    #[test]
    fn test_compile_external_auth_listener_route_tls_and_cross_ns_scope() {
        let store = empty_store();

        let mk_auth_ea = |ns: &str| ExternalAuthFilterState {
            protocol: "GRPC".to_string(),
            service_namespace: ns.to_string(),
            service_name: "identity-bridge".to_string(),
            port: 9001,
            allowed_request_headers: vec!["Authorization".to_string()],
            allowed_response_headers: vec![],
            http_path_prefix: None,
            forward_body_max_size: Some(2048),
            fail_closed_invalid: false,
        };

        // Two same-named auth services in ns-a and ns-b, plus an app backend in ns-a.
        for ns in ["ns-a", "ns-b"] {
            store.endpoints.insert(
                ServiceKey {
                    namespace: ns.to_string(),
                    name: "identity-bridge".to_string(),
                    port: 9001,
                },
                vec![BackendEndpoint {
                    address: if ns == "ns-a" { "10.0.1.1" } else { "10.0.2.1" }.to_string(),
                    port: 9001,
                }],
            );
        }
        store.endpoints.insert(
            ServiceKey {
                namespace: "ns-a".to_string(),
                name: "app-svc".to_string(),
                port: 8080,
            },
            vec![BackendEndpoint {
                address: "10.0.1.9".to_string(),
                port: 8080,
            }],
        );

        // ns-a has valid BackendTLSPolicy; ns-b has invalid (unaccepted) BackendTLSPolicy.
        store.backend_tls_policies.insert(
            NamespacedName {
                namespace: "ns-a".to_string(),
                name: "auth-tls".to_string(),
            },
            BackendTLSPolicyState {
                targets: vec![PolicyTargetKey {
                    namespace: "ns-a".to_string(),
                    name: "identity-bridge".to_string(),
                    section_name: None,
                }],
                refs_resolved: true,
                ca_cert_pem: "---CERT-A---".to_string(),
                hostname: "auth-a.internal".to_string(),
                subject_alt_names: vec![],
                generation: 1,
                creation_timestamp: None,
            },
        );
        store.backend_tls_policies.insert(
            NamespacedName {
                namespace: "ns-b".to_string(),
                name: "auth-tls".to_string(),
            },
            BackendTLSPolicyState {
                targets: vec![PolicyTargetKey {
                    namespace: "ns-b".to_string(),
                    name: "identity-bridge".to_string(),
                    section_name: None,
                }],
                refs_resolved: false,
                ca_cert_pem: String::new(),
                hostname: "auth-b.internal".to_string(),
                subject_alt_names: vec![],
                generation: 1,
                creation_timestamp: None,
            },
        );

        // Two Gateways in ns-a and ns-b.
        store.gateways.insert(
            NamespacedName {
                namespace: "ns-a".to_string(),
                name: "gw-a".to_string(),
            },
            GatewayState {
                name: "gw-a".to_string(),
                namespace: "ns-a".to_string(),
                listeners: vec![ListenerState {
                    name: "http".to_string(),
                    port: 80,
                    protocol: "HTTP".to_string(),
                    hostname: Some("a.example.com".to_string()),
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "Same".to_string(),
                        namespace_selector: None,
                        kinds: None,
                    },
                    tls_cert_refs: vec![],
                    tls_mode: None,
                    external_auth_filters: vec![mk_auth_ea("ns-a")],
                    tls_cert_blocked: false,
                }],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,
                ..Default::default()
            },
        );
        store.gateways.insert(
            NamespacedName {
                namespace: "ns-b".to_string(),
                name: "gw-b".to_string(),
            },
            GatewayState {
                name: "gw-b".to_string(),
                namespace: "ns-b".to_string(),
                listeners: vec![ListenerState {
                    name: "http".to_string(),
                    port: 80,
                    protocol: "HTTP".to_string(),
                    hostname: Some("b.example.com".to_string()),
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "Same".to_string(),
                        namespace_selector: None,
                        kinds: None,
                    },
                    tls_cert_refs: vec![],
                    tls_mode: None,
                    external_auth_filters: vec![],
                    tls_cert_blocked: false,
                }],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,
                ..Default::default()
            },
        );

        // Route on gw-b using route-level ExternalAuth targeting ns-b/identity-bridge.
        store.http_routes.insert(
            NamespacedName {
                namespace: "ns-b".to_string(),
                name: "route-b".to_string(),
            },
            HTTPRouteState {
                namespace: "ns-b".to_string(),
                hostnames: vec![],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "ns-b".to_string(),
                    gateway_name: "gw-b".to_string(),
                    section_name: None,
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/private".to_string(), "PathPrefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![HTTPFilterState::ExternalAuth(mk_auth_ea("ns-b"))],
                    backend_refs: vec![BackendRefState {
                        namespace: "ns-a".to_string(),
                        name: "app-svc".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let full = compile_config(&store);
        assert_eq!(full.listeners.len(), 2);
        let l_a = full
            .listeners
            .iter()
            .find(|l| l.gateway_namespace == "ns-a")
            .unwrap();
        assert_eq!(l_a.external_auth_filters.len(), 1);
        assert_eq!(l_a.external_auth_filters[0].service_namespace, "ns-a");
        assert_eq!(l_a.external_auth_filters[0].forward_body_max_size, 2048);
        assert!(!l_a.external_auth_filters[0].fail_closed_invalid);

        let r_b = full
            .routes
            .iter()
            .find(|r| r.gateway_namespace == "ns-b")
            .unwrap();
        assert_eq!(r_b.external_auth_filters.len(), 1);
        assert_eq!(r_b.external_auth_filters[0].service_namespace, "ns-b");

        let bg_a = full
            .backends
            .iter()
            .find(|b| b.service_namespace == "ns-a" && b.service_name == "identity-bridge")
            .expect("ns-a/identity-bridge backend");
        assert!(!bg_a.backend_tls.as_ref().expect("valid tls").invalid);

        let bg_b = full
            .backends
            .iter()
            .find(|b| b.service_namespace == "ns-b" && b.service_name == "identity-bridge")
            .expect("ns-b/identity-bridge backend");
        assert!(
            bg_b.backend_tls
                .as_ref()
                .expect("invalid tls fail-closed")
                .invalid
        );

        // scope_config keeps each Gateway's same-named auth service isolated.
        let slice_a = scope_config(&full, "ns-a", "gw-a");
        assert!(
            slice_a
                .backends
                .iter()
                .any(|b| b.service_namespace == "ns-a" && b.service_name == "identity-bridge")
        );
        assert!(
            !slice_a
                .backends
                .iter()
                .any(|b| b.service_namespace == "ns-b" && b.service_name == "identity-bridge")
        );

        let slice_b = scope_config(&full, "ns-b", "gw-b");
        assert!(
            slice_b
                .backends
                .iter()
                .any(|b| b.service_namespace == "ns-b" && b.service_name == "identity-bridge")
        );
        assert!(
            !slice_b
                .backends
                .iter()
                .any(|b| b.service_namespace == "ns-a" && b.service_name == "identity-bridge")
        );
    }

    #[test]
    fn test_compile_external_auth_revoked_grant_flips_fail_closed() {
        let store = empty_store();
        store.endpoints.insert(
            ServiceKey {
                namespace: "auth".to_string(),
                name: "auth-svc".to_string(),
                port: 9001,
            },
            vec![BackendEndpoint {
                address: "10.0.9.1".to_string(),
                port: 9001,
            }],
        );
        // Grant ONLY permits Gateway in infra -> auth/auth-svc, NOT ListenerSet in apps!
        store.reference_grants.insert(
            NamespacedName {
                namespace: "auth".to_string(),
                name: "only-gw".to_string(),
            },
            ReferenceGrantState {
                namespace: "auth".to_string(),
                from: vec![ReferenceGrantFrom {
                    group: "gateway.networking.k8s.io".to_string(),
                    kind: "Gateway".to_string(),
                    namespace: "infra".to_string(),
                }],
                to: vec![ReferenceGrantTo {
                    group: String::new(),
                    kind: "Service".to_string(),
                    name: Some("auth-svc".to_string()),
                }],
            },
        );

        let valid_cross_ns = ExternalAuthFilterState {
            protocol: "GRPC".to_string(),
            service_namespace: "auth".to_string(),
            service_name: "auth-svc".to_string(),
            port: 9001,
            allowed_request_headers: vec![],
            allowed_response_headers: vec![],
            http_path_prefix: None,
            forward_body_max_size: None,
            fail_closed_invalid: false,
        };

        // Gateway in `other` (revoked grant) + ListenerSet in `apps` (parent Gateway in `infra`).
        store.gateways.insert(
            NamespacedName {
                namespace: "other".to_string(),
                name: "gw-revoked".to_string(),
            },
            GatewayState {
                name: "gw-revoked".to_string(),
                namespace: "other".to_string(),
                listeners: vec![ListenerState {
                    name: "http".to_string(),
                    port: 80,
                    protocol: "HTTP".to_string(),
                    hostname: Some("gw.example.com".to_string()),
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "Same".to_string(),
                        namespace_selector: None,
                        kinds: None,
                    },
                    tls_cert_refs: vec![],
                    tls_mode: None,
                    external_auth_filters: vec![valid_cross_ns.clone()],
                    tls_cert_blocked: false,
                }],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,
                ..Default::default()
            },
        );
        store.gateways.insert(
            NamespacedName {
                namespace: "infra".to_string(),
                name: "parent-gw".to_string(),
            },
            GatewayState {
                name: "parent-gw".to_string(),
                namespace: "infra".to_string(),
                listeners: vec![],
                generation: 1,
                allowed_listener_namespaces_from: Some("All".to_string()),
                allowed_listener_selector: None,
                ..Default::default()
            },
        );
        store.listener_sets.insert(
            NamespacedName {
                namespace: "apps".to_string(),
                name: "ls-revoked".to_string(),
            },
            ListenerSetState {
                name: "ls-revoked".to_string(),
                namespace: "apps".to_string(),
                parent_gateway: NamespacedName {
                    namespace: "infra".to_string(),
                    name: "parent-gw".to_string(),
                },
                listeners: vec![ListenerState {
                    name: "ls-http".to_string(),
                    port: 81,
                    protocol: "HTTP".to_string(),
                    hostname: Some("ls.example.com".to_string()),
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "Same".to_string(),
                        namespace_selector: None,
                        kinds: None,
                    },
                    tls_cert_refs: vec![],
                    tls_mode: None,
                    external_auth_filters: vec![valid_cross_ns.clone()],
                    tls_cert_blocked: false,
                }],
                accepted: true,
                generation: 1,
                not_accepted_reason: None,
                creation_timestamp: 0,
            },
        );
        store.http_routes.insert(
            NamespacedName {
                namespace: "apps".to_string(),
                name: "hr-revoked".to_string(),
            },
            HTTPRouteState {
                namespace: "apps".to_string(),
                hostnames: vec![],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::ListenerSet,
                    gateway_namespace: "apps".to_string(),
                    gateway_name: "ls-revoked".to_string(),
                    section_name: None,
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![],
                    filters: vec![HTTPFilterState::ExternalAuth(valid_cross_ns)],
                    backend_refs: vec![],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let cfg = compile_config(&store);
        assert!(
            cfg.backends.is_empty(),
            "revoked grant must not emit backend"
        );
        assert!(
            cfg.listeners
                .iter()
                .all(|l| l.external_auth_filters[0].fail_closed_invalid),
            "Gateway and ListenerSet (using ls.namespace) must flip fail_closed_invalid on revoked grant"
        );
        assert!(
            cfg.routes[0].external_auth_filters[0].fail_closed_invalid,
            "HTTPRoute must flip fail_closed_invalid on revoked grant"
        );
    }

    #[test]
    fn test_compile_fail_closed_listeners_and_httproute_unsupported_value_isolation() {
        let store = empty_store();

        store.gateways.insert(
            NamespacedName {
                namespace: "infra".to_string(),
                name: "gw".to_string(),
            },
            GatewayState {
                name: "gw".to_string(),
                namespace: "infra".to_string(),
                listeners: vec![
                    ListenerState {
                        name: "wildcard".to_string(),
                        port: 80,
                        protocol: "HTTP".to_string(),
                        hostname: None,
                        accepted: true,
                        conflicted: false,
                        resolved_refs: true,
                        allowed_routes: AllowedRoutesState {
                            namespaces_from: "All".to_string(),
                            namespace_selector: None,
kinds: None,
                        },
                        tls_cert_refs: vec![],
                        tls_mode: None,
                        external_auth_filters: vec![],
                        tls_cert_blocked: false,
                    },
                    ListenerState {
                        name: "bad-auth".to_string(),
                        port: 80,
                        protocol: "HTTP".to_string(),
                        hostname: Some("app.example.com".to_string()),
                        accepted: false,
                        conflicted: false,
                        resolved_refs: true,
                        allowed_routes: AllowedRoutesState {
                            namespaces_from: "Same".to_string(),
                            namespace_selector: None,
kinds: None,
                        },
                        tls_cert_refs: vec![],
                        tls_mode: None,
                        external_auth_filters: vec![ExternalAuthFilterState::fail_closed_sentinel()],
                        tls_cert_blocked: false,
                    },
                    // Rejected for another reason than its auth filter.
                    ListenerState {
                        name: "rejected-with-valid-auth".to_string(),
                        port: 80,
                        protocol: "HTTP".to_string(),
                        hostname: Some("other.example.com".to_string()),
                        accepted: false,
                        conflicted: false,
                        resolved_refs: false,
                        allowed_routes: AllowedRoutesState {
                            namespaces_from: "Same".to_string(),
                            namespace_selector: None,
                            kinds: None,
                        },
                        tls_cert_refs: vec![],
                        tls_mode: None,
                        external_auth_filters: vec![ExternalAuthFilterState {
                            service_namespace: "infra".to_string(),
                            service_name: "auth".to_string(),
                            port: 9000,
                            fail_closed_invalid: false,
                            ..ExternalAuthFilterState::fail_closed_sentinel()
                        }],
                        tls_cert_blocked: false,
                    },
                    ListenerState {
                        name: "conflicted-auth".to_string(),
                        port: 80,
                        protocol: "HTTP".to_string(),
                        hostname: Some("conflict.example.com".to_string()),
                        accepted: false,
                        conflicted: true,
                        resolved_refs: true,
                        allowed_routes: AllowedRoutesState {
                            namespaces_from: "Same".to_string(),
                            namespace_selector: None,
kinds: None,
                        },
                        tls_cert_refs: vec![],
                        tls_mode: None,
                        external_auth_filters: vec![ExternalAuthFilterState::fail_closed_sentinel()],
                        tls_cert_blocked: false,
                    },
                ],
                generation: 1,
                allowed_listener_namespaces_from: Some("All".to_string()),
                allowed_listener_selector: None,
                ..Default::default()
            },
        );

        // ListenerSet with ListenersNotValid (compiles fail-closed) vs NotAllowed (excluded).
        store.listener_sets.insert(
            NamespacedName {
                namespace: "apps".to_string(),
                name: "ls-invalid".to_string(),
            },
            ListenerSetState {
                name: "ls-invalid".to_string(),
                namespace: "apps".to_string(),
                parent_gateway: NamespacedName {
                    namespace: "infra".to_string(),
                    name: "gw".to_string(),
                },
                listeners: vec![ListenerState {
                    name: "ls-bad-auth".to_string(),
                    port: 80,
                    protocol: "HTTP".to_string(),
                    hostname: Some("ls.example.com".to_string()),
                    accepted: false,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "Same".to_string(),
                        namespace_selector: None,
                        kinds: None,
                    },
                    tls_cert_refs: vec![],
                    tls_mode: None,
                    external_auth_filters: vec![ExternalAuthFilterState::fail_closed_sentinel()],
                    tls_cert_blocked: false,
                }],
                accepted: false,
                generation: 1,
                not_accepted_reason: Some("ListenersNotValid".to_string()),
                creation_timestamp: 0,
            },
        );
        store.listener_sets.insert(
            NamespacedName {
                namespace: "apps".to_string(),
                name: "ls-not-allowed".to_string(),
            },
            ListenerSetState {
                name: "ls-not-allowed".to_string(),
                namespace: "apps".to_string(),
                parent_gateway: NamespacedName {
                    namespace: "infra".to_string(),
                    name: "gw".to_string(),
                },
                listeners: vec![ListenerState {
                    name: "denied".to_string(),
                    port: 80,
                    protocol: "HTTP".to_string(),
                    hostname: Some("denied.example.com".to_string()),
                    accepted: false,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "Same".to_string(),
                        namespace_selector: None,
                        kinds: None,
                    },
                    tls_cert_refs: vec![],
                    tls_mode: None,
                    external_auth_filters: vec![ExternalAuthFilterState::fail_closed_sentinel()],
                    tls_cert_blocked: false,
                }],
                accepted: false,
                generation: 1,
                not_accepted_reason: Some("NotAllowed".to_string()),
                creation_timestamp: 0,
            },
        );

        // Partially-invalid accepted HTTPRoute compiles BOTH the fail-closed broken rule
        // AND its healthy sibling rule.
        store.http_routes.insert(
            NamespacedName {
                namespace: "apps".to_string(),
                name: "hr-partially-invalid".to_string(),
            },
            HTTPRouteState {
                namespace: "apps".to_string(),
                hostnames: vec!["ok.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "infra".to_string(),
                    gateway_name: "gw".to_string(),
                    section_name: Some("wildcard".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                rules: vec![
                    HTTPRouteRuleState {
                        matches: vec![HTTPRouteMatchState {
                            path: Some(("/broken".to_string(), "PathPrefix".to_string())),
                            headers: vec![],
                            method: None,
                            query_params: vec![],
                        }],
                        filters: vec![HTTPFilterState::ExternalAuth(
                            ExternalAuthFilterState::fail_closed_sentinel(),
                        )],
                        backend_refs: vec![BackendRefState {
                            namespace: "apps".to_string(),
                            name: "app".to_string(),
                            port: 8080,
                            weight: 1,
                            filters: vec![],
                        }],
                        request_timeout_ms: None,
                        backend_request_timeout_ms: None,
                        retry: None,
                    },
                    HTTPRouteRuleState {
                        matches: vec![HTTPRouteMatchState {
                            path: Some(("/sibling".to_string(), "PathPrefix".to_string())),
                            headers: vec![],
                            method: None,
                            query_params: vec![],
                        }],
                        filters: vec![],
                        backend_refs: vec![BackendRefState {
                            namespace: "apps".to_string(),
                            name: "app".to_string(),
                            port: 8080,
                            weight: 1,
                            filters: vec![],
                        }],
                        request_timeout_ms: None,
                        backend_request_timeout_ms: None,
                        retry: None,
                    },
                ],
                generation: 1,
                creation_timestamp: None,
            },
        );

        // Fully-invalid bound HTTPRoute rejected via UnsupportedValue still compiles fail-closed.
        store.http_routes.insert(
            NamespacedName {
                namespace: "apps".to_string(),
                name: "hr-all-unsupported".to_string(),
            },
            HTTPRouteState {
                namespace: "apps".to_string(),
                hostnames: vec!["allbad.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "infra".to_string(),
                    gateway_name: "gw".to_string(),
                    section_name: Some("wildcard".to_string()),
                    port: None,
                    accepted: false,
                    resolved_refs: true,
                    reject_reason: Some("UnsupportedValue".to_string()),
                }],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/all-broken".to_string(), "PathPrefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![HTTPFilterState::ExternalAuth(
                        ExternalAuthFilterState::fail_closed_sentinel(),
                    )],
                    backend_refs: vec![],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        // Unbound route with NotAllowedByListeners must never compile even if fail-closed.
        store.http_routes.insert(
            NamespacedName {
                namespace: "apps".to_string(),
                name: "hr-unbound".to_string(),
            },
            HTTPRouteState {
                namespace: "apps".to_string(),
                hostnames: vec!["unbound.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "infra".to_string(),
                    gateway_name: "gw".to_string(),
                    section_name: Some("wildcard".to_string()),
                    port: None,
                    accepted: false,
                    resolved_refs: true,
                    reject_reason: Some("NotAllowedByListeners".to_string()),
                }],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/unbound".to_string(), "PathPrefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![HTTPFilterState::ExternalAuth(
                        ExternalAuthFilterState::fail_closed_sentinel(),
                    )],
                    backend_refs: vec![],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let cfg = compile_config(&store);
        let listener_names: Vec<&str> = cfg.listeners.iter().map(|l| l.name.as_str()).collect();
        assert!(listener_names.contains(&"wildcard"));
        assert!(
            listener_names.contains(&"bad-auth"),
            "non-conflicted fail-closed Gateway listener must compile to block wildcard fallthrough"
        );
        assert!(
            listener_names.contains(&"rejected-with-valid-auth"),
            "a rejected listener with an auth filter keeps its hostname, whatever it was rejected for"
        );
        let has_valid_auth = |l: &&minkgw_types::Listener| {
            l.name == "rejected-with-valid-auth" && !l.external_auth_filters[0].fail_closed_invalid
        };
        assert!(cfg.listeners.iter().any(|l| has_valid_auth(&l)));
        assert!(
            cfg.routes
                .iter()
                .all(|r| r.listener_name != "rejected-with-valid-auth"),
            "it only denies its hostname"
        );
        assert!(
            !listener_names.contains(&"conflicted-auth"),
            "conflicted listener must never compile"
        );
        assert!(
            listener_names.contains(&"ls-bad-auth"),
            "ListenersNotValid ListenerSet with fail-closed auth listener must compile"
        );
        assert!(
            !listener_names.contains(&"denied"),
            "NotAllowed ListenerSet must not compile"
        );

        assert_eq!(cfg.routes.len(), 3);
        let broken = cfg
            .routes
            .iter()
            .find(|r| r.paths[0].path == "/broken")
            .unwrap();
        assert!(broken.external_auth_filters[0].fail_closed_invalid);
        let sibling = cfg
            .routes
            .iter()
            .find(|r| r.paths[0].path == "/sibling")
            .unwrap();
        assert!(sibling.external_auth_filters.is_empty());
        assert_eq!(sibling.service_name, "app");
        let all_broken = cfg
            .routes
            .iter()
            .find(|r| r.paths[0].path == "/all-broken")
            .unwrap();
        assert!(all_broken.external_auth_filters[0].fail_closed_invalid);
    }

    #[test]
    fn mip0002_policy_per_gateway_isolation_fingerprint_and_redacted_keys() {
        let store = empty_store();
        let active_policy = crate::tls_policy::CanonicalTlsPolicy::from_rule_sets(
            Some(crate::tls_policy::CanonicalRuleSet {
                min_tls_version: minkgw_types::TLS1_3.to_string(),
                blocked_key_algorithms: vec!["P-256".to_string()],
                min_rsa_bits: 3072,
                kx_groups: vec!["X25519".to_string()],
                signature_algorithms: vec![],
                cipher_suites: vec![],
                exempt_frontend: false,
                exempt_backend: false,
            }),
            Some(crate::tls_policy::CanonicalRuleSet {
                min_tls_version: minkgw_types::TLS1_2.to_string(),
                blocked_key_algorithms: vec!["RSA".to_string()],
                min_rsa_bits: 0,
                kx_groups: vec![],
                signature_algorithms: vec![],
                cipher_suites: vec![],
                exempt_frontend: false,
                exempt_backend: false,
            }),
        )
        .unwrap();

        store.gateway_classes.insert(
            "hardened".to_string(),
            GatewayClassState {
                accepted: true,
                generation: 1,
                deleted: false,
                policy_state: GatewayClassPolicyState::Active {
                    policy: active_policy.clone(),
                    cm_namespace: "minkgw".into(),
                    cm_name: "policy".into(),
                    cm_rv: "10".into(),
                },
            },
        );
        store.gateway_classes.insert(
            "default-gc".to_string(),
            GatewayClassState {
                accepted: true,
                generation: 1,
                deleted: false,
                policy_state: GatewayClassPolicyState::Default,
            },
        );

        let blocked_cert = crate::tls_policy::tests::test_cert_pem_p256();
        let key_pem = crate::reconcilers::gateway::tests::TEST_KEY_PEM.to_string();
        store.secrets.insert(
            NamespacedName {
                namespace: "infra".into(),
                name: "blocked-secret".into(),
            },
            SecretState::from_secret(
                HashMap::from([
                    ("tls.crt".to_string(), blocked_cert.clone()),
                    ("tls.key".to_string(), key_pem.clone()),
                ]),
                None,
            ),
        );
        store.secrets.insert(
            NamespacedName {
                namespace: "infra".into(),
                name: "client-blocked".into(),
            },
            SecretState::from_secret(
                HashMap::from([
                    ("tls.crt".to_string(), blocked_cert),
                    ("tls.key".to_string(), key_pem),
                ]),
                None,
            ),
        );

        let allowed_all = AllowedRoutesState {
            namespaces_from: "All".into(),
            namespace_selector: None,
            kinds: None,
        };
        store.gateways.insert(
            NamespacedName {
                namespace: "infra".into(),
                name: "gw-hardened".into(),
            },
            GatewayState {
                name: "gw-hardened".into(),
                namespace: "infra".into(),
                gateway_class_name: "hardened".into(),
                listeners: vec![
                    ListenerState {
                        name: "https-blocked".into(),
                        port: 443,
                        protocol: "HTTPS".into(),
                        hostname: Some("app.example.com".into()),
                        accepted: true,
                        conflicted: false,
                        resolved_refs: false,
                        allowed_routes: allowed_all.clone(),
                        tls_cert_refs: vec![("infra".into(), "blocked-secret".into())],
                        tls_mode: None,
                        external_auth_filters: vec![],
                        tls_cert_blocked: true,
                    },
                    ListenerState {
                        name: "tls-term-blocked".into(),
                        port: 8443,
                        protocol: "TLS".into(),
                        hostname: Some("tls.example.com".into()),
                        accepted: true,
                        conflicted: false,
                        resolved_refs: false,
                        allowed_routes: allowed_all.clone(),
                        tls_cert_refs: vec![("infra".into(), "blocked-secret".into())],
                        tls_mode: Some("Terminate".into()),
                        external_auth_filters: vec![],
                        tls_cert_blocked: true,
                    },
                ],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,
                tls: Default::default(),
            },
        );
        store.set_gateway_tls(
            &NamespacedName {
                namespace: "infra".into(),
                name: "gw-hardened".into(),
            },
            GatewayTlsState {
                frontend_default: None,
                frontend_per_port: Default::default(),
                backend_client_cert_ref: Some(NamespacedName {
                    namespace: "infra".into(),
                    name: "client-blocked".into(),
                }),
                backend_client_cert_blocked: true,
            },
        );
        store.tls_routes.insert(
            NamespacedName {
                namespace: "infra".into(),
                name: "tr-term".into(),
            },
            TLSRouteState {
                namespace: "infra".into(),
                hostnames: vec!["tls.example.com".into()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "infra".into(),
                    gateway_name: "gw-hardened".into(),
                    section_name: Some("tls-term-blocked".into()),
                    port: Some(8443),
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![],
                generation: 1,
                creation_timestamp: None,
                resolved_reason: String::new(),
            },
        );

        store.gateways.insert(
            NamespacedName {
                namespace: "infra".into(),
                name: "gw-default".into(),
            },
            GatewayState {
                name: "gw-default".into(),
                namespace: "infra".into(),
                gateway_class_name: "default-gc".into(),
                listeners: vec![ListenerState {
                    name: "http".into(),
                    port: 80,
                    protocol: "HTTP".into(),
                    hostname: None,
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: allowed_all,
                    tls_cert_refs: vec![],
                    tls_mode: None,
                    external_auth_filters: vec![],
                    tls_cert_blocked: false,
                }],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,
                tls: Default::default(),
            },
        );

        let cfg = compile_config(&store);
        assert_eq!(cfg.gateway_tls_crypto_policies.len(), 1);
        assert_eq!(
            cfg.gateway_tls_crypto_policies[0].gateway_name,
            "gw-hardened"
        );
        assert_eq!(
            cfg.gateway_tls_crypto_policies[0].enforce_policy_digest,
            active_policy.enforce_digest
        );
        assert_eq!(
            cfg.gateway_tls_crypto_policies[0].audit_policy_digest,
            active_policy.audit_digest
        );

        let https_listener = cfg
            .listeners
            .iter()
            .find(|l| l.name == "https-blocked")
            .unwrap();
        assert!(https_listener.tls_cert_blocked);
        assert!(
            https_listener.tls_cert_ref.is_none(),
            "blocked HTTPS listener must not include private key material"
        );

        let tls_route = cfg
            .tls_passthrough_routes
            .iter()
            .find(|r| r.listener_name == "tls-term-blocked")
            .unwrap();
        assert!(tls_route.tls_cert_blocked);
        assert!(tls_route.cert_pem.is_empty());
        assert!(tls_route.key_pem.is_empty());

        let gw_backend = cfg
            .gateway_backend_tls
            .iter()
            .find(|g| g.gateway_name == "gw-hardened")
            .unwrap();
        assert!(gw_backend.cert_blocked);
        assert!(gw_backend.cert_pem.is_empty());
        assert!(gw_backend.key_pem.is_empty());

        // Scoping isolates policy per Gateway.
        let scoped_hardened = scope_config(&cfg, "infra", "gw-hardened");
        assert_eq!(scoped_hardened.gateway_tls_crypto_policies.len(), 1);
        let scoped_default = scope_config(&cfg, "infra", "gw-default");
        assert!(scoped_default.gateway_tls_crypto_policies.is_empty());

        // Fingerprint must reflect gateway_tls_crypto_policies changes.
        let mut modified = cfg.clone();
        modified.gateway_tls_crypto_policies[0].enforce_policy_digest = "deadbeefcafebabe".into();
        assert_ne!(config_fingerprint(&cfg), config_fingerprint(&modified));

        // Deleted class with LKG keeps gw-hardened compiled under retained policy.
        let lkg_ns = crate::tls_policy::controller_namespace();
        let lkg_rec = crate::tls_policy::LkgPolicyRecord {
            version: crate::tls_policy::LkgPolicyRecord::CURRENT_VERSION,
            gateway_class: "hardened".into(),
            cm_namespace: "minkgw".into(),
            cm_name: "p".into(),
            cm_rv: "1".into(),
            policy: active_policy,
        };
        store.secrets.insert(
            NamespacedName {
                namespace: lkg_ns.clone(),
                name: crate::tls_policy::LKG_SECRET_NAME.into(),
            },
            SecretState::from_secret(
                HashMap::from([(
                    crate::tls_policy::lkg_entry_key("hardened"),
                    serde_json::to_string(&lkg_rec).unwrap(),
                )]),
                None,
            ),
        );
        assert!(crate::reconcilers::gateway_class::on_deleted(
            &store, "hardened", &lkg_ns
        ));
        let cfg_deleted = compile_config(&store);
        let scoped_deleted = scope_config(&cfg_deleted, "infra", "gw-hardened");
        assert_eq!(scoped_deleted.listeners.len(), 2);
        assert_eq!(scoped_deleted.tls_passthrough_routes.len(), 1);
        assert_eq!(scoped_deleted.gateway_tls_crypto_policies.len(), 1);

        // If the LKG Secret later disappears while Gateways still reference the deleted class,
        // `on_deleted` retains the in-memory policy rather than dropping enforcement.
        let lkg_secret_key = NamespacedName {
            namespace: lkg_ns.clone(),
            name: crate::tls_policy::LKG_SECRET_NAME.into(),
        };
        assert!(store.evict_secret(&lkg_secret_key));
        crate::reconcilers::gateway_class::on_deleted(&store, "hardened", &lkg_ns);
        let hardened_gc = store.gateway_classes.get("hardened").unwrap();
        assert!(hardened_gc.deleted);
        drop(hardened_gc);
        let (cfg_missing_lkg, withheld_missing_lkg) = compile_config_with_withheld(&store);
        assert!(withheld_missing_lkg.is_empty());
        let scoped_missing_lkg = scope_config(&cfg_missing_lkg, "infra", "gw-hardened");
        assert_eq!(scoped_missing_lkg.listeners.len(), 2);
        assert_eq!(scoped_missing_lkg.tls_passthrough_routes.len(), 1);
        assert_eq!(scoped_missing_lkg.gateway_tls_crypto_policies.len(), 1);

        // Foreign controller takeover releases gw-hardened and attached ListenerSets cleanly
        // while keeping gw-default intact.
        store.listener_sets.insert(
            NamespacedName {
                namespace: "infra".into(),
                name: "ls-hardened".into(),
            },
            ListenerSetState {
                name: "ls-hardened".into(),
                namespace: "infra".into(),
                parent_gateway: NamespacedName {
                    namespace: "infra".into(),
                    name: "gw-hardened".into(),
                },
                listeners: vec![ListenerState {
                    name: "ls-http".into(),
                    port: 8080,
                    protocol: "HTTP".into(),
                    hostname: None,
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "Same".into(),
                        namespace_selector: None,
                        kinds: None,
                    },
                    tls_cert_refs: vec![],
                    tls_mode: None,
                    external_auth_filters: vec![],
                    tls_cert_blocked: false,
                }],
                accepted: true,
                generation: 1,
                not_accepted_reason: None,
                creation_timestamp: 0,
            },
        );
        assert!(crate::reconcilers::gateway_class::release_foreign(
            &store, "hardened"
        ));
        assert!(!store.gateways.contains_key(&NamespacedName {
            namespace: "infra".into(),
            name: "gw-hardened".into(),
        }));
        assert!(!store.listener_sets.contains_key(&NamespacedName {
            namespace: "infra".into(),
            name: "ls-hardened".into(),
        }));
        let cfg_foreign = compile_config(&store);
        let scoped_foreign = scope_config(&cfg_foreign, "infra", "gw-hardened");
        assert!(scoped_foreign.listeners.is_empty());
        assert!(scoped_foreign.tls_passthrough_routes.is_empty());
        assert!(scoped_foreign.gateway_backend_tls.is_empty());
        assert!(scoped_foreign.gateway_tls_crypto_policies.is_empty());
        let scoped_default_after = scope_config(&cfg_foreign, "infra", "gw-default");
        assert_eq!(scoped_default_after.listeners.len(), 1);

        // Deleted Unresolved class whose LKG Secret subsequently disappears continues withholding updates.
        store.secrets.insert(
            lkg_secret_key.clone(),
            SecretState::from_secret(
                HashMap::from([("corrupt-deleted".into(), "{corrupt-json".into())]),
                None,
            ),
        );
        crate::reconcilers::gateway_class::synthesize_deleted_class_lkg_states(
            &store,
            &std::collections::HashSet::new(),
            &lkg_ns,
        );
        let gw_corrupt_key = NamespacedName {
            namespace: "infra".into(),
            name: "gw-corrupt".into(),
        };
        store.gateways.insert(
            gw_corrupt_key.clone(),
            GatewayState {
                name: "gw-corrupt".into(),
                namespace: "infra".into(),
                gateway_class_name: "corrupt-deleted".into(),
                listeners: vec![ListenerState {
                    name: "http".into(),
                    port: 80,
                    protocol: "HTTP".into(),
                    hostname: None,
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "Same".into(),
                        namespace_selector: None,
                        kinds: None,
                    },
                    tls_cert_refs: vec![],
                    tls_mode: None,
                    external_auth_filters: vec![],
                    tls_cert_blocked: false,
                }],
                generation: 1,
                ..Default::default()
            },
        );
        assert!(store.evict_secret(&lkg_secret_key));
        crate::reconcilers::gateway_class::on_deleted(&store, "corrupt-deleted", &lkg_ns);
        let corrupt_gc = store.gateway_classes.get("corrupt-deleted").unwrap();
        assert!(corrupt_gc.deleted);
        assert!(corrupt_gc.policy_state.is_unresolved());
        drop(corrupt_gc);
        let (cfg_corrupt, withheld_corrupt) = compile_config_with_withheld(&store);
        assert!(withheld_corrupt.contains(&gw_corrupt_key));
        assert!(store.is_gateway_withheld(&gw_corrupt_key));
        assert!(
            scope_config(&cfg_corrupt, "infra", "gw-corrupt")
                .gateway_tls_crypto_policies
                .is_empty()
        );
    }

    /// Cross-namespace certificate permission (#77): only a Secret the listener
    /// owner may reference right now can reach the compiled config. Failures
    /// never print key material.
    mod listener_cert_permission {
        use super::*;
        use crate::grant_fixture::{Fixture, Owner, Pair, contains, insert_pair};
        use crate::reconcilers::{gateway, listener_set};
        use prost::Message;
        use serde_json::json;

        fn pair() -> Pair {
            let generated = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            Pair {
                cert: generated.cert.pem(),
                key: generated.signing_key.serialize_pem(),
            }
        }

        fn fixture(owner: Owner) -> Fixture {
            Fixture::new(owner, 8443, pair(), pair())
        }

        fn check_revocation(owner: Owner, secondary: bool) {
            let f = fixture(owner);
            f.add_auth_service(([10, 0, 0, 1], 9001).into());
            f.grant_c_to(owner.kind(), owner.namespace());
            f.reconcile(secondary);
            f.assert_serves_c(false);

            f.remove_auth_service();
            f.reconcile(secondary);
            assert_eq!(f.stored_refs()[0], ("certs".into(), "cert-c".into()));
            f.assert_serves_c(true);

            // The compiler can run before the owner reconciles.
            f.revoke_grant();
            assert_eq!(f.stored_refs()[0], ("certs".into(), "cert-c".into()));
            f.assert_denies_without_certificate();

            let conditions = f.reconcile(secondary);
            f.assert_ref_not_permitted(&conditions);
            f.assert_denies_without_certificate();
        }

        /// A Secret rotated during a compilation cannot give a listener and its
        /// TLSRoute entries different revisions.
        #[test]
        fn one_compilation_reads_each_certificate_once() {
            let store = empty_store();
            let insert = || {
                let pair = pair();
                insert_pair(&store, key("infra", "cert"), &pair);
                pair
            };
            let first = insert();
            let listener = ListenerState {
                tls_cert_refs: vec![("infra".into(), "cert".into())],
                ..make_listener_on_port("https", None, 443)
            };
            let mut certs = ListenerCerts::new(&store);
            let mut get = || certs.get("Gateway", "infra", &listener).pair().unwrap();
            assert!(get().key_pem == first.key);

            let second = insert();
            assert!(get().cert_pem == first.cert && get().key_pem == first.key);
            let next = ListenerCerts::new(&store).get("Gateway", "infra", &listener);
            assert!(next.pair().unwrap().key_pem == second.key);
        }

        #[test]
        fn never_granted_certificate_is_not_compiled() {
            for owner in Owner::ALL {
                let f = fixture(owner);
                let conditions = f.reconcile(false);
                f.assert_ref_not_permitted(&conditions);
                f.assert_denies_without_certificate();
            }
        }

        #[test]
        fn revoked_certificate_is_not_compiled_before_or_after_reconcile() {
            for owner in Owner::ALL {
                check_revocation(owner, false);
            }
        }

        #[test]
        fn revoked_primary_certificate_does_not_promote_secondary() {
            for owner in Owner::ALL {
                check_revocation(owner, true);
            }
        }

        #[test]
        fn grant_to_parent_gateway_does_not_authorize_listener_set() {
            let f = fixture(Owner::ListenerSet);
            f.grant_c_to("Gateway", "infra");
            let conditions = f.reconcile(false);
            f.assert_ref_not_permitted(&conditions);
            f.assert_denies_without_certificate();

            // Listener state from before the grant changed hands.
            f.store
                .listener_sets
                .get_mut(&key("apps", "ls"))
                .unwrap()
                .listeners[0]
                .tls_cert_refs = vec![("certs".into(), "cert-c".into())];
            f.assert_denies_without_certificate();
        }

        #[test]
        fn tls_route_loses_certificate_when_grant_is_revoked() {
            for owner in Owner::ALL {
                check_tls_route_revocation(owner);
            }
        }

        fn check_tls_route_revocation(owner: Owner) {
            let f = fixture(owner);
            let namespace = owner.namespace();
            f.grant_c_to(owner.kind(), namespace);
            let listeners = json!([{
                "name": "tls",
                "port": 8443,
                "protocol": "TLS",
                "hostname": "localhost",
                "tls": {
                    "mode": "Terminate",
                    "certificateRefs": [
                        { "name": "cert-c", "namespace": "certs" },
                        { "name": "cert-d" },
                    ],
                },
            }]);
            let (of_gateway, of_set) = match owner {
                Owner::Gateway => (listeners, None),
                Owner::ListenerSet => (json!([]), Some(listeners)),
            };
            let (gw, _, _) = gateway::evaluate_gateway(
                "gw",
                "infra",
                1,
                "minkgw",
                &serde_json::from_value::<Vec<_>>(of_gateway).unwrap(),
                &GatewayTlsState::default(),
                Some("All".into()),
                None,
                &f.store,
            );
            f.store.gateways.insert(key("infra", "gw"), gw);
            let mut parent_kind = ParentKind::Gateway;
            let mut parent_name = "gw";
            if let Some(listeners) = of_set {
                let ls = serde_json::from_value(json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "ListenerSet",
                    "metadata": { "name": "ls", "namespace": namespace, "generation": 1 },
                    "spec": {
                        "parentRef": { "name": "gw", "namespace": "infra" },
                        "listeners": listeners,
                    },
                }))
                .unwrap();
                let (state, _, _) = listener_set::evaluate_listener_set(&ls, &f.store, None);
                f.store.listener_sets.insert(key(namespace, "ls"), state);
                (parent_kind, parent_name) = (ParentKind::ListenerSet, "ls");
            }
            f.store.tls_routes.insert(
                key(namespace, "route"),
                TLSRouteState {
                    namespace: namespace.into(),
                    hostnames: vec!["localhost".into()],
                    parent_refs: vec![ParentRefState {
                        parent_kind,
                        gateway_namespace: namespace.into(),
                        gateway_name: parent_name.into(),
                        section_name: Some("tls".into()),
                        port: None,
                        accepted: true,
                        resolved_refs: true,
                        reject_reason: None,
                    }],
                    backend_refs: vec![BackendRefState {
                        namespace: namespace.into(),
                        name: "backend".into(),
                        port: 9443,
                        weight: 1,
                        filters: vec![],
                    }],
                    generation: 1,
                    creation_timestamp: None,
                    resolved_reason: "ResolvedRefs".into(),
                },
            );
            for config in f.outputs() {
                let route = &config.tls_passthrough_routes[0];
                assert!(route.cert_pem == f.c.cert && route.key_pem == f.c.key);
            }

            f.revoke_grant();
            for config in f.outputs() {
                assert_eq!(config.tls_passthrough_routes.len(), 1);
                let route = &config.tls_passthrough_routes[0];
                assert_eq!(route.tls_mode, "Terminate");
                assert_eq!(route.backend_service, "backend");
                assert!(route.cert_pem.is_empty() && route.key_pem.is_empty());
                assert!(!route.tls_cert_blocked);
                let bytes = config.encode_to_vec();
                for pair in [&f.c, &f.d] {
                    assert!(!contains(&bytes, &pair.cert) && !contains(&bytes, &pair.key));
                }
            }
        }
    }
}
