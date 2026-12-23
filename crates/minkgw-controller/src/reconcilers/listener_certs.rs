//! Resolution of a listener's `tls.certificateRefs`, shared by the Gateway and
//! ListenerSet reconcilers.

use super::is_reference_allowed;
use crate::gateway_types::{GatewayTLSConfig, SecretObjectReference};
use crate::store::{ConfigStore, NamespacedName};

/// Why a listener's certificate references do not resolve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CertificateRefError {
    /// A cross-namespace reference has no matching ReferenceGrant.
    NotPermitted,
    /// A reference does not name a core Secret holding a usable pair.
    Invalid(String),
}

impl CertificateRefError {
    /// The `ResolvedRefs=False` reason.
    pub(crate) fn reason(&self) -> &'static str {
        match self {
            Self::NotPermitted => "RefNotPermitted",
            Self::Invalid(_) => "InvalidCertificateRef",
        }
    }

    pub(crate) fn message(&self) -> &str {
        match self {
            Self::NotPermitted => {
                "Cross-namespace certificate reference not permitted by ReferenceGrant"
            }
            Self::Invalid(message) => message,
        }
    }
}

/// The certificate references of one listener.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct ListenerCertificates {
    /// `(namespace, name)` of the permitted Secrets before the first reference
    /// that is forbidden or not a core Secret. Dropping only that reference
    /// would promote a later one to primary. A Secret that is missing or
    /// malformed stays here, so the compiler serves it once it is repaired.
    pub(crate) refs: Vec<(String, String)>,
    pub(crate) error: Option<CertificateRefError>,
}

impl ListenerCertificates {
    fn invalid(message: &str) -> Self {
        Self {
            refs: Vec::new(),
            error: Some(CertificateRefError::Invalid(message.to_string())),
        }
    }
}

/// True when `r` names a Secret in the core API group.
pub(crate) fn is_core_secret(r: &SecretObjectReference) -> bool {
    r.group.as_deref().unwrap_or("").is_empty() && r.kind.as_deref().unwrap_or("Secret") == "Secret"
}

/// Resolve the certificates of an HTTPS or TLS listener owned by `owner_kind`
/// in `owner_namespace`. Permission is checked for every reference before the
/// cached verdict of any Secret is used.
pub(crate) fn resolve_listener_certificates(
    tls: Option<&GatewayTLSConfig>,
    owner_kind: &str,
    owner_namespace: &str,
    store: &ConfigStore,
) -> ListenerCertificates {
    let Some(tls) = tls else {
        return ListenerCertificates::invalid("HTTPS/TLS listener requires TLS configuration");
    };
    if tls.mode.as_deref().unwrap_or("Terminate") != "Terminate" {
        return ListenerCertificates::default();
    }
    if tls.certificate_refs.is_empty() {
        return ListenerCertificates::invalid(
            "No certificateRefs specified for Terminate mode listener",
        );
    }

    let mut refs = Vec::with_capacity(tls.certificate_refs.len());
    let mut error = None;
    for r in &tls.certificate_refs {
        if !is_core_secret(r) {
            error = Some(CertificateRefError::Invalid(
                "CertificateRef must reference a core Secret".to_string(),
            ));
            break;
        }
        let namespace = r.namespace.as_deref().unwrap_or(owner_namespace);
        if !is_reference_allowed(
            &store.reference_grants,
            owner_namespace,
            owner_kind,
            namespace,
            "Secret",
            Some(&r.name),
        ) {
            error = Some(CertificateRefError::NotPermitted);
            break;
        }
        refs.push((namespace.to_string(), r.name.clone()));
    }
    let error = error.or_else(|| {
        refs.iter()
            .find_map(|(namespace, name)| certificate_error(store, namespace, name))
    });
    ListenerCertificates { refs, error }
}

fn certificate_error(
    store: &ConfigStore,
    namespace: &str,
    name: &str,
) -> Option<CertificateRefError> {
    let key = NamespacedName {
        namespace: namespace.to_string(),
        name: name.to_string(),
    };
    let message = match store.secrets.get(&key) {
        None => "Referenced Secret not found".to_string(),
        Some(secret) => format!(
            "Referenced Secret contains malformed TLS certificate or key data: {}",
            secret.tls_pair().err()?
        ),
    };
    Some(CertificateRefError::Invalid(message))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::{compile_config, scope_config};
    use crate::gateway_types::ListenerSet;
    use crate::reconcilers::gateway::tests::{TEST_CERT_PEM, TEST_KEY_PEM};
    use crate::reconcilers::{configmap, gateway, listener_set, secret};
    use crate::store::{
        BackendRefState, GatewayClassState, GatewayTlsState, ParentKind, ParentRefState,
        ReferenceGrantFrom, ReferenceGrantState, ReferenceGrantTo, TLSRouteState,
    };
    use crate::test_support::{MISMATCHED_KEY_PEM, malformed_server_pairs};
    use crate::tls::server_pair_validations;
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::Condition;
    use minkgw_types::CompiledConfig;
    use prost::Message;
    use serde_json::{Value, json};

    fn key(namespace: &str, name: &str) -> NamespacedName {
        NamespacedName {
            namespace: namespace.into(),
            name: name.into(),
        }
    }

    /// Gateway `infra/gw` with an HTTPS and a TLS `Terminate` listener and
    /// ListenerSet `apps/ls` with an HTTPS listener. All three reference
    /// `refs`, by default Secret `certs/shared`, which both owners may use.
    struct Fixture {
        store: ConfigStore,
        refs: Value,
        gateway_tls: GatewayTlsState,
    }

    impl Fixture {
        fn new() -> Self {
            let store = ConfigStore::new();
            store.gateway_classes.insert(
                "minkgw".into(),
                GatewayClassState {
                    accepted: true,
                    ..Default::default()
                },
            );
            let from = |kind: &str, namespace: &str| ReferenceGrantFrom {
                group: "gateway.networking.k8s.io".into(),
                kind: kind.into(),
                namespace: namespace.into(),
            };
            store.reference_grants.insert(
                key("certs", "grant"),
                ReferenceGrantState {
                    namespace: "certs".into(),
                    from: vec![from("Gateway", "infra"), from("ListenerSet", "apps")],
                    to: vec![ReferenceGrantTo {
                        group: String::new(),
                        kind: "Secret".into(),
                        name: None,
                    }],
                },
            );
            store.tls_routes.insert(
                key("infra", "route"),
                TLSRouteState {
                    namespace: "infra".into(),
                    hostnames: vec!["tls.example.com".into()],
                    parent_refs: vec![ParentRefState {
                        parent_kind: ParentKind::Gateway,
                        gateway_namespace: "infra".into(),
                        gateway_name: "gw".into(),
                        section_name: Some("tls".into()),
                        port: None,
                        accepted: true,
                        resolved_refs: true,
                        reject_reason: None,
                    }],
                    backend_refs: vec![BackendRefState {
                        namespace: "infra".into(),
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
            Self {
                store,
                refs: json!([{ "name": "shared", "namespace": "certs" }]),
                gateway_tls: GatewayTlsState::default(),
            }
        }

        /// Deliver Secret `certs/shared` to its reconciler.
        fn apply_secret(&self, fields: Value) {
            let mut object = json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": { "name": "shared", "namespace": "certs" },
            });
            let target = object.as_object_mut().unwrap();
            target.extend(fields.as_object().unwrap().clone());
            secret::reconcile_inner(&serde_json::from_value(object).unwrap(), &self.store).unwrap();
        }

        fn apply_pair(&self, cert: &str, key: &str) {
            self.apply_secret(json!({ "stringData": { "tls.crt": cert, "tls.key": key } }));
        }

        fn listener(&self, name: &str, port: u16, protocol: &str) -> Value {
            json!({
                "name": name,
                "port": port,
                "protocol": protocol,
                "hostname": format!("{name}.example.com"),
                "tls": { "mode": "Terminate", "certificateRefs": self.refs },
            })
        }

        /// Reconcile both owners. Returns each listener's conditions.
        fn reconcile_owners(&self) -> Vec<(String, Vec<Condition>)> {
            let mut conditions = self.reconcile_gateway();
            conditions.extend(self.reconcile_listener_set());
            conditions
        }

        /// Reconcile the Gateway against `gateway_tls`.
        fn reconcile_gateway(&self) -> Vec<(String, Vec<Condition>)> {
            let listeners = serde_json::from_value::<Vec<crate::gateway_types::Listener>>(json!([
                self.listener("https", 443, "HTTPS"),
                self.listener("tls", 8443, "TLS"),
            ]))
            .unwrap();
            let (gw, conditions, _) = gateway::evaluate_gateway(
                "gw",
                "infra",
                1,
                "minkgw",
                &listeners,
                &self.gateway_tls,
                Some("All".into()),
                vec![],
                &self.store,
            );
            self.store.gateways.insert(key("infra", "gw"), gw);
            self.store
                .gateway_tls
                .insert(key("infra", "gw"), self.gateway_tls.clone());
            conditions
                .into_iter()
                .map(|(name, conditions, _)| (name, conditions))
                .collect()
        }

        fn reconcile_listener_set(&self) -> Vec<(String, Vec<Condition>)> {
            let ls: ListenerSet = serde_json::from_value(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "ListenerSet",
                "metadata": { "name": "ls", "namespace": "apps", "generation": 1 },
                "spec": {
                    "parentRef": { "name": "gw", "namespace": "infra" },
                    "listeners": [self.listener("ls-https", 444, "HTTPS")],
                },
            }))
            .unwrap();
            let (state, _, conditions) =
                listener_set::evaluate_listener_set(&ls, &self.store, &Default::default());
            self.store.listener_sets.insert(key("apps", "ls"), state);
            conditions
                .into_iter()
                .map(|(name, conditions, _)| (name, conditions))
                .collect()
        }

        fn stored_refs(&self) -> Vec<Vec<(String, String)>> {
            let gw = self.store.gateways.get(&key("infra", "gw")).unwrap();
            let ls = self.store.listener_sets.get(&key("apps", "ls")).unwrap();
            gw.listeners
                .iter()
                .chain(&ls.listeners)
                .map(|l| l.tls_cert_refs.clone())
                .collect()
        }

        /// The full config and the Gateway's slice. Every listener and the
        /// TLSRoute entry are present. Only the HTTPS listeners may carry the
        /// blocked marker, as `blocked` says.
        fn outputs(&self, blocked: bool) -> [CompiledConfig; 2] {
            let full = compile_config(&self.store);
            let slice = scope_config(&full, "infra", "gw");
            for config in [&full, &slice] {
                let mut listeners: Vec<_> = config
                    .listeners
                    .iter()
                    .map(|l| (l.port, l.hostname.as_str(), l.tls_cert_blocked))
                    .collect();
                listeners.sort_unstable();
                assert_eq!(
                    listeners,
                    [
                        (443, "https.example.com", blocked),
                        (444, "ls-https.example.com", blocked),
                        (8443, "tls.example.com", false),
                    ]
                );
                let [route] = config.tls_passthrough_routes.as_slice() else {
                    panic!("one TLSRoute entry");
                };
                assert_eq!(route.tls_mode, "Terminate");
                assert_eq!(route.sni_hostnames, ["tls.example.com"]);
                assert_eq!(route.listener_port, 8443);
                assert_eq!(route.backend_service, "backend");
                assert!(!route.tls_cert_blocked);
            }
            [full, slice]
        }

        // Plain `assert!`s below, so a failure never prints key material.
        fn assert_serves_test_pair(&self) {
            for config in self.outputs(false) {
                for listener in &config.listeners {
                    let served = listener.tls_cert_ref.as_ref().expect("certificate");
                    assert!(served.cert_pem == TEST_CERT_PEM && served.key_pem == TEST_KEY_PEM);
                }
                let route = &config.tls_passthrough_routes[0];
                assert!(route.cert_pem == TEST_CERT_PEM && route.key_pem == TEST_KEY_PEM);
            }
        }

        /// `blocked`: the HTTPS hostnames are denied, not just uncertified.
        fn assert_serves_nothing(&self, blocked: bool) {
            for config in self.outputs(blocked) {
                assert!(config.listeners.iter().all(|l| l.tls_cert_ref.is_none()));
                let route = &config.tls_passthrough_routes[0];
                assert!(route.cert_pem.is_empty() && route.key_pem.is_empty());
                let bytes = config.encode_to_vec();
                for pem in [TEST_CERT_PEM, TEST_KEY_PEM, MISMATCHED_KEY_PEM] {
                    assert!(!bytes.windows(pem.len()).any(|w| w == pem.as_bytes()));
                }
            }
        }
    }

    fn assert_conditions(
        conditions: &[(String, Vec<Condition>)],
        resolved: (&str, &str),
        message: &str,
    ) {
        assert_eq!(conditions.len(), 3);
        for (name, conditions) in conditions {
            let get = |type_: &str| conditions.iter().find(|c| c.type_ == type_).unwrap();
            assert_eq!(get("Accepted").status, "True", "{name}");
            let refs = get("ResolvedRefs");
            assert_eq!(
                (refs.status.as_str(), refs.reason.as_str()),
                resolved,
                "{name}"
            );
            assert!(refs.message.contains(message), "{name}: {}", refs.message);
            if resolved.0 == "False" {
                assert_eq!(get("Programmed").status, "False", "{name}");
                assert_ne!(get("Programmed").reason, "Accepted", "{name}");
            }
        }
    }

    const RESOLVED: (&str, &str) = ("True", "ResolvedRefs");
    const INVALID: (&str, &str) = ("False", "InvalidCertificateRef");

    #[test]
    fn each_pair_is_validated_once_per_change() {
        let f = Fixture::new();
        let count = |change: &dyn Fn()| {
            let before = server_pair_validations();
            change();
            server_pair_validations() - before
        };
        let use_everywhere = || {
            f.reconcile_owners();
            compile_config(&f.store);
        };
        let pair = |cert: &str, key: &str| json!({ "tls.crt": cert, "tls.key": key });

        // The Secret arrives before its listeners.
        let valid = pair(TEST_CERT_PEM, TEST_KEY_PEM);
        assert_eq!(count(&|| f.apply_secret(json!({ "stringData": valid }))), 1);
        assert_eq!(count(&use_everywhere), 0);
        f.assert_serves_test_pair();

        let labelled = json!({
            "metadata": { "name": "shared", "namespace": "certs", "labels": { "a": "b" } },
            "stringData": valid,
        });
        assert_eq!(count(&|| f.apply_secret(labelled.clone())), 0);
        let mut extra = valid.clone();
        extra["ca.crt"] = json!("unrelated");
        assert_eq!(count(&|| f.apply_secret(json!({ "stringData": extra }))), 0);

        // `stringData` overrides `data` before the comparison.
        let overridden = json!({ "data": { "tls.key": "eA==" }, "stringData": valid });
        assert_eq!(count(&|| f.apply_secret(overridden.clone())), 0);

        let new_key = pair(TEST_CERT_PEM, MISMATCHED_KEY_PEM);
        assert_eq!(
            count(&|| f.apply_secret(json!({ "stringData": new_key }))),
            1
        );
        let new_cert = pair("garbage", MISMATCHED_KEY_PEM);
        assert_eq!(
            count(&|| f.apply_secret(json!({ "stringData": new_cert }))),
            1
        );
        assert_eq!(count(&use_everywhere), 0);

        let incomplete = json!({ "stringData": { "tls.crt": TEST_CERT_PEM } });
        assert_eq!(count(&|| f.apply_secret(incomplete.clone())), 0);
        let not_utf8 = json!({
            "data": { "tls.key": "/w==" },
            "stringData": { "tls.crt": TEST_CERT_PEM },
        });
        assert_eq!(count(&|| f.apply_secret(not_utf8.clone())), 0);
        assert_eq!(count(&use_everywhere), 0);

        // The verdict is evicted with the Secret.
        f.store.evict_secret(&key("certs", "shared"));
        assert_eq!(count(&|| f.apply_secret(json!({ "stringData": valid }))), 1);

        let config_map = serde_json::from_value(json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": { "name": "shared", "namespace": "certs" },
            "data": valid,
        }))
        .unwrap();
        assert_eq!(
            count(&|| configmap::reconcile_configmap_inner(&config_map, &f.store).unwrap()),
            0
        );
        let stored = f.store.config_maps.get(&key("certs", "shared")).unwrap();
        assert!(stored.tls_pair().is_err());
    }

    /// The compiler must use the current verdict whether it runs before or
    /// after the owners reconcile, for the fault as well as for the repair.
    #[test]
    fn malformed_pair_is_withheld_until_repaired() {
        let f = Fixture::new();
        for (fault, cert, private_key) in malformed_server_pairs() {
            f.apply_pair(TEST_CERT_PEM, TEST_KEY_PEM);
            assert_conditions(&f.reconcile_owners(), RESOLVED, "");
            f.assert_serves_test_pair();

            f.apply_pair(&cert, private_key);
            f.assert_serves_nothing(true);
            let conditions = f.reconcile_owners();
            assert_conditions(&conditions, INVALID, "malformed TLS certificate or key");
            assert!(
                f.stored_refs()
                    .iter()
                    .all(|refs| *refs == [("certs".to_string(), "shared".to_string())]),
                "{fault}: the primary reference stays"
            );
            f.assert_serves_nothing(true);

            f.apply_pair(TEST_CERT_PEM, TEST_KEY_PEM);
            f.assert_serves_test_pair();
        }

        f.apply_secret(json!({ "stringData": { "tls.crt": TEST_CERT_PEM } }));
        f.assert_serves_nothing(true);
        assert_conditions(&f.reconcile_owners(), INVALID, "both required");
    }

    /// Without a usable client CA an HTTPS listener stays rejected, whatever
    /// happens to its server key.
    #[test]
    fn missing_client_ca_rejects_listeners_whatever_the_server_key() {
        let mut f = Fixture::new();
        f.gateway_tls.frontend_default = Some(crate::store::ClientValidationOutcome::Invalid {
            mode: "AllowValidOnly".into(),
            reason: "InvalidCACertificateRef".into(),
            message: "client CA is gone".into(),
        });
        for (state, private_key) in [
            ("valid", TEST_KEY_PEM),
            ("mismatched", MISMATCHED_KEY_PEM),
            ("repaired", TEST_KEY_PEM),
        ] {
            f.apply_pair(TEST_CERT_PEM, private_key);
            for (name, conditions) in f.reconcile_owners() {
                if name == "tls" {
                    continue; // Client validation applies to HTTPS only.
                }
                let get = |type_: &str| conditions.iter().find(|c| c.type_ == type_).unwrap();
                let accepted = get("Accepted");
                assert_eq!(
                    (accepted.status.as_str(), accepted.reason.as_str()),
                    ("False", "NoValidCACertificate"),
                    "{state}: {name}"
                );
                assert_eq!(get("ResolvedRefs").status, "False", "{state}: {name}");
                assert_eq!(get("Programmed").status, "False", "{state}: {name}");
                if name == "https" {
                    let expected = if state == "mismatched" {
                        "InvalidCertificateRef"
                    } else {
                        "InvalidCACertificateRef"
                    };
                    assert_eq!(get("ResolvedRefs").reason, expected, "{state}");
                }
            }
            let config = compile_config(&f.store);
            assert!(
                config.listeners.iter().all(|l| l.protocol != "HTTPS"),
                "{state}"
            );
        }
    }

    #[test]
    fn certificate_of_a_late_secret_is_served_before_owners_reconcile() {
        let f = Fixture::new();
        assert_conditions(&f.reconcile_owners(), INVALID, "Secret not found");
        f.assert_serves_nothing(false);
        f.apply_pair(TEST_CERT_PEM, TEST_KEY_PEM);
        f.assert_serves_test_pair();
        assert_conditions(&f.reconcile_owners(), RESOLVED, "");

        f.store.evict_secret(&key("certs", "shared"));
        f.assert_serves_nothing(false);
        assert_conditions(&f.reconcile_owners(), INVALID, "Secret not found");
    }

    /// A permitted but malformed Secret denies its hostname; without permission
    /// the verdict must not be used, not even to deny.
    #[test]
    fn revoked_grant_withdraws_the_blocked_marker() {
        let f = Fixture::new();
        f.apply_pair(TEST_CERT_PEM, MISMATCHED_KEY_PEM);
        f.reconcile_owners();
        f.assert_serves_nothing(true);
        f.store.reference_grants.remove(&key("certs", "grant"));
        f.assert_serves_nothing(false);
    }

    /// The HTTPS listeners a compilation retains, as `(name, has certificate,
    /// number of CAs)`; all of them must keep the strict policy.
    fn https_listeners(f: &Fixture) -> Vec<(String, bool, usize)> {
        let full = compile_config(&f.store);
        let slice = scope_config(&full, "infra", "gw");
        let [full, slice] = [full, slice].map(|config| {
            let mut listeners: Vec<_> = config
                .listeners
                .iter()
                .filter(|l| l.protocol == "HTTPS")
                .map(|l| {
                    let policy = l.client_validation.as_ref().expect("policy");
                    assert_eq!(policy.mode, "AllowValidOnly");
                    let has_cert = l.tls_cert_ref.is_some();
                    (l.name.clone(), has_cert, policy.ca_cert_pems.len())
                })
                .collect();
            listeners.sort_unstable();
            listeners
        });
        assert_eq!(full, slice);
        full
    }

    /// MIP-0004 "Removing the last client CA": until its owner reconciles, a
    /// listener keeps `AllowValidOnly` with an empty CA list. The order in which
    /// the CA and the server certificate go does not matter.
    #[test]
    fn listeners_without_a_client_ca_keep_their_policy_until_withdrawn() {
        let ca = key("infra", "client-ca");
        let resolve = |f: &mut Fixture| {
            let validation = serde_json::from_value(json!({
                "caCertificateRefs": [{ "group": "", "kind": "ConfigMap", "name": "client-ca" }],
            }))
            .unwrap();
            f.gateway_tls.frontend_default = Some(gateway::resolve_frontend_validation(
                &validation,
                "infra",
                &f.store,
            ));
            // The Gateway reconciler stores this before the listeners' state.
            f.store
                .gateway_tls
                .insert(key("infra", "gw"), f.gateway_tls.clone());
        };
        let apply_ca = |f: &Fixture| {
            let config_map = serde_json::from_value(json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": { "name": "client-ca", "namespace": "infra" },
                "data": { "ca.crt": TEST_CERT_PEM },
            }))
            .unwrap();
            configmap::reconcile_configmap_inner(&config_map, &f.store).unwrap();
        };
        let both = |has_cert: bool, cas: usize| {
            ["https", "ls-https"].map(|name| (name.to_string(), has_cert, cas))
        };
        let condition = |conditions: &[(String, Vec<Condition>)], name: &str, type_: &str| {
            let (_, conditions) = conditions.iter().find(|(n, _)| n == name).unwrap();
            let c = conditions.iter().find(|c| c.type_ == type_).unwrap();
            (c.status.clone(), c.reason.clone())
        };
        let no_ca = ("False".to_string(), "NoValidCACertificate".to_string());

        for deletions in [&["ca"][..], &["ca", "cert"], &["cert", "ca"]] {
            let mut f = Fixture::new();
            f.apply_pair(TEST_CERT_PEM, TEST_KEY_PEM);
            apply_ca(&f);
            resolve(&mut f);
            assert_conditions(&f.reconcile_owners(), RESOLVED, "");
            assert_eq!(https_listeners(&f), both(true, 1));

            let (mut has_cert, mut cas) = (true, 1);
            for deletion in deletions {
                if *deletion == "ca" {
                    f.store.config_maps.remove(&ca);
                    cas = 0;
                } else {
                    f.store.evict_secret(&key("certs", "shared"));
                    has_cert = false;
                }
                assert_eq!(https_listeners(&f), both(has_cert, cas), "{deletions:?}");
            }

            resolve(&mut f);
            assert_eq!(https_listeners(&f), both(has_cert, 0), "{deletions:?}");
            let conditions = f.reconcile_gateway();
            assert_eq!(condition(&conditions, "https", "Accepted"), no_ca);
            assert_eq!(condition(&conditions, "https", "ResolvedRefs").0, "False");
            assert_eq!(condition(&conditions, "tls", "Accepted").0, "True");
            assert_eq!(
                https_listeners(&f),
                [("ls-https".to_string(), has_cert, 0)],
                "{deletions:?}: the ListenerSet has not reconciled"
            );
            let conditions = f.reconcile_listener_set();
            assert_eq!(condition(&conditions, "ls-https", "Accepted"), no_ca);
            assert_eq!(
                condition(&conditions, "ls-https", "ResolvedRefs").0,
                "False"
            );
            assert_eq!(https_listeners(&f), [], "{deletions:?}");

            f.apply_pair(TEST_CERT_PEM, TEST_KEY_PEM);
            apply_ca(&f);
            resolve(&mut f);
            assert_conditions(&f.reconcile_owners(), RESOLVED, "");
            assert_eq!(https_listeners(&f), both(true, 1));
        }
    }

    /// Only core Secrets are certificates, even when a valid Secret has the
    /// same name, and a later reference is never promoted.
    #[test]
    fn unsupported_certificate_ref_group_or_kind_is_rejected() {
        let mut f = Fixture::new();
        f.apply_pair(TEST_CERT_PEM, TEST_KEY_PEM);
        let valid = json!({ "name": "shared", "namespace": "certs" });
        for (field, value) in [("group", "example.com"), ("kind", "ConfigMap")] {
            let mut unsupported = valid.clone();
            unsupported[field] = json!(value);
            f.refs = json!([unsupported, valid]);
            assert_conditions(
                &f.reconcile_owners(),
                INVALID,
                "must reference a core Secret",
            );
            assert!(f.stored_refs().iter().all(Vec::is_empty), "{field}");
            f.assert_serves_nothing(false);

            f.refs = json!([valid, unsupported]);
            assert_conditions(
                &f.reconcile_owners(),
                INVALID,
                "must reference a core Secret",
            );
            f.assert_serves_test_pair();
        }
        f.refs = json!([{ "name": "shared", "namespace": "certs", "group": "", "kind": "Secret" }]);
        assert_conditions(&f.reconcile_owners(), RESOLVED, "");
    }

    /// A forbidden reference is reported even after a malformed one.
    #[test]
    fn permission_is_checked_before_the_verdict() {
        let mut f = Fixture::new();
        f.apply_pair(TEST_CERT_PEM, MISMATCHED_KEY_PEM);
        f.refs = json!([
            { "name": "shared", "namespace": "certs" },
            { "name": "shared", "namespace": "elsewhere" },
        ]);
        for (name, conditions) in f.reconcile_owners() {
            let refs = conditions
                .iter()
                .find(|c| c.type_ == "ResolvedRefs")
                .unwrap();
            assert_eq!(refs.reason, "RefNotPermitted", "{name}");
        }
    }

    #[test]
    fn listener_without_certificate_refs_is_invalid() {
        let store = ConfigStore::new();
        let resolve = |tls: Option<Value>| {
            let tls = tls.map(|t| serde_json::from_value(t).unwrap());
            resolve_listener_certificates(tls.as_ref(), "ListenerSet", "apps", &store).error
        };
        assert!(matches!(
            resolve(None),
            Some(CertificateRefError::Invalid(_))
        ));
        assert!(matches!(
            resolve(Some(json!({ "mode": "Terminate" }))),
            Some(CertificateRefError::Invalid(_))
        ));
        assert_eq!(resolve(Some(json!({ "mode": "Passthrough" }))), None);
    }
}
