use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::Instant;

use serde_json::{Value, json};

use super::api_server::{
    ApiFault, Cluster, Kind, ObjKey, canonical_observable_status, clean_for_oracle,
    eq_without_rv_and_managed, model_uid,
};
use super::checker::{
    Outcome, Report, assert_converges, check, check_reduced, check_sim, check_sim_with_mode,
};
use super::explorer::{
    ExploreResult, MAX_STATES, ReductionMode, budget, explore_with_mode, replay,
};
use super::mutations;
use super::scheduler::{Harness, Sim, Step, finished_rollout};
use super::world::{
    ATTACH_ROUTE, BUMP_ROUTE_WEIGHT, DETACH_ROUTE, L4Kind, UserAction, World, gateway_object,
    gw_key, route_key, route_object, service_object, svc_key,
};
use crate::reconcilers::provisioner::ServiceReplacementState;
use crate::store::{AppliedState, NamespacedName, PendingLkgCleanup};

fn settled_world_in(
    h: &Harness,
    world: World,
    objects: &[(super::api_server::ObjKey, Value)],
    user_budget: u8,
) -> Sim {
    let mut cluster = Cluster::default();
    for (key, obj) in objects {
        cluster.put(key.clone(), obj.clone());
    }
    let mut sim = Sim::starting_in(Arc::new(world), &cluster.objects, 0, true);
    sim.cluster.incarnations = cluster.incarnations;
    sim.run_to_rest(h);
    sim.user_budget = user_budget;
    sim
}

fn settled_world(
    h: &Harness,
    objects: &[(super::api_server::ObjKey, Value)],
    user_budget: u8,
) -> Sim {
    settled_world_in(h, World::tcp(), objects, user_budget)
}

fn settled_world_without_endpoint_slice(
    h: &Harness,
    objects: &[(super::api_server::ObjKey, Value)],
    user_budget: u8,
) -> Sim {
    settled_world_in(h, World::tcp_without_endpoint_slice(), objects, user_budget)
}

#[test]
fn digest_merges_equivalent_rv_order_and_distinguishes_stale_cache() {
    let mut obj_a = gateway_object();
    obj_a["metadata"]["resourceVersion"] = json!("10");
    let mut obj_b = gateway_object();
    obj_b["metadata"]["resourceVersion"] = json!("99");
    let obj_a = Arc::new(obj_a);
    let obj_b = Arc::new(obj_b);

    let mut s1 = Sim::starting_on(&BTreeMap::from([(gw_key(), Arc::clone(&obj_a))]), 0);
    let mut s2 = Sim::starting_on(&BTreeMap::from([(gw_key(), Arc::clone(&obj_b))]), 0);
    let s1_store = Arc::clone(&s1.store);
    s1.kind_mut(Kind::Gateway).deliver(
        ("infra".into(), "gw".into()),
        Some(Arc::clone(&obj_a)),
        &s1_store,
    );
    let s2_store = Arc::clone(&s2.store);
    s2.kind_mut(Kind::Gateway)
        .deliver(("infra".into(), "gw".into()), Some(obj_b), &s2_store);
    assert_eq!(
        s1.digest(),
        s2.digest(),
        "same relative RV order must share digest"
    );

    // Stale reflector cache (RV 10 vs server RV 99) must NOT share digest.
    let mut s3 = Sim::starting_on(&BTreeMap::from([(gw_key(), Arc::new(gateway_object()))]), 0);
    Arc::make_mut(s3.cluster.objects.get_mut(&gw_key()).unwrap())["metadata"]["resourceVersion"] =
        json!("99");
    let s3_store = Arc::clone(&s3.store);
    s3.kind_mut(Kind::Gateway)
        .deliver(("infra".into(), "gw".into()), Some(obj_a), &s3_store);
    assert_ne!(
        s2.digest(),
        s3.digest(),
        "stale cache RV must stay distinct"
    );
}

#[test]
fn digest_distinguishes_uid_incarnations_while_budget_allows_create() {
    let h = Harness::new();
    let mut a = Sim::starting_on(&BTreeMap::new(), 3);
    let mut b = Sim::starting_on(&BTreeMap::new(), 3);

    a.apply(&Step::User(UserAction::create(gw_key())), &h);
    a.apply(&Step::User(UserAction::delete(gw_key())), &h);
    a.run_to_rest(&h);

    b.apply(&Step::User(UserAction::create(svc_key())), &h);
    b.apply(&Step::User(UserAction::delete(svc_key())), &h);
    b.run_to_rest(&h);

    assert_eq!(a.user_budget, 1);
    assert_eq!(b.user_budget, 1);
    assert_ne!(
        a.digest(),
        b.digest(),
        "UID incarnations must stay distinct while CreateGateway can still run"
    );

    let mut a_rest = a.fork();
    let mut b_rest = b.fork();
    a_rest.user_budget = 0;
    b_rest.user_budget = 0;
    assert_eq!(
        a_rest.digest(),
        b_rest.digest(),
        "exhausted budget states should still merge"
    );

    a.apply(&Step::User(UserAction::create(gw_key())), &h);
    b.apply(&Step::User(UserAction::create(gw_key())), &h);
    assert_eq!(
        a.cluster.objects[&gw_key()]["metadata"]["uid"],
        model_uid(&gw_key(), 2)
    );
    assert_eq!(
        b.cluster.objects[&gw_key()]["metadata"]["uid"],
        model_uid(&gw_key(), 1)
    );
}

/// Two histories that merge must stay merged: the provisioned objects of a
/// Gateway's second incarnation must not inherit UID counters from objects its
/// first incarnation provisioned (or did not get to provision).
#[test]
fn recreated_gateway_provisions_the_same_objects_whatever_its_predecessor_provisioned() {
    let h = Harness::new();
    let mut never_provisioned = Sim::starting_on(&BTreeMap::new(), 3);
    never_provisioned.apply(&Step::User(UserAction::create(gw_key())), &h);
    never_provisioned.apply(&Step::User(UserAction::delete(gw_key())), &h);
    never_provisioned.run_to_rest(&h);

    let mut provisioned = Sim::starting_on(&BTreeMap::new(), 3);
    provisioned.apply(&Step::User(UserAction::create(gw_key())), &h);
    provisioned.run_to_rest(&h);
    assert!(
        provisioned
            .cluster
            .objects
            .values()
            .any(|o| super::api_server::is_provisioned(o)),
        "the first incarnation provisions its dataplane"
    );
    provisioned.apply(&Step::User(UserAction::delete(gw_key())), &h);
    provisioned.run_to_rest(&h);
    assert_eq!(never_provisioned.digest(), provisioned.digest());

    for sim in [&mut never_provisioned, &mut provisioned] {
        sim.apply(&Step::User(UserAction::create(gw_key())), &h);
        sim.run_to_rest(&h);
    }
    let uids = |sim: &Sim| -> Vec<(super::api_server::ObjKey, Value)> {
        sim.cluster
            .objects
            .iter()
            .map(|(k, o)| (k.clone(), o["metadata"]["uid"].clone()))
            .collect()
    };
    assert_eq!(uids(&never_provisioned), uids(&provisioned));
    assert_eq!(never_provisioned.digest(), provisioned.digest());
}

#[test]
fn cold_start_never_reuses_the_uid_of_a_model_created_object() {
    let h = Harness::new();
    let mut cluster = Cluster::default();
    cluster.put(gw_key(), gateway_object());
    let mut sim = Sim::starting_on(&cluster.objects, 2);
    sim.apply(&Step::User(UserAction::delete(gw_key())), &h);
    sim.apply(&Step::User(UserAction::create(gw_key())), &h);
    assert_eq!(
        sim.cluster.objects[&gw_key()]["metadata"]["uid"],
        model_uid(&gw_key(), 2)
    );
}

/// Found in review of #55: user actions wrote objects as given, so a template
/// kept its status and an edit could erase the stored one.
#[test]
fn user_actions_write_through_the_main_resource() {
    let h = Harness::new();
    let mut world = World::tcp();
    let mut template = gateway_object();
    template["status"] = json!({"conditions": ["from the template"]});
    world.templates.insert(gw_key(), template);
    world.edits.insert(
        (gw_key(), Arc::from("label")),
        json!({"metadata": {"labels": {"x": "y"}}, "status": null}),
    );
    let mut sim = Sim::starting_in(Arc::new(world), &BTreeMap::new(), 2, true);

    sim.apply(&Step::User(UserAction::create(gw_key())), &h);
    assert!(sim.cluster.objects[&gw_key()].get("status").is_none());

    let (code, _) = sim.cluster.handle(
        &http::Method::PATCH,
        "/apis/gateway.networking.k8s.io/v1/namespaces/infra/gateways/gw/status",
        br#"{"status": {"conditions": ["stored"]}}"#,
    );
    assert_eq!(code, 200);
    sim.apply(&Step::User(UserAction::edit(gw_key(), "label")), &h);
    let gw = &sim.cluster.objects[&gw_key()];
    assert_eq!(gw["metadata"]["labels"]["x"], "y");
    assert_eq!(gw["status"]["conditions"], json!(["stored"]));
}

#[test]
fn cluster_put_does_not_drop_timestamp_only_writes() {
    let mut cluster = Cluster::default();
    let mut obj = route_object();
    obj["status"] = json!({
        "parents": [{
            "parentRef": {"name": "gw", "namespace": "infra"},
            "controllerName": crate::reconcilers::CONTROLLER_NAME,
            "conditions": [{
                "type": "Accepted", "status": "True", "reason": "Accepted",
                "message": "ok", "observedGeneration": 1,
                "lastTransitionTime": "2026-01-01T00:00:01Z"
            }]
        }]
    });
    cluster.put(route_key(), obj.clone());
    let rv_after_first = cluster.rv;

    // Identical except managedFields and resourceVersion -> dropped as no-op.
    let mut noop = (*cluster.objects[&route_key()]).clone();
    noop["metadata"]["resourceVersion"] = json!("999");
    noop["metadata"]["managedFields"] = json!([{"manager": "minkgw"}]);
    assert!(eq_without_rv_and_managed(
        &cluster.objects[&route_key()],
        &noop
    ));
    cluster.put(route_key(), noop);
    assert_eq!(cluster.rv, rv_after_first);

    // Differing ONLY in lastTransitionTime -> MUST NOT be dropped.
    let mut ts_changed = (*cluster.objects[&route_key()]).clone();
    ts_changed["status"]["parents"][0]["conditions"][0]["lastTransitionTime"] =
        json!("2026-01-01T00:00:02Z");
    assert!(!eq_without_rv_and_managed(
        &cluster.objects[&route_key()],
        &ts_changed
    ));
    cluster.put(route_key(), ts_changed);
    assert_eq!(cluster.rv, rv_after_first + 1);
}

#[test]
fn clean_for_oracle_removes_our_outputs_and_preserves_foreign_and_recovery_evidence() {
    let mut gw = gateway_object();
    gw["metadata"]["uid"] = json!("gw-uid-1");
    gw["status"] = json!({"conditions": [{"type": "Accepted", "status": "True"}]});

    let mut shared_route = route_object();
    shared_route["metadata"]["uid"] = json!("rt-uid-1");
    shared_route["status"] = json!({
        "parents": [
            {
                "parentRef": {"name": "foreign-gw"},
                "controllerName": "foreign.example/ctrl",
                "conditions": [{
                    "type": "Accepted", "status": "True", "reason": "Accepted",
                    "message": "foreign", "observedGeneration": 1,
                    "lastTransitionTime": "2025-01-01T00:00:00Z"
                }]
            },
            {
                "parentRef": {"name": "gw", "namespace": "infra"},
                "controllerName": crate::reconcilers::CONTROLLER_NAME,
                "conditions": [{
                    "type": "Accepted", "status": "True", "reason": "Accepted",
                    "message": "ours", "observedGeneration": 1,
                    "lastTransitionTime": "2026-01-01T00:00:01Z"
                }]
            }
        ]
    });

    let mut ours_only_route = route_object();
    ours_only_route["metadata"]["name"] = json!("r-ours");
    ours_only_route["status"] = json!({
        "parents": [{
            "parentRef": {"name": "gw", "namespace": "infra"},
            "controllerName": crate::reconcilers::CONTROLLER_NAME,
            "conditions": []
        }]
    });
    let ours_only_key = ("tcproutes".into(), "apps".into(), "r-ours".into());

    let prov_svc_key = ("services".into(), "infra".into(), "minkgw-gw".into());
    let prov_svc = json!({
        "apiVersion": "v1", "kind": "Service",
        "metadata": {
            "name": "minkgw-gw", "namespace": "infra", "uid": "svc-uid-1",
            "labels": {"app.kubernetes.io/managed-by": "minkgw"},
            "ownerReferences": [{"kind": "Gateway", "name": "gw", "uid": "gw-uid-1"}]
        },
        "spec": {"ports": [{"port": 9000}]}
    });

    let dep_key = ("deployments".into(), "infra".into(), "minkgw-gw".into());
    let dep = json!({
        "apiVersion": "apps/v1", "kind": "Deployment",
        "metadata": {
            "name": "minkgw-gw", "namespace": "infra", "uid": "dep-uid-1",
            "labels": {"app.kubernetes.io/managed-by": "minkgw"},
            "ownerReferences": [{"kind": "Gateway", "name": "gw", "uid": "gw-uid-1"}],
            "deletionTimestamp": "2026-01-01T00:00:00Z",
            "annotations": {"transient": "drop"}
        },
        "spec": {"replicas": 2}
    });

    let derived_eps_key = (
        "endpointslices".into(),
        "infra".into(),
        "minkgw-gw-eps".into(),
    );
    let derived_eps = json!({
        "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice",
        "metadata": {
            "name": "minkgw-gw-eps", "namespace": "infra", "uid": "eps-uid-1",
            "labels": {"kubernetes.io/service-name": "minkgw-gw"},
            "ownerReferences": [{"kind": "Service", "name": "minkgw-gw", "uid": "svc-uid-1", "controller": true}]
        }
    });
    let user_eps_key = ("endpointslices".into(), "apps".into(), "backend-eps".into());
    let user_eps = json!({
        "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice",
        "metadata": {
            "name": "backend-eps", "namespace": "apps", "uid": "eps-uid-2",
            "labels": {"kubernetes.io/service-name": "backend"},
            "ownerReferences": [{"kind": "Service", "name": "backend", "uid": "backend-svc-uid", "controller": true}]
        }
    });

    let objects = BTreeMap::from([
        (gw_key(), Arc::new(gw)),
        (route_key(), Arc::new(shared_route)),
        (ours_only_key.clone(), Arc::new(ours_only_route)),
        (prov_svc_key.clone(), Arc::new(prov_svc)),
        (dep_key.clone(), Arc::new(dep)),
        (derived_eps_key.clone(), Arc::new(derived_eps)),
        (user_eps_key.clone(), Arc::new(user_eps)),
    ]);
    let cleaned = clean_for_oracle(
        &objects,
        &BTreeSet::from(["minkgw".to_string()]),
        &BTreeSet::from([dep_key.clone()]),
    );

    assert!(cleaned[&gw_key()].get("status").is_none());
    assert_eq!(cleaned[&gw_key()]["metadata"]["uid"], "gw-uid-1");
    let shared_parents = cleaned[&route_key()]["status"]["parents"]
        .as_array()
        .unwrap();
    assert_eq!(shared_parents.len(), 1);
    assert_eq!(shared_parents[0]["controllerName"], "foreign.example/ctrl");
    assert!(cleaned[&ours_only_key].get("status").is_none());
    assert!(!cleaned.contains_key(&prov_svc_key));
    assert!(
        !cleaned.contains_key(&derived_eps_key),
        "EndpointSlice derived from a dropped provisioned Service must be dropped"
    );
    assert!(
        cleaned.contains_key(&user_eps_key),
        "EndpointSlice owned by a non-provisioned Service must be preserved"
    );
    let cleaned_dep = &cleaned[&dep_key];
    assert_eq!(cleaned_dep["metadata"]["uid"], "dep-uid-1");
    assert!(cleaned_dep.get("spec").is_none());
    assert_eq!(
        cleaned_dep["metadata"]["deletionTimestamp"],
        "2026-01-01T00:00:00Z"
    );
    assert!(cleaned_dep["metadata"].get("annotations").is_none());
}

#[test]
fn observable_detects_mutations_to_every_component() {
    let h = Harness::new();
    let base_sim = settled_world(
        &h,
        &[
            (gw_key(), gateway_object()),
            (route_key(), route_object()),
            (svc_key(), service_object()),
        ],
        0,
    );
    let baseline = base_sim.observable();

    let assert_mutated = |label: &str, f: &dyn Fn(&mut Sim)| {
        let mut mutated = base_sim.fork();
        f(&mut mutated);
        assert_ne!(
            mutated.observable(),
            baseline,
            "observable must detect mutation to {label}"
        );
    };

    assert_mutated("Gateway.status.listeners[].attachedRoutes", &|s| {
        let gw = Arc::make_mut(s.cluster.objects.get_mut(&gw_key()).unwrap());
        gw["status"]["listeners"][0]["attachedRoutes"] = json!(99);
    });
    assert_mutated("Gateway.status.conditions", &|s| {
        let gw = Arc::make_mut(s.cluster.objects.get_mut(&gw_key()).unwrap());
        gw["status"]["conditions"][0]["status"] = json!("False");
    });
    assert_mutated("TCPRoute.status", &|s| {
        let rt = Arc::make_mut(s.cluster.objects.get_mut(&route_key()).unwrap());
        rt["status"]["parents"][0]["conditions"][0]["status"] = json!("False");
    });
    assert_mutated("provisioned Service.spec", &|s| {
        let k = s
            .cluster
            .objects
            .keys()
            .find(|k| k.0 == "services" && k.1 == "infra")
            .unwrap()
            .clone();
        Arc::make_mut(s.cluster.objects.get_mut(&k).unwrap())["spec"]["ports"][0]["port"] =
            json!(12345);
    });
    assert_mutated("provisioned Deployment.spec", &|s| {
        let k = s
            .cluster
            .objects
            .keys()
            .find(|k| k.0 == "deployments" && k.1 == "infra")
            .unwrap()
            .clone();
        Arc::make_mut(s.cluster.objects.get_mut(&k).unwrap())["spec"]["replicas"] = json!(9);
    });
    assert_mutated("provisioned PodDisruptionBudget.spec", &|s| {
        let k = s
            .cluster
            .objects
            .keys()
            .find(|k| k.0 == "poddisruptionbudgets" && k.1 == "infra")
            .unwrap()
            .clone();
        Arc::make_mut(s.cluster.objects.get_mut(&k).unwrap())["spec"]["maxUnavailable"] = json!(5);
    });

    let nn = NamespacedName {
        namespace: "infra".into(),
        name: "gw".into(),
    };
    assert_mutated("store.provisioned_gateways", &|s| {
        s.store
            .provisioned_gateways
            .insert(nn.clone(), "other-uid".into());
    });
    assert_mutated("store.gateway_dataplane_service", &|s| {
        s.store
            .gateway_dataplane_service
            .insert(nn.clone(), ("infra".into(), "other-svc".into()));
    });
    assert_mutated("store.withheld_gateways", &|s| {
        s.store.withheld_gateways.insert(nn.clone(), ());
    });
    assert_mutated("store.secret_invalid_utf8_keys", &|s| {
        s.store
            .secret_invalid_utf8_keys
            .insert(nn.clone(), HashSet::from(["tls.key".into()]));
    });
    assert_mutated("store.config_map_rvs", &|s| {
        s.store.config_map_rvs.insert(nn.clone(), "42".into());
    });
    assert_mutated("store.compiled_gateway_fingerprints", &|s| {
        s.store.compiled_gateway_fingerprints.insert(nn.clone(), 42);
    });
    assert_mutated("store.compiled_gateway_policy_digests", &|s| {
        s.store
            .compiled_gateway_policy_digests
            .insert(nn.clone(), ("enf".into(), "aud".into()));
    });
    assert_mutated("store.superseded_slices", &|s| {
        s.store
            .superseded_slices
            .insert(nn.clone(), vec![(77, crate::clock::MonotonicInstant::ZERO)]);
    });
    assert_mutated("store.data_plane_applied", &|s| {
        s.store.data_plane_applied.insert(
            "dp-1".into(),
            AppliedState {
                gateway: nn.clone(),
                fingerprint: 1,
                enforce_digest: "e".into(),
                audit_digest: "a".into(),
            },
        );
    });
    assert_mutated("store.service_ready_pods", &|s| {
        s.store.service_ready_pods.insert(
            ("apps".into(), "backend".into()),
            HashMap::from([("eps-1".into(), vec!["pod-1".into()])]),
        );
    });
    assert_mutated("store.service_slice_endpoints", &|s| {
        s.store.service_slice_endpoints.insert(
            ("apps".into(), "backend".into()),
            HashMap::from([(
                "eps-1".into(),
                crate::store::SliceEndpoints {
                    owner_service_uid: Some("uid-1".into()),
                    ports: BTreeMap::from([(
                        8080,
                        vec![minkgw_types::BackendEndpoint {
                            address: "10.0.0.1".into(),
                            port: 8080,
                        }],
                    )]),
                    port_names: Default::default(),
                },
            )]),
        );
    });
    assert_mutated("store.live_services", &|s| {
        s.store
            .live_services
            .insert(("apps".into(), "backend".into()), None);
    });
    assert_mutated("store.service_published_ports", &|s| {
        s.store
            .service_published_ports
            .insert(("apps".into(), "backend".into()), BTreeSet::from([8080]));
    });
    assert_mutated("store.service_named_endpoints", &|s| {
        s.store.service_named_endpoints.insert(
            ("apps".into(), "backend".into()),
            BTreeMap::from([("http".into(), Vec::new())]),
        );
    });
    assert_mutated("store.endpointslice_service", &|s| {
        s.store.endpointslice_service.insert(
            ("apps".into(), "eps-1".into()),
            ("apps".into(), "backend".into()),
        );
    });
    assert_mutated("store.pending_lkg_cleanups", &|s| {
        s.store.pending_lkg_cleanups.insert(
            "minkgw".into(),
            PendingLkgCleanup {
                lkg_namespace: "minkgw".into(),
                expected_bytes: Some(vec![1]),
                observed_secret_rv: Some("5".into()),
            },
        );
    });
    assert_mutated("store.service_replacements", &|s| {
        s.store.service_replacements.insert(
            nn.clone(),
            ServiceReplacementState::RestoredBackoff {
                gateway_uid: "u".into(),
                service_namespace: "infra".into(),
                service_name: "svc".into(),
                desired_key: vec![1],
                restored_uid: "r".into(),
                condition_reason: "Pending",
                message: "m".into(),
                attempts: 1,
                retry_after: Instant::now(),
                wake_on_service_event: true,
            },
        );
    });
}

/// The model itself: a fresh controller on the full world binds the route.
#[test]
fn model_binds_the_route_on_a_settled_world() {
    let h = Harness::new();
    let sim = settled_world(
        &h,
        &[
            (gw_key(), gateway_object()),
            (route_key(), route_object()),
            (svc_key(), service_object()),
        ],
        0,
    );
    let observable = sim.observable();
    assert!(observable.contains("tcp_routes: "), "{observable}");
    assert!(observable.contains("accepted: true"), "{observable}");
    assert!(
        observable.contains(r#""reason":"Accepted""#)
            && observable.contains(r#""reason":"ResolvedRefs""#),
        "{observable}"
    );
    assert!(
        observable.contains("status gateways infra/gw:")
            && observable.contains(r#""attachedRoutes":1"#),
        "{observable}"
    );
}

/// Startup on an empty cluster, then any `MODEL_BUDGET` user action(s), in
/// every interleaving.
#[test]
fn converges_from_an_empty_cluster() {
    let h = Harness::new();
    let report = check(
        Sim::starting_on(&BTreeMap::new(), budget(1)),
        &h,
        MAX_STATES,
    );
    assert_converges(&report);
}

/// A settled Gateway, route and backend (Phase 1's 3-kind world), then any
/// one user action (including deleting the Gateway under a finalizer).
/// The full 4-kind (`+EndpointSlice`) equivalent runs in the deep tier.
#[test]
fn converges_from_a_settled_world() {
    let h = Harness::new();
    let initial = settled_world_without_endpoint_slice(&h, &tcp_world_objects(), budget(1));
    let report = check(initial, &h, MAX_STATES);
    assert_converges(&report);
}

/// Deleting a settled Gateway with a live dataplane `EndpointSlice` must evict
/// `store.endpoints` cleanly and never resurrect the deleted slice (#64, #66).
/// Foreground deletion with `EndpointSlice` runs in the deep tier.
#[test]
fn converges_when_gateway_and_endpoint_slice_are_deleted() {
    let h = Harness::new();
    let mut world = World::tcp();
    world.kinds.retain(|k| *k != Kind::TcpRoute);
    let mut initial = settled_world_in(&h, world, &[(gw_key(), gateway_object())], 1);
    initial.allowed_actions = vec![UserAction::delete(gw_key())];
    assert_converges(&check(initial, &h, MAX_STATES));
}

fn tcp_world_objects() -> [(super::api_server::ObjKey, Value); 3] {
    [
        (gw_key(), gateway_object()),
        (route_key(), route_object()),
        (svc_key(), service_object()),
    ]
}

/// A spec edit bumps `generation`, so it passes `registry::spec_changes`
/// and the route is re-evaluated against its new parent.
#[test]
fn route_spec_edit_bumps_generation_and_reaches_the_reconciler() {
    let h = Harness::new();
    let mut sim = settled_world(&h, &tcp_world_objects(), 2);
    let attached = |sim: &Sim| sim.observable().contains(r#""attachedRoutes":1"#);
    assert!(attached(&sim));

    sim.apply(&Step::User(UserAction::edit(route_key(), DETACH_ROUTE)), &h);
    assert_eq!(
        sim.cluster.objects[&route_key()]["metadata"]["generation"],
        2
    );
    sim.run_to_rest(&h);
    assert!(!attached(&sim), "{}", sim.observable());

    sim.apply(&Step::User(UserAction::edit(route_key(), ATTACH_ROUTE)), &h);
    assert_eq!(
        sim.cluster.objects[&route_key()]["metadata"]["generation"],
        3
    );
    sim.run_to_rest(&h);
    assert!(attached(&sim), "{}", sim.observable());
}

/// Moving the route away from its Gateway and back, in every interleaving.
#[test]
fn converges_after_a_route_spec_edit() {
    let h = Harness::new();
    let mut detach = settled_world(&h, &tcp_world_objects(), budget(1));
    detach.allowed_actions = vec![UserAction::edit(route_key(), DETACH_ROUTE)];
    assert_converges(&check(detach, &h, MAX_STATES));

    let mut detached_route = route_object();
    detached_route["spec"]["parentRefs"] = json!([{"name": "elsewhere", "namespace": "infra"}]);
    let mut attach = settled_world(
        &h,
        &[
            (gw_key(), gateway_object()),
            (route_key(), detached_route),
            (svc_key(), service_object()),
        ],
        budget(1),
    );
    attach.allowed_actions = vec![UserAction::edit(route_key(), ATTACH_ROUTE)];
    assert_converges(&check(attach, &h, MAX_STATES));
}

fn route_for_foreign_gw(foreign_entry: Option<Value>) -> Value {
    let mut rt = json!({
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "TCPRoute",
        "metadata": {"name": "r", "namespace": "apps", "generation": 1},
        "spec": {
            "parentRefs": [{"name": "foreign-gw", "namespace": "other"}],
            "rules": [{"backendRefs": [{"name": "backend", "port": 80}]}]
        }
    });
    if let Some(entry) = foreign_entry {
        rt["status"] = json!({"parents": [entry]});
    }
    rt
}

fn assert_zero_route_writes(graph: &super::explorer::Graph) {
    let bad: Vec<_> = graph
        .nodes
        .iter()
        .enumerate()
        .flat_map(|(from, node)| {
            node.edges.iter().filter_map(move |e| {
                e.writes.iter().any(|(k, _)| *k == route_key()).then_some((
                    from,
                    e.step.clone(),
                    e.writes.clone(),
                ))
            })
        })
        .collect();
    assert!(
        bad.is_empty(),
        "expected zero writes to route, found: {bad:?}"
    );
}

#[test]
fn route_cleanup_plain_and_finalizer_delete_never_reported_makes_no_writes() {
    let h = Harness::new();

    // 1. Route targeting foreign Gateway + Service, user creates our Gateway.
    let mut s_create = settled_world_without_endpoint_slice(
        &h,
        &[
            (route_key(), route_for_foreign_gw(None)),
            (svc_key(), service_object()),
        ],
        1,
    );
    s_create.allowed_actions = vec![UserAction::create(gw_key())];
    let (rep1, g1) = check_sim(s_create, &h, MAX_STATES, None);
    assert_converges(&rep1);
    assert_zero_route_writes(g1.as_ref().unwrap());

    // 2. Settled with our Gateway present too, user deletes our Gateway (plain & foreground).
    let mut s_del = settled_world_without_endpoint_slice(
        &h,
        &[
            (gw_key(), gateway_object()),
            (route_key(), route_for_foreign_gw(None)),
            (svc_key(), service_object()),
        ],
        1,
    );
    s_del.allowed_actions = vec![
        UserAction::delete(gw_key()),
        UserAction::delete_foreground(gw_key()),
    ];
    let (rep2, g2) = check_sim(s_del, &h, MAX_STATES, None);
    assert_converges(&rep2);
    assert_zero_route_writes(g2.as_ref().unwrap());
}

/// Stage 0 (`promotion.rs`) settles leaf cache kinds (`Service`, `EndpointSlice`)
/// before Stages 1–3 (`Gateway`, routes) run.
fn settle_stage_0_caches(sim: &mut Sim, h: &Harness) {
    for kind in [Kind::Service, Kind::EndpointSlice] {
        while sim.cluster.watch.get(&kind).is_some_and(|q| !q.is_empty()) {
            sim.apply(&Step::Watch(kind), h);
        }
        while let Some(key) = sim.sched(kind).queue.first().cloned() {
            sim.apply(&Step::Reconcile(kind, key), h);
        }
    }
    sim.sched_mut(Kind::Gateway).queue.clear();
    sim.sched_mut(Kind::Gateway).pending.clear();
    sim.sched_mut(Kind::TcpRoute).pending.clear();
}

#[test]
fn route_cleanup_cold_restart_live_gateway_makes_no_writes() {
    let h = Harness::new();
    let settled = settled_world(&h, &tcp_world_objects(), 0);
    let mut cold = Sim::starting_on_with_gate(&settled.cluster.objects, 0, true);
    settle_stage_0_caches(&mut cold, &h);
    let (report, graph) = check_sim(cold, &h, MAX_STATES, None);
    assert_converges(&report);
    assert_zero_route_writes(graph.as_ref().unwrap());
}

#[test]
fn route_cleanup_cold_restart_deleted_gateway_cleans_stale_entry() {
    let h = Harness::new();
    let settled = settled_world(&h, &tcp_world_objects(), 0);
    let stale_route = settled.cluster.objects[&route_key()].clone();
    let settled_svc = settled.cluster.objects[&svc_key()].clone();
    assert!(
        stale_route["status"]["parents"]
            .as_array()
            .is_some_and(|a| !a.is_empty())
    );

    let cold = Sim::starting_on_with_gate(
        &BTreeMap::from([
            (route_key(), Arc::clone(&stale_route)),
            (svc_key(), Arc::clone(&settled_svc)),
        ]),
        0,
        true,
    );
    let (report, graph) = check_sim(cold, &h, MAX_STATES, None);
    assert_converges(&report);
    let g = graph.unwrap();
    let root = Sim::starting_on_with_gate(
        &BTreeMap::from([(route_key(), stale_route), (svc_key(), settled_svc)]),
        0,
        true,
    );
    let resting_id = g
        .nodes
        .iter()
        .enumerate()
        .find(|(_, n)| !n.edges.iter().any(|e| e.step.is_system()))
        .map(|(i, _)| i)
        .expect("resting state");
    let end = replay(&root, &g.nodes, resting_id, &h);
    assert!(
        end.cluster.objects[&route_key()]["status"]["parents"]
            .as_array()
            .is_none_or(Vec::is_empty),
        "stale own parent entry must be cleaned after cold restart"
    );
}

#[test]
fn route_cleanup_cold_restart_never_reported_makes_no_writes() {
    let h = Harness::new();
    let cold = Sim::starting_on_with_gate(
        &BTreeMap::from([
            (route_key(), Arc::new(route_for_foreign_gw(None))),
            (svc_key(), Arc::new(service_object())),
        ]),
        0,
        true,
    );
    let (report, graph) = check_sim(cold, &h, MAX_STATES, None);
    assert_converges(&report);
    assert_zero_route_writes(graph.as_ref().unwrap());
}

fn check_shared_route_preserves_foreign_entry(h: &Harness, world: World) {
    let foreign_entry = json!({
        "parentRef": {"name": "foreign-gw", "namespace": "other"},
        "controllerName": "foreign.example/ctrl",
        "conditions": [{
            "type": "Accepted", "status": "True", "reason": "Accepted",
            "message": "foreign", "observedGeneration": 1,
            "lastTransitionTime": "2025-01-01T00:00:00Z"
        }]
    });
    let mut shared = route_object();
    shared["spec"]["parentRefs"] = json!([
        {"name": "foreign-gw", "namespace": "other"},
        {"name": "gw", "namespace": "infra"}
    ]);
    shared["status"] = json!({"parents": [foreign_entry.clone()]});

    let mut initial = settled_world_in(
        h,
        world,
        &[
            (gw_key(), gateway_object()),
            (route_key(), shared),
            (svc_key(), service_object()),
        ],
        1,
    );
    initial.allowed_actions = vec![
        UserAction::delete(gw_key()),
        UserAction::delete_foreground(gw_key()),
    ];

    let check_foreign = |sim: &Sim| -> Result<(), String> {
        let Some(obj) = sim.cluster.objects.get(&route_key()) else {
            return Err("route missing".into());
        };
        let found = obj["status"]["parents"].as_array().and_then(|arr| {
            arr.iter()
                .find(|p| p["controllerName"].as_str() == Some("foreign.example/ctrl"))
        });
        if found == Some(&foreign_entry) {
            Ok(())
        } else {
            Err(format!("foreign entry mutated: got {found:?}"))
        }
    };

    let (report, _) = check_sim(initial, h, MAX_STATES, Some(&check_foreign));
    assert_converges(&report);
}

#[test]
fn route_cleanup_shared_route_preserves_foreign_entry_after_parent_delete() {
    check_shared_route_preserves_foreign_entry(
        &Harness::new(),
        World::tcp_without_endpoint_slice(),
    );
}

#[test]
fn route_cleanup_shared_route_never_reported_makes_no_writes() {
    let h = Harness::new();
    let foreign_entry = json!({
        "parentRef": {"name": "foreign-gw", "namespace": "other"},
        "controllerName": "foreign.example/ctrl",
        "conditions": [{
            "type": "Accepted", "status": "True", "reason": "Accepted",
            "message": "foreign", "observedGeneration": 1,
            "lastTransitionTime": "2025-01-01T00:00:00Z"
        }]
    });
    let mut initial = settled_world_without_endpoint_slice(
        &h,
        &[
            (
                route_key(),
                route_for_foreign_gw(Some(foreign_entry.clone())),
            ),
            (svc_key(), service_object()),
        ],
        1,
    );
    initial.allowed_actions = vec![UserAction::create(gw_key()), UserAction::delete(svc_key())];

    let check_foreign = |sim: &Sim| -> Result<(), String> {
        let Some(obj) = sim.cluster.objects.get(&route_key()) else {
            return Err("route missing".into());
        };
        let found = obj["status"]["parents"].as_array().and_then(|arr| {
            arr.iter()
                .find(|p| p["controllerName"].as_str() == Some("foreign.example/ctrl"))
        });
        if found == Some(&foreign_entry) {
            Ok(())
        } else {
            Err(format!("foreign entry mutated: got {found:?}"))
        }
    };

    let (report, graph) = check_sim(initial, &h, MAX_STATES, Some(&check_foreign));
    assert_converges(&report);
    assert_zero_route_writes(graph.as_ref().unwrap());
}

#[test]
fn mutation_issue_49_gateway_deletion_omits_event_fails_with_known_trace() {
    let _guard = mutations::with_omit_gateway_deletion_event();
    let h = Harness::new();
    let mut initial = settled_world_without_endpoint_slice(&h, &tcp_world_objects(), 1);
    initial.allowed_actions = vec![UserAction::delete_foreground(gw_key())];
    let report = check(initial, &h, MAX_STATES);
    let Outcome::Violations(violations) = report.outcome else {
        panic!(
            "expected #49 mutation to fail convergence, got {:?}",
            report.outcome
        );
    };
    let shortest = &violations[0];
    assert!(shortest.contains("NOT CONVERGED"), "{shortest}");
    assert!(
        shortest.contains("User(DeleteForeground gateways infra/gw)"),
        "{shortest}"
    );
    assert!(shortest.contains("tcp_routes: "), "{shortest}");
    // Exact 10-step counterexample trace documented in MIP-0003 §4.1.
    let step_lines = shortest
        .lines()
        .take_while(|l| !l.starts_with("---"))
        .filter(|l| {
            l.trim_start()
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_digit())
        })
        .count();
    assert_eq!(
        step_lines, 10,
        "expected 10-step #49 trace, got:\n{shortest}"
    );
}

/// #51: prune removed a stale route from the store without the route's
/// eviction event, so its Gateway kept counting it in `attachedRoutes`.
#[test]
fn mutation_issue_51_raw_prune_fails_with_known_trace() {
    let _guard = mutations::with_raw_prune_removal();
    let h = Harness::new();
    let mut initial = with_faults(
        settled_world(&h, &tcp_world_objects(), 1),
        vec![Step::Prune],
    );
    initial.allowed_actions = vec![UserAction::delete(route_key())];
    let report = check(initial, &h, MAX_STATES);
    let Outcome::Violations(violations) = report.outcome else {
        panic!(
            "expected #51 mutation to fail convergence, got {:?}",
            report.outcome
        );
    };
    let shortest = &violations[0];
    assert!(shortest.contains("NOT CONVERGED"), "{shortest}");
    // Exact counterexample trace documented in MIP-0003 §4.4.
    let trace: Vec<&str> = shortest
        .lines()
        .take_while(|l| !l.starts_with("---"))
        .filter_map(|l| l.trim_start().split_once(". ").map(|(_, step)| step))
        .collect();
    assert_eq!(
        trace,
        [
            "User(Delete tcproutes apps/r)",
            "Watch(TcpRoute)",
            "Prune",
            r#"Reconcile(TcpRoute, ("apps", "r"))"#,
        ],
        "{shortest}"
    );
}

/// #65: a blind `spec_changes` filter drops our own earlier status write
/// after a stale-cache reconcile skips patching back, leaving `attachedRoutes`
/// permanently stuck at 0 on a cold restart.
#[test]
fn mutation_issue_65_blind_spec_changes_fails() {
    let _guard = mutations::with_blind_spec_changes();
    let h = Harness::new();
    let settled = settled_world(&h, &tcp_world_objects(), 0);
    let mut cold = Sim::starting_on_with_gate(&settled.cluster.objects, 0, true);
    settle_stage_0_caches(&mut cold, &h);

    let report = check(cold, &h, MAX_STATES);
    let Outcome::Violations(violations) = report.outcome else {
        panic!(
            "expected #65 blind spec_changes mutation to fail convergence, got {:?}",
            report.outcome
        );
    };
    let shortest = &violations[0];
    assert!(shortest.contains("NOT CONVERGED"), "{shortest}");
    assert!(
        shortest.contains(r#""attachedRoutes":0"#) && shortest.contains(r#""attachedRoutes":1"#),
        "{shortest}"
    );
}

#[test]
fn canonical_observable_status_collapses_only_top_level_parents_and_ancestors() {
    assert_eq!(canonical_observable_status(&json!({})), Value::Null);
    assert_eq!(
        canonical_observable_status(&json!({"parents": []})),
        Value::Null
    );
    assert_eq!(
        canonical_observable_status(&json!({"ancestors": []})),
        Value::Null
    );

    // Non-parents/ancestors empty lists (e.g. listeners: []) stay distinct from absent.
    let empty_listeners = canonical_observable_status(&json!({"listeners": []}));
    assert_eq!(empty_listeners, json!({"listeners": []}));
    assert_ne!(empty_listeners, Value::Null);

    // Nested empty lists inside parents (e.g. conditions: []) stay distinct from absent.
    let with_empty_conds = canonical_observable_status(&json!({
        "parents": [{"parentRef": {"name": "gw"}, "conditions": []}]
    }));
    let without_conds = canonical_observable_status(&json!({
        "parents": [{"parentRef": {"name": "gw"}}]
    }));
    assert_ne!(with_empty_conds, without_conds);
}

#[test]
fn mutation_redundant_gateway_status_rewrite_fails() {
    let h = Harness::new();
    // Omit EndpointSlice so the Gateway rests with its address-probe timer
    // active: a redundant status rewrite on each tick must fail with WRITE LOOP.
    let initial = settled_world_without_endpoint_slice(&h, &tcp_world_objects(), 0);
    let _guard = mutations::with_force_gateway_status_rewrite();
    for (mode, report) in [
        ("full", check(initial.fork(), &h, MAX_STATES)),
        ("reduced", check_reduced(initial, &h, MAX_STATES)),
    ] {
        let Outcome::Violations(violations) = report.outcome else {
            panic!(
                "expected redundant Gateway status rewrite mutation to fail ({mode}), got {:?}",
                report.outcome
            );
        };
        assert!(
            violations[0].contains("WRITE LOOP")
                && violations[0].contains("attempted a status write or changed server state")
                && violations[0].contains("Reconcile(Gateway"),
            "{mode}: {}",
            violations[0]
        );
    }
}

#[test]
fn route_spec_edit_preserving_conditions_keeps_last_transition_time() {
    let h = Harness::new();
    let mut initial = settled_world(&h, &tcp_world_objects(), budget(1));
    initial.allowed_actions = vec![UserAction::edit(route_key(), BUMP_ROUTE_WEIGHT)];
    assert_converges(&check(initial.fork(), &h, MAX_STATES));

    let cond_snapshot = |sim: &Sim, ty: &str| -> (String, i64, String) {
        let cond = sim.cluster.objects[&route_key()]["status"]["parents"][0]["conditions"]
            .as_array()
            .expect("route parent conditions")
            .iter()
            .find(|c| c["type"] == ty)
            .unwrap_or_else(|| panic!("missing condition {ty}"));
        (
            cond["status"].as_str().expect("status").to_string(),
            cond["observedGeneration"]
                .as_i64()
                .expect("observedGeneration"),
            cond["lastTransitionTime"]
                .as_str()
                .expect("lastTransitionTime")
                .to_string(),
        )
    };
    let accepted_before = cond_snapshot(&initial, "Accepted");
    let resolved_before = cond_snapshot(&initial, "ResolvedRefs");
    assert_eq!(accepted_before.0, "True");
    assert_eq!(accepted_before.1, 1);
    assert_eq!(resolved_before.0, "True");
    assert_eq!(resolved_before.1, 1);

    initial.user_budget = 1;
    initial.apply(
        &Step::User(UserAction::edit(route_key(), BUMP_ROUTE_WEIGHT)),
        &h,
    );
    initial.run_to_rest(&h);

    let accepted_after = cond_snapshot(&initial, "Accepted");
    let resolved_after = cond_snapshot(&initial, "ResolvedRefs");
    assert_eq!(
        accepted_after,
        ("True".to_string(), 2, accepted_before.2),
        "Accepted must remain True, bump observedGeneration, and keep lastTransitionTime"
    );
    assert_eq!(
        resolved_after,
        ("True".to_string(), 2, resolved_before.2),
        "ResolvedRefs must remain True, bump observedGeneration, and keep lastTransitionTime"
    );
}

#[test]
fn mutation_skip_preserve_last_transition_times_fails_on_gateway_and_route() {
    let h = Harness::new();
    let _guard = mutations::with_skip_preserve_last_transition_times();

    // 1. Gateway attachedRoutes changes 1 -> 0 while conditions stay unchanged.
    let mut gw_case = settled_world(&h, &tcp_world_objects(), 1);
    gw_case.allowed_actions = vec![UserAction::delete(route_key())];
    let gw_report = check(gw_case.fork(), &h, MAX_STATES);
    let Outcome::Violations(gw_violations) = gw_report.outcome else {
        panic!(
            "expected Gateway lastTransitionTime mutation to fail, got {:?}",
            gw_report.outcome
        );
    };
    assert!(
        gw_violations[0].contains("INVARIANT VIOLATED")
            && gw_violations[0].contains("gateways infra/gw")
            && gw_violations[0].contains("lastTransitionTime"),
        "{}",
        gw_violations[0]
    );

    // Also verify reduced (POR) search catches Property 4 and replays cleanly in full model.
    let gw_reduced = check_reduced(gw_case, &h, MAX_STATES);
    let Outcome::Violations(gw_reduced_violations) = gw_reduced.outcome else {
        panic!(
            "expected Gateway lastTransitionTime mutation to fail in reduced search, got {:?}",
            gw_reduced.outcome
        );
    };
    assert!(
        gw_reduced_violations[0].contains("INVARIANT VIOLATED")
            && gw_reduced_violations[0].contains("lastTransitionTime"),
        "{}",
        gw_reduced_violations[0]
    );

    // 2. TCPRoute ResolvedRefs flips True -> False while Accepted stays True.
    let mut svc_case = settled_world(&h, &tcp_world_objects(), 1);
    svc_case.allowed_actions = vec![UserAction::delete(svc_key())];
    let svc_report = check(svc_case, &h, MAX_STATES);
    let Outcome::Violations(svc_violations) = svc_report.outcome else {
        panic!(
            "expected TCPRoute flip lastTransitionTime mutation to fail, got {:?}",
            svc_report.outcome
        );
    };
    assert!(
        svc_violations[0].contains("INVARIANT VIOLATED")
            && svc_violations[0].contains("tcproutes apps/r")
            && svc_violations[0].contains("Accepted"),
        "{}",
        svc_violations[0]
    );

    // 3. TCPRoute observedGeneration bumps 1 -> 2 while all conditions keep status=True.
    let mut gen_case = settled_world(&h, &tcp_world_objects(), 1);
    gen_case.allowed_actions = vec![UserAction::edit(route_key(), BUMP_ROUTE_WEIGHT)];
    let gen_report = check(gen_case, &h, MAX_STATES);
    let Outcome::Violations(gen_violations) = gen_report.outcome else {
        panic!(
            "expected TCPRoute observedGeneration lastTransitionTime mutation to fail, got {:?}",
            gen_report.outcome
        );
    };
    assert!(
        gen_violations[0].contains("INVARIANT VIOLATED")
            && gen_violations[0].contains("tcproutes apps/r")
            && gen_violations[0].contains("lastTransitionTime"),
        "{}",
        gen_violations[0]
    );
}

#[test]
fn mutation_gateway_status_without_rv_fails_on_stale_cache() {
    let h = Harness::new();
    let _guard = mutations::with_skip_gateway_status_rv();
    let mut initial = Sim::starting_on(&BTreeMap::new(), 1);
    initial.allowed_actions = vec![UserAction::create(gw_key())];
    let report = check(initial, &h, MAX_STATES);
    let Outcome::Violations(violations) = report.outcome else {
        panic!(
            "expected Gateway stale-cache status mutation to fail, got {:?}",
            report.outcome
        );
    };
    assert!(
        violations[0].contains("INVARIANT VIOLATED")
            && violations[0].contains("gateways infra/gw")
            && violations[0].contains("lastTransitionTime"),
        "{}",
        violations[0]
    );
}

#[test]
fn mutation_gateway_status_attached_routes_stale_fails() {
    let h = Harness::new();
    let mut initial = settled_world(&h, &tcp_world_objects(), 1);
    initial.allowed_actions = vec![UserAction::delete(route_key())];
    let _guard = mutations::with_ignore_gateway_attached_routes_change();
    let report = check(initial, &h, MAX_STATES);
    let Outcome::Violations(violations) = report.outcome else {
        panic!(
            "expected Gateway status mutation to fail convergence, got {:?}",
            report.outcome
        );
    };
    let shortest = &violations[0];
    assert!(shortest.contains("NOT CONVERGED"), "{shortest}");
    assert!(
        shortest.contains(r#""attachedRoutes":1"#) && shortest.contains(r#""attachedRoutes":0"#),
        "{shortest}"
    );
}

#[test]
fn mutation_skip_route_status_cleanup_fails_clean_oracle() {
    let _guard = mutations::with_skip_route_status_cleanup();
    let h = Harness::new();
    let mut initial = settled_world_without_endpoint_slice(&h, &tcp_world_objects(), 1);
    initial.allowed_actions = vec![UserAction::delete(gw_key())];
    let report = check(initial, &h, MAX_STATES);
    let Outcome::Violations(violations) = report.outcome else {
        panic!(
            "expected leftover route status mutation to fail clean oracle, got {:?}",
            report.outcome
        );
    };
    let shortest = &violations[0];
    assert!(shortest.contains("NOT CONVERGED"), "{shortest}");
    assert!(
        shortest.contains("status tcproutes apps/r:") && shortest.contains("Accepted"),
        "{shortest}"
    );
}

/// `sim` with one fault step in play, chosen from `faults`.
fn with_faults(mut sim: Sim, faults: Vec<Step>) -> Sim {
    sim.fault_budget = 1;
    sim.allowed_faults = faults;
    sim
}

/// Both starts of MIP-0003 §7 (an empty cluster, and the settled 4-kind TCP
/// world) at user budget 1, with one of `faults` anywhere in the run.
fn assert_converges_through(h: &Harness, faults: &[Step]) {
    for initial in [
        Sim::starting_on(&BTreeMap::new(), budget(1)),
        settled_world(h, &tcp_world_objects(), budget(1)),
    ] {
        let report = check(with_faults(initial, faults.to_vec()), h, MAX_STATES);
        assert_converges(&report);
    }
}

#[test]
fn restart_forgets_controller_state_and_relists() {
    let h = Harness::new();
    let mut sim = with_faults(
        settled_world(&h, &tcp_world_objects(), 0),
        vec![Step::Restart],
    );
    let settled = sim.observable();
    let incarnations = sim.cluster.incarnations.clone();
    let rv = sim.cluster.rv;
    assert!(sim.enabled().contains(&Step::Restart));

    sim.apply(&Step::Restart, &h);
    assert_eq!(sim.fault_budget, 0);
    assert!(sim.store.gateways.is_empty() && sim.store.tcp_routes.is_empty());
    assert!(
        !sim.kind(Kind::Gateway)
            .is_cached(&("infra".into(), "gw".into()))
    );
    assert_eq!(
        sim.listing.values().sum::<usize>(),
        sim.cluster
            .objects
            .keys()
            .filter(|(resource, _, _)| Kind::of_resource(resource).is_some())
            .count(),
        "a relist of every object of a modelled kind"
    );
    assert_eq!(sim.cluster.incarnations, incarnations);
    assert_eq!(sim.cluster.rv, rv);
    assert!(!sim.enabled().contains(&Step::Restart), "budget spent");

    sim.run_to_rest(&h);
    assert_eq!(sim.observable(), settled);
}

#[test]
fn api_fault_fails_the_next_request_once() {
    use k8s_openapi::api::core::v1::Service;

    let h = Harness::new();
    let api = kube::Api::<Service>::namespaced(h.client.clone(), "apps");
    for (fault, code) in [(ApiFault::ServerError, 500), (ApiFault::Throttled, 429)] {
        let mut cluster = Cluster::default();
        cluster.put(svc_key(), service_object());
        cluster.fault = Some(fault);
        *h.slot.lock().unwrap() = cluster;
        let first = h.rt.block_on(api.get("backend"));
        assert!(
            matches!(first, Err(kube::Error::Api(ref e)) if e.code == code),
            "{first:?}"
        );
        assert!(h.slot.lock().unwrap().fault.is_none());
        assert!(h.rt.block_on(api.get("backend")).is_ok());
    }
}

#[test]
fn prune_is_enabled_only_when_it_would_remove_something() {
    let h = Harness::new();
    let mut sim = with_faults(
        settled_world(&h, &tcp_world_objects(), 1),
        vec![Step::Prune],
    );
    assert!(!sim.enabled().contains(&Step::Prune));

    sim.apply(&Step::User(UserAction::delete(route_key())), &h);
    sim.apply(&Step::Watch(Kind::TcpRoute), &h);
    assert!(sim.store.tcp_routes.contains_key(&NamespacedName {
        namespace: "apps".into(),
        name: "r".into(),
    }));
    assert!(sim.enabled().contains(&Step::Prune));
    sim.apply(&Step::Prune, &h);
    assert!(sim.store.tcp_routes.is_empty());
}

#[test]
fn endpoint_slice_model_step_and_cache_then_wake_gateway() {
    let h = Harness::new();
    let mut sim = Sim::starting_on(&BTreeMap::new(), 3);
    sim.apply(&Step::User(UserAction::create(svc_key())), &h);
    // Backend Service selects no modelled Deployment, so Step::Endpoints stays disabled.
    assert!(
        !sim.enabled()
            .iter()
            .any(|s| matches!(s, Step::Endpoints(_))),
        "unbacked Service must not enable Step::Endpoints"
    );

    sim.apply(&Step::User(UserAction::create(gw_key())), &h);
    sim.apply(&Step::Watch(Kind::Gateway), &h);
    sim.apply(
        &Step::Reconcile(Kind::Gateway, ("infra".into(), "gw".into())),
        &h,
    );
    // Without ready endpoints yet, Gateway requeues on ADDRESS_PROBE_INTERVAL.
    assert!(
        sim.sched(Kind::Gateway)
            .timers
            .contains(&("infra".into(), "gw".into()))
    );
    let dp_svc = sim
        .cluster
        .objects
        .keys()
        .find(|k| k.0 == "services" && k.1 == "infra")
        .expect("provisioned dataplane Service")
        .clone();
    assert!(
        sim.enabled().contains(&Step::Endpoints(dp_svc.clone())),
        "dataplane Service with matching Deployment must enable Step::Endpoints"
    );

    // Step::Endpoints creates the Service-owned slice and disables itself.
    sim.apply(&Step::Endpoints(dp_svc.clone()), &h);
    assert!(
        !sim.enabled().contains(&Step::Endpoints(dp_svc.clone())),
        "Step::Endpoints must not repeat once sliced"
    );
    let eps_key = (
        "endpointslices".into(),
        dp_svc.1.clone(),
        format!("{}-eps", dp_svc.2),
    );
    assert!(sim.cluster.objects.contains_key(&eps_key));

    // Watch(EndpointSlice) runs cache_then before deliver: it stores the slice and
    // wakes the Gateway even before Reconcile(EndpointSlice) runs. Its endpoints
    // wait for the Service.
    sim.sched_mut(Kind::Gateway).queue.clear();
    sim.apply(&Step::Watch(Kind::EndpointSlice), &h);
    let dp_svc_key = (dp_svc.1.clone(), dp_svc.2.clone());
    assert!(
        sim.store.service_slice_endpoints.contains_key(&dp_svc_key),
        "cache_then must store the slice on Apply"
    );
    assert!(!sim.store.service_published_ports.contains_key(&dp_svc_key));
    assert!(
        sim.sched(Kind::Gateway)
            .queue
            .contains(&("infra".into(), "gw".into())),
        "cache_then must enqueue the owning Gateway"
    );

    // Reconcile(Gateway) before Service watch/reconcile observes dp_svc's UID
    // still withholds readiness (probe timer remains armed).
    sim.apply(
        &Step::Reconcile(Kind::Gateway, ("infra".into(), "gw".into())),
        &h,
    );
    assert!(
        sim.sched(Kind::Gateway)
            .timers
            .contains(&("infra".into(), "gw".into())),
        "Gateway must withhold readiness until Service UID is observed"
    );

    // Deliver and reconcile the dataplane Service so Live(uid) is recorded and
    // Event::Programmed wakes the Gateway.
    while sim
        .cluster
        .watch
        .get(&Kind::Service)
        .is_some_and(|q| !q.is_empty())
    {
        sim.apply(&Step::Watch(Kind::Service), &h);
    }
    sim.apply(
        &Step::Reconcile(Kind::Service, (dp_svc.1.clone(), dp_svc.2.clone())),
        &h,
    );
    if !sim.sched(Kind::Gateway).pending.is_empty() {
        sim.apply(&Step::Bus(Kind::Gateway), &h);
    }
    assert!(
        sim.sched(Kind::Gateway)
            .queue
            .contains(&("infra".into(), "gw".into())),
        "recording Live(uid) with published endpoints must wake Gateway"
    );
    sim.apply(
        &Step::Reconcile(Kind::Gateway, ("infra".into(), "gw".into())),
        &h,
    );
    assert!(
        sim.sched(Kind::Gateway).timers.is_empty(),
        "Gateway with ready dataplane endpoints for observed Service UID must stop polling"
    );

    // Deleting the Gateway cascades through the Service to the EndpointSlice,
    // and Watch(EndpointSlice) delete evicts store.endpoints instead of resurrecting (#64, #66).
    sim.apply(&Step::User(UserAction::delete(gw_key())), &h);
    assert!(!sim.cluster.objects.contains_key(&dp_svc));
    assert!(!sim.cluster.objects.contains_key(&eps_key));
    sim.apply(&Step::Watch(Kind::EndpointSlice), &h);
    assert!(sim.store.endpoints.is_empty());
    assert!(sim.store.service_ready_pods.is_empty());
    assert!(sim.store.service_slice_endpoints.is_empty());
    assert!(sim.store.endpointslice_service.is_empty());
}

/// A settled, programmed Gateway whose data plane keeps its config, while the
/// only EndpointSlice of its dataplane Service may be deleted. The slice comes
/// back by `Step::Endpoints`.
fn programmed_gateway_losing_its_endpoints(h: &Harness) -> Sim {
    // Nothing answers a TCP probe here, and a UDP listener needs none.
    let mut gateway = gateway_object();
    gateway["spec"]["listeners"][0]["protocol"] = json!("UDP");
    let mut sim = settled_world(h, &[(gw_key(), gateway)], 1);

    // The API server gives the dataplane Service its IP.
    let is_dataplane_service = |k: &&ObjKey| k.0 == "services" && k.1 == "infra";
    let service = sim.cluster.objects.keys().find(is_dataplane_service);
    let service = service.expect("dataplane Service").clone();
    let mut object = (*sim.cluster.objects[&service]).clone();
    object["spec"]["clusterIP"] = json!("10.96.0.10");
    sim.cluster.put(service.clone(), object);

    let gw = NamespacedName {
        namespace: gw_key().1,
        name: gw_key().2,
    };
    let applied = &sim.store.compiled_fingerprint;
    applied.store(1, std::sync::atomic::Ordering::Release);
    sim.store.set_compiled_slice(&gw, 1);
    assert!(sim.store.record_applied("dp-0", gw, 1));
    sim.run_to_rest(h);

    let slice = format!("{}-eps", service.2);
    sim.allowed_actions = vec![UserAction::delete((
        "endpointslices".into(),
        service.1,
        slice,
    ))];
    sim
}

/// `Programmed` and the number of addresses in the status of Gateway `infra/gw`.
fn programmed_and_addresses(sim: &Sim) -> (String, String, usize) {
    let status = &sim.cluster.objects[&gw_key()]["status"];
    let conditions = status["conditions"].as_array().expect("conditions");
    let programmed = conditions.iter().find(|c| c["type"] == "Programmed");
    let programmed = programmed.expect("a Programmed condition");
    let text = |field: &str| programmed[field].as_str().expect("a string").to_string();
    let addresses = status["addresses"].as_array().map_or(0, Vec::len);
    (text("status"), text("reason"), addresses)
}

/// A Gateway is never `Programmed=True` without an address (#137), also when it
/// loses its last ready endpoint, and is programmed again once that is back.
#[test]
fn programmed_gateway_always_has_an_address() {
    let h = Harness::new();
    let initial = programmed_gateway_losing_its_endpoints(&h);
    let programmed = ("True".to_string(), "Programmed".to_string(), 1);
    let unassigned = ("False".to_string(), "AddressNotAssigned".to_string(), 0);
    assert_eq!(programmed_and_addresses(&initial), programmed);

    let seen = std::cell::RefCell::new(BTreeSet::new());
    let without_address = std::cell::RefCell::new(Vec::new());
    let record = |sim: &Sim| {
        let answer = programmed_and_addresses(sim);
        if answer == unassigned {
            without_address.borrow_mut().push(sim.fork());
        }
        seen.borrow_mut().insert(answer);
        Ok(())
    };
    // The fresh controller of the convergence check has no data plane, so only
    // the step properties and the recovery below are judged.
    let explored = explore_with_mode(initial, &h, MAX_STATES, Some(&record), ReductionMode::Full);
    let ExploreResult::Complete(graph) = explored else {
        panic!("the state cap was hit");
    };
    let violation = graph.invariant_violation.map(|v| v.message);
    assert_eq!(violation, None);
    let seen = seen.into_inner();
    assert_eq!(
        seen,
        BTreeSet::from([programmed.clone(), unassigned.clone()]),
        "both must be reached, and nothing else"
    );

    // The cluster says that the Gateway has no address: it must recover from
    // each such state.
    for mut sim in without_address.into_inner() {
        sim.run_to_rest(&h);
        assert_eq!(programmed_and_addresses(&sim), programmed);
    }
}

/// Fast-tier controller restart check: 3-kind empty cluster with a restart
/// anywhere during startup/creation. Full 4-kind empty and settled starts run
/// in the deep tier.
#[test]
fn converges_through_a_restart() {
    let h = Harness::new();
    let empty = Sim::starting_in(
        Arc::new(World::tcp_without_endpoint_slice()),
        &BTreeMap::new(),
        budget(1),
        true,
    );
    assert_converges(&check(
        with_faults(empty, vec![Step::Restart]),
        &h,
        MAX_STATES,
    ));
}

/// Fast-tier API fault check (`500`, or `429` with `Retry-After`): 3-kind
/// empty cluster plus 4-kind settled route/service delete. Full 4-kind starts
/// run in the deep tier.
#[test]
fn converges_through_an_api_fault() {
    let h = Harness::new();
    let faults = vec![
        Step::Fault(ApiFault::ServerError),
        Step::Fault(ApiFault::Throttled),
    ];
    let empty = Sim::starting_in(
        Arc::new(World::tcp_without_endpoint_slice()),
        &BTreeMap::new(),
        budget(1),
        true,
    );
    assert_converges(&check(with_faults(empty, faults.clone()), &h, MAX_STATES));

    let mut settled = settled_world(&h, &tcp_world_objects(), budget(1));
    settled.allowed_actions = vec![
        UserAction::delete(route_key()),
        UserAction::delete(svc_key()),
    ];
    assert_converges(&check(with_faults(settled, faults), &h, MAX_STATES));
}

/// Fast-tier periodic prune check: 4-kind settled route/service delete plus
/// Gateway+Service delete (exercises `Prune` on `Gateway`, `TCPRoute`, and
/// `Service`, covering #51). Because `Step::Watch(Kind::EndpointSlice)` runs
/// `cache_then` and `deliver` atomically (§3.3), `EndpointSlice` stale
/// eviction is tested directly in `step_prune_evicts_stale_endpoint_slice_from_store`.
/// Full settled 4-kind start runs in the deep tier.
#[test]
fn converges_through_a_prune() {
    let h = Harness::new();
    let mut settled_4 = settled_world(&h, &tcp_world_objects(), budget(1));
    settled_4.allowed_actions = vec![
        UserAction::delete(route_key()),
        UserAction::delete(svc_key()),
    ];
    assert_converges(&check(
        with_faults(settled_4, vec![Step::Prune]),
        &h,
        MAX_STATES,
    ));

    let mut gw_world = World::tcp_without_endpoint_slice();
    gw_world.kinds.retain(|k| *k != Kind::TcpRoute);
    let mut settled_gw = settled_world_in(&h, gw_world, &[(gw_key(), gateway_object())], budget(1));
    settled_gw.allowed_actions = vec![UserAction::delete(gw_key())];
    assert_converges(&check(
        with_faults(settled_gw, vec![Step::Prune]),
        &h,
        MAX_STATES,
    ));
}

/// The upgrade from 0.7.1: the Gateway's namespace holds a copy of the
/// controller's certificate and private key, which the running pods mount.
/// Returns the keys of the Deployment and of the copy as well.
fn upgrade_from_a_shared_grpc_key(h: &mut Harness) -> (Sim, ObjKey, ObjKey) {
    let world = || {
        let mut world = World::tcp_without_endpoint_slice();
        world.kinds = vec![Kind::Gateway];
        world
    };
    let old = settled_world_in(h, world(), &[(gw_key(), gateway_object())], 0);
    let mut cluster = old.cluster;
    let deploy_key = cluster
        .objects
        .keys()
        .find(|k| k.0 == "deployments")
        .expect("provisioned Deployment")
        .clone();
    let mut deployment = (*cluster.objects[&deploy_key]).clone();
    deployment["status"] = finished_rollout(&deployment);
    let shared_key = ("secrets".into(), "infra".into(), deploy_key.2.clone());
    let data = json!({"ca.crt": "Q0E=", "tls.crt": "Q0VSVA==", "tls.key": "S0VZ"});
    let copy = json!({
        "metadata": {
            "name": deploy_key.2,
            "namespace": "infra",
            "labels": deployment["metadata"]["labels"],
            "ownerReferences": deployment["metadata"]["ownerReferences"],
        },
        "type": "kubernetes.io/tls",
        "data": data,
    });
    cluster.put(deploy_key.clone(), deployment);
    cluster.put(shared_key.clone(), copy);
    let source = "config-stream-tls";
    let controller_ns = h.template.controller_namespace.clone();
    cluster.put(
        (
            "secrets".into(),
            controller_ns.as_str().into(),
            source.into(),
        ),
        json!({"metadata": {"name": source, "namespace": controller_ns}, "data": data}),
    );
    h.template.grpc_tls_secret = Some(source.into());
    let mut initial = Sim::starting_in(Arc::new(world()), &cluster.objects, budget(1), true);
    initial.cluster.incarnations = cluster.incarnations;
    initial.allowed_actions = vec![UserAction::delete(gw_key())];
    let faults = vec![Step::Restart, Step::Fault(ApiFault::ServerError)];
    (with_faults(initial, faults), deploy_key, shared_key)
}

#[test]
fn converges_when_the_shared_grpc_key_is_withdrawn() {
    let mut h = Harness::new();
    let (initial, deploy_key, shared_key) = upgrade_from_a_shared_grpc_key(&mut h);

    let mut sim = initial.fork();
    sim.user_budget = 0;
    let before_rollout =
        |s: &Step| s.is_system() && !s.is_timer() && !matches!(s, Step::Rollout(_));
    while let Some(step) = sim.enabled().into_iter().find(before_rollout) {
        sim.apply(&step, &h);
    }
    assert!(
        sim.enabled().contains(&Step::Rollout(deploy_key)),
        "the new pod template must replace the pods"
    );
    assert!(
        sim.cluster.objects.contains_key(&shared_key),
        "pods of the old template may still restart"
    );
    sim.run_to_rest(&h);
    let copies: Vec<_> = sim
        .cluster
        .objects
        .iter()
        .filter(|(k, _)| k.0 == "secrets" && k.1 == "infra")
        .map(|(_, secret)| secret["data"].clone())
        .collect();
    assert_eq!(copies, [json!({"ca.crt": "Q0E="})]);

    assert_converges(&check(initial, &h, MAX_STATES));
}

#[test]
fn mutation_shared_grpc_key_withdrawn_before_the_rollout_fails() {
    let _guard = mutations::with_withdraw_key_before_rollout();
    let mut h = Harness::new();
    let (initial, ..) = upgrade_from_a_shared_grpc_key(&mut h);
    let report = format!("{:?}", check(initial, &h, MAX_STATES).outcome);
    assert!(report.contains("MOUNTED KEY"), "{report}");
}

/// Directly exercise `Step::Prune` against a stale `EndpointSlice` in
/// `ConfigStore` (unreachable from atomic `Watch(EndpointSlice)` steps): the
/// orphan slice must be evicted while the live dataplane slice is preserved.
#[test]
fn step_prune_evicts_stale_endpoint_slice_from_store() {
    use crate::store::ServiceKey;
    use minkgw_types::BackendEndpoint;

    let h = Harness::new();
    let mut sim = with_faults(
        settled_world(&h, &tcp_world_objects(), 0),
        vec![Step::Prune],
    );
    let live_slice_key = sim
        .store
        .endpointslice_service
        .iter()
        .find(|e| e.value().0 == "infra")
        .map(|e| e.key().clone())
        .expect("settled dataplane EndpointSlice must be tracked");
    let live_svc_key = sim
        .store
        .endpointslice_service
        .get(&live_slice_key)
        .unwrap()
        .value()
        .clone();

    let orphan_slice = ("apps".to_string(), "orphan-eps".to_string());
    let orphan_svc = ("apps".to_string(), "backend".to_string());
    let orphan_ep_key = ServiceKey {
        namespace: "apps".into(),
        name: "backend".into(),
        port: 8080,
    };
    sim.store.update_endpointslice(
        "apps",
        "orphan-eps",
        "backend",
        vec![],
        crate::store::SliceEndpoints {
            owner_service_uid: None,
            ports: BTreeMap::from([(
                8080u16,
                vec![BackendEndpoint {
                    address: "10.0.0.99".into(),
                    port: 8080,
                }],
            )]),
            port_names: Default::default(),
        },
    );
    assert!(sim.store.endpointslice_service.contains_key(&orphan_slice));
    assert!(sim.store.service_slice_endpoints.contains_key(&orphan_svc));
    assert!(sim.store.endpoints.contains_key(&orphan_ep_key));
    assert!(
        sim.enabled().contains(&Step::Prune),
        "stale EndpointSlice in store must enable Step::Prune"
    );

    sim.apply(&Step::Prune, &h);
    assert!(
        !sim.store.endpointslice_service.contains_key(&orphan_slice),
        "Step::Prune must evict stale orphan EndpointSlice"
    );
    assert!(
        !sim.store.service_slice_endpoints.contains_key(&orphan_svc),
        "Step::Prune must drop stale orphan slice endpoints"
    );
    assert!(
        !sim.store.endpoints.contains_key(&orphan_ep_key),
        "Step::Prune must drop published endpoints of stale orphan slice"
    );
    assert!(
        sim.store
            .endpointslice_service
            .contains_key(&live_slice_key),
        "Step::Prune must keep live dataplane EndpointSlice"
    );
    assert!(
        sim.store
            .endpoints
            .iter()
            .any(|e| e.key().namespace == live_svc_key.0 && e.key().name == live_svc_key.1),
        "Step::Prune must keep published endpoints of live dataplane slice"
    );
}

// ---------------------------------------------------------------------------
// Deep tier (MIP-0003 §6.1): full 4-kind (+EndpointSlice) settled-world and
// full fault-budget sweeps. Run locally or in nightly CI with:
//   cargo test --release -p minkgw-controller --lib esr_model::scenarios::deep_ -- --ignored --test-threads=1
// ---------------------------------------------------------------------------

#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_converges_from_a_settled_world_with_endpoint_slice() {
    let h = Harness::new();
    let initial = settled_world(&h, &tcp_world_objects(), budget(1));
    assert_converges(&check(initial, &h, MAX_STATES));
}

#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_route_cleanup_shared_route_with_endpoint_slice() {
    check_shared_route_preserves_foreign_entry(&Harness::new(), World::tcp());
}

#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_converges_through_a_restart() {
    let h = Harness::new();
    // 1. 4-kind (+EndpointSlice) empty start, all user actions.
    let empty_4 = Sim::starting_on(&BTreeMap::new(), budget(1));
    assert_converges(&check(
        with_faults(empty_4, vec![Step::Restart]),
        &h,
        MAX_STATES,
    ));

    // 2. Settled Gateway + dataplane Service + EndpointSlice, plain delete
    //    under restart (exercises #64/#66 + EndpointSlice relist under Restart).
    let mut gw_eps_world = World::tcp();
    gw_eps_world.kinds.retain(|k| *k != Kind::TcpRoute);
    let mut settled_gw_eps =
        settled_world_in(&h, gw_eps_world, &[(gw_key(), gateway_object())], budget(1));
    settled_gw_eps.allowed_actions = vec![UserAction::delete(gw_key())];
    assert_converges(&check(
        with_faults(settled_gw_eps, vec![Step::Restart]),
        &h,
        MAX_STATES,
    ));

    // 3. Gateway + TcpRoute settled start, route delete under restart
    //    (exercises SyncParents and #65 status-watch gate under Restart).
    let mut gr_world = World::tcp_without_endpoint_slice();
    gr_world.kinds.retain(|k| *k != Kind::Service);
    let mut settled_gr = settled_world_in(
        &h,
        gr_world,
        &[(gw_key(), gateway_object()), (route_key(), route_object())],
        budget(1),
    );
    settled_gr.allowed_actions = vec![UserAction::delete(route_key())];
    assert_converges(&check(
        with_faults(settled_gr, vec![Step::Restart]),
        &h,
        MAX_STATES,
    ));

    // 4. Gateway + Service settled start, foreground Gateway delete under
    //    restart. Full 4-kind settled + all actions + Restart awaits Phase 4
    //    state-space reduction (MIP-0003 §8 decision 6).
    let mut gw_world = World::tcp_without_endpoint_slice();
    gw_world.kinds.retain(|k| *k != Kind::TcpRoute);
    let mut settled_gw_fg =
        settled_world_in(&h, gw_world, &[(gw_key(), gateway_object())], budget(1));
    settled_gw_fg.allowed_actions = vec![UserAction::delete_foreground(gw_key())];
    assert_converges(&check(
        with_faults(settled_gw_fg, vec![Step::Restart]),
        &h,
        MAX_STATES,
    ));
}

#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_converges_through_an_api_fault() {
    assert_converges_through(
        &Harness::new(),
        &[
            Step::Fault(ApiFault::ServerError),
            Step::Fault(ApiFault::Throttled),
        ],
    );
}

#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_converges_through_a_prune() {
    let h = Harness::new();
    let settled = settled_world(&h, &tcp_world_objects(), budget(1));
    assert_converges(&check(
        with_faults(settled, vec![Step::Prune]),
        &h,
        MAX_STATES,
    ));
}

// ---------------------------------------------------------------------------
// Phase 2c: HTTPRoute hostname intersection, two-parent route (#52),
// ListenerSet, ReferenceGrant cross-namespace backend, and deleted
// GatewayClass with/without owned Deployment recovery evidence (#47, §2.3).
// ---------------------------------------------------------------------------

fn deleted_class_lkg_secret(class_name: &str) -> k8s_openapi::api::core::v1::Secret {
    use crate::tls_policy::{
        CanonicalTlsPolicy, LKG_SECRET_NAME, LkgPolicyRecord, controller_namespace, lkg_entry_key,
    };
    use k8s_openapi::ByteString;
    use k8s_openapi::api::core::v1::Secret;
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;

    let canonical_audit =
        minkgw_types::validate_and_canonicalize_rule_set(&minkgw_types::TlsCryptoRuleSet {
            min_tls_version: "1.2".into(),
            ..Default::default()
        })
        .expect("valid audit rule set");
    let policy = CanonicalTlsPolicy::from_rule_sets(
        None,
        Some(crate::tls_policy::CanonicalRuleSet::from(&canonical_audit)),
    )
    .expect("non-empty audit policy");
    let rec = LkgPolicyRecord {
        version: LkgPolicyRecord::CURRENT_VERSION,
        gateway_class: class_name.into(),
        cm_namespace: controller_namespace(),
        cm_name: "tls-policy".into(),
        cm_rv: "1".into(),
        policy,
    };
    let raw = serde_json::to_string(&rec).expect("serialize LKG record");
    Secret {
        metadata: ObjectMeta {
            name: Some(LKG_SECRET_NAME.into()),
            namespace: Some(controller_namespace()),
            resource_version: Some("1".into()),
            ..Default::default()
        },
        data: Some(BTreeMap::from([(
            lkg_entry_key(class_name),
            ByteString(raw.into_bytes()),
        )])),
        ..Default::default()
    }
}

#[test]
fn observable_detects_mutations_to_phase_2c_kinds() {
    use super::world::{
        gateway_class_object, gc_key, http_gateway_object, http_route_key, http_route_object,
        listener_set_object, ls_key,
    };
    let h = Harness::new();

    // GatewayClass status
    let gc_sim = settled_world_in(
        &h,
        World::gateway_with_class(),
        &[
            (gc_key(), gateway_class_object()),
            (gw_key(), gateway_object()),
        ],
        0,
    );
    let gc_base = gc_sim.observable();
    let mut gc_mut = gc_sim.fork();
    Arc::make_mut(gc_mut.cluster.objects.get_mut(&gc_key()).unwrap())["status"]["conditions"][0]
        ["status"] = json!("False");
    assert_ne!(gc_mut.observable(), gc_base, "GatewayClass.status mutation");

    // HTTPRoute status
    let hr_obj = http_route_object(
        json!([{"name": "gw", "namespace": "infra", "sectionName": "http"}]),
        json!(["app.example.com"]),
        None,
    );
    let hr_sim = settled_world_in(
        &h,
        World::http_hostname(),
        &[
            (gw_key(), http_gateway_object("gw", "*.example.com", false)),
            (http_route_key(), hr_obj),
            (svc_key(), service_object()),
        ],
        0,
    );
    let hr_base = hr_sim.observable();
    let mut hr_mut = hr_sim.fork();
    Arc::make_mut(hr_mut.cluster.objects.get_mut(&http_route_key()).unwrap())["status"]["parents"]
        [0]["conditions"][0]["status"] = json!("False");
    assert_ne!(hr_mut.observable(), hr_base, "HTTPRoute.status mutation");

    // ListenerSet status
    let ls_route = http_route_object(
        json!([{"group": "gateway.networking.k8s.io", "kind": "ListenerSet", "name": "ls", "namespace": "infra"}]),
        json!(["ls.example.com"]),
        None,
    );
    let ls_sim = settled_world_in(
        &h,
        World::listener_set(),
        &[
            (gw_key(), http_gateway_object("gw", "*.example.com", true)),
            (ls_key(), listener_set_object()),
            (http_route_key(), ls_route),
            (svc_key(), service_object()),
        ],
        0,
    );
    let ls_base = ls_sim.observable();
    let mut ls_mut = ls_sim.fork();
    Arc::make_mut(ls_mut.cluster.objects.get_mut(&ls_key()).unwrap())["status"]["conditions"][0]
        ["status"] = json!("False");
    assert_ne!(ls_mut.observable(), ls_base, "ListenerSet.status mutation");
}

#[test]
fn converges_http_route_hostname_intersection() {
    use super::world::{
        EDIT_HOSTNAME_MATCH, EDIT_HOSTNAME_MISMATCH, http_gateway_object, http_route_key,
        http_route_object,
    };
    let h = Harness::new();
    let mut sim = settled_world_in(
        &h,
        World::http_hostname(),
        &[
            (gw_key(), http_gateway_object("gw", "*.example.com", false)),
            (
                http_route_key(),
                http_route_object(
                    json!([{"name": "gw", "namespace": "infra", "sectionName": "http"}]),
                    json!(["app.example.com"]),
                    None,
                ),
            ),
            (svc_key(), service_object()),
        ],
        budget(1),
    );
    // Focus on toggling hostname compatibility and deleting/recreating the route.
    sim.allowed_actions = vec![
        UserAction::edit(http_route_key(), EDIT_HOSTNAME_MISMATCH),
        UserAction::edit(http_route_key(), EDIT_HOSTNAME_MATCH),
        UserAction::delete(http_route_key()),
    ];
    assert_converges(&check(sim, &h, MAX_STATES));
}

#[test]
fn converges_two_parent_http_route() {
    use super::world::{gw_a_key, http_gateway_object, http_route_key, http_route_object};
    let h = Harness::new();
    let mut sim = settled_world_in(
        &h,
        World::http_two_parents(),
        &[
            (
                gw_a_key(),
                http_gateway_object("gw-a", "*.example.com", false),
            ),
            (
                http_route_key(),
                http_route_object(
                    json!([
                        {"name": "gw-a", "namespace": "infra"},
                        {"name": "gw-b", "namespace": "infra"}
                    ]),
                    json!(["app.example.com"]),
                    None,
                ),
            ),
            (svc_key(), service_object()),
        ],
        budget(1),
    );
    // Single-action fast check for parent cleanup; the 2-action gw-a/gw-b sweep
    // runs in `deep_converges_two_parent_http_route_settled`.
    sim.allowed_actions = vec![UserAction::delete(gw_a_key())];
    assert_converges(&check(sim, &h, MAX_STATES));
}

#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_converges_two_parent_http_route_settled() {
    use super::world::{
        gw_a_key, gw_b_key, http_gateway_object, http_route_key, http_route_object,
    };
    let h = Harness::new();
    let mut sim = settled_world_in(
        &h,
        World::http_two_parents(),
        &[
            (
                gw_a_key(),
                http_gateway_object("gw-a", "*.example.com", false),
            ),
            (
                http_route_key(),
                http_route_object(
                    json!([
                        {"name": "gw-a", "namespace": "infra"},
                        {"name": "gw-b", "namespace": "infra"}
                    ]),
                    json!(["app.example.com"]),
                    None,
                ),
            ),
            (svc_key(), service_object()),
        ],
        budget(1),
    );
    sim.allowed_actions = vec![
        UserAction::delete(gw_a_key()),
        UserAction::create(gw_b_key()),
    ];
    assert_converges(&check(sim, &h, MAX_STATES));
}

#[test]
fn converges_reference_grant_cross_namespace() {
    use super::world::{
        backend_service_object, backend_svc_key, http_gateway_object, http_route_key,
        http_route_object, ref_grant_key, reference_grant_object,
    };
    let h = Harness::new();
    let mut sim = settled_world_in(
        &h,
        World::reference_grant(),
        &[
            (gw_key(), http_gateway_object("gw", "*.example.com", false)),
            (
                http_route_key(),
                http_route_object(
                    json!([{"name": "gw", "namespace": "infra"}]),
                    json!(["app.example.com"]),
                    Some("backend-ns"),
                ),
            ),
            (backend_svc_key(), backend_service_object()),
            (ref_grant_key(), reference_grant_object()),
        ],
        budget(1),
    );
    sim.allowed_actions = vec![
        UserAction::delete(ref_grant_key()),
        UserAction::delete(backend_svc_key()),
    ];
    assert_converges(&check(sim, &h, MAX_STATES));
}

/// A `GRPCRoute` on a `ListenerSet`: either side, or the Gateway, may come and go.
#[test]
fn converges_grpc_route_on_a_listener_set() {
    use super::world::{http_gateway_object, listener_set_object, ls_key};
    let h = Harness::new();
    let route_key = ("grpcroutes".into(), "apps".into(), "gr".into());
    let route = json!({
        "apiVersion": "gateway.networking.k8s.io/v1", "kind": "GRPCRoute",
        "metadata": {"name": "gr", "namespace": "apps", "generation": 1},
        "spec": {
            "parentRefs": [{"kind": "ListenerSet", "name": "ls", "namespace": "infra"}],
            "hostnames": ["ls.example.com"],
            "rules": [{"backendRefs": [{"name": "backend", "port": 80}]}]
        }
    });
    let objects = [
        (gw_key(), http_gateway_object("gw", "*.example.com", true)),
        (ls_key(), listener_set_object()),
        (route_key, route),
    ];
    let world = || {
        let mut world = World::listener_set();
        world.kinds = vec![Kind::Gateway, Kind::ListenerSet, Kind::GrpcRoute];
        world.templates = BTreeMap::from(objects.clone());
        world
    };
    let sim = settled_world_in(&h, world(), &objects, budget(1));
    let status = |i: usize| &sim.cluster.objects[&objects[i].0]["status"];
    assert_eq!(status(1)["listeners"][0]["attachedRoutes"], 1);
    assert_eq!(status(0)["listeners"][0]["attachedRoutes"], 0);
    let parent = &status(2)["parents"][0];
    assert_eq!(parent["parentRef"]["kind"], "ListenerSet");
    assert_eq!(parent["conditions"][0]["type"], "Accepted");
    assert_eq!(parent["conditions"][0]["status"], "True");

    for (key, _) in &objects {
        let mut sim = sim.fork();
        sim.allowed_actions = vec![UserAction::delete(key.clone())];
        assert_converges(&check(sim, &h, MAX_STATES));

        let others: Vec<_> = objects.iter().filter(|(k, _)| k != key).cloned().collect();
        let mut sim = settled_world_in(&h, world(), &others, budget(1));
        sim.allowed_actions = vec![UserAction::create(key.clone())];
        assert_converges(&check(sim, &h, MAX_STATES));
    }
}

#[test]
fn converges_listener_set() {
    use super::world::{
        http_gateway_object, http_route_key, http_route_object, listener_set_object, ls_key,
    };
    let h = Harness::new();
    let mut ls_world = World::listener_set();
    ls_world.kinds.retain(|k| *k != Kind::Service);
    let mut sim = settled_world_in(
        &h,
        ls_world,
        &[
            (gw_key(), http_gateway_object("gw", "*.example.com", true)),
            (ls_key(), listener_set_object()),
            (
                http_route_key(),
                http_route_object(
                    json!([{"group": "gateway.networking.k8s.io", "kind": "ListenerSet", "name": "ls", "namespace": "infra"}]),
                    json!(["ls.example.com"]),
                    None,
                ),
            ),
        ],
        budget(1),
    );
    sim.allowed_actions = vec![UserAction::delete(ls_key())];
    assert_converges(&check(sim, &h, MAX_STATES));
}

/// The settled [`World::listener_set_selector`] with Namespace `apps` in `env`.
fn settled_listener_selector(h: &Harness, env: &str, actions: Vec<UserAction>) -> Sim {
    use super::world::{apps_ls_key, apps_ns_key, env_namespace_object};
    let world = World::listener_set_selector();
    let objects = [
        (gw_key(), world.templates[&gw_key()].clone()),
        (apps_ls_key(), world.templates[&apps_ls_key()].clone()),
        (apps_ns_key(), env_namespace_object(env)),
    ];
    let mut sim = settled_world_in(h, world, &objects, budget(1));
    sim.allowed_actions = actions;
    sim
}

/// Whether ListenerSet `apps/ls` tells its owner that it is accepted.
fn listener_set_reported_accepted(sim: &Sim) -> bool {
    let status = &sim.cluster.objects[&super::world::apps_ls_key()]["status"];
    let conditions = status["conditions"].as_array().expect("conditions");
    let accepted = conditions.iter().find(|c| c["type"] == "Accepted");
    accepted.expect("an Accepted condition")["status"] == "True"
}

/// A ListenerSet is accepted while its namespace meets the whole selector of
/// the Gateway, `matchExpressions` included, as the namespace's labels and the
/// selector change.
#[test]
fn listener_set_attaches_only_from_a_selected_namespace() {
    use super::world::{
        EDIT_GW_EMPTY_SELECTOR, EDIT_GW_EXCLUDE_PROD, EDIT_NS_ENV_DEV, EDIT_NS_ENV_PROD,
        EDIT_NS_LABEL_BETA, apps_ns_key,
    };
    let h = Harness::new();
    for (env, accepted, actions) in [
        (
            "prod",
            true,
            vec![
                UserAction::edit(apps_ns_key(), EDIT_NS_ENV_DEV),
                UserAction::edit(apps_ns_key(), EDIT_NS_LABEL_BETA),
                UserAction::edit(gw_key(), EDIT_GW_EXCLUDE_PROD),
                UserAction::edit(gw_key(), EDIT_GW_EMPTY_SELECTOR),
                UserAction::delete(apps_ns_key()),
            ],
        ),
        (
            "dev",
            false,
            vec![
                UserAction::edit(apps_ns_key(), EDIT_NS_ENV_PROD),
                UserAction::edit(gw_key(), EDIT_GW_EXCLUDE_PROD),
            ],
        ),
    ] {
        let settled = settled_listener_selector(&h, env, actions);
        assert_eq!(listener_set_reported_accepted(&settled), accepted, "{env}");
        assert_converges(&check(settled, &h, MAX_STATES));
    }
}

/// An admitted ListenerSet is refused again once the selector asks for nothing.
#[test]
fn listener_set_detaches_when_the_selector_is_emptied() {
    use super::world::EDIT_GW_EMPTY_SELECTOR;
    let h = Harness::new();
    let empty = UserAction::edit(gw_key(), EDIT_GW_EMPTY_SELECTOR);
    let mut sim = settled_listener_selector(&h, "prod", vec![empty.clone()]);
    assert!(listener_set_reported_accepted(&sim));
    sim.apply(&Step::User(empty), &h);
    sim.run_to_rest(&h);
    let selector = &sim.cluster.objects[&gw_key()]["spec"]["allowedListeners"]["namespaces"];
    assert_eq!(
        selector["selector"],
        json!({"matchLabels": {}, "matchExpressions": []})
    );
    assert!(!listener_set_reported_accepted(&sim));
}

/// Every pair of label and selector changes.
#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_listener_set_attaches_only_from_a_selected_namespace() {
    let h = Harness::new();
    let actions = World::listener_set_selector().actions;
    let mut initial = settled_listener_selector(&h, "prod", actions);
    initial.user_budget = budget(2);
    assert_converges(&check(initial, &h, MAX_STATES));
}

/// The model finds a controller that reads the selector without its
/// `matchExpressions` (as up to `0.8.0`), in the settled world already: a fresh
/// controller accepts the same, so only the property can tell.
#[test]
fn mutation_listener_selector_ignores_expressions_fails() {
    let _guard = mutations::with_listener_selector_ignores_expressions();
    let h = Harness::new();
    let initial = settled_listener_selector(&h, "dev", Vec::new());
    assert!(listener_set_reported_accepted(&initial));
    let Outcome::Violations(violations) = check(initial, &h, MAX_STATES).outcome else {
        panic!("expected LISTENERSET NOT PERMITTED");
    };
    assert!(
        violations
            .iter()
            .any(|v| v.contains("LISTENERSET NOT PERMITTED")),
        "got: {violations:?}"
    );
}

/// A `TLSRoute` on a `ListenerSet`: either side, or the Gateway, may come and go.
#[test]
fn converges_tls_route_on_a_listener_set() {
    use super::world::{
        http_gateway_object, listener_set_object, listener_set_tls_route_object, ls_key,
        tls_route_key,
    };
    let h = Harness::new();
    let mut set = listener_set_object();
    let listener = &mut set["spec"]["listeners"][0];
    listener["protocol"] = json!("TLS");
    listener["tls"] = json!({"mode": "Passthrough"});
    let objects = [
        (gw_key(), http_gateway_object("gw", "*.example.com", true)),
        (ls_key(), set),
        (
            tls_route_key("infra"),
            listener_set_tls_route_object("infra", "ls", "ls.example.com"),
        ),
    ];
    let world = || {
        let mut world = World::listener_set();
        world.kinds = vec![Kind::Gateway, Kind::ListenerSet, Kind::TlsRoute];
        world.templates = BTreeMap::from(objects.clone());
        world
    };
    let sim = settled_world_in(&h, world(), &objects, budget(1));
    assert_eq!(
        sim.cluster.objects[&ls_key()]["status"]["listeners"][0]["attachedRoutes"],
        1
    );
    let gateway = &sim.cluster.objects[&gw_key()]["status"];
    assert_eq!(gateway["listeners"][0]["attachedRoutes"], 0);
    let parent = &sim.cluster.objects[&tls_route_key("infra")]["status"]["parents"][0];
    assert_eq!(parent["parentRef"]["kind"], "ListenerSet");
    assert_eq!(parent["conditions"][0]["type"], "Accepted");
    assert_eq!(parent["conditions"][0]["status"], "True");

    for (key, _) in &objects {
        let mut sim = sim.fork();
        sim.allowed_actions = vec![UserAction::delete(key.clone())];
        assert_converges(&check(sim, &h, MAX_STATES));

        let others: Vec<_> = objects.iter().filter(|(k, _)| k != key).cloned().collect();
        let mut sim = settled_world_in(&h, world(), &others, budget(1));
        sim.allowed_actions = vec![UserAction::create(key.clone())];
        assert_converges(&check(sim, &h, MAX_STATES));
    }
}

/// MIP-0003 §2.3 & #47: under a deleted `GatewayClass` whose LKG policy is
/// retained in `minkgw-tls-policy-lkg`, a Gateway WITHOUT an owned Deployment
/// is evicted with no status write, while a Gateway WITH an owned Deployment
/// kept as recovery evidence is retained and matches a fresh oracle controller.
#[test]
fn converges_gateway_under_deleted_class_with_and_without_deployment() {
    let h = Harness::new();
    let lkg_secret = deleted_class_lkg_secret("minkgw");

    // 1. Without an owned Deployment: Gateway must be evicted cleanly.
    let mut no_dep_world = World::tcp_without_endpoint_slice();
    no_dep_world.kinds = vec![Kind::Gateway];
    no_dep_world.actions = vec![UserAction::delete(gw_key())];
    let mut no_dep_cluster = Cluster::default();
    no_dep_cluster.put(gw_key(), gateway_object());
    let no_dep_sim = Sim::starting_in(
        Arc::new(no_dep_world),
        &no_dep_cluster.objects,
        budget(1),
        true,
    )
    .with_seed_secrets(vec![lkg_secret.clone()]);
    let mut rested_no_dep = no_dep_sim.fork();
    rested_no_dep.user_budget = 0;
    rested_no_dep.run_to_rest(&h);
    assert!(
        rested_no_dep.store.gateways.is_empty(),
        "Gateway under deleted class without owned Deployment must be evicted"
    );
    assert!(
        rested_no_dep.cluster.objects[&gw_key()]
            .get("status")
            .is_none(),
        "deleted-class eviction without Deployment must not write Gateway.status"
    );
    assert_converges(&check(no_dep_sim, &h, MAX_STATES));

    // 2. With an owned Deployment (provisioned while the class existed, kept as
    //    recovery evidence): Gateway must stay accepted and converge to oracle.
    let mut setup = settled_world_without_endpoint_slice(&h, &[(gw_key(), gateway_object())], 0);
    let deploy_key = setup
        .cluster
        .objects
        .keys()
        .find(|k| k.0 == "deployments" && k.1 == "infra")
        .expect("provisioned Deployment must exist")
        .clone();
    // Restart onto the same cluster with the deleted-class LKG Secret and mark
    // the owned Deployment as recovery evidence (§2.3).
    let mut with_dep_world = World::tcp_without_endpoint_slice();
    with_dep_world.kinds = vec![Kind::Gateway];
    with_dep_world.actions = vec![UserAction::delete(gw_key())];
    let mut with_dep_sim = Sim::starting_in(
        Arc::new(with_dep_world),
        &setup.cluster.objects,
        budget(1),
        true,
    )
    .with_seed_secrets(vec![lkg_secret]);
    with_dep_sim.recovery_evidence.insert(deploy_key.clone());
    let mut rested_with_dep = with_dep_sim.fork();
    rested_with_dep.user_budget = 0;
    rested_with_dep.run_to_rest(&h);
    assert!(
        rested_with_dep
            .store
            .gateways
            .contains_key(&NamespacedName {
                namespace: "infra".into(),
                name: "gw".into(),
            }),
        "Gateway under deleted class WITH owned Deployment must be retained"
    );
    // Also verify clean_for_oracle keeps the Deployment identity while stripping spec.
    let cleaned = clean_for_oracle(
        &setup.cluster.objects,
        &with_dep_sim.managed_classes,
        &with_dep_sim.recovery_evidence,
    );
    let cleaned_dep = cleaned
        .get(&deploy_key)
        .expect("recovery evidence Deployment must survive clean_for_oracle");
    assert!(cleaned_dep.get("spec").is_none());
    assert!(cleaned_dep["metadata"]["ownerReferences"].is_array());
    assert_converges(&check(with_dep_sim, &h, MAX_STATES));

    // 3. Stepping Prune with Kind::GatewayClass enabled when the seeded LKG
    //    class is still referenced by the live Gateway must not panic even if
    //    prune returns 0 removals (`Kept`), and the deleted class must survive.
    let mut prune_world = World::gateway_with_class();
    prune_world.kinds = vec![Kind::GatewayClass, Kind::Gateway];
    prune_world.actions = vec![];
    let mut prune_sim = with_faults(
        Sim::starting_in(
            Arc::new(prune_world),
            &setup.cluster.objects,
            budget(0),
            true,
        )
        .with_seed_secrets(vec![deleted_class_lkg_secret("minkgw")]),
        vec![Step::Prune],
    );
    prune_sim.recovery_evidence.insert(deploy_key);
    prune_sim.run_to_rest(&h);
    assert!(
        prune_sim.enabled().contains(&Step::Prune),
        "retained deleted GatewayClass absent from reflector makes Step::Prune enabled"
    );
    prune_sim.apply(&Step::Prune, &h);
    assert!(
        prune_sim
            .store
            .gateway_classes
            .get("minkgw")
            .is_some_and(|gc| gc.deleted),
        "prune must retain deleted GatewayClass still referenced by a live Gateway"
    );
    prune_sim.run_to_rest(&h);

    setup.allowed_actions.clear();
}

/// Deterministic trace exercising issue #52: moving an HTTPRoute's sole known
/// parent from `gw-a` to `gw-b` with equal conditions and unchanged route
/// generation must replace the owned `status.parents` entry with `gw-b`.
#[test]
fn deterministic_http_route_parent_swap_covers_issue_52() {
    use super::world::{
        gw_a_key, gw_b_key, http_gateway_object, http_route_key, http_route_object,
    };
    let h = Harness::new();
    let mut sim = settled_world_in(
        &h,
        World::http_two_parents(),
        &[
            (
                gw_a_key(),
                http_gateway_object("gw-a", "*.example.com", false),
            ),
            (
                http_route_key(),
                http_route_object(
                    json!([
                        {"name": "gw-a", "namespace": "infra"},
                        {"name": "gw-b", "namespace": "infra"}
                    ]),
                    json!(["app.example.com"]),
                    None,
                ),
            ),
            (svc_key(), service_object()),
        ],
        2,
    );

    let initial_route = sim.cluster.objects[&http_route_key()].clone();
    let initial_gen = initial_route["metadata"]["generation"].clone();
    let initial_parents: Vec<&Value> = initial_route["status"]["parents"]
        .as_array()
        .expect("initial HTTPRoute status.parents")
        .iter()
        .filter(|p| p["controllerName"] == crate::reconcilers::CONTROLLER_NAME)
        .collect();
    assert_eq!(initial_parents.len(), 1);
    assert_eq!(initial_parents[0]["parentRef"]["name"], "gw-a");
    let initial_conds = initial_parents[0]["conditions"].clone();

    // Delete gw-a and create gw-b, processing both Gateway changes before
    // running the queued HTTPRoute reconcile.
    sim.apply(&Step::User(UserAction::delete(gw_a_key())), &h);
    sim.apply(&Step::User(UserAction::create(gw_b_key())), &h);
    let hr_short = (http_route_key().1, http_route_key().2);
    let mut steps = 0;
    loop {
        let next = sim.enabled().into_iter().find(|s| {
            !matches!(s, Step::User(_))
                && !matches!(s, Step::Reconcile(Kind::HttpRoute, k) if *k == hr_short)
        });
        let Some(step) = next else {
            break;
        };
        sim.apply(&step, &h);
        steps += 1;
        assert!(steps < 200, "unexpected loop while settling gw-a -> gw-b");
    }
    assert!(
        sim.sched(Kind::HttpRoute).queue.contains(&hr_short),
        "HTTPRoute must be queued after gw-a deletion and gw-b creation"
    );
    sim.apply(&Step::Reconcile(Kind::HttpRoute, hr_short), &h);
    sim.run_to_rest(&h);

    let after_route = sim.cluster.objects[&http_route_key()].clone();
    assert_eq!(after_route["metadata"]["generation"], initial_gen);
    let after_parents: Vec<&Value> = after_route["status"]["parents"]
        .as_array()
        .expect("updated HTTPRoute status.parents")
        .iter()
        .filter(|p| p["controllerName"] == crate::reconcilers::CONTROLLER_NAME)
        .collect();
    assert_eq!(after_parents.len(), 1);
    assert_eq!(after_parents[0]["parentRef"]["name"], "gw-b");
    let initial_conds: Vec<k8s_openapi::apimachinery::pkg::apis::meta::v1::Condition> =
        serde_json::from_value(initial_conds).expect("deserialize initial HTTPRoute conditions");
    let after_conds: Vec<k8s_openapi::apimachinery::pkg::apis::meta::v1::Condition> =
        serde_json::from_value(after_parents[0]["conditions"].clone())
            .expect("deserialize updated HTTPRoute conditions");
    assert!(
        crate::status::conditions_equal(&after_conds, &initial_conds),
        "parent swap with identical conditions must still replace parentRef (#52): before={initial_conds:?}, after={after_conds:?}"
    );
}

#[test]
fn converges_phase_2c_from_empty() {
    use super::world::{
        backend_service_object, backend_svc_key, gc_key, http_gateway_object, http_route_key,
        http_route_object, ls_key, ref_grant_key,
    };
    let h = Harness::new();

    // GatewayClass + Gateway from empty class.
    let mut gc_world = World::gateway_with_class();
    gc_world.actions = vec![UserAction::create(gc_key())];
    let mut gc_cluster = Cluster::default();
    gc_cluster.put(gw_key(), gateway_object());
    let gc_sim = Sim::starting_in(Arc::new(gc_world), &gc_cluster.objects, budget(1), true);
    assert_converges(&check(gc_sim, &h, MAX_STATES));

    // HTTPRoute hostname intersection from empty route.
    let mut hr_world = World::http_hostname();
    hr_world.actions = vec![UserAction::create(http_route_key())];
    let hr_sim = Sim::starting_in(Arc::new(hr_world), &BTreeMap::new(), budget(1), true);
    assert_converges(&check(hr_sim, &h, MAX_STATES));

    // ReferenceGrant cross-namespace: start with Gateway, HTTPRoute, and
    // cross-namespace backend Service settled (no grant yet), verify
    // RefNotPermitted, then create only the grant and assert ResolvedRefs
    // flips True without editing the route.
    let mut rg_sim = settled_world_in(
        &h,
        World::reference_grant(),
        &[
            (gw_key(), http_gateway_object("gw", "*.example.com", false)),
            (
                http_route_key(),
                http_route_object(
                    json!([{"name": "gw", "namespace": "infra"}]),
                    json!(["app.example.com"]),
                    Some("backend-ns"),
                ),
            ),
            (backend_svc_key(), backend_service_object()),
        ],
        budget(1),
    );
    let route_before_grant = &rg_sim.cluster.objects[&http_route_key()];
    let before_gen = route_before_grant["metadata"]["generation"].clone();
    let before_rr = route_before_grant["status"]["parents"][0]["conditions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["type"] == "ResolvedRefs")
        .expect("ResolvedRefs condition before grant");
    assert_eq!(before_rr["status"], "False");
    assert_eq!(before_rr["reason"], "RefNotPermitted");

    let mut rg_trace = rg_sim.fork();
    rg_trace.user_budget = 1;
    rg_trace.apply(&Step::User(UserAction::create(ref_grant_key())), &h);
    rg_trace.user_budget = 0;
    rg_trace.run_to_rest(&h);
    let route_after_grant = &rg_trace.cluster.objects[&http_route_key()];
    assert_eq!(route_after_grant["metadata"]["generation"], before_gen);
    let after_rr = route_after_grant["status"]["parents"][0]["conditions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["type"] == "ResolvedRefs")
        .expect("ResolvedRefs condition after grant");
    assert_eq!(
        after_rr["status"], "True",
        "creating ReferenceGrant must wake HTTPRoute and flip ResolvedRefs=True"
    );

    rg_sim.allowed_actions = vec![UserAction::create(ref_grant_key())];
    assert_converges(&check(rg_sim, &h, MAX_STATES));

    // ListenerSet from settled Gateway (ListenerSet created; the cold-start
    // SyncParents gate is verified by `listener_set_cold_start_holds_sync_parents_until_settled`).
    let mut ls_world = World::listener_set();
    ls_world.kinds.retain(|k| *k != Kind::Service);
    let mut ls_sim = settled_world_in(
        &h,
        ls_world,
        &[(gw_key(), http_gateway_object("gw", "*.example.com", true))],
        budget(1),
    );
    ls_sim.allowed_actions = vec![UserAction::create(ls_key())];
    assert_converges(&check(ls_sim, &h, MAX_STATES));
}

/// Cold-start check for the ListenerSet startup gate: `Step::SyncParents` must
/// stay disabled after Gateway settles until ListenerSet's watch is delivered
/// AND reconciled.
#[test]
fn listener_set_cold_start_holds_sync_parents_until_settled() {
    use super::world::{http_gateway_object, listener_set_object, ls_key};
    let h = Harness::new();
    let mut ls_world = World::listener_set();
    ls_world.kinds.retain(|k| *k != Kind::Service);
    let mut cluster = Cluster::default();
    cluster.put(gw_key(), http_gateway_object("gw", "*.example.com", true));
    cluster.put(ls_key(), listener_set_object());
    let mut sim = Sim::starting_in(Arc::new(ls_world), &cluster.objects, budget(0), true);

    // 1. Settle Gateway without delivering Watch(ListenerSet).
    for _ in 0..100 {
        let next = sim.enabled().into_iter().find(|s| {
            matches!(
                s,
                Step::Watch(Kind::Gateway)
                    | Step::Bus(Kind::Gateway)
                    | Step::Reconcile(Kind::Gateway, _)
                    | Step::Bus(Kind::ListenerSet)
            )
        });
        let Some(step) = next else {
            break;
        };
        sim.apply(&step, &h);
    }
    assert!(
        !sim.enabled().contains(&Step::SyncParents),
        "SyncParents must stay disabled before Watch(ListenerSet)"
    );

    // 2. Deliver Watch(ListenerSet) without reconciling it yet.
    sim.apply(&Step::Watch(Kind::ListenerSet), &h);
    assert!(
        !sim.enabled().contains(&Step::SyncParents),
        "SyncParents must stay disabled after Watch(ListenerSet) before Reconcile(ListenerSet)"
    );

    // 3. Reconcile ListenerSet (and drain any resulting bus events on Gateway/LS).
    let ls_short = (ls_key().1, ls_key().2);
    sim.apply(&Step::Reconcile(Kind::ListenerSet, ls_short), &h);
    for _ in 0..50 {
        let next = sim
            .enabled()
            .into_iter()
            .find(|s| matches!(s, Step::Bus(Kind::Gateway) | Step::Bus(Kind::ListenerSet)));
        let Some(step) = next else {
            break;
        };
        sim.apply(&step, &h);
    }
    assert!(
        sim.enabled().contains(&Step::SyncParents),
        "SyncParents must become enabled once Gateway and ListenerSet settle"
    );
}

#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_converges_gateway_class_and_gateway_lifecycle() {
    use super::world::{gateway_class_object, gc_key};
    let h = Harness::new();

    // 1a. Policy-free GatewayClass create/delete with no Gateway present.
    let mut gc_only_world = World::gateway_with_class();
    gc_only_world.actions = vec![UserAction::create(gc_key()), UserAction::delete(gc_key())];
    let gc_only = Sim::starting_in(Arc::new(gc_only_world), &BTreeMap::new(), budget(1), true);
    assert_converges(&check(gc_only, &h, MAX_STATES));

    // 1b. Policy-free settled (GatewayClass, Gateway): deleting the Gateway converges.
    //     (Deleting a policy-free Default class while a Gateway exists intentionally
    //     keeps cached Gateways serving on the running leader while a restart drops
    //     adoption; see docs/mip-0002-ca.md and docs/mip-0003-verification.md §3.3.)
    let mut settled_pf = settled_world_in(
        &h,
        World::gateway_with_class(),
        &[
            (gc_key(), gateway_class_object()),
            (gw_key(), gateway_object()),
        ],
        budget(1),
    );
    settled_pf.allowed_actions = vec![UserAction::delete(gw_key())];
    assert_converges(&check(settled_pf, &h, MAX_STATES));

    // 1c. Policy-free Gateway create OR GatewayClass delete (kept independent so
    //     MODEL_BUDGET>=2 cannot create a Gateway and then delete its policy-free
    //     Default class, which is the intentional retention exception in 1b).
    let settled_gc_only = settled_world_in(
        &h,
        World::gateway_with_class(),
        &[(gc_key(), gateway_class_object())],
        budget(1),
    );
    let mut create_gw = settled_gc_only.fork();
    create_gw.allowed_actions = vec![UserAction::create(gw_key())];
    assert_converges(&check(create_gw, &h, MAX_STATES));

    let mut delete_gc = settled_gc_only;
    delete_gc.allowed_actions = vec![UserAction::delete(gc_key())];
    assert_converges(&check(delete_gc, &h, MAX_STATES));

    // 2. Deleted policy-bearing GatewayClass (LKG Secret seeded) with Gateway,
    //    Service, EndpointSlice, and owned Deployment kept as recovery evidence.
    //    (Live deletion of a policy-bearing class requires ConfigMap+Secret
    //    watches, deferred to Phase 2d.)
    let mk_gw_eps_world = || {
        let mut w = World::tcp();
        w.kinds.retain(|k| *k != Kind::TcpRoute);
        w
    };
    let setup = settled_world_in(&h, mk_gw_eps_world(), &[(gw_key(), gateway_object())], 0);
    let deploy_key = setup
        .cluster
        .objects
        .keys()
        .find(|k| k.0 == "deployments" && k.1 == "infra")
        .expect("provisioned Deployment must exist")
        .clone();
    let mut with_dep_sim = Sim::starting_in(
        Arc::new(mk_gw_eps_world()),
        &setup.cluster.objects,
        budget(1),
        true,
    )
    .with_seed_secrets(vec![deleted_class_lkg_secret("minkgw")]);
    with_dep_sim.recovery_evidence.insert(deploy_key);
    with_dep_sim.allowed_actions = vec![UserAction::delete(gw_key())];
    assert_converges(&check(with_dep_sim, &h, MAX_STATES));
}

#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_converges_listener_set_full() {
    use super::world::{
        http_gateway_object, http_route_key, http_route_object, listener_set_object, ls_key,
    };
    let h = Harness::new();
    let sim = settled_world_in(
        &h,
        World::listener_set(),
        &[
            (gw_key(), http_gateway_object("gw", "*.example.com", true)),
            (ls_key(), listener_set_object()),
            (
                http_route_key(),
                http_route_object(
                    json!([{"group": "gateway.networking.k8s.io", "kind": "ListenerSet", "name": "ls", "namespace": "infra"}]),
                    json!(["ls.example.com"]),
                    None,
                ),
            ),
            (svc_key(), service_object()),
        ],
        budget(1),
    );
    assert_converges(&check(sim, &h, MAX_STATES));
}

#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_converges_two_parent_http_route_from_empty() {
    use super::world::{http_route_key, http_route_object};
    let h = Harness::new();
    let sim = settled_world_in(
        &h,
        World::http_two_parents(),
        &[
            (
                http_route_key(),
                http_route_object(
                    json!([
                        {"name": "gw-a", "namespace": "infra"},
                        {"name": "gw-b", "namespace": "infra"}
                    ]),
                    json!(["app.example.com"]),
                    None,
                ),
            ),
            (svc_key(), service_object()),
        ],
        budget(1),
    );
    assert_converges(&check(sim, &h, MAX_STATES));
}

// ---------------------------------------------------------------------------
// Phase 2d scenarios: Secret, ConfigMap, BackendTLSPolicy, Namespace
// ---------------------------------------------------------------------------

#[test]
fn observable_detects_mutations_to_phase_2d_kinds() {
    use super::world::{
        apps_ns_key, backend_tls_policy_object, btls_key, ca_cm_key, ca_config_map_object,
        http_gateway_object, http_route_key, http_route_object, https_gateway_object,
        namespace_object, selector_gateway_object, tls_secret_key, tls_secret_object,
    };
    let h = Harness::new();

    // Secret store data
    let sec_sim = settled_world_in(
        &h,
        World::tls_secret(),
        &[
            (gw_key(), https_gateway_object()),
            (tls_secret_key(), tls_secret_object(true)),
        ],
        0,
    );
    let sec_base = sec_sim.observable();
    let sec_mut = sec_sim.fork();
    sec_mut.store.secrets.remove(&NamespacedName {
        namespace: "infra".into(),
        name: "tls-cert".into(),
    });
    assert_ne!(sec_mut.observable(), sec_base, "store.secrets mutation");

    // ConfigMap + BackendTLSPolicy status & store
    let btls_sim = settled_world_in(
        &h,
        World::backend_tls_policy(),
        &[
            (gw_key(), http_gateway_object("gw", "*.example.com", false)),
            (
                http_route_key(),
                http_route_object(
                    json!([{"name": "gw", "namespace": "infra", "sectionName": "http"}]),
                    json!(["app.example.com"]),
                    None,
                ),
            ),
            (svc_key(), service_object()),
            (btls_key(), backend_tls_policy_object()),
            (ca_cm_key(), ca_config_map_object(true)),
        ],
        0,
    );
    let btls_base = btls_sim.observable();
    let mut btls_status_mut = btls_sim.fork();
    Arc::make_mut(
        btls_status_mut
            .cluster
            .objects
            .get_mut(&btls_key())
            .unwrap(),
    )["status"]["ancestors"][0]["conditions"][0]["status"] = json!("False");
    assert_ne!(
        btls_status_mut.observable(),
        btls_base,
        "BackendTLSPolicy.status mutation"
    );
    let cm_mut = btls_sim.fork();
    cm_mut.store.config_maps.remove(&NamespacedName {
        namespace: "apps".into(),
        name: "backend-ca".into(),
    });
    assert_ne!(cm_mut.observable(), btls_base, "store.config_maps mutation");

    // Namespace labels
    let ns_sim = settled_world_in(
        &h,
        World::namespace_selector(),
        &[
            (gw_key(), selector_gateway_object()),
            (
                http_route_key(),
                http_route_object(
                    json!([{"name": "gw", "namespace": "infra", "sectionName": "http"}]),
                    json!(["app.example.com"]),
                    None,
                ),
            ),
            (svc_key(), service_object()),
            (apps_ns_key(), namespace_object("alpha")),
        ],
        0,
    );
    let ns_base = ns_sim.observable();
    let ns_mut = ns_sim.fork();
    ns_mut.store.namespace_labels.remove("apps");
    assert_ne!(
        ns_mut.observable(),
        ns_base,
        "store.namespace_labels mutation"
    );
}

#[test]
fn converges_tls_listener_secret_lifecycle() {
    use super::world::{
        EDIT_SECRET_MALFORMED_KEY, EDIT_SECRET_MISMATCHED_KEY, EDIT_SECRET_VALID_KEY,
        https_gateway_object, tls_secret_key, tls_secret_object,
    };
    let h = Harness::new();

    // Settled valid Secret -> rotate to malformed key (InvalidCertificateRef) or delete.
    let mut sim = settled_world_in(
        &h,
        World::tls_secret(),
        &[
            (gw_key(), https_gateway_object()),
            (tls_secret_key(), tls_secret_object(true)),
        ],
        budget(1),
    );
    sim.allowed_actions = vec![
        UserAction::edit(tls_secret_key(), EDIT_SECRET_MALFORMED_KEY),
        UserAction::delete(tls_secret_key()),
    ];
    assert_converges(&check(sim, &h, MAX_STATES));

    // Separate valid -> mismatched (parseable PKCS#8) data rotation check.
    let mut mismatch_sim = settled_world_in(
        &h,
        World::tls_secret(),
        &[
            (gw_key(), https_gateway_object()),
            (tls_secret_key(), tls_secret_object(true)),
        ],
        budget(1),
    );
    mismatch_sim.allowed_actions = vec![UserAction::edit(
        tls_secret_key(),
        EDIT_SECRET_MISMATCHED_KEY,
    )];
    assert_converges(&check(mismatch_sim, &h, MAX_STATES));

    // Missing Secret -> create valid Secret; malformed Secret -> rotate to valid key.
    let mut missing_sim = settled_world_in(
        &h,
        World::tls_secret(),
        &[(gw_key(), https_gateway_object())],
        budget(1),
    );
    missing_sim.allowed_actions = vec![UserAction::create(tls_secret_key())];
    assert_converges(&check(missing_sim, &h, MAX_STATES));

    let mut malformed_sim = settled_world_in(
        &h,
        World::tls_secret(),
        &[
            (gw_key(), https_gateway_object()),
            (tls_secret_key(), tls_secret_object(false)),
        ],
        budget(1),
    );
    malformed_sim.allowed_actions = vec![UserAction::edit(tls_secret_key(), EDIT_SECRET_VALID_KEY)];
    assert_converges(&check(malformed_sim, &h, MAX_STATES));
}

/// Gateway, the two ListenerSets that share `certs/tls-cert` and its grant.
/// The Secret itself is left out.
fn listener_set_tls_objects() -> Vec<(super::api_server::ObjKey, Value)> {
    use super::world::{
        LS_CERT_NAMESPACE, http_gateway_object, https_listener_set_object, https_ls_key,
    };
    vec![
        (gw_key(), http_gateway_object("gw", "*.example.com", true)),
        (
            https_ls_key(LS_CERT_NAMESPACE),
            https_listener_set_object(LS_CERT_NAMESPACE, 8443, None),
        ),
        (
            https_ls_key("apps"),
            https_listener_set_object("apps", 9443, Some(LS_CERT_NAMESPACE)),
        ),
        (
            (
                "referencegrants".into(),
                LS_CERT_NAMESPACE.into(),
                "allow".into(),
            ),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1beta1", "kind": "ReferenceGrant",
                "metadata": {"name": "allow", "namespace": LS_CERT_NAMESPACE, "generation": 1},
                "spec": {
                    "from": [{"group": "gateway.networking.k8s.io", "kind": "ListenerSet", "namespace": "apps"}],
                    "to": [{"group": "", "kind": "Secret", "name": "tls-cert"}]
                }
            }),
        ),
    ]
}

/// A data plane before its first config.
fn empty_data_plane() -> minkgw_dataplane_core::config_receiver::ProxyState {
    let tls = minkgw_dataplane_core::tls::PortServerConfigs::with_bootstrap_cert().unwrap();
    minkgw_dataplane_core::config_receiver::ProxyState {
        snapshot: Default::default(),
        lbs: Default::default(),
        l4_config: Default::default(),
        frontend_tls: Arc::new(tls),
    }
}

/// Drives one Secret change at a time through the scheduler and the production
/// ListenerSet trigger (MIP-0004 section 4.2, "ListenerSet status on Secret
/// changes").
struct ListenerSetTls {
    /// Of the listeners, which all terminate TLS.
    protocol: &'static str,
    /// The data plane that installs every slice.
    warm: minkgw_dataplane_core::config_receiver::ProxyState,
    h: Harness,
    sim: Sim,
}

impl ListenerSetTls {
    const OWNERS: [&'static str; 2] = ["apps", super::world::LS_CERT_NAMESPACE];

    fn new(protocol: &'static str, with_secret: bool) -> Self {
        use super::world::{
            LS_CERT_NAMESPACE, https_listener_set_object, https_ls_key, in_namespace,
            listener_set_tls_route_object, ls_tls_secret_key, tls_route_key, tls_secret_object,
        };
        let h = Harness::new();
        let mut objects = listener_set_tls_objects();
        // Control: same Secret name in another namespace.
        objects.push((
            https_ls_key("other"),
            https_listener_set_object("other", 10443, None),
        ));
        objects.push((
            ("secrets".into(), "other".into(), "tls-cert".into()),
            in_namespace(tls_secret_object(true), "other"),
        ));
        if with_secret {
            objects.push((
                ls_tls_secret_key(),
                in_namespace(tls_secret_object(true), LS_CERT_NAMESPACE),
            ));
        }
        for (key, object) in &mut objects {
            if key.0 == "listenersets" {
                object["spec"]["listeners"][0]["protocol"] = json!(protocol);
            }
        }
        if protocol == "TLS" {
            for namespace in ["apps", LS_CERT_NAMESPACE, "other"] {
                let hostname = format!("{namespace}.example.com");
                objects.push((
                    tls_route_key(namespace),
                    listener_set_tls_route_object(namespace, "ls-tls", &hostname),
                ));
            }
        }
        let sim = settled_world_in(&h, World::listener_set_tls_secret(), &objects, 10);
        let mut this = Self {
            protocol,
            warm: empty_data_plane(),
            h,
            sim,
        };
        this.ack_slice();
        this.sim.run_to_rest(&this.h);
        this
    }

    /// Compile, and let the data plane apply the Gateway's slice at once, so
    /// the Gateway stays programmed. Returns the certificate each ListenerSet
    /// listener got.
    fn ack_slice(&self) -> Vec<(String, bool)> {
        use crate::compiler::{compile_config, config_fingerprint, scope_config};
        let store = &self.sim.store;
        let gw = NamespacedName {
            namespace: gw_key().1,
            name: gw_key().2,
        };
        let full = compile_config(store);
        let slice = scope_config(&full, &gw.namespace, &gw.name);
        let fingerprint = config_fingerprint(&slice);
        store.compiled_fingerprint.store(
            config_fingerprint(&full),
            std::sync::atomic::Ordering::Release,
        );
        store.set_compiled_slice(&gw, fingerprint);
        assert!(store.record_applied("dp-0", gw.clone(), fingerprint));
        assert!(store.is_programmed_for(&gw));
        let (_, namespace, name) = super::world::ls_tls_secret_key();
        let secret_exists = store
            .secrets
            .contains_key(&NamespacedName { namespace, name });
        let mut served: Vec<_> = slice
            .listeners
            .iter()
            .filter(|l| l.protocol == self.protocol)
            .map(|l| {
                let valid = l.tls_cert_ref.as_ref().is_some_and(|c| {
                    c.cert_pem == crate::reconcilers::gateway::tests::TEST_CERT_PEM
                        && c.key_pem == crate::reconcilers::gateway::tests::TEST_KEY_PEM
                });
                assert_eq!(valid, l.tls_cert_ref.is_some(), "only the valid pair");
                assert_eq!(
                    l.tls_cert_blocked,
                    self.protocol == "HTTPS" && !valid && secret_exists,
                    "a Secret without a valid pair denies an HTTPS hostname, a missing one does not"
                );
                (l.hostname.clone(), valid)
            })
            .collect();
        served.sort();
        if self.protocol == "TLS" {
            self.replay_terminating_listeners(slice, &served);
        }
        served
    }

    /// Check the entry of the TLSRoute on each terminating listener. Install the
    /// slice on a cold data plane and on the one that has installed all slices
    /// before.
    fn replay_terminating_listeners(
        &self,
        slice: minkgw_types::CompiledConfig,
        served: &[(String, bool)],
    ) {
        use crate::reconcilers::gateway::tests::{TEST_CERT_PEM, TEST_KEY_PEM};
        use minkgw_dataplane_core::config_receiver::apply_config;
        use minkgw_dataplane_core::l4_proxy::{MuxDecision, TlsMode, sni_mux_decision_for_port};

        let mut ports = BTreeMap::new();
        assert_eq!(slice.tls_passthrough_routes.len(), served.len());
        for (hostname, valid) in served {
            let mut entries = slice.tls_passthrough_routes.iter();
            let entry = entries
                .find(|r| r.sni_hostnames == [hostname.as_str()])
                .expect("the TLSRoute is attached");
            // Plain `assert!`s, so a failure never prints key material.
            if *valid {
                assert!(entry.cert_pem == TEST_CERT_PEM && entry.key_pem == TEST_KEY_PEM);
            } else {
                assert!(entry.cert_pem.is_empty() && entry.key_pem.is_empty());
            }
            assert!(!entry.tls_cert_blocked, "{hostname}");
            assert_eq!(entry.tls_mode, "Terminate", "{hostname}");
            let mut listeners = slice.listeners.iter();
            let listener = listeners.find(|l| l.hostname == *hostname).unwrap();
            assert_eq!(entry.listener_port, listener.port);
            let namespace = hostname.strip_suffix(".example.com").unwrap();
            assert_eq!(
                (
                    entry.backend_namespace.as_str(),
                    entry.backend_service.as_str(),
                    entry.backend_port
                ),
                (namespace, "tcp", 9000)
            );
            ports.insert(hostname, u16::try_from(entry.listener_port).unwrap());
        }

        let cold = empty_data_plane();
        for state in [&self.warm, &cold] {
            apply_config(slice.clone(), state).unwrap();
            let l4 = state.l4_config.load();
            assert_eq!(l4.tls_listeners.len(), served.len());
            for (hostname, valid) in served {
                let listener = l4
                    .tls_listeners
                    .iter()
                    .find(|l| l.hostname == *hostname)
                    .unwrap();
                assert_eq!(listener.tls_mode, TlsMode::Terminate, "{hostname}");
                assert_eq!(listener.cert.is_some(), *valid, "{hostname}");
                assert_eq!(
                    listener.routes[hostname].backends[0].service, "tcp",
                    "{hostname}"
                );
                let decision = sni_mux_decision_for_port(&l4, Some(hostname), ports[hostname]);
                match decision {
                    MuxDecision::TlsTerminate { service, .. } => {
                        assert!(valid, "{hostname} is served");
                        assert_eq!(service, "tcp");
                    }
                    MuxDecision::Reject => assert!(!valid, "{hostname} is rejected"),
                    other => panic!("{hostname}: {other:?}"),
                }
            }
        }
    }

    fn apply_all(&mut self, wanted: impl Fn(&Step) -> bool) {
        for _ in 0..100 {
            let Some(step) = self.sim.enabled().into_iter().find(|s| wanted(s)) else {
                return;
            };
            self.sim.apply(&step, &self.h);
        }
        panic!("the scheduler did not drain");
    }

    fn assert_listeners(&self, healthy: bool) {
        for owner in ["apps", super::world::LS_CERT_NAMESPACE, "other"] {
            let healthy = healthy || owner == "other";
            let ls = &self.sim.cluster.objects[&super::world::https_ls_key(owner)];
            let conditions = ls["status"]["listeners"][0]["conditions"]
                .as_array()
                .expect("listener conditions");
            let get = |type_: &str| {
                let c = conditions.iter().find(|c| c["type"] == type_).unwrap();
                (c["status"].as_str().unwrap(), c["reason"].as_str().unwrap())
            };
            let expected = if healthy {
                (("True", "ResolvedRefs"), "True")
            } else {
                (("False", "InvalidCertificateRef"), "False")
            };
            assert_eq!(
                (get("ResolvedRefs"), get("Programmed").0),
                expected,
                "{owner}"
            );
            assert_eq!(get("Accepted").0, "True", "{owner}");
            // A broken certificate does not detach the route.
            let is_tls = self.protocol == "TLS";
            let attached = &ls["status"]["listeners"][0]["attachedRoutes"];
            assert_eq!(*attached, i32::from(is_tls), "{owner}");
            if is_tls {
                let route = &self.sim.cluster.objects[&super::world::tls_route_key(owner)];
                let accepted = &route["status"]["parents"][0]["conditions"][0];
                assert_eq!(accepted["type"], "Accepted", "{owner}");
                assert_eq!(accepted["status"], "True", "{owner}");
            }
        }
    }

    fn change_secret(&mut self, action: UserAction, healthy_after: bool) {
        // Nothing is pending, so only the Secret can wake an owner.
        assert!(
            self.sim.enabled().iter().all(|s| s.is_timer()),
            "{:?}",
            self.sim.enabled()
        );
        self.sim.apply(&Step::User(action), &self.h);
        self.apply_all(|s| {
            matches!(
                s,
                Step::Watch(Kind::Secret) | Step::Reconcile(Kind::Secret, _)
            )
        });
        let pending: Vec<_> = self
            .sim
            .sched(Kind::ListenerSet)
            .pending
            .iter()
            .cloned()
            .collect();
        let secret = super::world::ls_tls_secret_key();
        assert_eq!(
            pending,
            [crate::store::Event::Secret(NamespacedName {
                namespace: secret.1,
                name: secret.2,
            })]
        );
        assert!(self.sim.sched(Kind::ListenerSet).queue.is_empty());

        // The compiler runs before either owner.
        let expected: Vec<_> = Self::OWNERS
            .iter()
            .map(|ns| (format!("{ns}.example.com"), healthy_after))
            .chain([("other.example.com".to_string(), true)])
            .collect();
        assert_eq!(self.ack_slice(), expected);

        self.apply_all(|s| matches!(s, Step::Bus(Kind::ListenerSet)));
        let queued: Vec<_> = self
            .sim
            .sched(Kind::ListenerSet)
            .queue
            .iter()
            .cloned()
            .collect();
        assert_eq!(
            queued,
            Self::OWNERS.map(|ns| (ns.to_string(), "ls-tls".to_string()))
        );
        self.apply_all(|s| matches!(s, Step::Reconcile(Kind::ListenerSet, _)));
        self.assert_listeners(healthy_after);

        assert_eq!(self.ack_slice(), expected);
        self.apply_all(|s| s.is_system() && !s.is_timer());
        self.assert_listeners(healthy_after);
    }
}

/// For `TLS`, a TLSRoute is attached to each ListenerSet (MIP-0004 section 4.2,
/// "TLSRoute rotation trace").
#[test]
fn secret_fault_and_repair_update_listener_set_status() {
    use super::world::{EDIT_SECRET_VALID_KEY, ls_tls_secret_key};
    for protocol in ["HTTPS", "TLS"] {
        for (fault, _, _) in crate::test_support::malformed_server_pairs() {
            let mut t = ListenerSetTls::new(protocol, true);
            t.assert_listeners(true);
            t.change_secret(UserAction::edit(ls_tls_secret_key(), fault), false);
            t.change_secret(
                UserAction::edit(ls_tls_secret_key(), EDIT_SECRET_VALID_KEY),
                true,
            );
        }
    }
}

#[test]
fn secret_deletion_and_late_arrival_update_listener_set_status() {
    use super::world::ls_tls_secret_key;
    for protocol in ["HTTPS", "TLS"] {
        let mut t = ListenerSetTls::new(protocol, true);
        t.assert_listeners(true);
        t.change_secret(UserAction::delete(ls_tls_secret_key()), false);

        let mut t = ListenerSetTls::new(protocol, false);
        t.assert_listeners(false);
        t.change_secret(UserAction::create(ls_tls_secret_key()), true);
    }
}

/// Every interleaving of a Secret change with the reconciles it causes ends in
/// the status a fresh controller would write.
#[test]
fn converges_listener_set_tls_secret_lifecycle() {
    use super::world::{
        EDIT_SECRET_VALID_KEY, LS_CERT_NAMESPACE, in_namespace, ls_tls_secret_key,
        tls_secret_object,
    };
    let h = Harness::new();
    let mismatched = crate::test_support::malformed_server_pairs()[2].0;
    let secret = |valid| {
        Some((
            ls_tls_secret_key(),
            in_namespace(tls_secret_object(valid), LS_CERT_NAMESPACE),
        ))
    };
    for (initial, actions) in [
        (
            secret(true),
            vec![
                UserAction::edit(ls_tls_secret_key(), mismatched),
                UserAction::delete(ls_tls_secret_key()),
            ],
        ),
        (
            secret(false),
            vec![UserAction::edit(ls_tls_secret_key(), EDIT_SECRET_VALID_KEY)],
        ),
        (None, vec![UserAction::create(ls_tls_secret_key())]),
    ] {
        let mut objects = listener_set_tls_objects();
        objects.extend(initial);
        let mut sim = settled_world_in(&h, World::listener_set_tls_secret(), &objects, budget(1));
        sim.allowed_actions = actions;
        assert_converges(&check(sim, &h, MAX_STATES));
    }
}

/// Deterministic, timer-free trace proving a Secret edit to a malformed PEM key
/// wakes the referencing HTTPS Gateway and drives `ResolvedRefs`:
/// `True` -> `False (InvalidCertificateRef)` -> `True (ResolvedRefs)`.
#[test]
fn deterministic_tls_secret_malformed_rotation_updates_resolved_refs() {
    use super::world::{
        EDIT_SECRET_MALFORMED_KEY, EDIT_SECRET_VALID_KEY, https_gateway_object, tls_secret_key,
        tls_secret_object,
    };
    let h = Harness::new();
    let mut sim = settled_world_in(
        &h,
        World::tls_secret(),
        &[
            (gw_key(), https_gateway_object()),
            (tls_secret_key(), tls_secret_object(true)),
        ],
        2,
    );
    let gw_short = (gw_key().1, gw_key().2);
    let resolved_refs = |sim: &Sim| -> (String, String) {
        let gw = &sim.cluster.objects[&gw_key()];
        let listener = gw["status"]["listeners"]
            .as_array()
            .expect("Gateway status.listeners")
            .iter()
            .find(|l| l["name"] == "https")
            .expect("https listener status");
        let cond = listener["conditions"]
            .as_array()
            .expect("https listener conditions")
            .iter()
            .find(|c| c["type"] == "ResolvedRefs")
            .expect("ResolvedRefs condition");
        (
            cond["status"].as_str().unwrap_or_default().to_string(),
            cond["reason"].as_str().unwrap_or_default().to_string(),
        )
    };
    let drain_secret_and_bus = |sim: &mut Sim| {
        for _ in 0..100 {
            let next = sim.enabled().into_iter().find(|s| {
                matches!(
                    s,
                    Step::Watch(Kind::Secret) | Step::Reconcile(Kind::Secret, _) | Step::Bus(_)
                )
            });
            let Some(step) = next else {
                break;
            };
            sim.apply(&step, &h);
        }
    };

    assert_eq!(resolved_refs(&sim).0, "True");

    // Rotate to malformed key without firing any timer.
    sim.apply(
        &Step::User(UserAction::edit(
            tls_secret_key(),
            EDIT_SECRET_MALFORMED_KEY,
        )),
        &h,
    );
    drain_secret_and_bus(&mut sim);
    assert!(
        sim.sched(Kind::Gateway).queue.contains(&gw_short),
        "malformed Secret edit must enqueue referencing Gateway without timers"
    );
    sim.apply(&Step::Reconcile(Kind::Gateway, gw_short.clone()), &h);
    assert_eq!(
        resolved_refs(&sim),
        ("False".to_string(), "InvalidCertificateRef".to_string())
    );
    // Deliver the Gateway's own status-patch watch echo (no timers) so the
    // reflector reflects `ResolvedRefs=False` before the recovery edit.
    while sim.enabled().contains(&Step::Watch(Kind::Gateway)) {
        sim.apply(&Step::Watch(Kind::Gateway), &h);
    }

    // Rotate back to valid key without firing any timer.
    sim.apply(
        &Step::User(UserAction::edit(tls_secret_key(), EDIT_SECRET_VALID_KEY)),
        &h,
    );
    drain_secret_and_bus(&mut sim);
    assert!(
        sim.sched(Kind::Gateway).queue.contains(&gw_short),
        "valid Secret recovery edit must enqueue referencing Gateway without timers"
    );
    sim.apply(&Step::Reconcile(Kind::Gateway, gw_short), &h);
    assert_eq!(
        resolved_refs(&sim),
        ("True".to_string(), "ResolvedRefs".to_string())
    );
}

/// Cold-start trace for Stage 0 -> 0.5 -> 1 ordering: no GatewayClass status or
/// LKG Secret write before policy ConfigMap settles, and `Step::SyncParents`
/// remains blocked through a pre-sync Gateway early return until the post-sync
/// `GatewayClass` event reaches the Gateway and it reconciles again.
#[test]
fn policy_gate_cold_start_blocks_status_lkg_and_sync_parents_until_settled() {
    use super::world::{
        gc_key, lkg_secret_key, policy_cm_key, policy_config_map_object,
        policy_gateway_class_object,
    };
    let h = Harness::new();
    let lkg_ns = crate::tls_policy::controller_namespace();
    let gc_short = (String::new(), "minkgw".to_string());
    let gw_short = ("infra".to_string(), "gw".to_string());
    let cm_key = policy_cm_key(&lkg_ns);
    let cm_short = (cm_key.1.clone(), cm_key.2.clone());
    let lkg_key = lkg_secret_key(&lkg_ns);
    let gw_store_key = NamespacedName {
        namespace: "infra".to_string(),
        name: "gw".to_string(),
    };

    let mut cluster = Cluster::default();
    cluster.put(gc_key(), policy_gateway_class_object(&lkg_ns));
    cluster.put(gw_key(), gateway_object());
    cluster.put(cm_key.clone(), policy_config_map_object(&lkg_ns, true));
    let mut sim = Sim::starting_in(
        Arc::new(World::policy_gateway_class()),
        &cluster.objects,
        0,
        true,
    );

    // 1. Watch and reconcile GatewayClass before policy ConfigMap arrives.
    sim.apply(&Step::Watch(Kind::GatewayClass), &h);
    sim.apply(&Step::Reconcile(Kind::GatewayClass, gc_short.clone()), &h);
    assert!(
        sim.cluster.objects[&gc_key()].get("status").is_none(),
        "GatewayClass must not write status before Stage 0 policy inputs sync"
    );
    assert!(
        !sim.cluster.objects.contains_key(&lkg_key),
        "LKG Secret must not be written before Stage 0 policy inputs sync"
    );
    assert!(!sim.store.policy_inputs_synced());
    assert!(!sim.enabled().contains(&Step::SyncParents));

    // 2. Watch and reconcile Gateway before sync (early return must NOT settle).
    sim.apply(&Step::Watch(Kind::Gateway), &h);
    sim.apply(&Step::Reconcile(Kind::Gateway, gw_short.clone()), &h);
    assert!(sim.cluster.objects[&gw_key()].get("status").is_none());
    assert!(!sim.store.gateways.contains_key(&gw_store_key));
    assert!(!sim.enabled().contains(&Step::SyncParents));

    // 3. Watch ConfigMap without reconciling it yet.
    sim.apply(&Step::Watch(Kind::ConfigMap), &h);
    assert!(!sim.store.policy_inputs_synced());
    assert!(sim.cluster.objects[&gc_key()].get("status").is_none());
    assert!(!sim.cluster.objects.contains_key(&lkg_key));
    assert!(!sim.enabled().contains(&Step::SyncParents));

    // 4. Reconcile ConfigMap -> Stage 0 completes, but Stage 0.5/1 remain open.
    sim.apply(&Step::Reconcile(Kind::ConfigMap, cm_short), &h);
    assert!(sim.store.policy_inputs_synced());
    assert!(!sim.enabled().contains(&Step::SyncParents));

    // 5. Drain GatewayClass bus events and reconcile GatewayClass -> status & LKG
    //    are written, yet SyncParents must stay blocked until Gateway processes
    //    the post-sync GatewayClass event.
    while sim.enabled().contains(&Step::Bus(Kind::GatewayClass)) {
        sim.apply(&Step::Bus(Kind::GatewayClass), &h);
    }
    sim.apply(&Step::Reconcile(Kind::GatewayClass, gc_short), &h);
    let gc_status = sim.cluster.objects[&gc_key()]["status"]["conditions"]
        .as_array()
        .expect("GatewayClass status conditions after sync");
    assert!(
        gc_status
            .iter()
            .any(|c| c["type"] == "Accepted" && c["status"] == "True"),
        "GatewayClass must become Accepted=True after policy inputs sync"
    );
    assert!(
        sim.cluster.objects.contains_key(&lkg_key),
        "LKG Secret must be persisted after policy GatewayClass reconciles post-sync"
    );
    assert!(!sim.enabled().contains(&Step::SyncParents));

    // 6. Drain Gateway bus events -> Gateway is queued, SyncParents still blocked.
    while sim.enabled().contains(&Step::Bus(Kind::Gateway)) {
        sim.apply(&Step::Bus(Kind::Gateway), &h);
    }
    assert!(sim.sched(Kind::Gateway).queue.contains(&gw_short));
    assert!(!sim.enabled().contains(&Step::SyncParents));

    // 7. Reconcile Gateway -> now Gateway is stored, status written, and SyncParents enables.
    sim.apply(&Step::Reconcile(Kind::Gateway, gw_short), &h);
    assert!(sim.store.gateways.contains_key(&gw_store_key));
    assert!(sim.cluster.objects[&gw_key()].get("status").is_some());
    assert!(sim.enabled().contains(&Step::SyncParents));
}

#[test]
fn missing_class_gateway_settlement_survives_unrelated_bus_events() {
    use super::world::{policy_cm_key, policy_config_map_object};
    let h = Harness::new();
    let lkg_ns = crate::tls_policy::controller_namespace();
    let cm_key = policy_cm_key(&lkg_ns);
    let cm_short = (cm_key.1.clone(), cm_key.2.clone());
    let gw_short = ("infra".to_string(), "gw".to_string());

    let mut cluster = Cluster::default();
    cluster.put(gw_key(), gateway_object());
    cluster.put(cm_key, policy_config_map_object(&lkg_ns, true));
    let mut sim = Sim::starting_in(
        Arc::new(World::policy_gateway_class()),
        &cluster.objects,
        0,
        true,
    );

    // 1. Complete Stage 0 (ConfigMap watch + reconcile).
    sim.apply(&Step::Watch(Kind::ConfigMap), &h);
    sim.apply(&Step::Reconcile(Kind::ConfigMap, cm_short), &h);
    assert!(sim.store.policy_inputs_synced());

    // 2. Drain GatewayClass bus events so Stage 0.5 finishes (no live class or LKG).
    while sim.enabled().contains(&Step::Bus(Kind::GatewayClass)) {
        sim.apply(&Step::Bus(Kind::GatewayClass), &h);
    }
    assert!(sim.stage05_done);
    assert!(
        sim.enabled().contains(&Step::Bus(Kind::Gateway)),
        "Gateway bus still holds unrelated Stage 0 events"
    );

    // 3. Reconcile the missing-class Gateway before draining its bus; it returns
    //    await_change() and settles, while SyncParents still waits on the barrier.
    sim.apply(&Step::Watch(Kind::Gateway), &h);
    sim.apply(&Step::Reconcile(Kind::Gateway, gw_short), &h);
    assert!(!sim.enabled().contains(&Step::SyncParents));

    // 4. Draining unrelated Gateway bus events must not discard the settlement.
    while sim.enabled().contains(&Step::Bus(Kind::Gateway)) {
        sim.apply(&Step::Bus(Kind::Gateway), &h);
    }
    assert!(
        sim.enabled().contains(&Step::SyncParents),
        "SyncParents must become enabled without a timer after unrelated Gateway bus events drain"
    );
}

#[test]
fn listener_set_cold_start_reversed_order_waits_for_stage1_gateway_event() {
    use super::world::{http_gateway_object, listener_set_object, ls_key};
    let h = Harness::new();
    let mut ls_world = World::listener_set();
    ls_world.kinds.retain(|k| *k != Kind::Service);
    let mut cluster = Cluster::default();
    cluster.put(gw_key(), http_gateway_object("gw", "*.example.com", true));
    cluster.put(ls_key(), listener_set_object());
    let mut sim = Sim::starting_in(Arc::new(ls_world), &cluster.objects, budget(0), true);

    let ls_short = (ls_key().1, ls_key().2);
    let gw_short = (gw_key().1, gw_key().2);
    let ls_store_key = NamespacedName {
        namespace: ls_short.0.clone(),
        name: ls_short.1.clone(),
    };

    // 1. Watch and reconcile ListenerSet FIRST while its parent Gateway is absent.
    sim.apply(&Step::Watch(Kind::ListenerSet), &h);
    sim.apply(&Step::Reconcile(Kind::ListenerSet, ls_short.clone()), &h);
    assert!(!sim.enabled().contains(&Step::SyncParents));

    // 2. Watch and reconcile Gateway; Stage 1 completes and snapshots the
    //    ListenerSet bus boundary containing Event::Gateway.
    sim.apply(&Step::Watch(Kind::Gateway), &h);
    sim.apply(&Step::Reconcile(Kind::Gateway, gw_short), &h);
    assert!(sim.enabled().contains(&Step::Bus(Kind::ListenerSet)));
    assert!(
        !sim.enabled().contains(&Step::SyncParents),
        "SyncParents must wait for ListenerSet to consume Stage 1 Event::Gateway"
    );

    // 3. Drain ListenerSet bus events (Event::ListenerSet from step 1 followed by
    //    Event::Gateway from step 2); Event::Gateway invalidates ListenerSet so
    //    SyncParents stays disabled until ListenerSet reconciles again.
    while sim.enabled().contains(&Step::Bus(Kind::ListenerSet)) {
        sim.apply(&Step::Bus(Kind::ListenerSet), &h);
    }
    assert!(sim.sched(Kind::ListenerSet).queue.contains(&ls_short));
    assert!(!sim.enabled().contains(&Step::SyncParents));

    // 4. Reconcile ListenerSet again -> accepted and SyncParents becomes enabled.
    sim.apply(&Step::Reconcile(Kind::ListenerSet, ls_short), &h);
    assert!(
        sim.store
            .listener_sets
            .get(&ls_store_key)
            .is_some_and(|s| s.accepted)
    );
    assert!(sim.enabled().contains(&Step::SyncParents));
}

#[test]
fn converges_backend_tls_policy_and_ca_configmap() {
    use super::world::{
        EDIT_CA_CM_EMPTY, EDIT_CA_CM_VALID, backend_tls_policy_object, btls_key, ca_cm_key,
        ca_config_map_object, http_gateway_object, http_route_key, http_route_object,
    };
    let h = Harness::new();

    let base_objects = [
        (gw_key(), http_gateway_object("gw", "*.example.com", false)),
        (
            http_route_key(),
            http_route_object(
                json!([{"name": "gw", "namespace": "infra", "sectionName": "http"}]),
                json!(["app.example.com"]),
                None,
            ),
        ),
        (svc_key(), service_object()),
        (btls_key(), backend_tls_policy_object()),
        (ca_cm_key(), ca_config_map_object(true)),
    ];
    let mut sim = settled_world_in(&h, World::backend_tls_policy(), &base_objects, budget(1));
    sim.allowed_actions = vec![
        UserAction::edit(ca_cm_key(), EDIT_CA_CM_EMPTY),
        UserAction::delete(ca_cm_key()),
        UserAction::delete(btls_key()),
    ];
    assert_converges(&check(sim, &h, MAX_STATES));

    // Recover from empty CA ConfigMap by restoring valid ca.crt.
    let mut recover_sim = settled_world_in(
        &h,
        World::backend_tls_policy(),
        &[
            (gw_key(), http_gateway_object("gw", "*.example.com", false)),
            (
                http_route_key(),
                http_route_object(
                    json!([{"name": "gw", "namespace": "infra", "sectionName": "http"}]),
                    json!(["app.example.com"]),
                    None,
                ),
            ),
            (svc_key(), service_object()),
            (btls_key(), backend_tls_policy_object()),
            (ca_cm_key(), ca_config_map_object(false)),
        ],
        budget(1),
    );
    recover_sim.allowed_actions = vec![UserAction::edit(ca_cm_key(), EDIT_CA_CM_VALID)];
    assert_converges(&check(recover_sim, &h, MAX_STATES));
}

/// The settled [`World::backend_tls_policy_targets`], without the objects that
/// `absent` names.
fn settled_policy_targets(
    h: &Harness,
    rival: &str,
    absent: &[ObjKey],
    actions: Vec<UserAction>,
) -> Sim {
    let world = World::backend_tls_policy_targets(rival);
    let templates = world.templates.iter();
    let objects: Vec<_> = templates
        .filter(|(key, _)| !absent.contains(key))
        .map(|(key, object)| (key.clone(), object.clone()))
        .collect();
    let mut sim = settled_world_in(h, world, &objects, budget(1));
    sim.allowed_actions = actions;
    sim
}

/// The hostname that the compiled config of `sim` expects from each backend
/// Service it reaches over TLS, and whether that is marked invalid.
fn compiled_backend_tls(sim: &Sim) -> BTreeMap<String, (String, bool)> {
    let backends = crate::compiler::compile_config(&sim.store).backends;
    backends
        .into_iter()
        .filter_map(|b| {
            let tls = b.backend_tls?;
            Some((b.service_name, (tls.hostname, tls.invalid)))
        })
        .collect()
}

/// A BackendTLSPolicy applies to all its targets but those that another policy
/// wins, as targets, the other policy and its CA come and go. No targeted
/// Service is left in plain text at rest, and one whose policy has no CA fails
/// closed, also if a policy without precedence has one.
#[test]
fn backend_tls_policy_applies_to_each_of_its_targets() {
    use super::world::{
        EDIT_BTLS_ONE_TARGET, SECOND_BACKEND, btls_key, rival_btls_key, rival_ca_key,
    };
    let h = Harness::new();
    let expected = |second: &str, invalid: bool| {
        BTreeMap::from([
            (
                "backend".to_string(),
                ("backend.example.com".to_string(), false),
            ),
            (SECOND_BACKEND.to_string(), (second.to_string(), invalid)),
        ])
    };
    // `btls` wins the second Service against `z-btls` and loses it to `a-btls`.
    for (rival, hostname, rival_wins) in [
        ("a-btls", "rival.example.com", true),
        ("z-btls", "backend.example.com", false),
    ] {
        let settled = settled_policy_targets(
            &h,
            rival,
            &[],
            vec![
                UserAction::edit(btls_key(), EDIT_BTLS_ONE_TARGET),
                UserAction::delete(btls_key()),
                UserAction::delete(rival_btls_key(rival)),
                UserAction::delete(rival_ca_key()),
            ],
        );
        assert_eq!(compiled_backend_tls(&settled), expected(hostname, false));
        assert_converges(&check_reduced(settled, &h, MAX_STATES));

        let create = vec![UserAction::create(rival_btls_key(rival))];
        let alone = settled_policy_targets(&h, rival, &[rival_btls_key(rival)], create);
        let own = expected("backend.example.com", false);
        assert_eq!(compiled_backend_tls(&alone), own);
        assert_converges(&check_reduced(alone, &h, MAX_STATES));

        let recover = vec![
            UserAction::create(rival_ca_key()),
            UserAction::edit(btls_key(), EDIT_BTLS_ONE_TARGET),
        ];
        let invalid = settled_policy_targets(&h, rival, &[rival_ca_key()], recover);
        assert_eq!(
            compiled_backend_tls(&invalid),
            expected(hostname, rival_wins)
        );
        assert_converges(&check_reduced(invalid, &h, MAX_STATES));
    }
}

/// Every pair of changes to the targets and the policies.
#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_backend_tls_policy_applies_to_each_of_its_targets() {
    let h = Harness::new();
    for rival in ["a-btls", "z-btls"] {
        let actions = World::backend_tls_policy_targets(rival).actions;
        let mut initial = settled_policy_targets(&h, rival, &[], actions);
        initial.user_budget = budget(2);
        assert_converges(&check_reduced(initial, &h, MAX_STATES));
    }
}

/// The model finds a controller that keeps only the last target of a policy (as
/// up to `0.8.0`), in the settled world already: a fresh controller loses the
/// same target, so only the property can tell.
#[test]
fn mutation_policy_keeps_last_target_only_fails() {
    let _guard = mutations::with_policy_keeps_last_target_only();
    let h = Harness::new();
    let rival = "z-btls";
    let absent = [super::world::rival_btls_key(rival)];
    let initial = settled_policy_targets(&h, rival, &absent, Vec::new());
    let Outcome::Violations(violations) = check(initial, &h, MAX_STATES).outcome else {
        panic!("expected BACKEND TLS NOT APPLIED");
    };
    assert!(
        violations
            .iter()
            .any(|v| v.contains("BACKEND TLS NOT APPLIED: Service apps/backend:80")),
        "got: {violations:?}"
    );
}

/// The model finds a compiler that takes a policy with precedence for a valid
/// one (as up to `0.8.0`, depending on the order).
#[test]
fn mutation_policy_with_precedence_counts_as_valid_fails() {
    let _guard = mutations::with_policy_with_precedence_counts_as_valid();
    let h = Harness::new();
    let absent = [super::world::rival_ca_key()];
    let initial = settled_policy_targets(&h, "a-btls", &absent, Vec::new());
    let Outcome::Violations(violations) = check(initial, &h, MAX_STATES).outcome else {
        panic!("expected BACKEND TLS NOT APPLIED");
    };
    assert!(
        violations
            .iter()
            .any(|v| v.contains("BACKEND TLS NOT APPLIED: Service apps/backend-2:80")),
        "got: {violations:?}"
    );
}

/// The model finds a controller that takes a target in another API group for
/// the Service of that name (as up to `0.8.0`).
#[test]
fn mutation_policy_target_group_ignored_fails() {
    let _guard = mutations::with_policy_target_group_ignored();
    let h = Harness::new();
    let initial = settled_policy_targets(&h, "z-btls", &[], Vec::new());
    let Outcome::Violations(violations) = check(initial, &h, MAX_STATES).outcome else {
        panic!("expected BACKEND TLS NOT APPLIED");
    };
    assert!(
        violations
            .iter()
            .any(|v| v.contains("BACKEND TLS NOT APPLIED")
                && v.contains("another-group.example.com")),
        "got: {violations:?}"
    );
}

/// The model finds a policy that gives up a target without waking the policy
/// that now wins it.
#[test]
fn mutation_policy_event_for_one_target_only_fails() {
    use super::world::{EDIT_BTLS_ONE_TARGET, btls_key};
    let _guard = mutations::with_policy_event_for_one_target_only();
    let h = Harness::new();
    let give_up = vec![UserAction::edit(btls_key(), EDIT_BTLS_ONE_TARGET)];
    let initial = settled_policy_targets(&h, "z-btls", &[], give_up);
    let outcome = check_reduced(initial, &h, MAX_STATES).outcome;
    assert!(
        matches!(outcome, Outcome::Violations(_)),
        "the fault is not found"
    );
}

/// The settled [`World::named_target_port`], without the objects that `absent`
/// names.
fn settled_named_target_port(h: &Harness, absent: &[ObjKey], user_budget: u8) -> Sim {
    let world = World::named_target_port();
    let templates = world.templates.iter();
    let objects: Vec<_> = templates
        .filter(|(key, _)| !absent.contains(key))
        .map(|(key, object)| (key.clone(), object.clone()))
        .collect();
    let actions = world.actions.clone();
    let mut sim = settled_world_in(h, world, &objects, budget(user_budget));
    sim.allowed_actions = actions;
    sim
}

/// What the compiled config of `sim` dials for each port of `apps/backend`.
fn compiled_endpoints(sim: &Sim) -> BTreeMap<u32, Vec<String>> {
    let backends = crate::compiler::compile_config(&sim.store).backends;
    let dialled = backends.into_iter().map(|backend| {
        let endpoints = backend.endpoints.iter();
        let endpoints = endpoints.map(|e| format!("{}:{}", e.address, e.port));
        (backend.port, endpoints.collect())
    });
    dialled.collect()
}

/// A Service port whose `targetPort` is a name is dialled where each
/// EndpointSlice says (Portus#6), as slices come, go, become unready and
/// rename their ports, and as the Service itself changes.
#[test]
fn named_target_port_is_resolved_by_each_endpoint_slice() {
    use super::world::{NEW_SLICE, OLD_SLICE, slice_key};
    let h = Harness::new();
    let dialled = |http: &[&str], admin: &[&str]| {
        let owned = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        BTreeMap::from([(80, owned(http)), (81, owned(admin))])
    };
    for (absent, expected) in [
        (
            vec![],
            dialled(
                &["10.244.0.10:9292", "10.244.0.20:9393"],
                &["10.244.0.10:80", "10.244.0.20:80"],
            ),
        ),
        (
            vec![slice_key(NEW_SLICE)],
            dialled(&["10.244.0.10:9292"], &["10.244.0.10:80"]),
        ),
        (
            vec![slice_key(OLD_SLICE), slice_key(NEW_SLICE)],
            dialled(&[], &[]),
        ),
    ] {
        let settled = settled_named_target_port(&h, &absent, 1);
        assert_eq!(compiled_endpoints(&settled), expected, "without {absent:?}");
        assert_converges(&check_reduced(settled, &h, MAX_STATES));
    }
}

/// Every pair of changes to the Service and its slices.
#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_named_target_port_is_resolved_by_each_endpoint_slice() {
    let h = Harness::new();
    let initial = settled_named_target_port(&h, &[], 2);
    assert_converges(&check_reduced(initial, &h, MAX_STATES));
}

/// The first violation that the model finds in the settled world with `actions`.
fn named_target_port_violations(h: &Harness, actions: Vec<UserAction>) -> Vec<String> {
    let mut initial = settled_named_target_port(h, &[], 1);
    initial.allowed_actions = actions;
    match check(initial, h, MAX_STATES).outcome {
        Outcome::Violations(violations) => violations,
        _ => panic!("the fault is not found"),
    }
}

/// The model finds a controller that takes a named `targetPort` for the Service
/// port (as up to `0.8.1`), and so dials another port of the pods. A fresh
/// controller does the same, so only the property can tell.
#[test]
fn mutation_named_target_port_is_the_service_port_fails() {
    let _guard = mutations::with_named_target_port_is_the_service_port();
    let violations = named_target_port_violations(&Harness::new(), Vec::new());
    let wrong = "WRONG ENDPOINTS: Service apps/backend:80";
    assert!(
        violations.iter().any(|v| v.contains(wrong)),
        "{violations:?}"
    );
}

/// The model finds a controller that keeps one number for each port name, so
/// that the pods of one side of a rollout get no requests.
#[test]
fn mutation_one_slice_per_port_name_fails() {
    let _guard = mutations::with_one_slice_per_port_name();
    let violations = named_target_port_violations(&Harness::new(), Vec::new());
    let wrong = "WRONG ENDPOINTS: Service apps/backend:";
    assert!(
        violations.iter().any(|v| v.contains(wrong)),
        "{violations:?}"
    );
}

/// The model finds a controller that takes the slices of a deleted Service for
/// the Service (#130): one that starts then disagrees with a running one.
#[test]
fn mutation_slices_stand_for_their_service_fails() {
    let _guard = mutations::with_slices_stand_for_their_service();
    let delete = vec![UserAction::delete(svc_key())];
    let violations = named_target_port_violations(&Harness::new(), delete);
    assert!(
        violations.iter().any(|v| v.contains("NOT CONVERGED")),
        "{violations:?}"
    );
}

/// The model finds a controller that does not compile after the ports of a
/// slice swapped names: its addresses and numbers are the same as before.
#[test]
fn mutation_port_names_change_silently_fails() {
    use super::world::{EDIT_EPS_SWAP_NAMES, OLD_SLICE, slice_key};
    let _guard = mutations::with_port_names_change_silently();
    let swap = vec![UserAction::edit(slice_key(OLD_SLICE), EDIT_EPS_SWAP_NAMES)];
    let violations = named_target_port_violations(&Harness::new(), swap);
    assert!(
        violations.iter().any(|v| v.contains("COMPILER NOT WOKEN")),
        "{violations:?}"
    );
}

#[test]
fn converges_namespace_label_selector() {
    use super::world::{
        EDIT_NS_LABEL_ALPHA, EDIT_NS_LABEL_BETA, apps_ns_key, http_route_key, http_route_object,
        namespace_object, selector_gateway_object,
    };
    let h = Harness::new();

    let mut sim = settled_world_in(
        &h,
        World::namespace_selector(),
        &[
            (gw_key(), selector_gateway_object()),
            (
                http_route_key(),
                http_route_object(
                    json!([{"name": "gw", "namespace": "infra", "sectionName": "http"}]),
                    json!(["app.example.com"]),
                    None,
                ),
            ),
            (svc_key(), service_object()),
            (apps_ns_key(), namespace_object("alpha")),
        ],
        budget(1),
    );
    sim.allowed_actions = vec![
        UserAction::edit(apps_ns_key(), EDIT_NS_LABEL_BETA),
        UserAction::delete(apps_ns_key()),
    ];
    assert_converges(&check(sim, &h, MAX_STATES));

    let mut flip_back = settled_world_in(
        &h,
        World::namespace_selector(),
        &[
            (gw_key(), selector_gateway_object()),
            (
                http_route_key(),
                http_route_object(
                    json!([{"name": "gw", "namespace": "infra", "sectionName": "http"}]),
                    json!(["app.example.com"]),
                    None,
                ),
            ),
            (svc_key(), service_object()),
            (apps_ns_key(), namespace_object("beta")),
        ],
        budget(1),
    );
    flip_back.allowed_actions = vec![UserAction::edit(apps_ns_key(), EDIT_NS_LABEL_ALPHA)];
    assert_converges(&check(flip_back, &h, MAX_STATES));
}

#[test]
fn converges_policy_gateway_class_configmap_and_lkg() {
    use super::world::{
        EDIT_POLICY_CM_INVALID, gc_key, lkg_secret_key, policy_cm_key, policy_config_map_object,
        policy_gateway_class_object,
    };
    let h = Harness::new();
    let lkg_ns = crate::tls_policy::controller_namespace();

    let mut sim = settled_world_in(
        &h,
        World::policy_gateway_class(),
        &[
            (gc_key(), policy_gateway_class_object(&lkg_ns)),
            (gw_key(), gateway_object()),
            (
                policy_cm_key(&lkg_ns),
                policy_config_map_object(&lkg_ns, true),
            ),
        ],
        budget(1),
    );
    assert!(
        sim.cluster.objects.contains_key(&lkg_secret_key(&lkg_ns)),
        "policy-bearing GatewayClass must persist minkgw-tls-policy-lkg"
    );
    let deploy_key = sim
        .cluster
        .objects
        .keys()
        .find(|k| k.0 == "deployments" && k.1 == "infra")
        .expect("provisioned Deployment must exist")
        .clone();
    sim.recovery_evidence.insert(deploy_key);
    sim.allowed_actions = vec![
        UserAction::edit(policy_cm_key(&lkg_ns), EDIT_POLICY_CM_INVALID),
        UserAction::delete(policy_cm_key(&lkg_ns)),
    ];
    assert_converges(&check(sim, &h, MAX_STATES));
}

#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_converges_phase_2d_settled_worlds() {
    use super::world::{
        EDIT_BTLS_HOSTNAME, EDIT_CA_CM_EMPTY, backend_tls_policy_object, btls_key, ca_cm_key,
        ca_config_map_object, gc_key, http_gateway_object, http_route_key, http_route_object,
        lkg_secret_key, policy_cm_key, policy_config_map_object, policy_gateway_class_object,
    };
    let h = Harness::new();
    let lkg_ns = crate::tls_policy::controller_namespace();

    // 1. Policy-bearing GatewayClass live deletion with LKG Secret retained.
    let mut gc_sim = settled_world_in(
        &h,
        World::policy_gateway_class(),
        &[
            (gc_key(), policy_gateway_class_object(&lkg_ns)),
            (gw_key(), gateway_object()),
            (
                policy_cm_key(&lkg_ns),
                policy_config_map_object(&lkg_ns, true),
            ),
        ],
        budget(1),
    );
    assert!(
        gc_sim
            .cluster
            .objects
            .contains_key(&lkg_secret_key(&lkg_ns))
    );
    let deploy_key = gc_sim
        .cluster
        .objects
        .keys()
        .find(|k| k.0 == "deployments" && k.1 == "infra")
        .expect("provisioned Deployment must exist")
        .clone();
    gc_sim.recovery_evidence.insert(deploy_key);
    gc_sim.allowed_actions = vec![UserAction::delete(gc_key())];
    assert_converges(&check(gc_sim, &h, MAX_STATES));

    // 2. Full BackendTLSPolicy + CA ConfigMap action sweep (including spec edit).
    let mut btls_sim = settled_world_in(
        &h,
        World::backend_tls_policy(),
        &[
            (gw_key(), http_gateway_object("gw", "*.example.com", false)),
            (
                http_route_key(),
                http_route_object(
                    json!([{"name": "gw", "namespace": "infra", "sectionName": "http"}]),
                    json!(["app.example.com"]),
                    None,
                ),
            ),
            (svc_key(), service_object()),
            (btls_key(), backend_tls_policy_object()),
            (ca_cm_key(), ca_config_map_object(true)),
        ],
        budget(1),
    );
    btls_sim.allowed_actions = vec![
        UserAction::edit(ca_cm_key(), EDIT_CA_CM_EMPTY),
        UserAction::edit(btls_key(), EDIT_BTLS_HOSTNAME),
        UserAction::delete(ca_cm_key()),
        UserAction::delete(btls_key()),
    ];
    assert_converges(&check(btls_sim, &h, MAX_STATES));
}

#[test]
fn mutation_property_foreign_status_dropped() {
    let h = Harness::new();
    let foreign_entry = json!({
        "parentRef": {"name": "foreign-gw", "namespace": "other"},
        "controllerName": "foreign.example/ctrl",
        "conditions": [{
            "type": "Accepted", "status": "True", "reason": "Accepted",
            "message": "foreign", "observedGeneration": 1,
            "lastTransitionTime": "2025-01-01T00:00:00Z"
        }]
    });
    let mut shared = route_object();
    shared["spec"]["parentRefs"] = json!([
        {"name": "foreign-gw", "namespace": "other"},
        {"name": "gw", "namespace": "infra"}
    ]);
    shared["status"] = json!({"parents": [foreign_entry]});

    let mut initial = settled_world_without_endpoint_slice(
        &h,
        &[
            (gw_key(), gateway_object()),
            (route_key(), shared),
            (svc_key(), service_object()),
        ],
        1,
    );
    initial.allowed_actions = vec![UserAction::delete(gw_key())];
    let _guard = mutations::with_drop_foreign_status_entries();
    let report = check(initial, &h, MAX_STATES);
    let Outcome::Violations(violations) = report.outcome else {
        panic!(
            "expected FOREIGN STATUS violation, got {:?}",
            report.outcome
        );
    };
    assert!(
        violations.iter().any(|v| v.contains("FOREIGN STATUS")),
        "got: {violations:?}"
    );
}

#[test]
fn mutation_property_dangling_store_parent() {
    let _guard = mutations::with_retain_dangling_route_parent();
    let h = Harness::new();
    let mut initial = settled_world_without_endpoint_slice(&h, &tcp_world_objects(), 1);
    initial.allowed_actions = vec![UserAction::delete(gw_key())];
    let report = check(initial, &h, MAX_STATES);
    let Outcome::Violations(violations) = report.outcome else {
        panic!(
            "expected DANGLING STORE PARENT violation, got {:?}",
            report.outcome
        );
    };
    assert!(
        violations
            .iter()
            .any(|v| v.contains("DANGLING STORE PARENT")),
        "got: {violations:?}"
    );
}

/// The settled [`World::l4_admission`]: the listener `open` admits routes from
/// `open_from`, the ReferenceGrant exists if `granted`, and one of `actions`
/// may happen.
fn settled_l4_admission(
    h: &Harness,
    kind: L4Kind,
    open_from: &str,
    granted: bool,
    actions: Vec<UserAction>,
) -> Sim {
    use super::world::{backend_service_object, backend_svc_key, ref_grant_key};
    let world = World::l4_admission(kind);
    let mut objects = vec![
        (gw_key(), kind.gateway_object(open_from)),
        (kind.route_key(), kind.route_object()),
        (backend_svc_key(), backend_service_object()),
    ];
    if granted {
        objects.push((ref_grant_key(), world.templates[&ref_grant_key()].clone()));
    }
    let mut sim = settled_world_in(h, world, &objects, budget(1));
    sim.allowed_actions = actions;
    sim
}

/// Checks `initial` with [`properties::check_l4_backends_permitted`] in every
/// state, on top of the convergence checks.
fn check_l4(initial: Sim, h: &Harness) -> Report {
    let permitted = |sim: &Sim| super::properties::check_l4_backends_permitted(&sim.store);
    check_sim(initial, h, MAX_STATES, Some(&permitted)).0
}

/// The listeners that the compiled config of `sim` proxies TCP, UDP or TLS
/// connections on, with each one's backend Service.
fn l4_listeners_served(sim: &Sim) -> Vec<(String, String)> {
    let config = crate::compiler::compile_config(&sim.store);
    let proxied = config
        .tcp_proxy_routes
        .iter()
        .chain(&config.udp_proxy_routes)
        .map(|r| (r.listener_name.clone(), r.backend_service.clone()));
    let tls = config
        .tls_passthrough_routes
        .iter()
        .map(|r| (r.listener_name.clone(), r.backend_service.clone()));
    let mut served: Vec<_> = proxied.chain(tls).collect();
    served.sort();
    served
}

/// A route that names a Gateway without a section is served by the listener
/// that admits its namespace and by no other, while its ReferenceGrant comes
/// or goes and the listener stops or starts admitting it: in every state of
/// every interleaving, each listener only reaches a Service that a route it
/// admits may use.
#[test]
fn l4_listener_only_reaches_backends_of_routes_it_admits() {
    use super::world::{CLOSE_LISTENER, OPEN_LISTENER, ref_grant_key};
    let h = Harness::new();
    let on_open = [("open".to_string(), "backend".to_string())];
    for kind in [L4Kind::Tcp, L4Kind::Udp, L4Kind::Tls] {
        let settled = settled_l4_admission(&h, kind, "All", true, Vec::new());
        assert_eq!(
            l4_listeners_served(&settled),
            on_open,
            "the route is served on the listener that admits it, and only there"
        );
        for (open_from, granted, action) in [
            ("All", true, UserAction::delete(ref_grant_key())),
            ("All", true, UserAction::edit(gw_key(), CLOSE_LISTENER)),
            ("All", false, UserAction::create(ref_grant_key())),
            ("Same", true, UserAction::edit(gw_key(), OPEN_LISTENER)),
        ] {
            let initial = settled_l4_admission(&h, kind, open_from, granted, vec![action]);
            let served = l4_listeners_served(&initial);
            if open_from == "All" && granted {
                assert_eq!(served, on_open);
            } else {
                assert!(
                    served.iter().all(|(_, backend)| backend.is_empty()),
                    "no listener reaches the backend: {served:?}"
                );
            }
            assert_converges(&check_l4(initial, &h));
        }
    }
}

/// Both at once, and twice: every pair of the four user actions.
#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_l4_listener_only_reaches_backends_of_routes_it_admits() {
    let h = Harness::new();
    for kind in [L4Kind::Tcp, L4Kind::Udp, L4Kind::Tls] {
        let actions = World::l4_admission(kind).actions;
        let mut initial = settled_l4_admission(&h, kind, "All", true, actions);
        initial.user_budget = budget(2);
        assert_converges(&check_l4(initial, &h));
    }
}

/// The model finds a TCP/UDP compile that ignores the listener's
/// `allowedRoutes.namespaces` (as up to `0.8.0`), in the settled world already:
/// a fresh controller compiles the same, so only the property can tell.
#[test]
fn mutation_l4_compile_ignores_listener_namespaces_fails() {
    let _guard = mutations::with_l4_compile_ignores_listener_namespaces();
    let h = Harness::new();
    for kind in [L4Kind::Tcp, L4Kind::Udp] {
        let initial = settled_l4_admission(&h, kind, "All", true, Vec::new());
        assert_eq!(
            l4_listeners_served(&initial),
            [
                ("open".to_string(), "backend".to_string()),
                ("own".to_string(), "backend".to_string())
            ],
            "the fault serves the route on the listener that does not admit it"
        );
        let Outcome::Violations(violations) = check_l4(initial, &h).outcome else {
            panic!("expected L4 BACKEND NOT PERMITTED for the listener `own`");
        };
        assert!(
            violations
                .iter()
                .any(|v| v.contains("L4 BACKEND NOT PERMITTED: listener own")),
            "got: {violations:?}"
        );
    }
}

/// The model finds a compile that keeps a backend whose ReferenceGrant is gone
/// until the route reconciles again (as up to `0.8.0`). At rest nothing is
/// wrong, so the property has to hold in the states in between.
#[test]
fn mutation_l4_compile_trusts_reconciled_grants_fails() {
    use super::world::ref_grant_key;
    let _guard = mutations::with_l4_compile_trusts_reconciled_grants();
    let h = Harness::new();
    for kind in [L4Kind::Tcp, L4Kind::Udp, L4Kind::Tls] {
        let delete_grant = vec![UserAction::delete(ref_grant_key())];
        let initial = settled_l4_admission(&h, kind, "All", true, delete_grant);
        let Outcome::Violations(violations) = check_l4(initial, &h).outcome else {
            panic!("expected L4 BACKEND NOT PERMITTED after the grant is deleted");
        };
        assert!(
            violations.iter().any(|v| v.contains("INVARIANT VIOLATED")
                && v.contains("L4 BACKEND NOT PERMITTED: listener open")),
            "got: {violations:?}"
        );
    }
}

#[test]
fn mutation_property_compiled_config_mismatch() {
    let _guard = mutations::with_corrupt_compiled_config_on_non_fresh();
    let h = Harness::new();
    let initial = settled_world_without_endpoint_slice(&h, &tcp_world_objects(), 0);
    let report = check(initial, &h, MAX_STATES);
    let Outcome::Violations(violations) = report.outcome else {
        panic!(
            "expected COMPILED CONFIG MISMATCH violation, got {:?}",
            report.outcome
        );
    };
    assert!(
        violations[0].contains("COMPILED CONFIG MISMATCH"),
        "expected Property 3 failure first, got:\n{}",
        violations[0]
    );
}

#[test]
fn per_api_call_steps_split_gateway_provisioning_and_route_status_patch() {
    let h = Harness::new();
    let mut cluster = Cluster::default();
    for (k, v) in tcp_world_objects() {
        cluster.put(k, v);
    }
    let mut sim = Sim::starting_in(
        Arc::new(World::tcp_without_endpoint_slice()),
        &cluster.objects,
        0,
        true,
    );
    sim.cluster.incarnations = cluster.incarnations;
    sim.split_api_calls = true;

    let gw_short = (gw_key().1, gw_key().2);
    let r_short = (route_key().1, route_key().2);
    let svc_short = (svc_key().1, svc_key().2);

    // Drain initial watches for Gateway, Service, and TcpRoute.
    while sim.enabled().contains(&Step::Watch(Kind::Gateway)) {
        sim.apply(&Step::Watch(Kind::Gateway), &h);
    }
    while sim.enabled().contains(&Step::Watch(Kind::Service)) {
        sim.apply(&Step::Watch(Kind::Service), &h);
    }
    while sim.enabled().contains(&Step::Watch(Kind::TcpRoute)) {
        sim.apply(&Step::Watch(Kind::TcpRoute), &h);
    }

    // Reconcile Gateway -> pauses before provisioning's 1st API call.
    sim.apply(&Step::Reconcile(Kind::Gateway, gw_short.clone()), &h);
    let cont_gw = Step::Continue(Kind::Gateway, gw_short.clone());
    assert!(
        sim.enabled().contains(&cont_gw),
        "Gateway reconcile must pause for Step::Continue before provisioning"
    );
    let mut gw_continue_steps = 0usize;
    while sim.enabled().contains(&cont_gw) {
        gw_continue_steps += 1;
        sim.apply(&cont_gw, &h);
        assert!(gw_continue_steps <= 32, "Gateway Continue loop did not end");
    }
    assert!(
        gw_continue_steps >= 2,
        "expected multiple Gateway Continue steps (provisioning + status patch), got {gw_continue_steps}; objects={:?}; timers={:?}; last_writes={:?}",
        sim.cluster.objects.keys().collect::<Vec<_>>(),
        sim.sched(Kind::Gateway).timers,
        sim.cluster.last_writes
    );
    assert!(
        sim.cluster
            .objects
            .keys()
            .any(|k| k.0 == "deployments" && k.1 == "infra"),
        "Gateway provisioning must create a Deployment"
    );
    assert!(
        !sim.cluster.objects[&gw_key()]["status"].is_null(),
        "Gateway status must be written after Continue steps finish"
    );

    // Finish Service + SyncParents so TcpRoute writes status.
    sim.apply(&Step::Reconcile(Kind::Service, svc_short), &h);
    while sim.enabled().contains(&Step::Bus(Kind::Gateway)) {
        sim.apply(&Step::Bus(Kind::Gateway), &h);
    }
    while sim.enabled().contains(&Step::Bus(Kind::TcpRoute)) {
        sim.apply(&Step::Bus(Kind::TcpRoute), &h);
    }
    if sim.enabled().contains(&Step::SyncParents) {
        sim.apply(&Step::SyncParents, &h);
    }

    // Reconcile TcpRoute -> writes store synchronously, pauses before PATCH /status.
    let route_store_key = NamespacedName {
        namespace: r_short.0.clone(),
        name: r_short.1.clone(),
    };
    sim.apply(&Step::Reconcile(Kind::TcpRoute, r_short.clone()), &h);
    let cont_route = Step::Continue(Kind::TcpRoute, r_short);
    assert!(
        sim.store.tcp_routes.contains_key(&route_store_key),
        "TcpRoute store write must happen on Step::Reconcile before status patch"
    );
    assert!(
        sim.cluster.objects[&route_key()]["status"]["parents"].is_null(),
        "TcpRoute status patch must NOT execute before Step::Continue"
    );
    assert!(
        sim.enabled().contains(&cont_route),
        "TcpRoute reconcile must pause for Step::Continue before PATCH /status"
    );
    while sim.enabled().contains(&cont_route) {
        sim.apply(&cont_route, &h);
    }
    assert!(
        sim.cluster.objects[&route_key()]["status"]["parents"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "TcpRoute status.parents must be written after Step::Continue completes"
    );
}

#[test]
fn converges_with_per_api_call_interleaving() {
    let h = Harness::new();
    let mut initial = settled_world_without_endpoint_slice(&h, &tcp_world_objects(), 1);
    initial.split_api_calls = true;
    initial.allowed_actions = vec![UserAction::delete(gw_key())];
    assert_converges(&check(initial, &h, MAX_STATES));
}

fn resting_observables_of(
    root: &Sim,
    graph: &super::explorer::Graph,
    h: &Harness,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for (id, node) in graph.nodes.iter().enumerate() {
        let only_timers = !node.sleep_blocked
            && node
                .edges
                .iter()
                .all(|e| !e.step.is_system() || e.step.is_timer());
        if only_timers {
            out.insert(replay(root, &graph.nodes, id, h).observable());
        }
    }
    out
}

#[test]
fn reduced_and_full_search_agree_at_budget_1() {
    let h = Harness::new();
    let starts = [
        ("empty", Sim::starting_on(&BTreeMap::new(), 1)),
        (
            "settled",
            settled_world_without_endpoint_slice(&h, &tcp_world_objects(), 1),
        ),
    ];
    for (name, initial) in starts {
        let root_full = initial.fork();
        let root_red = initial.fork();
        let (full, full_graph) =
            check_sim_with_mode(initial.fork(), &h, MAX_STATES, None, ReductionMode::Full);
        assert_converges(&full);
        let (reduced, red_graph) =
            check_sim_with_mode(initial, &h, MAX_STATES, None, ReductionMode::Reduced);
        assert_converges(&reduced);

        eprintln!(
            "{name} budget=1: full={}/{}/{}, reduced={}/{}/{}",
            full.states, full.edges, full.resting, reduced.states, reduced.edges, reduced.resting
        );
        assert_eq!(
            reduced.resting, full.resting,
            "{name} resting count mismatch"
        );
        assert!(
            reduced.states <= full.states,
            "{name}: reduced states {} > full {}",
            reduced.states,
            full.states
        );
        assert!(
            reduced.edges <= full.edges,
            "{name}: reduced edges {} > full {}",
            reduced.edges,
            full.edges
        );
        let full_obs = resting_observables_of(&root_full, full_graph.as_ref().unwrap(), &h);
        let red_obs = resting_observables_of(&root_red, red_graph.as_ref().unwrap(), &h);
        assert_eq!(red_obs, full_obs, "{name} resting observables mismatch");
    }
}

#[test]
fn reduced_search_detects_seeded_failures_and_replays_in_full_model() {
    let h = Harness::new();

    // 1. #49 omitted Gateway deletion event
    {
        let mut initial = settled_world_without_endpoint_slice(&h, &tcp_world_objects(), 1);
        initial.allowed_actions = vec![UserAction::delete_foreground(gw_key())];
        let _guard = mutations::with_omit_gateway_deletion_event();
        let report = check_reduced(initial, &h, MAX_STATES);
        let Outcome::Violations(v) = report.outcome else {
            panic!("expected #49 violation in reduced search");
        };
        assert!(v[0].contains("NOT CONVERGED"), "{}", v[0]);
    }

    // 2. Property 1: foreign status dropped
    {
        let foreign_entry = json!({
            "parentRef": {"name": "foreign-gw", "namespace": "other"},
            "controllerName": "foreign.example/ctrl",
            "conditions": [{
                "type": "Accepted", "status": "True", "reason": "Accepted",
                "message": "foreign", "observedGeneration": 1,
                "lastTransitionTime": "2025-01-01T00:00:00Z"
            }]
        });
        let mut shared = route_object();
        shared["spec"]["parentRefs"] = json!([
            {"name": "foreign-gw", "namespace": "other"},
            {"name": "gw", "namespace": "infra"}
        ]);
        shared["status"] = json!({"parents": [foreign_entry]});
        let mut initial = settled_world_without_endpoint_slice(
            &h,
            &[
                (gw_key(), gateway_object()),
                (route_key(), shared),
                (svc_key(), service_object()),
            ],
            1,
        );
        initial.allowed_actions = vec![UserAction::delete(gw_key())];
        let _guard = mutations::with_drop_foreign_status_entries();
        let report = check_reduced(initial, &h, MAX_STATES);
        let Outcome::Violations(v) = report.outcome else {
            panic!("expected FOREIGN STATUS violation in reduced search");
        };
        assert!(v.iter().any(|m| m.contains("FOREIGN STATUS")), "{v:?}");
    }

    // 3. Property 2: dangling store parent
    {
        let _guard = mutations::with_retain_dangling_route_parent();
        let mut initial = settled_world_without_endpoint_slice(&h, &tcp_world_objects(), 1);
        initial.allowed_actions = vec![UserAction::delete(gw_key())];
        let report = check_reduced(initial, &h, MAX_STATES);
        let Outcome::Violations(v) = report.outcome else {
            panic!("expected DANGLING STORE PARENT violation in reduced search");
        };
        assert!(
            v.iter().any(|m| m.contains("DANGLING STORE PARENT")),
            "{v:?}"
        );
    }

    // 4. Property 3: compiled config mismatch
    {
        let _guard = mutations::with_corrupt_compiled_config_on_non_fresh();
        let initial = settled_world_without_endpoint_slice(&h, &tcp_world_objects(), 0);
        let report = check_reduced(initial, &h, MAX_STATES);
        let Outcome::Violations(v) = report.outcome else {
            panic!("expected COMPILED CONFIG MISMATCH violation in reduced search");
        };
        assert!(v[0].contains("COMPILED CONFIG MISMATCH"), "{}", v[0]);
    }
}

#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_converges_from_a_settled_world_budget_2() {
    let h = Harness::new();
    let t0 = Instant::now();
    let report = check_reduced(
        settled_world_without_endpoint_slice(&h, &tcp_world_objects(), budget(2)),
        &h,
        MAX_STATES,
    );
    eprintln!(
        "deep_converges_from_a_settled_world_budget_2 finished in {:.2}s",
        t0.elapsed().as_secs_f64()
    );
    assert_converges(&report);
}

/// Regression test for PR #72 (`PRRT_kwDOWBGQrc7GseLg`): split `GatewayClass`
/// LKG persistence must apply the mirrored Secret, `gateway_classes` entry, and
/// `Event::GatewayClass` bus events to the live store right after LKG write
/// succeeds (before delivering any Secret watch and before patching `/status`),
/// matching atomic execution.
#[test]
fn split_policy_gateway_class_lkg_matches_atomic_before_secret_watch() {
    use super::world::{
        gc_key, lkg_secret_key, policy_cm_key, policy_config_map_object,
        policy_gateway_class_object,
    };

    let h = Harness::new();
    let lkg_ns = crate::tls_policy::controller_namespace();
    let gc_short = (String::new(), "minkgw".to_string());
    let cm_key = policy_cm_key(&lkg_ns);
    let cm_short = (cm_key.1.clone(), cm_key.2.clone());
    let lkg_key = lkg_secret_key(&lkg_ns);
    let lkg_store_key = NamespacedName {
        namespace: lkg_ns.clone(),
        name: crate::tls_policy::LKG_SECRET_NAME.to_string(),
    };

    let make_sim = |split: bool| {
        let mut cluster = Cluster::default();
        cluster.put(gc_key(), policy_gateway_class_object(&lkg_ns));
        cluster.put(gw_key(), gateway_object());
        cluster.put(cm_key.clone(), policy_config_map_object(&lkg_ns, true));
        let mut sim = Sim::starting_in(
            Arc::new(World::policy_gateway_class()),
            &cluster.objects,
            0,
            true,
        );
        sim.split_api_calls = split;
        sim.apply(&Step::Watch(Kind::GatewayClass), &h);
        sim.apply(&Step::Watch(Kind::ConfigMap), &h);
        sim.apply(&Step::Reconcile(Kind::ConfigMap, cm_short.clone()), &h);
        assert!(sim.store.policy_inputs_synced());
        while sim.enabled().contains(&Step::Bus(Kind::GatewayClass)) {
            sim.apply(&Step::Bus(Kind::GatewayClass), &h);
        }
        sim
    };

    let mut atomic = make_sim(false);
    atomic.apply(&Step::Reconcile(Kind::GatewayClass, gc_short.clone()), &h);
    let atomic_gc = atomic
        .store
        .gateway_classes
        .get("minkgw")
        .expect("atomic class inserted")
        .clone();
    let atomic_lkg = atomic
        .store
        .secrets
        .get(&lkg_store_key)
        .expect("atomic LKG mirrored")
        .clone();
    let atomic_gc_events: Vec<_> = atomic
        .sched(Kind::Gateway)
        .pending
        .iter()
        .filter(|ev| matches!(ev, crate::store::Event::GatewayClass(n) if n == "minkgw"))
        .cloned()
        .collect();
    assert!(!atomic_gc_events.is_empty());

    let mut split = make_sim(true);
    split.apply(&Step::Reconcile(Kind::GatewayClass, gc_short.clone()), &h);
    let cont_gc = Step::Continue(Kind::GatewayClass, gc_short);
    assert!(
        split.enabled().contains(&cont_gc),
        "split GatewayClass must pause before LKG Secret write"
    );
    assert!(
        !split.cluster.objects.contains_key(&lkg_key),
        "LKG Secret must not be written before first Continue"
    );

    // Advance until LKG Secret is persisted (before final status PATCH Continue
    // and without delivering any Secret watch).
    let mut steps = 0usize;
    while !split.cluster.objects.contains_key(&lkg_key) {
        steps += 1;
        assert!(steps <= 8, "LKG write did not complete within 8 Continues");
        split.apply(&cont_gc, &h);
    }
    // Wait until status patch stage is reached (so post-LKG live store apply has run).
    let mut post_steps = 0usize;
    while !split.store.gateway_classes.contains_key("minkgw") && split.enabled().contains(&cont_gc)
    {
        post_steps += 1;
        assert!(post_steps <= 8, "post-LKG store apply did not run");
        split.apply(&cont_gc, &h);
    }
    assert!(
        split.cluster.objects[&gc_key()].get("status").is_none(),
        "GatewayClass status PATCH must pause on its own Continue step"
    );
    let split_gc = split
        .store
        .gateway_classes
        .get("minkgw")
        .expect("split live class must exist right after LKG persistence")
        .clone();
    let split_lkg = split
        .store
        .secrets
        .get(&lkg_store_key)
        .expect("split mirrored LKG Secret must exist before Secret watch")
        .clone();
    let split_gc_events: Vec<_> = split
        .sched(Kind::Gateway)
        .pending
        .iter()
        .filter(|ev| matches!(ev, crate::store::Event::GatewayClass(n) if n == "minkgw"))
        .cloned()
        .collect();

    assert_eq!(split_gc, atomic_gc);
    assert_eq!(split_lkg.data, atomic_lkg.data);
    assert_eq!(split_gc_events, atomic_gc_events);

    // Final Continue patches GatewayClass status cleanly.
    while split.enabled().contains(&cont_gc) {
        split.apply(&cont_gc, &h);
    }
    assert!(
        split.cluster.objects[&gc_key()]["status"]["conditions"]
            .as_array()
            .is_some_and(|cs| cs
                .iter()
                .any(|c| c["type"] == "Accepted" && c["status"] == "True"))
    );
}

/// Regression test for PR #72 (`PRRT_kwDOWBGQrc7GseLh`): `Sim::digest()` must
/// distinguish two otherwise-identical paused split `Gateway` reconciles whose
/// frozen `gw_ref.ports` differ (port `80` only vs ports `80` + `8080` from an
/// accepted `ListenerSet`), because advancing them provisions different Service
/// ports.
#[test]
fn split_gateway_provisioning_digest_distinguishes_frozen_listener_set_ports() {
    use super::world::{http_gateway_object, listener_set_object, ls_key};

    let h = Harness::new();
    let gw_short = ("infra".to_string(), "gw".to_string());
    let ls_short = ("infra".to_string(), "ls".to_string());
    let cont_gw = Step::Continue(Kind::Gateway, gw_short.clone());

    let mut cluster = Cluster::default();
    cluster.put(gw_key(), http_gateway_object("gw", "*.example.com", true));
    cluster.put(ls_key(), listener_set_object());

    // State 1: pause Gateway BEFORE ListenerSet is accepted (frozen ports = [80]).
    let mut s1 = Sim::starting_in(Arc::new(World::listener_set()), &cluster.objects, 0, true);
    s1.split_api_calls = true;
    while s1.enabled().contains(&Step::Watch(Kind::Gateway)) {
        s1.apply(&Step::Watch(Kind::Gateway), &h);
    }
    while s1.enabled().contains(&Step::Watch(Kind::ListenerSet)) {
        s1.apply(&Step::Watch(Kind::ListenerSet), &h);
    }
    s1.apply(&Step::Reconcile(Kind::Gateway, gw_short.clone()), &h);
    assert!(s1.enabled().contains(&cont_gw));
    // Now reconcile ListenerSet (atomic flag off temporarily) so BOTH states
    // have identical live store, cluster, caches, and queues.
    s1.split_api_calls = false;
    s1.apply(&Step::Reconcile(Kind::ListenerSet, ls_short.clone()), &h);
    s1.split_api_calls = true;
    while s1.enabled().contains(&Step::Bus(Kind::Gateway)) {
        s1.apply(&Step::Bus(Kind::Gateway), &h);
    }
    while s1.enabled().contains(&Step::Bus(Kind::ListenerSet)) {
        s1.apply(&Step::Bus(Kind::ListenerSet), &h);
    }

    // State 2: re-plan Gateway AFTER ListenerSet is accepted (frozen ports = [80, 8080]).
    let mut s2 = s1.fork();
    s2.in_flight.remove(&(Kind::Gateway, gw_short.clone()));
    s2.sched_mut(Kind::Gateway).queue.insert(gw_short.clone());
    s2.apply(&Step::Reconcile(Kind::Gateway, gw_short.clone()), &h);
    assert!(s2.enabled().contains(&cont_gw));

    // Clear the Gateway queue entry from s1 so live store, cluster, caches,
    // queues, and empty `responses` match identically across s1 and s2.
    s1.sched_mut(Kind::Gateway).queue.remove(&gw_short);
    s2.sched_mut(Kind::Gateway).queue.remove(&gw_short);

    assert_ne!(
        s1.digest(),
        s2.digest(),
        "digest must distinguish frozen Gateway provisioning plans with different ports"
    );

    // Advance both states through provisioning and verify generated Service ports differ.
    let service_ports = |mut sim: Sim| -> Vec<i64> {
        let mut guard = 0usize;
        while sim.enabled().contains(&cont_gw) {
            guard += 1;
            assert!(guard <= 32, "Gateway Continue loop did not terminate");
            sim.apply(&cont_gw, &h);
        }
        let svc_val = sim
            .cluster
            .objects
            .iter()
            .find(|(k, _)| k.0 == "services" && k.1 == "infra")
            .map(|(_, v)| v.clone())
            .expect("provisioned Service must exist");
        let mut ports: Vec<i64> = svc_val["spec"]["ports"]
            .as_array()
            .expect("Service ports array")
            .iter()
            .filter_map(|p| p["port"].as_i64())
            .collect();
        ports.sort_unstable();
        ports
    };
    assert_eq!(service_ports(s1), vec![80]);
    assert_eq!(service_ports(s2), vec![80, 8080]);
}

/// Regression test for PR #72 (`PRRT_kwDOWBGQrc7GseLi`): for a retained deleted
/// `GatewayClass` with no cached `provisioned_gateways` entry, split
/// `Reconcile(Gateway)` must pause BEFORE the owned `Deployment` GET (leaving
/// any armed API fault untouched), and the first `Continue` must issue the GET
/// and consume the fault.
#[test]
fn split_gateway_retained_class_pauses_before_owned_deployment_lookup() {
    let h = Harness::new();
    let lkg_secret = deleted_class_lkg_secret("minkgw");
    let setup = settled_world_without_endpoint_slice(&h, &[(gw_key(), gateway_object())], 0);
    let mut world = World::tcp_without_endpoint_slice();
    world.kinds = vec![Kind::Gateway];

    let mut sim = Sim::starting_in(Arc::new(world), &setup.cluster.objects, 0, true)
        .with_seed_secrets(vec![lkg_secret]);
    sim.split_api_calls = true;
    while sim.enabled().contains(&Step::Watch(Kind::Gateway)) {
        sim.apply(&Step::Watch(Kind::Gateway), &h);
    }
    sim.cluster.fault = Some(ApiFault::ServerError);

    let gw_short = (gw_key().1, gw_key().2);
    sim.apply(&Step::Reconcile(Kind::Gateway, gw_short.clone()), &h);
    let cont_gw = Step::Continue(Kind::Gateway, gw_short);
    assert!(
        sim.cluster.fault.is_some(),
        "Reconcile(Gateway) must NOT execute owned Deployment GET before Continue"
    );
    assert!(
        sim.enabled().contains(&cont_gw),
        "Reconcile(Gateway) must pause on Continue(Gateway) before Deployment lookup"
    );

    sim.apply(&cont_gw, &h);
    assert!(
        sim.cluster.fault.is_none(),
        "first Continue(Gateway) must execute the owned Deployment GET and consume the fault"
    );
}

#[test]
fn split_gateway_digest_ignores_prepared_listener_timestamps_in_provisioning_and_status_patch() {
    use super::scheduler::{GatewayStage, InFlightReconcile};

    let h = Harness::new();
    let gw_short = (gw_key().1, gw_key().2);
    let cont_gw = Step::Continue(Kind::Gateway, gw_short.clone());

    let mut cluster = Cluster::default();
    cluster.put(gw_key(), gateway_object());
    let mut sim = Sim::starting_in(
        Arc::new(World::tcp_without_endpoint_slice()),
        &cluster.objects,
        0,
        true,
    );
    sim.split_api_calls = true;
    while sim.enabled().contains(&Step::Watch(Kind::Gateway)) {
        sim.apply(&Step::Watch(Kind::Gateway), &h);
    }

    sim.apply(&Step::Reconcile(Kind::Gateway, gw_short.clone()), &h);
    assert!(matches!(
        sim.in_flight.get(&(Kind::Gateway, gw_short.clone())),
        Some(InFlightReconcile::Gateway {
            stage: GatewayStage::Provisioning { .. },
            ..
        })
    ));

    let assert_stage_digest_sensitivity = |base: &Sim, label: &str| {
        let base_digest = base.digest();

        // Changing only a prepared listener condition's last_transition_time must not split states.
        let mut ts_only = base.fork();
        let stage = match ts_only
            .in_flight
            .get_mut(&(Kind::Gateway, gw_short.clone()))
            .expect("in-flight Gateway")
        {
            InFlightReconcile::Gateway { stage, .. } => stage,
            _ => panic!("expected Gateway in-flight state"),
        };
        let prepared = match stage {
            GatewayStage::Provisioning { prepared, .. }
            | GatewayStage::StatusPatch { prepared, .. } => prepared,
            GatewayStage::LookupThenPre { .. } => panic!("unexpected LookupThenPre stage"),
        };
        let old_ts = prepared.per_listener_conditions[0].1[0]
            .last_transition_time
            .0;
        prepared.per_listener_conditions[0].1[0].last_transition_time =
            k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
                old_ts + std::time::Duration::from_secs(60),
            );
        assert_eq!(
            ts_only.digest(),
            base_digest,
            "{label}: changing only prepared listener last_transition_time must preserve digest()"
        );

        // Flipping that listener condition's status must change digest().
        let mut flipped = base.fork();
        let stage = match flipped
            .in_flight
            .get_mut(&(Kind::Gateway, gw_short.clone()))
            .expect("in-flight Gateway")
        {
            InFlightReconcile::Gateway { stage, .. } => stage,
            _ => panic!("expected Gateway in-flight state"),
        };
        let prepared = match stage {
            GatewayStage::Provisioning { prepared, .. }
            | GatewayStage::StatusPatch { prepared, .. } => prepared,
            GatewayStage::LookupThenPre { .. } => panic!("unexpected LookupThenPre stage"),
        };
        prepared.per_listener_conditions[0].1[0].status = "False".to_string();
        assert_ne!(
            flipped.digest(),
            base_digest,
            "{label}: flipping prepared listener condition status must change digest()"
        );
    };

    assert_stage_digest_sensitivity(&sim, "Provisioning");

    let mut guard = 0usize;
    while !matches!(
        sim.in_flight.get(&(Kind::Gateway, gw_short.clone())),
        Some(InFlightReconcile::Gateway {
            stage: GatewayStage::StatusPatch { .. },
            ..
        })
    ) {
        guard += 1;
        assert!(guard <= 32, "Gateway did not reach StatusPatch stage");
        assert!(sim.enabled().contains(&cont_gw));
        sim.apply(&cont_gw, &h);
    }

    assert_stage_digest_sensitivity(&sim, "StatusPatch");
}

#[test]
fn split_gateway_transition_time_check_tracks_stage_timestamps_across_unrelated_writes() {
    use super::properties;
    use super::scheduler::{GatewayStage, InFlightReconcile};

    let h = Harness::new();
    let gw_short = (gw_key().1, gw_key().2);
    let cont_gw = Step::Continue(Kind::Gateway, gw_short.clone());

    let mut cluster = Cluster::default();
    cluster.put(gw_key(), gateway_object());
    let mut sim = Sim::starting_in(
        Arc::new(World::tcp_without_endpoint_slice()),
        &cluster.objects,
        1,
        true,
    );
    sim.allowed_actions = vec![UserAction::create(svc_key())];
    sim.split_api_calls = true;
    while sim.enabled().contains(&Step::Watch(Kind::Gateway)) {
        sim.apply(&Step::Watch(Kind::Gateway), &h);
    }

    sim.apply(&Step::Reconcile(Kind::Gateway, gw_short.clone()), &h);
    let mut guard = 0usize;
    while !matches!(
        sim.in_flight.get(&(Kind::Gateway, gw_short.clone())),
        Some(InFlightReconcile::Gateway {
            stage: GatewayStage::StatusPatch { .. },
            ..
        })
    ) {
        guard += 1;
        assert!(guard <= 32, "Gateway did not reach StatusPatch stage");
        assert!(sim.enabled().contains(&cont_gw));
        sim.apply(&cont_gw, &h);
    }

    // Perform an unrelated write so cluster.rv advances between preparation/post and PATCH.
    let rv_before_unrelated = sim.cluster.rv;
    sim.apply(&Step::User(UserAction::create(svc_key())), &h);
    assert!(sim.cluster.rv > rv_before_unrelated);

    // Positive control: real prepared/post stamps pass even after unrelated writes advance rv.
    let mut ok_after = sim.fork();
    ok_after.apply(&cont_gw, &h);
    let ok_writes = std::mem::take(&mut ok_after.cluster.last_writes);
    assert!(
        properties::check_condition_transition_times(&cont_gw, &sim, &ok_after, &ok_writes).is_ok(),
        "expected split Gateway PATCH to pass exact stage-timestamp check after unrelated write"
    );

    // Negative control: a newly added listener condition stamped earlier than preparation must fail.
    let mut bad_before = sim.fork();
    let old_stamp: k8s_openapi::jiff::Timestamp = "2025-01-01T00:00:00Z".parse().unwrap();
    if let Some(InFlightReconcile::Gateway {
        stage:
            GatewayStage::StatusPatch {
                prepared,
                prepared_ts,
                post,
                ..
            },
        ..
    }) = bad_before
        .in_flight
        .get_mut(&(Kind::Gateway, gw_short.clone()))
    {
        assert!(old_stamp < *prepared_ts);
        prepared.per_listener_conditions[0].1[0].last_transition_time =
            k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(old_stamp);
        post.desired_status["status"]["listeners"][0]["conditions"][0]["lastTransitionTime"] =
            json!("2025-01-01T00:00:00Z");
    } else {
        panic!("expected Gateway in StatusPatch stage");
    }
    let mut bad_after = bad_before.fork();
    bad_after.apply(&cont_gw, &h);
    let bad_writes = std::mem::take(&mut bad_after.cluster.last_writes);
    let err = properties::check_condition_transition_times(
        &cont_gw,
        &bad_before,
        &bad_after,
        &bad_writes,
    )
    .expect_err("expected listener timestamp older than prepared_ts to fail Property 4");
    assert!(err.contains("Listener"), "unexpected error: {err}");
}

#[test]
fn converges_policy_gateway_class_enforce_transitions_and_lkg_cas() {
    use super::world::{gc_key, lkg_secret_key, policy_cm_key, policy_gateway_class_object};
    use crate::reconcilers::gateway_class::release_foreign;
    use crate::tls_policy::{LKG_SECRET_NAME, LkgPolicyRecord, TLS_POLICY_DATA_KEY};
    use std::collections::HashSet;

    let h = Harness::new();
    let lkg_ns = crate::tls_policy::controller_namespace();
    let gc_short = (String::new(), "minkgw".to_string());
    let gw_short = ("infra".to_string(), "gw".to_string());
    let cm_key = policy_cm_key(&lkg_ns);
    let cm_short = (cm_key.1.clone(), cm_key.2.clone());
    let lkg_key = lkg_secret_key(&lkg_ns);
    let gw_store_key = NamespacedName {
        namespace: "infra".into(),
        name: "gw".into(),
    };
    let secret_key = ("secrets".into(), "infra".into(), "gw-tls".into());

    // Self-signed ECDSA P-256 cert on an HTTPS listener.
    let pair = rcgen::generate_simple_self_signed(vec!["enforce.example.com".into()]).unwrap();
    let cert_pem = pair.cert.pem();
    let key_pem = pair.signing_key.serialize_pem();
    let https_gw = json!({
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "Gateway",
        "metadata": { "name": "gw", "namespace": "infra", "generation": 1 },
        "spec": {
            "gatewayClassName": "minkgw",
            "listeners": [{
                "name": "https",
                "port": 443,
                "protocol": "HTTPS",
                "hostname": "enforce.example.com",
                "tls": { "mode": "Terminate", "certificateRefs": [{ "name": "gw-tls" }] }
            }]
        }
    });
    let tls_secret = json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": { "name": "gw-tls", "namespace": "infra" },
        "stringData": { "tls.crt": cert_pem, "tls.key": key_pem }
    });
    let make_cm = |yaml: &str, rv: &str| {
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": { "name": "tls-policy", "namespace": lkg_ns, "resourceVersion": rv },
            "data": { TLS_POLICY_DATA_KEY: yaml }
        })
    };
    let read_lkg = |sim: &Sim| -> Option<LkgPolicyRecord> {
        let obj = sim.cluster.objects.get(&lkg_key)?;
        let b64 = obj.get("data")?.get("minkgw")?.as_str()?;
        let bytes: k8s_openapi::ByteString =
            serde_json::from_value(json!(b64)).expect("decode LKG ByteString");
        let raw = String::from_utf8(bytes.0).expect("utf8 LKG json");
        Some(crate::tls_policy::parse_lkg_record(&raw, "minkgw").expect("parse LKG record"))
    };
    let drain_and_reconcile = |sim: &mut Sim| {
        while sim.enabled().contains(&Step::Bus(Kind::GatewayClass)) {
            sim.apply(&Step::Bus(Kind::GatewayClass), &h);
        }
        sim.apply(&Step::Reconcile(Kind::GatewayClass, gc_short.clone()), &h);
        while sim.enabled().contains(&Step::Bus(Kind::Gateway)) {
            sim.apply(&Step::Bus(Kind::Gateway), &h);
        }
        sim.apply(&Step::Reconcile(Kind::Gateway, gw_short.clone()), &h);
    };
    let gw_resolved_refs = |sim: &Sim| -> (String, String, String) {
        let conds = sim.cluster.objects[&gw_key()]["status"]["listeners"][0]["conditions"]
            .as_array()
            .expect("listener conditions");
        let c = conds
            .iter()
            .find(|c| c["type"] == "ResolvedRefs")
            .expect("ResolvedRefs");
        (
            c["status"].as_str().unwrap().to_string(),
            c["reason"].as_str().unwrap().to_string(),
            c["lastTransitionTime"].as_str().unwrap().to_string(),
        )
    };

    // 1. Default (empty policy YAML): Accepted=True, no LKG entry, ResolvedRefs=True.
    let mut cluster = Cluster::default();
    cluster.put(gc_key(), policy_gateway_class_object(&lkg_ns));
    cluster.put(gw_key(), https_gw);
    cluster.put(secret_key, tls_secret);
    cluster.put(cm_key.clone(), make_cm("", "1"));
    let mut sim = Sim::starting_in(
        Arc::new(World::policy_gateway_class()),
        &cluster.objects,
        0,
        true,
    );
    sim.apply(&Step::Watch(Kind::Secret), &h);
    sim.apply(&Step::Watch(Kind::GatewayClass), &h);
    sim.apply(&Step::Watch(Kind::Gateway), &h);
    sim.apply(&Step::Watch(Kind::ConfigMap), &h);
    sim.apply(
        &Step::Reconcile(Kind::Secret, ("infra".into(), "gw-tls".into())),
        &h,
    );
    sim.apply(&Step::Reconcile(Kind::ConfigMap, cm_short.clone()), &h);
    drain_and_reconcile(&mut sim);
    assert!(matches!(
        sim.store
            .gateway_classes
            .get("minkgw")
            .unwrap()
            .policy_state,
        crate::store::GatewayClassPolicyState::Default
    ));
    assert!(read_lkg(&sim).is_none());
    let (s, r, _) = gw_resolved_refs(&sim);
    assert_eq!((s.as_str(), r.as_str()), ("True", "ResolvedRefs"));

    // 2. Default -> Active(enforce blocking P-256): LKG persisted, ResolvedRefs=False.
    sim.cluster.put(
        cm_key.clone(),
        make_cm("enforce:\n  blockedKeyAlgorithms: [P-256]\n", "2"),
    );
    sim.apply(&Step::Watch(Kind::ConfigMap), &h);
    sim.apply(&Step::Reconcile(Kind::ConfigMap, cm_short.clone()), &h);
    drain_and_reconcile(&mut sim);
    let rec_active = read_lkg(&sim).expect("LKG Secret persisted for Active(enforce)");
    assert!(rec_active.policy.enforce.is_some());
    let enforce_digest = rec_active.policy.enforce_digest.clone();
    assert_eq!(enforce_digest.len(), 16);
    assert_eq!(
        sim.cluster.objects[&lkg_key]["metadata"]["name"],
        json!(LKG_SECRET_NAME)
    );
    let (s, r, blocked_ts) = gw_resolved_refs(&sim);
    assert_eq!((s.as_str(), r.as_str()), ("False", "InvalidCertificateRef"));

    // Re-reconciling unchanged enforce policy keeps lastTransitionTime quiet.
    sim.apply(&Step::Reconcile(Kind::GatewayClass, gc_short.clone()), &h);
    sim.apply(&Step::Reconcile(Kind::Gateway, gw_short.clone()), &h);
    let (_, _, blocked_ts_after) = gw_resolved_refs(&sim);
    assert_eq!(blocked_ts, blocked_ts_after);

    // commit_compiled_withheld + release_foreign invariants on the active enforce store.
    sim.store
        .commit_compiled_withheld(&HashSet::from([gw_store_key.clone()]));
    assert!(sim.store.withheld_gateways.contains_key(&gw_store_key));
    sim.store.commit_compiled_withheld(&HashSet::new());
    assert!(!sim.store.withheld_gateways.contains_key(&gw_store_key));
    let foreign_fork = sim.fork();
    assert!(release_foreign(&foreign_fork.store, "minkgw"));
    assert!(foreign_fork.store.gateway_classes.get("minkgw").is_none());
    assert!(!release_foreign(&foreign_fork.store, "minkgw"));

    // 3. Active(enforce) -> Retained(enforce) on invalid YAML edit.
    sim.cluster
        .put(cm_key.clone(), make_cm("not: [valid: yaml", "3"));
    sim.apply(&Step::Watch(Kind::ConfigMap), &h);
    sim.apply(&Step::Reconcile(Kind::ConfigMap, cm_short.clone()), &h);
    drain_and_reconcile(&mut sim);
    let gc_conds = sim.cluster.objects[&gc_key()]["status"]["conditions"]
        .as_array()
        .unwrap();
    assert!(
        gc_conds.iter().any(|c| c["type"] == "Accepted"
            && c["status"] == "False"
            && c["reason"] == "InvalidParameters"),
        "expected Accepted=False InvalidParameters on invalid policy edit: {gc_conds:?}"
    );
    let rec_retained = read_lkg(&sim).expect("LKG retained on invalid edit");
    assert_eq!(rec_retained.policy.enforce_digest, enforce_digest);
    let (s, r, retained_ts) = gw_resolved_refs(&sim);
    assert_eq!((s.as_str(), r.as_str()), ("False", "InvalidCertificateRef"));
    assert_eq!(blocked_ts, retained_ts);

    // 4. Retained(enforce) -> Default (empty YAML): LKG cleared, Gateway recovers.
    sim.cluster.put(cm_key, make_cm("", "4"));
    sim.apply(&Step::Watch(Kind::ConfigMap), &h);
    sim.apply(&Step::Reconcile(Kind::ConfigMap, cm_short), &h);
    drain_and_reconcile(&mut sim);
    assert!(matches!(
        sim.store
            .gateway_classes
            .get("minkgw")
            .unwrap()
            .policy_state,
        crate::store::GatewayClassPolicyState::Default
    ));
    assert!(read_lkg(&sim).is_none());
    let (s, r, _) = gw_resolved_refs(&sim);
    assert_eq!((s.as_str(), r.as_str()), ("True", "ResolvedRefs"));
}
