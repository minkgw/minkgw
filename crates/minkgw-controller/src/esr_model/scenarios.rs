use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::Instant;

use serde_json::{Value, json};

use super::api_server::{
    Cluster, Kind, canonical_observable_status, clean_for_oracle, eq_without_rv_and_managed,
    model_uid,
};
use super::checker::{Outcome, assert_converges, check, check_sim};
use super::explorer::{MAX_STATES, budget, replay};
use super::mutations;
use super::scheduler::{Harness, Sim, Step};
use super::world::{
    ATTACH_ROUTE, DETACH_ROUTE, UserAction, World, gateway_object, gw_key, route_key, route_object,
    service_object, svc_key,
};
use crate::reconcilers::provisioner::ServiceReplacementState;
use crate::store::{AppliedState, NamespacedName, PendingLkgCleanup};

fn settled_world_with_gate(
    h: &Harness,
    objects: &[(super::api_server::ObjKey, Value)],
    user_budget: u8,
    gate_parents: bool,
) -> Sim {
    let mut cluster = Cluster::default();
    for (key, obj) in objects {
        cluster.put(key.clone(), obj.clone());
    }
    let mut sim = Sim::starting_on_with_gate(&cluster.objects, 0, gate_parents);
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
    settled_world_with_gate(h, objects, user_budget, true)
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
    s1.kind_mut(Kind::Gateway)
        .deliver(("infra".into(), "gw".into()), Some(Arc::clone(&obj_a)));
    s2.kind_mut(Kind::Gateway)
        .deliver(("infra".into(), "gw".into()), Some(obj_b));
    assert_eq!(
        s1.digest(),
        s2.digest(),
        "same relative RV order must share digest"
    );

    // Stale reflector cache (RV 10 vs server RV 99) must NOT share digest.
    let mut s3 = Sim::starting_on(&BTreeMap::from([(gw_key(), Arc::new(gateway_object()))]), 0);
    Arc::make_mut(s3.cluster.objects.get_mut(&gw_key()).unwrap())["metadata"]["resourceVersion"] =
        json!("99");
    s3.kind_mut(Kind::Gateway)
        .deliver(("infra".into(), "gw".into()), Some(obj_a));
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

    let objects = BTreeMap::from([
        (gw_key(), Arc::new(gw)),
        (route_key(), Arc::new(shared_route)),
        (ours_only_key.clone(), Arc::new(ours_only_route)),
        (prov_svc_key.clone(), Arc::new(prov_svc)),
        (dep_key.clone(), Arc::new(dep)),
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
            .insert(nn.clone(), vec![(77, Instant::now())]);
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

/// A settled Gateway, route and backend, then any one user action (which
/// includes deleting the Gateway under a finalizer).
#[test]
fn converges_from_a_settled_world() {
    let h = Harness::new();
    let initial = settled_world(
        &h,
        &[
            (gw_key(), gateway_object()),
            (route_key(), route_object()),
            (svc_key(), service_object()),
        ],
        budget(1),
    );
    let report = check(initial, &h, MAX_STATES);
    assert_converges(&report);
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
    let mut s_create = settled_world(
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
    let mut s_del = settled_world(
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

#[test]
fn route_cleanup_cold_restart_live_gateway_makes_no_writes() {
    let h = Harness::new();
    let settled = settled_world(
        &h,
        &[
            (gw_key(), gateway_object()),
            (route_key(), route_object()),
            (svc_key(), service_object()),
        ],
        0,
    );
    let mut cold = Sim::starting_on_with_gate(&settled.cluster.objects, 0, true);
    // Stage 0 completes before Stages 2-3 (promotion.rs).
    while cold
        .cluster
        .watch
        .get(&Kind::Service)
        .is_some_and(|q| !q.is_empty())
    {
        cold.apply(&Step::Watch(Kind::Service), &h);
    }
    while let Some(key) = cold.sched(Kind::Service).queue.first().cloned() {
        cold.apply(&Step::Reconcile(Kind::Service, key), &h);
    }
    cold.sched_mut(Kind::Gateway).queue.clear();
    cold.sched_mut(Kind::Gateway).pending.clear();
    cold.sched_mut(Kind::TcpRoute).pending.clear();
    let (report, graph) = check_sim(cold, &h, MAX_STATES, None);
    assert_converges(&report);
    assert_zero_route_writes(graph.as_ref().unwrap());
}

#[test]
fn route_cleanup_cold_restart_deleted_gateway_cleans_stale_entry() {
    let h = Harness::new();
    let settled = settled_world(
        &h,
        &[
            (gw_key(), gateway_object()),
            (route_key(), route_object()),
            (svc_key(), service_object()),
        ],
        0,
    );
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

#[test]
fn route_cleanup_shared_route_preserves_foreign_entry_after_parent_delete() {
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
    shared["status"] = json!({"parents": [foreign_entry.clone()]});

    let mut initial = settled_world(
        &h,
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

    let (report, _) = check_sim(initial, &h, MAX_STATES, Some(&check_foreign));
    assert_converges(&report);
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
    let mut initial = settled_world(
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
    let initial = settled_world(
        &h,
        &[
            (gw_key(), gateway_object()),
            (route_key(), route_object()),
            (svc_key(), service_object()),
        ],
        1,
    );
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
    let initial = settled_world(
        &h,
        &[
            (gw_key(), gateway_object()),
            (route_key(), route_object()),
            (svc_key(), service_object()),
        ],
        0,
    );
    let _guard = mutations::with_force_gateway_status_rewrite();
    let report = check(initial, &h, MAX_STATES);
    let Outcome::Violations(violations) = report.outcome else {
        panic!(
            "expected redundant Gateway status rewrite mutation to fail, got {:?}",
            report.outcome
        );
    };
    assert!(
        violations[0].contains("WRITE LOOP") && violations[0].contains("Reconcile(Gateway"),
        "{}",
        violations[0]
    );
}

#[test]
fn mutation_gateway_status_attached_routes_stale_fails() {
    let h = Harness::new();
    let mut initial = settled_world(
        &h,
        &[
            (gw_key(), gateway_object()),
            (route_key(), route_object()),
            (svc_key(), service_object()),
        ],
        1,
    );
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
    let mut initial = settled_world(
        &h,
        &[
            (gw_key(), gateway_object()),
            (route_key(), route_object()),
            (svc_key(), service_object()),
        ],
        1,
    );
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
