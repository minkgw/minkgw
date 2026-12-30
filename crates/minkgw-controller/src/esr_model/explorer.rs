use std::collections::{HashMap, HashSet, VecDeque};

use super::api_server::{Kind, ObjKey};
use super::properties;
use super::scheduler::{Harness, Sim, Step};
use crate::store::Event;

pub(crate) const MAX_STATES: usize = 12_000_000;

/// How many user actions a run explores. `MODEL_BUDGET` deepens it; each
/// extra action multiplies the state space by about a thousand.
pub(crate) fn budget(default: u8) -> u8 {
    std::env::var("MODEL_BUDGET")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// Exploration strategy: the fast tier always uses [`ReductionMode::Full`];
/// the deep tier may use [`ReductionMode::Reduced`] (MIP-0003 §8 Decision 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub(crate) enum ReductionMode {
    #[default]
    Full,
    Reduced,
}

fn startup_done(sim: &Sim) -> bool {
    sim.store.parents_synced()
        && sim.stage05_done
        && sim.stage1_done
        && sim.store.policy_inputs_synced()
}

/// Independence relation (MIP-0003 §8 Decision 6): only `Bus` steps with
/// other `Bus` steps of distinct kinds or pure cluster mutations
/// (`User`/`Finalize`/`Endpoints`), avoiding exponential sleep-set diamond
/// re-expansions across `Watch`/`Reconcile`. Every co-enabled pair accepted
/// here is checked at runtime by [`assert_independence_sound`].
pub(crate) fn are_independent_in(_sim: &Sim, a: &Step, b: &Step) -> bool {
    match (a, b) {
        (Step::Bus(k1), Step::Bus(k2)) => k1 != k2,
        (Step::Bus(_), Step::User(_) | Step::Finalize(_) | Step::Endpoints(_))
        | (Step::User(_) | Step::Finalize(_) | Step::Endpoints(_), Step::Bus(_)) => true,
        _ => false,
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Edge {
    pub(crate) step: Step,
    pub(crate) to: usize,
    pub(crate) writes: Vec<(ObjKey, Option<String>)>,
    pub(crate) mutated_server: bool,
}

#[derive(Default)]
pub(crate) struct GraphNode {
    pub(crate) edges: Vec<Edge>,
    pub(crate) parent: Option<(usize, Step)>,
    /// True when at least one enabled system step was withheld solely by the
    /// sleep set at this node (meaning it is a sleep-pruned stub, not a real
    /// resting place).
    pub(crate) sleep_blocked: bool,
}

#[derive(Clone, Debug)]
pub(crate) enum ViolationOrigin {
    State(usize),
    Edge { from: usize, step: Step },
}

#[derive(Clone, Debug)]
pub(crate) struct InvariantViolation {
    pub(crate) origin: ViolationOrigin,
    pub(crate) message: String,
}

pub(crate) struct Graph {
    pub(crate) nodes: Vec<GraphNode>,
    pub(crate) edges: usize,
    pub(crate) invariant_violation: Option<Box<InvariantViolation>>,
}

pub(crate) enum ExploreResult {
    Complete(Graph),
    CapHit {
        states: usize,
        edges: usize,
        max_states: usize,
    },
}

pub(crate) fn path_to(nodes: &[GraphNode], mut id: usize) -> Vec<Step> {
    let mut path = Vec::new();
    while let Some((parent, step)) = &nodes[id].parent {
        path.push(step.clone());
        id = *parent;
    }
    path.reverse();
    path
}

pub(crate) fn replay(root: &Sim, nodes: &[GraphNode], id: usize, h: &Harness) -> Sim {
    let mut sim = root.fork();
    for step in path_to(nodes, id) {
        sim.apply(&step, h);
    }
    sim
}

pub(crate) type StateInvariant<'a> = &'a dyn Fn(&Sim) -> Result<(), String>;

fn fill_shortest_paths(nodes: &mut [GraphNode]) {
    let mut seen = vec![false; nodes.len()];
    seen[0] = true;
    let mut queue = VecDeque::from([0usize]);
    while let Some(id) = queue.pop_front() {
        for edge_idx in 0..nodes[id].edges.len() {
            let to = nodes[id].edges[edge_idx].to;
            if !seen[to] {
                seen[to] = true;
                let step = nodes[id].edges[edge_idx].step.clone();
                nodes[to].parent = Some((id, step));
                queue.push_back(to);
            }
        }
    }
}

pub(crate) fn check_step_properties(
    step: &Step,
    before: &Sim,
    after: &Sim,
    writes: &[(ObjKey, Option<String>)],
    mutated_server: bool,
) -> Result<(), String> {
    if mutated_server && matches!(step, Step::Reconcile(..) | Step::Continue(..)) {
        properties::check_foreign_status_preserved(&before.cluster, &after.cluster, writes)?;
        properties::check_condition_transition_times(step, before, after, writes)?;
        properties::check_programmed_has_address(&after.cluster, writes)?;
        properties::check_mounted_key_kept(before, after)?;
    }
    // Compiling is most of the cost of a step, so only for the kinds that
    // decide the endpoints.
    if let Step::Watch(Kind::Service | Kind::EndpointSlice)
    | Step::Reconcile(Kind::Service | Kind::EndpointSlice, _) = step
    {
        properties::check_compiler_woken(&before.store, &after.store)?;
    }
    Ok(())
}

/// Explore the reachable state graph from `initial` using either full search or
/// sleep-set + `Bus`-priority ample-set reduction (MIP-0003 §8 Decision 6).
pub(crate) fn explore_with_mode(
    initial: Sim,
    h: &Harness,
    max_states: usize,
    state_invariant: Option<StateInvariant<'_>>,
    mode: ReductionMode,
) -> ExploreResult {
    match mode {
        ReductionMode::Full => explore_full(initial, h, max_states, state_invariant),
        ReductionMode::Reduced => explore_reduced(initial, h, max_states, state_invariant),
    }
}

fn explore_full(
    initial: Sim,
    h: &Harness,
    max_states: usize,
    state_invariant: Option<StateInvariant<'_>>,
) -> ExploreResult {
    let mut ids: HashMap<u128, usize> = HashMap::new();
    let mut nodes: Vec<GraphNode> = vec![GraphNode::default()];
    let mut edges = 0usize;
    let mut invariant_violation: Option<Box<InvariantViolation>> = None;

    if let Some(inv) = state_invariant
        && let Err(msg) = inv(&initial)
    {
        invariant_violation = Some(Box::new(InvariantViolation {
            origin: ViolationOrigin::State(0),
            message: msg,
        }));
    }

    ids.insert(initial.digest(), 0);
    let mut stack: Vec<(usize, Sim)> = vec![(0, initial)];

    while let Some((id, sim)) = stack.pop() {
        for step in sim.enabled() {
            let rv_before = sim.cluster.rv;
            let mut next = sim.fork();
            next.apply(&step, h);
            let writes = std::mem::take(&mut next.cluster.last_writes);
            let mutated_server = next.cluster.rv != rv_before;
            let prop_err = check_step_properties(&step, &sim, &next, &writes, mutated_server).err();
            let digest = next.digest();
            edges += 1;
            let next_id = match ids.get(&digest) {
                Some(&known) => known,
                None => {
                    let new_id = nodes.len();
                    if new_id >= max_states {
                        return ExploreResult::CapHit {
                            states: nodes.len(),
                            edges,
                            max_states,
                        };
                    }
                    if new_id.is_multiple_of(50_000) {
                        eprintln!("... {new_id} states, {edges} edges so far");
                    }
                    if invariant_violation.is_none()
                        && let Some(inv) = state_invariant
                        && let Err(msg) = inv(&next)
                    {
                        invariant_violation = Some(Box::new(InvariantViolation {
                            origin: ViolationOrigin::State(new_id),
                            message: msg,
                        }));
                    }
                    ids.insert(digest, new_id);
                    nodes.push(GraphNode::default());
                    stack.push((new_id, next));
                    new_id
                }
            };
            if invariant_violation.is_none()
                && let Some(msg) = prop_err
            {
                invariant_violation = Some(Box::new(InvariantViolation {
                    origin: ViolationOrigin::Edge {
                        from: id,
                        step: step.clone(),
                    },
                    message: msg,
                }));
            }
            nodes[id].edges.push(Edge {
                step,
                to: next_id,
                writes,
                mutated_server,
            });
        }
    }

    fill_shortest_paths(&mut nodes);
    ExploreResult::Complete(Graph {
        nodes,
        edges,
        invariant_violation,
    })
}

fn watch_kinds_affecting(kind: Kind) -> &'static [Kind] {
    match kind {
        Kind::Gateway => &[
            Kind::Gateway,
            Kind::Service,
            Kind::EndpointSlice,
            Kind::ConfigMap,
            Kind::Secret,
        ],
        Kind::GatewayClass => &[Kind::GatewayClass, Kind::ConfigMap, Kind::Secret],
        Kind::BackendTLSPolicy => &[Kind::BackendTLSPolicy, Kind::ConfigMap],
        _ => &[],
    }
}

fn bus_trigger_reads_store(kind: Kind, event: &Event, has_listener_sets: bool) -> bool {
    // `Event::Service(_)` in `gateways_for` only reads
    // `store.static_address_conflicts`, which is mutated solely by
    // `Reconcile(Gateway)` / `evict_gateway`; Priority-3 C1 guarantees none of
    // those can run before `Bus(Gateway)`.
    kind == Kind::Gateway && has_listener_sets && matches!(event, Event::Route { .. })
}

struct AmpleStep {
    step: Step,
    next: Sim,
    digest: u128,
    writes: Vec<(ObjKey, Option<String>)>,
    mutated_server: bool,
}

/// Events that each controller's `triggers::*_for` function unconditionally
/// ignores (always returns `Vec::new()` regardless of cache or store state).
fn is_ignored_bus_event(kind: Kind, event: &Event) -> bool {
    match kind {
        Kind::HttpRoute | Kind::GrpcRoute | Kind::TlsRoute | Kind::TcpRoute | Kind::UdpRoute => {
            matches!(
                event,
                Event::GatewayClass(_)
                    | Event::PolicyInputsSynced
                    | Event::Route { .. }
                    | Event::Policy { .. }
                    | Event::Programmed(_)
                    | Event::AuthBackends(_)
                    | Event::ConfigMap(_)
                    | Event::Secret(_)
            )
        }
        Kind::Gateway => matches!(
            event,
            Event::Gateway(_)
                | Event::Policy { .. }
                | Event::AuthBackends(_)
                | Event::PolicyInputsSynced
                | Event::ParentsSynced
        ),
        Kind::ListenerSet => matches!(
            event,
            Event::Policy { .. }
                | Event::AuthBackends(_)
                | Event::ConfigMap(_)
                | Event::PolicyInputsSynced
                | Event::ParentsSynced
        ),
        Kind::GatewayClass => !matches!(
            event,
            Event::PolicyInputsSynced | Event::ConfigMap(_) | Event::Secret(_)
        ),
        Kind::BackendTLSPolicy => matches!(
            event,
            Event::Gateway(_)
                | Event::ListenerSet { .. }
                | Event::ReferenceGrant { .. }
                | Event::Namespace(_)
                | Event::PolicyInputsSynced
                | Event::ParentsSynced
                | Event::Secret(_)
        ),
        _ => false,
    }
}

fn finalize_can_affect(obj_resource: &str, target: Kind) -> bool {
    if let Some(fk) = Kind::of_resource(obj_resource)
        && (fk == target || watch_kinds_affecting(target).contains(&fk))
    {
        return true;
    }
    (obj_resource == "gateways" && matches!(target, Kind::Service | Kind::EndpointSlice))
        || (obj_resource == "services" && target == Kind::EndpointSlice)
}

fn ample_singleton(
    sim: &Sim,
    enabled: &[Step],
    h: &Harness,
    ids: &HashMap<u128, usize>,
    on_stack: &[bool],
) -> Option<AmpleStep> {
    if sim.fault_budget > 0 || !sim.in_flight.is_empty() || !startup_done(sim) {
        return None;
    }

    // Priority 1: unconditionally-ignored bus events are pure queue-pop no-ops
    // that commute with every other enabled step, even while user_budget > 0,
    // Finalize is enabled, Watch is pending, or queue is non-empty.
    for step in enabled {
        let Step::Bus(kind) = step else {
            continue;
        };
        let Some(front_event) = sim.sched(*kind).pending.front() else {
            continue;
        };
        if !is_ignored_bus_event(*kind, front_event) {
            continue;
        }
        let mut next = sim.fork();
        let rv_before = sim.cluster.rv;
        next.apply(step, h);
        assert_eq!(
            next.sched(*kind).queue,
            sim.sched(*kind).queue,
            "is_ignored_bus_event drift: Bus({kind:?}) on {front_event:?} enqueued keys"
        );
        let writes = std::mem::take(&mut next.cluster.last_writes);
        let mutated_server = next.cluster.rv != rv_before;
        let digest = next.digest();
        if !ids.get(&digest).is_some_and(|&nid| on_stack[nid]) {
            return Some(AmpleStep {
                step: step.clone(),
                next,
                digest,
                writes,
                mutated_server,
            });
        }
    }

    // Priority 2: Unowned Service watch events are pure local cache updates
    // (Service has no Bus and no cache_then hook), so with an empty Service
    // queue they commute ahead of every other enabled step even while
    // user_budget > 0.
    if enabled.contains(&Step::Watch(Kind::Service))
        && sim.sched(Kind::Service).queue.is_empty()
        && let Some((key, obj)) = sim
            .cluster
            .watch
            .get(&Kind::Service)
            .and_then(|q| q.front())
        && sim
            .kind(Kind::Service)
            .owners(&(key.1.clone(), key.2.clone()), obj.as_ref())
            .is_empty()
    {
        let step = Step::Watch(Kind::Service);
        let mut next = sim.fork();
        let rv_before = sim.cluster.rv;
        next.apply(&step, h);
        let writes = std::mem::take(&mut next.cluster.last_writes);
        let mutated_server = next.cluster.rv != rv_before;
        let digest = next.digest();
        if !ids.get(&digest).is_some_and(|&nid| on_stack[nid]) {
            return Some(AmpleStep {
                step,
                next,
                digest,
                writes,
                mutated_server,
            });
        }
    }

    if sim.user_budget > 0 {
        return None;
    }
    let has_ls = sim.kinds.contains_key(&Kind::ListenerSet);
    for step in enabled {
        let Step::Bus(kind) = step else {
            continue;
        };
        if !sim.sched(*kind).queue.is_empty() {
            continue;
        }
        if enabled
            .iter()
            .any(|s| matches!(s, Step::Finalize(obj) if finalize_can_affect(&obj.0, *kind)))
        {
            continue;
        }
        if *kind == Kind::Gateway {
            if enabled
                .iter()
                .any(|s| matches!(s, Step::Endpoints(_) | Step::Rollout(_)))
            {
                continue;
            }
            if sim.kinds.contains_key(&Kind::GatewayClass) {
                let gc_clear = sim
                    .cluster
                    .watch
                    .get(&Kind::GatewayClass)
                    .is_none_or(|q| q.is_empty())
                    && sim.sched(Kind::GatewayClass).queue.is_empty()
                    && sim.sched(Kind::GatewayClass).pending.is_empty();
                if !gc_clear {
                    continue;
                }
            }
        }
        let affecting = watch_kinds_affecting(*kind);
        let watch_clear = if affecting.is_empty() {
            sim.cluster.watch.get(kind).is_none_or(|q| q.is_empty())
        } else {
            affecting
                .iter()
                .all(|ak| sim.cluster.watch.get(ak).is_none_or(|q| q.is_empty()))
        };
        if !watch_clear {
            continue;
        }
        let Some(front_event) = sim.sched(*kind).pending.front() else {
            continue;
        };
        if bus_trigger_reads_store(*kind, front_event, has_ls) {
            continue;
        }
        let mut next = sim.fork();
        let rv_before = sim.cluster.rv;
        next.apply(step, h);
        let writes = std::mem::take(&mut next.cluster.last_writes);
        let mutated_server = next.cluster.rv != rv_before;
        let digest = next.digest();
        // C3 (on-stack cycle condition): refuse singleton ample if it closes a
        // cycle onto an ancestor still on the DFS stack.
        if ids.get(&digest).is_some_and(|&nid| on_stack[nid]) {
            continue;
        }
        return Some(AmpleStep {
            step: step.clone(),
            next,
            digest,
            writes,
            mutated_server,
        });
    }
    None
}

fn assert_independence_sound(sim: &Sim, enabled: &[Step], h: &Harness) {
    if !enabled.iter().any(|s| matches!(s, Step::Bus(_))) {
        return;
    }
    for i in 0..enabled.len() {
        for j in (i + 1)..enabled.len() {
            let a = &enabled[i];
            let b = &enabled[j];
            if !are_independent_in(sim, a, b) {
                continue;
            }
            let mut sa = sim.fork();
            sa.apply(a, h);
            assert!(
                sa.enabled().contains(b),
                "independence violation: {b:?} disabled after {a:?}"
            );
            sa.apply(b, h);

            let mut sb = sim.fork();
            sb.apply(b, h);
            assert!(
                sb.enabled().contains(a),
                "independence violation: {a:?} disabled after {b:?}"
            );
            sb.apply(a, h);

            assert_eq!(
                sa.digest(),
                sb.digest(),
                "independence violation: {a:?} and {b:?} do not commute"
            );
        }
    }
}

struct ReducedFrame {
    id: usize,
    sim: Option<Sim>,
    candidates: Vec<Step>,
    next_idx: usize,
    sleep: HashSet<Step>,
    explored_here: HashSet<Step>,
}

#[derive(Default)]
struct ReduceStats {
    edges: usize,
    expansions: usize,
    reexpansions: usize,
}

fn explore_reduced(
    initial: Sim,
    h: &Harness,
    max_states: usize,
    state_invariant: Option<StateInvariant<'_>>,
) -> ExploreResult {
    let mut ids: HashMap<u128, usize> = HashMap::new();
    let mut nodes: Vec<GraphNode> = vec![GraphNode::default()];
    let mut edge_seen: Vec<HashSet<Step>> = vec![HashSet::new()];
    let mut best_sleep: Vec<Option<HashSet<Step>>> = vec![None];
    let mut on_stack: Vec<bool> = vec![false];
    let mut stats = ReduceStats::default();
    let mut invariant_violation: Option<Box<InvariantViolation>> = None;

    if let Some(inv) = state_invariant
        && let Err(msg) = inv(&initial)
    {
        invariant_violation = Some(Box::new(InvariantViolation {
            origin: ViolationOrigin::State(0),
            message: msg,
        }));
    }

    ids.insert(initial.digest(), 0);
    let mut stack: Vec<ReducedFrame> = Vec::new();
    let push_frame = |mut id: usize,
                      mut sim: Sim,
                      mut sleep: HashSet<Step>,
                      stack: &mut Vec<ReducedFrame>,
                      ids: &mut HashMap<u128, usize>,
                      nodes: &mut Vec<GraphNode>,
                      edge_seen: &mut Vec<HashSet<Step>>,
                      best_sleep: &mut Vec<Option<HashSet<Step>>>,
                      on_stack: &mut Vec<bool>,
                      stats: &mut ReduceStats,
                      invariant_violation: &mut Option<Box<InvariantViolation>>|
     -> Result<(), ExploreResult> {
        loop {
            let enabled = sim.enabled();
            let first_visit = best_sleep[id].is_none();
            stats.expansions += 1;
            if !first_visit {
                stats.reexpansions += 1;
            }
            if stats.expansions.is_multiple_of(50_000) {
                eprintln!(
                    "... {} states, {} edges, {} expansions ({} re-expansions) so far",
                    nodes.len(),
                    stats.edges,
                    stats.expansions,
                    stats.reexpansions
                );
            }
            if first_visit
                && (cfg!(debug_assertions)
                    || std::env::var_os("MODEL_CHECK_INDEPENDENCE").is_some())
            {
                assert_independence_sound(&sim, &enabled, h);
            }
            on_stack[id] = true;
            if first_visit
                && let Some(AmpleStep {
                    step,
                    next,
                    digest,
                    writes,
                    mutated_server,
                }) = ample_singleton(&sim, &enabled, h, ids, on_stack)
            {
                let prop_err =
                    check_step_properties(&step, &sim, &next, &writes, mutated_server).err();
                stats.edges += 1;
                let child_sleep: HashSet<Step> = sleep
                    .into_iter()
                    .filter(|other| are_independent_in(&sim, &step, other))
                    .collect();
                let (next_id, next_expand_sleep) = match ids.get(&digest) {
                    Some(&known) => {
                        let expand_sleep = match &best_sleep[known] {
                            Some(prev) if !prev.is_subset(&child_sleep) && !on_stack[known] => {
                                Some(prev.intersection(&child_sleep).cloned().collect())
                            }
                            _ => None,
                        };
                        (known, expand_sleep)
                    }
                    None => {
                        let new_id = nodes.len();
                        if new_id >= max_states {
                            return Err(ExploreResult::CapHit {
                                states: nodes.len(),
                                edges: stats.edges,
                                max_states,
                            });
                        }
                        if invariant_violation.is_none()
                            && let Some(inv) = state_invariant
                            && let Err(msg) = inv(&next)
                        {
                            *invariant_violation = Some(Box::new(InvariantViolation {
                                origin: ViolationOrigin::State(new_id),
                                message: msg,
                            }));
                        }
                        ids.insert(digest, new_id);
                        nodes.push(GraphNode::default());
                        edge_seen.push(HashSet::new());
                        best_sleep.push(None);
                        on_stack.push(false);
                        (new_id, Some(child_sleep))
                    }
                };
                if invariant_violation.is_none()
                    && let Some(msg) = prop_err
                {
                    *invariant_violation = Some(Box::new(InvariantViolation {
                        origin: ViolationOrigin::Edge {
                            from: id,
                            step: step.clone(),
                        },
                        message: msg,
                    }));
                }
                if edge_seen[id].insert(step.clone()) {
                    nodes[id].edges.push(Edge {
                        step: step.clone(),
                        to: next_id,
                        writes,
                        mutated_server,
                    });
                }
                // Record singleton frame so `on_stack[id]` stays true while
                // descending into `next_id`, then clears on pop. Drop `sim`.
                stack.push(ReducedFrame {
                    id,
                    sim: None,
                    candidates: Vec::new(),
                    next_idx: 0,
                    sleep: HashSet::new(),
                    explored_here: HashSet::new(),
                });
                if let Some(expand_sleep) = next_expand_sleep {
                    id = next_id;
                    sim = next;
                    sleep = expand_sleep;
                    continue;
                }
                return Ok(());
            }
            best_sleep[id] = Some(sleep.clone());
            nodes[id].sleep_blocked = enabled.iter().any(|s| s.is_system() && sleep.contains(s));
            let candidates: Vec<Step> =
                enabled.into_iter().filter(|s| !sleep.contains(s)).collect();
            stack.push(ReducedFrame {
                id,
                sim: Some(sim),
                candidates,
                next_idx: 0,
                sleep,
                explored_here: HashSet::new(),
            });
            return Ok(());
        }
    };

    if let Err(cap) = push_frame(
        0,
        initial,
        HashSet::new(),
        &mut stack,
        &mut ids,
        &mut nodes,
        &mut edge_seen,
        &mut best_sleep,
        &mut on_stack,
        &mut stats,
        &mut invariant_violation,
    ) {
        return cap;
    }

    while let Some(frame) = stack.last_mut() {
        if frame.next_idx >= frame.candidates.len() {
            on_stack[frame.id] = false;
            stack.pop();
            continue;
        }
        let step = frame.candidates[frame.next_idx].clone();
        frame.next_idx += 1;
        let id = frame.id;
        let frame_sim = frame.sim.as_ref().expect("expanded frame holds sim");
        let rv_before = frame_sim.cluster.rv;
        let mut next = frame_sim.fork();
        next.apply(&step, h);
        let writes = std::mem::take(&mut next.cluster.last_writes);
        let mutated_server = next.cluster.rv != rv_before;
        let prop_err =
            check_step_properties(&step, frame_sim, &next, &writes, mutated_server).err();
        let digest = next.digest();
        stats.edges += 1;

        let child_sleep: HashSet<Step> = if matches!(
            step,
            Step::Bus(_) | Step::User(_) | Step::Finalize(_) | Step::Endpoints(_)
        ) {
            frame
                .sleep
                .iter()
                .chain(frame.explored_here.iter())
                .filter(|other| are_independent_in(frame_sim, &step, other))
                .cloned()
                .collect()
        } else {
            HashSet::new()
        };
        frame.explored_here.insert(step.clone());

        let (next_id, next_expand_sleep) = match ids.get(&digest) {
            Some(&known) => {
                let expand_sleep = match &best_sleep[known] {
                    Some(prev) if !prev.is_subset(&child_sleep) && !on_stack[known] => {
                        Some(prev.intersection(&child_sleep).cloned().collect())
                    }
                    _ => None,
                };
                (known, expand_sleep)
            }
            None => {
                let new_id = nodes.len();
                if new_id >= max_states {
                    return ExploreResult::CapHit {
                        states: nodes.len(),
                        edges: stats.edges,
                        max_states,
                    };
                }
                if invariant_violation.is_none()
                    && let Some(inv) = state_invariant
                    && let Err(msg) = inv(&next)
                {
                    invariant_violation = Some(Box::new(InvariantViolation {
                        origin: ViolationOrigin::State(new_id),
                        message: msg,
                    }));
                }
                ids.insert(digest, new_id);
                nodes.push(GraphNode::default());
                edge_seen.push(HashSet::new());
                best_sleep.push(None);
                on_stack.push(false);
                (new_id, Some(child_sleep))
            }
        };
        if invariant_violation.is_none()
            && let Some(msg) = prop_err
        {
            invariant_violation = Some(Box::new(InvariantViolation {
                origin: ViolationOrigin::Edge {
                    from: id,
                    step: step.clone(),
                },
                message: msg,
            }));
        }
        if edge_seen[id].insert(step.clone()) {
            nodes[id].edges.push(Edge {
                step,
                to: next_id,
                writes,
                mutated_server,
            });
        }
        if let Some(expand_sleep) = next_expand_sleep
            && let Err(cap) = push_frame(
                next_id,
                next,
                expand_sleep,
                &mut stack,
                &mut ids,
                &mut nodes,
                &mut edge_seen,
                &mut best_sleep,
                &mut on_stack,
                &mut stats,
                &mut invariant_violation,
            )
        {
            return cap;
        }
    }

    fill_shortest_paths(&mut nodes);
    ExploreResult::Complete(Graph {
        nodes,
        edges: stats.edges,
        invariant_violation,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;

    use super::*;
    use crate::gateway_types::{BackendTLSPolicy, Gateway, GatewayClass, ListenerSet, TCPRoute};
    use crate::store::{ConfigStore, NamespacedName, ParentKind};
    use crate::triggers::{
        backend_tls_policies_for, gateway_classes_for, gateways_for, listener_sets_for, routes_for,
    };

    #[test]
    fn ignored_bus_events_match_triggers_no_ops() {
        let store = ConfigStore::new_for_model();
        let nn = NamespacedName {
            namespace: "infra".into(),
            name: "gw".into(),
        };
        let events = [
            Event::GatewayClass("minkgw".into()),
            Event::Gateway(nn.clone()),
            Event::ListenerSet {
                key: nn.clone(),
                parent: nn.clone(),
            },
            Event::Route {
                kind: crate::store::RouteKind::Tcp,
                key: nn.clone(),
                parents: vec![(ParentKind::Gateway, nn.clone())],
                backends: vec![nn.clone()],
            },
            Event::Policy {
                kind: "BackendTLSPolicy",
                key: nn.clone(),
                target: crate::store::PolicyTargetKey {
                    namespace: "infra".into(),
                    name: "gw".into(),
                    section_name: None,
                },
            },
            Event::Service(nn.clone()),
            Event::ReferenceGrant {
                namespace: "infra".into(),
            },
            Event::Namespace("infra".into()),
            Event::Programmed(nn.clone()),
            Event::AuthBackends(vec![nn.clone()]),
            Event::ConfigMap(nn.clone()),
            Event::Secret(nn.clone()),
            Event::PolicyInputsSynced,
            Event::ParentsSynced,
        ];

        let gc: Arc<GatewayClass> = Arc::new(
            serde_json::from_value(json!({
                "apiVersion": "gateway.networking.k8s.io/v1", "kind": "GatewayClass",
                "metadata": {"name": "minkgw"},
                "spec": {"controllerName": crate::reconcilers::CONTROLLER_NAME}
            }))
            .unwrap(),
        );
        let gw: Arc<Gateway> = Arc::new(
            serde_json::from_value(json!({
                "apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway",
                "metadata": {"name": "gw", "namespace": "infra"},
                "spec": {"gatewayClassName": "minkgw", "listeners": [{"name": "tcp", "port": 9000, "protocol": "TCP"}]}
            }))
            .unwrap(),
        );
        let ls: Arc<ListenerSet> = Arc::new(
            serde_json::from_value(json!({
                "apiVersion": "gateway.networking.k8s.io/v1", "kind": "ListenerSet",
                "metadata": {"name": "ls", "namespace": "infra"},
                "spec": {"parentRef": {"name": "gw", "namespace": "infra"}, "listeners": [{"name": "l", "port": 8080, "protocol": "HTTP"}]}
            }))
            .unwrap(),
        );
        let route: Arc<TCPRoute> = Arc::new(
            serde_json::from_value(json!({
                "apiVersion": "gateway.networking.k8s.io/v1alpha2", "kind": "TCPRoute",
                "metadata": {"name": "r", "namespace": "apps"},
                "spec": {"parentRefs": [{"name": "gw", "namespace": "infra"}], "rules": [{"backendRefs": [{"name": "gw", "namespace": "infra", "port": 9000}]}]}
            }))
            .unwrap(),
        );
        let btls: Arc<BackendTLSPolicy> = Arc::new(
            serde_json::from_value(json!({
                "apiVersion": "gateway.networking.k8s.io/v1", "kind": "BackendTLSPolicy",
                "metadata": {"name": "p", "namespace": "infra"},
                "spec": {"targetRefs": [{"group": "", "kind": "Service", "name": "gw"}], "validation": {"hostname": "svc.example"}}
            }))
            .unwrap(),
        );

        for ev in &events {
            if is_ignored_bus_event(Kind::GatewayClass, ev) {
                assert!(
                    gateway_classes_for(ev, std::slice::from_ref(&gc), "minkgw").is_empty(),
                    "GatewayClass unexpectedly reacted to {ev:?}"
                );
            }
            if is_ignored_bus_event(Kind::Gateway, ev) {
                assert!(
                    gateways_for(ev, std::slice::from_ref(&gw), &store).is_empty(),
                    "Gateway unexpectedly reacted to {ev:?}"
                );
            }
            if is_ignored_bus_event(Kind::ListenerSet, ev) {
                assert!(
                    listener_sets_for(ev, std::slice::from_ref(&ls)).is_empty(),
                    "ListenerSet unexpectedly reacted to {ev:?}"
                );
            }
            if is_ignored_bus_event(Kind::TcpRoute, ev) {
                assert!(
                    routes_for(ev, std::slice::from_ref(&route)).is_empty(),
                    "TcpRoute unexpectedly reacted to {ev:?}"
                );
            }
            if is_ignored_bus_event(Kind::BackendTLSPolicy, ev) {
                assert!(
                    backend_tls_policies_for(ev, std::slice::from_ref(&btls)).is_empty(),
                    "BackendTLSPolicy unexpectedly reacted to {ev:?}"
                );
            }
        }
    }
}
