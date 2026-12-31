# MIP-0003: Verification of the Controller Reconciliation Loop

- **MIP:** 0003
- **Title:** Verification of the Controller Reconciliation Loop
- **Status:** Implemented
- **Created:** 2026-12-14
- **Affected Components:** `minkgw-controller` (tests, plus small structural seams in `reconcilers/gateway.rs`, `registry.rs`, `main.rs`, `clock.rs`, `leader_election.rs`, `shutdown.rs`, and `status.rs`), `.github/workflows`
- **Schema Impact:** None. `SCHEMA_VERSION` stays `3.0.0`. No CRD, proto, or Helm value changes.

---

## 1. Context & Current Verification Gaps

`minkgw-controller` runs about fifteen `kube-runtime` controllers that share one [`ConfigStore`](../crates/minkgw-controller/src/store.rs). A reconciler writes its object's state to the store and publishes an `Event`. The pure functions in [`triggers.rs`](../crates/minkgw-controller/src/triggers.rs) map each event to the objects that must reconcile again. The compile loop then turns the store into a `CompiledConfig` for the dataplanes ([`docs/architecture.md`](architecture.md)).

The controller is well tested in the usual sense. The controller library has over 600 unit tests, pipeline-stage tests exist for the compiler and the dataplane, and the Gateway API conformance suite passes for all five profiles. All of these tests share one limit: each test drives **one** order of events.

The correctness of the loop depends on a claim about **every** order of events. The module documentation of `triggers.rs` states it informally:

> Because the event follows the write, the dependent reconcile always reads the new state; because publishers emit only on an actual change, two controllers cannot keep re-triggering each other.

This MIP proposes to check that claim mechanically. A feasibility study built a proof of concept that explores every interleaving of a small world against the real reconcile functions. It found a real convergence bug within its first complete run[^issue49]. The current implementation has **five concrete gaps**:

### Gap 1: Convergence Is Argued, Not Checked
- The "event follows the write" argument holds only if every code path that changes the store also publishes the matching event. Nothing enforces this.
- [minkgw/minkgw#49](https://github.com/minkgw/minkgw/issues/49) is a counterexample that survived review and the full test suite. A `Gateway` deleted under a finalizer left the store through the `deletionTimestamp` branch of `reconcile_gateway_with_template` without `Event::Gateway`. The later eviction hook found nothing to remove and published nothing. Attached routes were never reconciled again.
- Every other kind published its event on that path. The defect was one missing call among several similar branches, which is the kind of defect that inspection misses and exhaustive search finds.

### Gap 2: Tests Choose One Schedule
- A unit test calls reconcilers in an order the author picked. The orders that matter are the ones nobody thought of. The trace for #49 needs a specific sequence of ten steps across three controllers.
- The conformance suite runs against a real API server, so the schedule is whatever the cluster happens to produce. A rare interleaving shows up as a flake, not as a reproducible failure.

### Gap 3: Parts of the Loop Are Out of Reach of Tests
- **Gateway reconcile is one function.** `reconcile_gateway_with_template` in [`reconcilers/gateway.rs`](../crates/minkgw-controller/src/reconcilers/gateway.rs) mixes store writes, provisioning (Service, Deployment, PDB, HPA through server-side apply), a TCP reachability probe, and status patches in about 900 lines of `async` code. Nine other kinds expose a synchronous `*_inner(obj, &ConfigStore)` function that a test can call directly. The Gateway does not.
- **Wiring lives in the binary.** The table that connects each controller to its trigger function and its eviction ("object gone") hook is built in [`main.rs`](../crates/minkgw-controller/src/main.rs). A library test cannot run it. The proof of concept had to restate that table, and #49 sat partly in one of those hooks.
- **Eviction has three implementations.** The `deletionTimestamp` branch of each reconciler, the eviction hooks in `main.rs`, and the periodic prune in [`prune.rs`](../crates/minkgw-controller/src/prune.rs) each remove store entries with their own code. #49 was a disagreement between the first two.
- **Time is read directly.** The compile loop (`COMPILE_QUIET`, `COMPILE_DEBOUNCE`), the Programmed grace period (`PROGRAMMED_GRACE`), and the address probe (`ADDRESS_PROBE_INTERVAL`) read the clock in place. A test cannot choose when a deadline passes relative to other steps.

### Gap 4: Assumptions About Dependencies Are Unwritten
- The controller relies on specific behaviour of the API server and of `kube-runtime`: per-kind watch ordering, `resourceVersion` conflicts, how a finalizer splits a delete into two notifications, garbage collection of owned objects, and the deduplication of pending reconciles.
- These assumptions are not recorded anywhere. #49 was a wrong assumption of this type (that a delete arrives as one notification).

### Gap 5: Leader Election Is Tested by Scenario Only
- [`leader_election.rs`](../crates/minkgw-controller/src/leader_election/mod.rs) implements Lease-based election with fencing (MIP-0001). Its tests replay chosen timelines against a mocked Lease.
- The safety property (at most one leader acts at a time, under bounded clock drift) is a protocol property. It is not checked over all timelines.

### Goals & Non-Goals

#### Goals
- **Check convergence over every schedule of a bounded world**, using the real reconcile functions, store, events, and trigger maps.
- **Write down the dependency contract.** State what the controller assumes about the API server, `kube-runtime`, the event bus, and time, in executable form.
- **Produce counterexamples a developer can act on.** A failure prints the shortest sequence of steps that reaches the bad state.
- **Run in `cargo test` and in CI** with no new toolchain. A pull request that breaks convergence fails a required check.
- **Grow coverage in steps**, kind by kind, without a rewrite of the controller.
- **Be explicit about what a passing run does not show.**

#### Non-Goals
- **A deductive proof for unbounded worlds.** Section 2.1 explains why this is not feasible at a sensible cost for this codebase.
- **Verification of dependencies themselves.** `kube-rs`, `tokio`, `DashMap`, and the Kubernetes API server are modelled or trusted, not verified.
- **Dataplane verification.** Routing semantics stay covered by pipeline-stage tests and conformance.
- **Replacement of unit or conformance tests on unverified or mixed code.** This is an additional tier. The zero-regressions policy still requires a unit test for every bug fix, including bugs this tier finds. Only modules whose entire production behavior is exhaustively verified by `esr_model` / `esr_replay` (`reconcilers/{namespace,configmap,secret,reference_grant}.rs` and `leader_election/lease_protocol.rs`) plus `test_support.rs` are excluded from `cargo coverage`, allowing redundant mirror and Lease/drain-timeline unit tests to be pruned without hiding unverified production code.

---

## 2. Verification Approach

### 2.1 Options Considered

| Option | What it would give | Assessment |
|:---|:---|:---|
| **Deductive proof (Verus, Anvil)** | A machine-checked proof of eventually stable reconciliation for all worlds[^anvil]. | Rejected. Anvil verifies controllers written in Verus against its own state-machine API and its own model of the API server[^anvilrepo]. The minkgw controller is about 19,500 lines of non-test Rust built on `kube-runtime`, `tokio`, and `DashMap`. Adopting Anvil means rewriting the controller, not annotating it. |
| **Kani (bounded proofs of Rust code)** | Proofs of panic freedom and arithmetic bounds for all inputs up to a size. | Narrow use only. A harness for `static_address_conflict_backoff` verified bounds and monotonicity for every `u32` in 0.14 s. A symmetry harness for `hostname_matches` produced no verdict in 10 minutes for strings of at most 3 bytes. Kani does not support the async runtime or concurrency that the loop is made of[^kani]. |
| **Hand-written model (TLA+, P, SPIN)** | Exhaustive checking of a specification of the controller[^kivi]. | Rejected for the reconcile loop. The model is a second implementation that drifts from the code. #49 was a difference between two near-identical branches, which a hand-written model would have abstracted into one. For leader election it is kept only as a fallback (Section 8, decision 4). |
| **Schedule exploration of threads (Shuttle, loom)** | Random or exhaustive interleavings at synchronisation points[^shuttle][^loom]. | Not sufficient alone. These tools control scheduling only at their own primitives. `DashMap`, `tokio::sync::broadcast`, and the kube client are not instrumented. They also do not model the API server, which is where the interesting nondeterminism comes from. |
| **Fault injection against a real cluster (Sieve)** | Bugs found by perturbing what a controller observes on a live API server[^sieve]. | Complementary, not chosen as the first tier. It needs a cluster per run, takes minutes per schedule, and samples schedules instead of enumerating them. |
| **Bounded model checking of the real reconcilers (chosen)** | Every interleaving of a small world, executed against production code, with a modelled API server and scheduler. | Chosen. It needs no new toolchain, checks the code that ships, and found a real bug at the smallest bound. Its limits are the bound and the fidelity of the model (Section 5). |

### 2.2 Property: Eventually Stable Reconciliation

The property is the one Anvil names *eventually stable reconciliation* (ESR)[^anvil], restated for a bounded search:

> Once the cluster stops changing, every schedule of the controller's own steps ends in the same place, and that place is what a controller started fresh on the same cluster would compute.

"Once the cluster stops changing" is encoded in the graph. User steps are used to reach states and are then removed. Every check below runs on the graph of **system steps** only (Section 3.2).

- **Observable.** The part of the state that must agree: a canonical dump of every `ConfigStore` map, the `status` of every object of a reconciled Gateway API kind, and the spec of every object the controller provisions. Fields that legitimately differ between runs (`resourceVersion`, `managedFields`, `lastTransitionTime`) are removed first. A status list that is missing and one that is empty are treated as equal, because a user cannot tell them apart (Section 8, decision 1).
- **Quiescent state.** A state in which no `Watch`, `Bus`, `Reconcile`, or `Finalize` step is enabled. Only timers can fire.
- **Resting place.** A closed component: a strongly connected component of the system-step graph that no system step leaves. It may contain several states when a timed requeue keeps firing.
- **Oracle.** For each resting place, a fresh controller is started on the cluster's inputs and run until it rests. Its observable is the expected value. Section 2.3 defines the inputs.

The check has four parts.

1. **Termination.** Every cycle of system steps lies inside a resting place and contains a `Timer` step. Outside the resting places the graph is then acyclic. Because the graph is finite, every schedule ends in a resting place, with **no fairness assumption**. A state with a self-loop and an exit to a good state fails here. A ping-pong of `Bus` and `Reconcile` steps fails here too, even when nothing observable changes.
2. **Quietness.** No system step inside a resting place may mutate the API server. A resting place whose loop writes to the API server fails with `WRITE LOOP`, catching steady-state timestamp-only or redundant status rewrites even when the canonical observable stays constant.
3. **Stability.** All states of a resting place have the same observable. A timer may fire for ever, but it may not move anything a user can see.
4. **Convergence.** That observable equals the oracle's.

```mermaid
flowchart TD
    A["Initial state<br/>(empty or settled world)"] --> B["Depth-first search<br/>over all enabled steps"]
    B --> C["Transition graph<br/>(user steps removed)"]
    C --> T{"Every cycle inside a closed<br/>component, with a Timer step?"}
    T -- "no" --> F1["Fail: livelock"]
    T -- "yes" --> Q{"Any server-mutating step<br/>inside a closed component?"}
    Q -- "yes" --> Fq["Fail: write loop"]
    Q -- "no" --> E{"One observable per<br/>closed component?"}
    E -- "no" --> F2["Fail: a timer moves<br/>visible state"]
    E -- "yes" --> G["Remove controller outputs,<br/>run a fresh controller"]
    G --> H{"Observable equals<br/>fresh controller?"}
    H -- "yes" --> I["Resting place converges"]
    H -- "no" --> J["Fail: print shortest trace<br/>(breadth-first search)"]
```

The termination rule is strict on purpose. If a later scenario adds environment steps that a timer legitimately waits for (for example an address being assigned), those steps are bounded by a budget and removed from the graph like user steps, or the scenario states the fairness assumption it needs.

The checker itself is tested on small hand-built graphs: a self-loop with an exit, a `Bus` and `Reconcile` ping-pong with a constant observable, a timer cycle that changes nothing (must pass), a timer cycle that changes the observable, a resting-place server-mutating write loop, and shortest-BFS-distance ordering of multiple violations.

### 2.3 What the Oracle Does and Does Not Establish

The oracle detects **history dependence**: the controller ended in a state that depends on the order of past events. Missed events, lost updates, stale store entries, and leftover status all have this shape.

For that to work, the fresh controller must start from the cluster's **inputs**, not from the outputs of the run under test. Before the oracle runs, the snapshot is cleaned:

- **Removed:** status written by this controller on Gateway API objects (entries and conditions that carry our `controllerName`, and the status of Gateways of our class), and the objects the controller provisioned, except where they are recovery evidence (below).
- **Kept:** specs, status owned by the environment (for example `Service.status.loadBalancer`), status entries of other controllers, and `metadata.uid` of live objects, so that names derived from a Gateway's UID match.
- **Kept as recovery evidence:** a provisioned object that the controller reads back in order to decide what to do. Its existence, ownership, and deletion state are kept (name, UID, owner references, and `deletionTimestamp` when terminating). Its spec is removed, so the fresh controller must still compute the desired spec, and the observable compares it.

Recovery evidence is durable state that the controller is designed to depend on, so removing it would report a false divergence. The case that motivates the rule is in #47. A Gateway whose class is deleted keeps serving if an owned Deployment for the same Gateway UID exists, and a controller with a cold store reads that Deployment before it evaluates listeners. With the Deployment removed from the oracle's input, the fresh controller would evict a Gateway that the running controller correctly keeps. Each scenario lists the objects it treats as recovery evidence, and the property is then convergence relative to the user's inputs plus that evidence. A scenario for this policy runs the same deleted class with and without an owned Deployment.

The first draft of this MIP got this wrong, and review caught it. The proof of concept starts the oracle on the snapshot including status. After a Gateway delete, an attached route keeps `status.parents` with `Accepted=True`, and the "fresh" controller inherits that entry and leaves it alone, so the two agree. With route status removed from the oracle's input, the same run fails (Section 4.3). The leftover entry is history dependence: whether it exists depends on whether the route was reconciled before the Gateway was deleted.

The oracle still cannot judge two things, and both need declarative properties (Phase 4):

- **A result that is wrong for every schedule,** including the fresh one. Conformance tests remain the reference for required status. One such result is checked as a property of its own (`check_l4_backends_permitted`): the compiled config sends a listener's TCP, UDP and TLS connections only to a Service that a route the listener admits names and may use, judged from the listeners' `allowedRoutes` and the ReferenceGrants in the store that was compiled. It is checked at every resting place of every scenario, and in every state of the `l4_admission` scenarios, because a deleted grant must take effect before the route reconciles again. Another is `check_listener_sets_permitted`: a `ListenerSet` is accepted only if its Gateway's `allowedListeners`, `matchExpressions` included, admit its namespace. A selector that asks for nothing admits none. It reads the Gateway and the namespace's labels from the cluster, because every controller could lose the same part of a selector on its way to the store. Another is `check_backend_tls_applied`: a Service that a `BackendTLSPolicy` targets is reached over TLS as the policy with precedence says, and fails closed exactly if that policy has no valid CA. It reads the policies and their ConfigMaps from the cluster, because every controller could lose the same target on its way to the store, or take a target in another API group for a Service of that name. Another is `check_backend_endpoints`: a Service port is dialled at the endpoints that the Service's EndpointSlices in the cluster give its name, each at the number in its own slice, so that a `targetPort` given by name is resolved. The last one, `check_compiler_woken`, is about a step instead of a resting place: a Service or EndpointSlice step that changes the compiled config must mark the store dirty. The model compiles the store itself at rest, so nothing else would notice that the compile loop slept.
- **Preservation of state the controller does not own.** For example, status entries of another controller on a shared route must survive every write.

### 2.4 Where the Proof of Concept Falls Short of This Definition

The proof of concept implements a weaker check. Phase 1 closes every row. The results in Section 4 were measured with the weaker check and are labelled accordingly.

| Area | Proof of concept | Consequence | Phase 1 |
|:---|:---|:---|:---|
| **Termination** | Checks only that the states of a closed component share one observable. Convergence then holds only for schedules that eventually enter a closed component. | A non-timer livelock with a constant observable passes. The oracle's run loop bounds timer firings but not other steps, so such a loop would hang it. | Implement check 1 and bound every step kind in the oracle's run loop. |
| **Observable** | Store dump plus `TCPRoute` status. | A stale `Gateway.status` (for example `attachedRoutes`, which the store does not hold) or a stale provisioned Service would pass. | Status of every reconciled kind and specs of provisioned objects, with a mutation test that proves each is compared. |
| **Oracle input** | Snapshot including controller-written status. | Leftover status is masked (Section 2.3). | Clean the snapshot as defined in Section 2.3. |
| **State identity** | The digest drops `resourceVersion` everywhere. | Two states that differ only in whether a cached version is stale get the same digest, although the same status patch returns `200` in one and `409` in the other. The search may skip a reachable behaviour. | Keep version order in the digest (Section 3.4). |
| **No-op writes** | A write is dropped when the canonical forms match, and the canonical form removes `lastTransitionTime`. | A reconcile that rewrites only a timestamp on every run looks idle. | Drop a write only when nothing but `resourceVersion` and `managedFields` differs, record whether each transition mutated the API server, reject server-mutating steps in resting places (`WRITE LOOP`), and verify with a redundant status-rewrite mutation test. This needs deterministic timestamps, so the clock reads behind condition timestamps (one in `status.rs`, one in `reconcilers/reference_grant.rs`) become injectable. |

---

## 3. Model of the Dependencies

### 3.1 What Is Real and What Is Modelled

The harness is a `#[cfg(test)]` module in the controller crate[^poc]. It links the production code and replaces only the environment around it.

```mermaid
flowchart LR
    subgraph REAL["Production code (unchanged)"]
        R1["Reconcile functions<br/>(Gateway incl. provisioning,<br/>TCPRoute, Service)"]
        R2["ConfigStore and Event payloads"]
        R3["triggers.rs mapping functions"]
        R4["Eviction hooks"]
        R5["Status patch helpers"]
    end
    subgraph MODEL["Model (test only)"]
        M1["API server:<br/>objects, resourceVersion,<br/>watch streams, finalizers, GC"]
        M2["Scheduler:<br/>pending keys per kind,<br/>reflector cache"]
        M3["Event bus delivery"]
        M4["Timers"]
        M5["User actions<br/>(bounded budget)"]
    end
    X["Explorer<br/>(fork, digest, search)"] --> MODEL
    M2 -- "reconcile(key)" --> R1
    R1 -- "HTTP over tower::service_fn" --> M1
    R1 --> R2
    R2 -- "publish(Event)" --> M3
    M3 --> R3
    R3 -- "keys to enqueue" --> M2
    M2 -- "ObjectNotFound" --> R4
    R1 --> R5
    R5 -- "status patch" --> M1
    M5 --> M1
    M1 -- "watch event" --> M2
    M4 --> M2
```

The reconcilers talk to the model API server through a real `kube::Client` whose transport is an in-process `tower` service. Request construction, server-side apply calls, status patches, and error decoding therefore run exactly as in production.

### 3.2 Steps

The explorer treats the system as a set of atomic steps. At each state it computes which steps are enabled and tries all of them.

| Step | Meaning | Enabled when |
|:---|:---|:---|
| `User(action)` | Create, delete, or edit an object of the scenario's world (`world.rs`): create from the world's template, delete, delete under a finalizer, or apply one of the world's merge patches (a spec, label, or annotation edit). | User budget remains and the action applies: create needs the object to be absent, and the others need it present and not terminating. |
| `Restart` | The controller process restarts: its store, caches, queues, timers, and pending events are lost, every watch restarts with an initial LIST, and the parent sync gate re-arms. API server objects, `resourceVersion`, UID allocator, and any armed fault survive. | Fault budget remains and `Restart` is in `allowed_faults`. |
| `Fault(fault)` | Arms the next API server request to fail once with `500 Internal Server Error` or `429 Too Many Requests` (`Retry-After`). | Fault budget remains, `Fault(fault)` is in `allowed_faults`, and no fault is already armed. |
| `Prune` | Runs production `PruneReaders::prune` against reflectors populated from the model's caches (plus the fixed `GatewayClass`). | Fault budget remains, `Prune` is in `allowed_faults`, all initial LISTs have drained, and at least one modelled kind has a stale entry in `ConfigStore`. |
| `Finalize(object)` | The API server removes an object whose finalizer has been cleared, and garbage-collects objects it owns. | The object carries `deletionTimestamp`. |
| `Endpoints(service)` | Kubernetes' `EndpointSlice` controller publishes one ready slice for a live Service whose selector matches a live Deployment (the Gateway's provisioned dataplane Service). | `Kind::EndpointSlice` is in the world, the Service is live, its selector matches a live Deployment, and no slice exists for it yet. |
| `Gc` | Kubernetes garbage collector deletes orphaned objects whose `ownerReferences` refer only to nonexistent UIDs, emitting delete watches. | No `Watch`, `Bus`, `Reconcile`, `SyncParents`, `Finalize`, or `Endpoints` is enabled and orphans exist. |
| `Watch(kind)` | Deliver the oldest undelivered watch event of one kind to that kind's reflector and enqueue the key. Applies the RV-validated spec-change filter (`ConfigStore::observe_spec_watch_apply`, #65) and `watch_cache_then` hooks (`EndpointSlice`, #66). | That kind's stream is non-empty. |
| `Bus(kind)` | Deliver pending store events to one controller through the real `triggers` function and enqueue the resulting keys. | That controller has pending events. |
| `Reconcile(kind, key)` | Run the real reconcile function for one key to completion (or, when `split_api_calls` is enabled in Phase 4, execute synchronous store writes/events and pause before the first API call), then apply the result as `registry` does (evict on not-found, timed requeue on error or `Action::requeue`). | The key is pending and not already in flight. |
| `Continue(kind, key)` | Advance an in-flight split reconcile by its next API call (via Phase 3's Gateway pre/post seams or deterministic response replay over `TransportMode::Step` for other kinds), merging `status_watch_gate` updates without clobbering live `latest_rv`. | The `(kind, key)` reconcile is paused in `in_flight` (only when `split_api_calls` is `true`). |
| `SyncParents` | Stage 2 promotion boundary (`parents_synced`), waking routes once initial Gateway caches have settled. | Initial objects exist, `parents_synced` is false, initial Gateway watches drained, and every initial Gateway settled or left the cache. |
| `Timer(kind, key)` | A timed requeue comes due. | Nothing else (`Watch`, `Bus`, `Reconcile`, `Continue`, `SyncParents`, `Finalize`, `Endpoints`, `Gc`) is enabled. |

All steps except `User`, `Restart`, `Fault`, and `Prune` are system steps. `Restart`, `Fault`, and `Prune` are bounded by `fault_budget` (separate from `user_budget`) and removed from the system-step graph like `User` steps.

### 3.3 Dependency Contract

This table is the written form of Gap 4. Each row is an assumption that the harness encodes. A reviewer should challenge any row that does not match production behaviour.

| Dependency | Modelled behaviour | Not modelled |
|:---|:---|:---|
| **API server: storage** | Objects as JSON, a global `resourceVersion` counter, `409 Conflict` on a stale `resourceVersion`, `409 AlreadyExists` on a duplicate create, `404` on a missing object. | Admission, defaulting, CRD schema validation, API errors and timeouts. `DELETE` preconditions (`uid`, `resourceVersion`), which `provisioner` sends when it cleans up owned objects. |
| **API server: subresources and generation** | Modelled from Phase 2. A create drops `.status` on kinds with a status subresource. A main-resource write keeps the stored status, and a `/status` write replaces only `.status`. User actions write through the same main-resource path as the controller. A write to `/status` on a kind without a status subresource (Secret, ConfigMap, EndpointSlice, ReferenceGrant), or to any other subresource, gets `404`. `metadata.generation` is 1 on create and goes up by one on a change outside `metadata` and `status`, or when a deletion timestamp is first set, on kinds that maintain it (Gateway API kinds, ReferenceGrant, Deployment, PodDisruptionBudget, EndpointSlice). It also goes up when a Deployment's annotations or an EndpointSlice's labels change, as in the Kubernetes v1.37.2 registry strategies. It is never set on core kinds that do not maintain it (Service, Secret, ConfigMap, Namespace). `registry::spec_changes` filters watch events on `generation`, so without this a spec edit in the model would be silently dropped. The EndpointSlice watch has no such filter. | Status merge semantics of server-side apply on `/status` (the model replaces the whole status, which matches a controller that applies its complete status). Kinds without a status subresource that still have a `status` field. |
| **API server: apply** | Server-side apply is a deep merge of the applied document. | Field ownership, managed-field conflicts, forced apply semantics. `provisioner` reads `metadata.managedFields` to decide the replica hand-off to an autoscaler. Scenarios that use such templates must model `managedFields` first. |
| **API server: watch** | One ordered stream per kind. Streams of different kinds are independent. A version of a Gateway API object that cannot be read is left out by the production `readable_event`. | Disconnects, relists, bookmarks, `410 Gone`. |
| **API server: deletion** | A delete under a finalizer is an update that sets `deletionTimestamp`, followed later by removal. Owned objects are removed in the same step as the owner, and orphans recreated by a stale-cache reconcile are garbage-collected once watch and reconcile work drains (`Gc`). | Background versus foreground ordering among dependents. |
| **`kube-runtime` scheduler** | A set of pending keys per kind (duplicates collapse). A key absent from the reflector yields `ObjectNotFound`. The RV-validated spec-change filter (`ConfigStore::status_watch_gate`, #65) for Gateway API kinds with a `/status` subresource (`ReferenceGrant` uses plain `controller`). `owns` for the dataplane Service, declared once in `crate::descriptors` and shared by `main.rs`, `prune.rs`, and `esr_model::kinds`. `watch_cache_then` (#66) across all six `main.rs` watch sites: `EndpointSlice` → `Gateway`, `ConfigMap` → `GatewayClass` / `Gateway` / `BackendTLSPolicy`, `Secret` → `GatewayClass` (controller-namespace LKG Secret, calling `refresh_deleted_classes_from_lkg`) / `Gateway` (`is_grpc_tls_source`, client cert, listener cert). Each caches on `Apply`/`InitApply`, evicts via `Gone` on `Delete`, and enqueues matching dependents inside `Watch(kind)`. `SyncParents` gates on both initial `Gateway`s and initial `ListenerSet`s; `policy_sync_gated` + Stage 0.5 `synthesize_deleted_class_lkg_states` gate `GatewayClass` when initial `ConfigMap`/`Secret` LISTs are present. `PruneReaders` has no `Namespace` reflector (`NAMESPACE.stored_keys = None`). | Concurrent reconciles of different keys, backoff timing. Separate watch-stream ordering between a resource's own controller watch and dependents' `watch_cache_then` watches (both execute atomically in `Watch(kind)`). |
| **Reconcile execution** | One reconcile runs to completion as a single step by default (keeping Phase 1–3 baselines unchanged). When `Sim::split_api_calls` is enabled (Phase 4), each API call inside a reconcile becomes its own `Step::Continue(kind, key)`: Gateways step directly across Phase 3's pure pre/post seams (`plan_gateway_provisioning` / `apply_with_store` / `apply_gateway_status_tail`), while other kinds use deterministic response replay (`TransportMode::Step`) over a forked scratch store and merge `status_watch_gate.expected_rvs` back without clobbering live `latest_rv`. | Thread-level races across `DashMap` entries inside a single synchronous section, or two concurrent reconciles of the same `(kind, key)`. |
| **Event bus** | Every subscriber receives every event, in order. Delivery to different subscribers is independent. | Overflow of the broadcast channel. Production handles `Lagged` by reconciling every object of the kind. |
| **Time** | Production `ConfigStore` (`PROGRAMMED_GRACE`) and `compiler.rs` (`COMPILE_QUIET`, `COMPILE_DEBOUNCE`) read an injectable `MonotonicClock` (`clock.rs`, backed by `TokioClock` in production and `TestClock` in tests and the model). In the ESR graph, timed requeues still fire only when no other step is enabled. | Deadlines that pass in the middle of other activity inside the ESR graph (deferred to Phase 4 now that the clock seam is in place). |
| **Deployment rollout** | `Step::Rollout` reports that all pods run the current template and wakes the owning Gateway. On every explored step, the key Secret that old pods mount must stay until the rollout has finished. Only Deployments to which a scenario gives a status have it (the upgrade that withdraws the shared gRPC key). | Partial rollouts, and pods as objects. |
| **Cluster network** | Minimal `EndpointSlice` controller step (`Step::Endpoints`) publishing one ready slice (`10.0.0.1`, one pod) for any live Service whose selector matches a live Deployment. Provisioned Services carry no `ClusterIP`, so `probe_target` returns `None`. | LoadBalancer/ClusterIP address assignment, the transient TCP reachability probe (`probe_target`), and empty slices for Services without modelled pods. |
| **Faults** | Implemented in Phase 2b under `fault_budget` (separate from `user_budget`: `0` in kind scenarios, `1` in dedicated fault scenarios): `Fault` arms the next API request to fail once with `500` or `429` (`Retry-After`); `Restart` resets controller state and re-arms the parent sync gate while preserving server state, UID allocator, and armed fault; `Prune` runs production `PruneReaders::prune` (including `Service`) once initial LISTs drain and a modelled kind has a stale store entry (with a fixed `GatewayClass` reflector when `GatewayClass` is not in the world). | Sustained outages, watch disconnects / `410 Gone` without full restart, or multiple concurrent faults (`fault_budget > 1`). |
| **Deleted & retained `GatewayClass` oracle boundary** | In Phases 2c–2d, policy-bearing `GatewayClass` retention (both on policy `ConfigMap` deletion/corruption and on live `GatewayClass` deletion) converges to the fresh oracle when the owned `Deployment` is recorded in `recovery_evidence` and `minkgw-tls-policy-lkg` survives as durable state. In the test-only observable (`format_redacted_gc` and `Sim::observable`), the provenance phrase `"retaining LKG policy from minkgw-tls-policy-lkg ("` is normalized to `"retaining prior policy ("`, and `GatewayClassState.generation` is redacted to `<deleted>` when `deleted == true` (it is never read in production for deleted classes). | Deleting a policy-free Default `GatewayClass` while Gateways reference it is intentionally non-convergent between a running leader (cached Gateways keep serving) and a restart (adoption ends; see `docs/mip-0002-ca.md`). |
| **User** | At most `budget` actions, at any point in the schedule. Creates, deletes, and the merge-patch edits that a scenario lists (spec, label, and annotation changes). | Edits that a scenario does not list. Concurrent writers such as other controllers. |
| **Leader election & shutdown (Phase 5)** | Two real `LeaderElector` and `LeaderRuntime` instances (`esr_model::election`) sharing a modelled `Lease`, `Pod`, and `Gateway /status` API server with one discrete `TestClock` per instance, bounded monotonic drift (`max_drift`), wall-clock skew (`±30s`), and two-stage HTTP interception (`OnWire` → `Committed` → `DeliverResponse`) tracking client cancellation via `oneshot::Sender::is_closed()`. Fencing safety envelope: `max_net_delay <= lease_duration - renew_deadline - max_drift` (`3s` for production `15s/10s/2s` under `2s` drift; `1s` for scaled fast-tier `9s/6s/3s` under `2s` drift; `2s` for no-drift voluntary shutdown). Checks `NO_DUAL_WRITER`, `NO_PREMATURE_RELEASE`, `NO_STALE_WRITE_COMMIT`, and `NO_LEASE_CLOBBER`. | Races among >2 controller replicas, monotonic clock drift exceeding `max_drift`, network delays exceeding `max_net_delay`, or process-level pauses beyond the lease margin. |
| **Dataplane identity on the config stream** | The real `ConfigServer` and `DataPlaneAuthenticator` (`esr_model::identity`) under a paused clock, between pods and an API server that answers each `TokenReview` as a step of its own. Invariants: a config reaches only pods whose token was accepted for its Gateway; none follows a refused or overdue review, and a due review is asked at once, also while made-up tokens from the stream's address hold every place that the address has for reviews; a record names the pod and Gateway of the token and does not outlast the pod's streams; once faults stop, every running pod's config is recorded if there is room, and nothing is left of a deleted pod. Pods follow the receiver's contract that `dp_model::startup` checks (MIP-0004). | The real receiver and server in one search, HTTP/2 itself, the limit on concurrent reviews of all addresses, how long a new call waits for a place of its address, and the review timeout (unit tests). |
| **Real API server replay differences (Phase 5, k3s `v1.37.2+k3s1`, Gateway API `v1.7.1`)** | 10 traces covering all 12 modelled kinds (including `backend_endpoint_slice_lifecycle` delivering a real `EndpointSlice`, asserted by offline test `selected_traces_cover_all_twelve_modelled_kinds_and_deliver_endpoint_slice`) replayed in `esr_replay::live::` against real k3s with Gateway API `v1.7.1` experimental CRDs. Every settled `DrainSystem` checkpoint (`27/27` checkpoints) compares `ConfigStore` dump, statuses, provisioned specs, `metadata.generation`, and the decoded persisted `minkgw-tls-policy-lkg` Secret record directly (normalizing only numeric `cm_rv`); store mismatch reports emit only differing sections and redact cached `secrets` payload values. Live runs require explicit `MINKGW_ESR_REPLAY_KUBECONFIG` plus the `kube-system/minkgw-esr-replay-disposable` ConfigMap (`disposable=true`), allocate run-owned namespaces and a unique `GatewayClass`, refuse collisions before any write, propagate LIST errors instead of synthesizing deletes, delete only verified run-owned fixtures (owner label or owned Gateway `ownerReferences`, leaving namespaces and unlabelled objects including PVCs, Jobs, and unlabelled LKG Secrets to disposal of the disposable cluster), and propagate GET/PATCH/DELETE/confirmation failures and timeouts. **Zero** status, `metadata.generation`, controller-written spec, persisted LKG Secret, or semantic `ConfigStore` mismatches. Only exact server-side admission defaults and injected metadata are allowlisted/normalized: **14 `Deployment.spec` defaults** (`progressDeadlineSeconds=600`, `revisionHistoryLimit=10`, `template.spec.{dnsPolicy="ClusterFirst", restartPolicy="Always", schedulerName="default-scheduler"}`, `template.spec.volumes[0].projected.defaultMode=420`, `template.spec.containers[0].{terminationMessagePath="/dev/termination-log", terminationMessagePolicy="File"}`, `{livenessProbe,readinessProbe}.{failureThreshold=3, successThreshold=1, httpGet.scheme="HTTP"}`), **9 `Service.spec` (`LoadBalancer`) defaults** (`allocateLoadBalancerNodePorts=true`, `externalTrafficPolicy="Cluster"`, `internalTrafficPolicy="Cluster"`, `ipFamilies=["IPv4"]`, `ipFamilyPolicy="SingleStack"`, `sessionAffinity="None"`, plus dynamic IPv4 `clusterIP`, non-empty IPv4 array `clusterIPs`, and `ports[i].nodePort` in `30000..=32767`), and **`ConfigStore` / metadata items** (`creation_timestamp: Some(Time(<RFC3339>))` vs `None`, `ListenerSet` integer `creation_timestamp: <digits>`, embedded `"cm_rv":"<digits>"` in LKG `Secret` JSON, numeric policy ConfigMap `(rv=<digits>)` / `cm_rv=<digits>,` in `GatewayClass` messages, and `kubernetes.io/metadata.name` / `minkgw.dev/esr-replay-run` namespace labels). | Status subresource extra keys (none observed; `ALLOWED_STATUS_DEFAULTS` stays empty) and non-default values on allowlisted keys (strictly rejected by `is_allowed_provisioned_spec_default`). |

### 3.4 Exploration

- **State.** The model API server, the per-kind scheduler state, and a deep copy of the `ConfigStore`.
- **State identity.** A state is identified by a 128-bit digest. The digest and the observable use different normalisations, and they must not be confused. The observable drops versions, because a user does not care about them. The digest must keep every relationship that can change future behaviour, including which cached or queued object versions are older than the server's, and UID incarnation counters for user-creatable keys while `user_budget > 0` so states whose next create would assign different UIDs stay distinct. Counters for controller-created keys (provisioned Deployment, Service, and PodDisruptionBudget) are omitted. This is sound only because the model's UIDs start with the incarnation as eight hex digits, followed by the full object key (`00000002-gateways/infra/gw`; the key keeps same-named objects in different namespaces from sharing a UID, which owner-reference collection matches on[^uidkey]), and the provisioner names its objects after the first eight alphanumeric characters of the Gateway's UID. Each Gateway incarnation therefore provisions under its own names, and a recreated Gateway never meets the counters of objects provisioned for an earlier incarnation. A stale-cache reconcile that recreates an orphan after `Gc` can still advance a counter, but only under a Gateway that is gone. The UIDs that differ as a result are a renaming: no reconcile compares them with anything except the UID it has just read. With UIDs that put the incarnation last, two histories that differ only in whether the first incarnation provisioned share a digest but have different successors[^uidprefix]. A cold start seeds the UID allocator from the live objects, so it never reuses a UID either. A Phase 2 scenario that deletes and recreates a provisioned object under the same Gateway (such as Service replacement) must include those counters as well. Absolute version numbers would make every state unique, so versions are renumbered by rank across the server's objects, the reflector caches, and the queued watch events before hashing. The proof of concept drops versions from the digest as well (Section 2.4).
- **Search.** Depth-first with an explicit stack. Each step forks the state, applies the step, and records the edge. Breadth-first search was tried first and exhausted memory, because the frontier holds full states.
- **Runtime.** A single-threaded `tokio` runtime with paused time. No sleeps, no real network, no ports.
- **Counterexample.** When a resting place fails, a breadth-first pass over the recorded graph yields the shortest path from the initial state. The failure message prints the steps, the observable reached, and the oracle's observable.
- **Bound.** The world is fixed (one Gateway with a TCP listener, one TCPRoute, one backend Service). The user budget is the tunable bound, set with `MODEL_BUDGET`. A hard cap of 12 million states stops a run that would not finish.

---

## 4. Proof-of-Concept Results

The harness is 1,315 lines in one test module[^poc]. All numbers below were measured on the proof-of-concept branch, with the weaker check described in Section 2.4. A reviewer reproduced the budget-1 counts, the empty-cluster budget-2 counts, and the #49 failure (880 states, 2,281 transitions, the same 10-step trace) independently.

### 4.1 The Bug It Found

On `main`, starting from a settled world with a budget of one user action, the search visited 880 states and 2,281 transitions and reached 7 resting places. Two of them disagreed with the oracle. The shortest trace has 10 steps:

```
 1. User(DeleteGatewayForeground)
 2. Finalize
 3. Watch(Gateway)
 4. Watch(Service)
 5. Reconcile(Gateway, ("infra", "gw"))
 6. Watch(Gateway)
 7. Reconcile(Gateway, ("infra", "gw"))
 8. Reconcile(Service, ("infra", "minkgw-gw-gateways"))
 9. Bus(Gateway)
10. Bus(TcpRoute)
```

The controller rests with the route still stored as accepted by the deleted Gateway. A fresh controller stores no route.

```mermaid
sequenceDiagram
    participant U as User
    participant A as API server
    participant G as Gateway controller
    participant S as ConfigStore
    participant T as TCPRoute controller

    U->>A: delete Gateway (finalizer pending)
    A-->>G: MODIFIED (deletionTimestamp set)
    G->>S: remove Gateway
    Note over G,S: no Event::Gateway published
    A-->>G: DELETED
    G->>S: eviction hook, nothing left to remove
    Note over G,S: hook publishes only if it removed something
    Note over T: never triggered, route stays accepted
```

The fix routes both paths through one function that removes the Gateway and publishes the event when something was removed. It comes with a unit test that fails before the fix and passes after[^fix].

### 4.2 Search Size After the Fix

**Phase 0 (proof of concept, weak check):**

| Start | User budget | States | Transitions | Resting places | Result | Time (debug) | Time (optimised) |
|:---|:---:|---:|---:|:---:|:---|---:|---:|
| Empty cluster | 1 | 73 | 167 | 4 | All converge | not measured | not measured |
| Settled world | 1 | 1,385 | 4,164 | 5 | All converge | about 8 s | 1.1 s |
| Empty cluster | 2 | 40,268 | 141,669 | 10 | All converge | 250 s | about 38 s |
| Settled world | 2 | over 1.5 million | not completed | not completed | **No verdict** (stopped after about 22 minutes) | | |
| Empty cluster | 3 | over 500,000 | not completed | not completed | **No verdict** (stopped) | | |

**Phase 1 (sound tier: rank-ordered `resourceVersion` digest, full observable, clean oracle, `SyncParents` & `Gc`):**

| Start | User budget | States | Transitions | Resting places | Result | Time (debug) | Time (optimised) |
|:---|:---:|---:|---:|:---:|:---|---:|---:|
| Empty cluster | 1 | 86 | 200 | 4 | All converge | 0.39 s | 0.07 s |
| Settled world | 1 | 2,114 | 7,020 | 4 | All converge | 5.43 s | 0.83 s |
| Empty cluster | 2 | 50,677 | 178,326 | 8 | All converge | not measured | 23.89 s |

**Phase 2d (12-kind model with `EndpointSlice`, `GatewayClass`, `ListenerSet`, `HTTPRoute`, `ReferenceGrant`, `BackendTLSPolicy`, `Secret`, `ConfigMap`, `Namespace`, `thin` LTO release):**

| Tier / Scenario | States | Transitions | Resting places | Result | Time |
|:---|---:|---:|:---:|:---|---:|
| Fast suite (`minkgw-controller`, `741` passed, `11` ignored) | — | — | — | All converge | `85.54 s` (debug) |
| Baseline empty cluster (with `EndpointSlice`) | 1,596 | 5,462 | 4 | All converge | `2.65 s` (with settled) |
| Baseline settled world | 2,116 | 7,023 | 4 | All converge | included above |
| Full deep suite (`esr_model:: --ignored`, 10 tests) | 16–124,848 | 26–615,048 | 2–15 | All converge | ~`6–7 min` (release, `4m38s` build) |

See [`docs/mip-0003-phase2d-notes.md`](mip-0003-phase2d-notes.md) for the complete per-test table.

**Phase 4 (declarative properties, per-API-call interleaving, sleep-set + ample-set reduction, `thin` LTO release):**

| Scenario / Mode | States | Transitions | Resting places | Result | Time |
|:---|---:|---:|:---:|:---|---:|
| Baseline empty cluster (4-kind, `Full`) | 1,596 | 5,462 | 4 | All converge | `2.68 s` (with settled) |
| Baseline settled world (3-kind, `Full`) | 2,116 | 7,023 | 4 | All converge | included above |
| Empty cluster budget=1 (`Reduced` vs `Full`) | 385 (`-75.9%`) | 827 (`-84.9%`) | 4 | Agrees with `Full` | debug test |
| Settled world 3-kind budget=1 (`Reduced` vs `Full`) | 1,205 (`-43.1%`) | 2,751 (`-60.8%`) | 4 | Agrees with `Full` | debug test |
| Settled delete Gateway (`split_api_calls = true`) | 4,704 | 13,948 | 3 | All converge | fast tier (debug) |
| `deep_converges_from_a_settled_world_budget_2` (3-kind, `Reduced`) | 281,443 | 908,466 | 10 | All converge | `338.93 s` (`5m 39s` release) |

See [`docs/mip-0003-phase4-notes.md`](mip-0003-phase4-notes.md) for details of all Phase 4 properties, reduction rules, and seeded-defect checks.

**Phase 5 (two-instance leader election + shutdown explorer, real k3s `v1.37.2+k3s1` trace replay):**

| Scenario / Tier | States | Edges | Result | Time |
|:---|---:|---:|:---|---:|
| Fast `esr_model::election::` (`9s/6s/3s` safe sweeps, `15s/10s/2s` mutations, `10` passed, `2` ignored) | 541–1,303 | 902–2,532 | All safe; 4/4 mutations caught; digest & task-drop tests pass | `32.75 s` (debug) |
| `election_stalled_renewal_stalled_get_never_overlap` | 541 | 902 | Safe | fast tier |
| `election_stalled_renewal_stalled_put_never_overlap` | 877 | 1,399 | Safe | fast tier |
| `election_delayed_success_acquire_and_renew_never_overlap` | 1,002 | 1,636 | Safe | fast tier |
| `election_wall_clock_skew_and_cas_race_never_overlap` | 1,131 | 1,852 | Safe | fast tier |
| `election_voluntary_shutdown_drain_and_cancelled_write_never_overlap` | 1,303 | 2,532 | Safe | fast tier |
| `mutation_election_excessive_drift_detects_overlap` (`7s` drift) | 394 | 485 | Caught `NO_DUAL_WRITER` (9 steps) | fast tier |
| `mutation_election_release_on_drain_timeout_fails` | 15 | 15 | Caught `NO_PREMATURE_RELEASE` (3 steps) | fast tier |
| `mutation_election_response_time_anchoring_fails` | 711 | 850 | Caught `NO_DUAL_WRITER` (12 steps) | fast tier |
| `mutation_election_wall_clock_takeover_fails` | 1 | 0 | Caught `NO_DUAL_WRITER` (0 steps) | fast tier |
| `deep_election_combined_drift_delays_and_errors` (`15s/10s/2s`, release `thin` LTO) | 54,576 | 117,348 | Safe | `245.69 s` (all 5 deep) |
| `deep_election_combined_drift_delays_and_shutdown` (`15s/10s/2s`) | 70,314 | 153,413 | Safe | included above |
| `deep_election_combined_errors_delays_and_shutdown` (`15s/10s/2s`) | 69,775 | 146,551 | Safe | included above |
| `deep_election_production_timing_stalled_get` (`15s/10s/2s`) | 2,525 | 4,906 | Safe | included above |
| `deep_election_production_timing_pod_shutdown` (`15s/10s/2s`) | 4,538 | 9,415 | Safe | included above |
| Phase 1–4 baselines (release `thin` LTO, unchanged) | 1,596 / 2,116 | 5,462 / 7,023 | 4 / 4 resting places | `2.65 s` (total) |
| `esr_replay::live::` (10 traces, 12 kinds, 27 checkpoints, k3s `v1.37.2+k3s1` + Gateway API `v1.7.1`) | — | — | **10/10 match** (after §3.3 defaults) | `24.83 s` |

See [`docs/mip-0003-phase5-notes.md`](mip-0003-phase5-notes.md) for full details and observed k3s defaults.

Two conclusions follow.

- **The smallest bound is already useful.** The bug appeared at budget 1. This matches the common experience with model checking that most defects have short counterexamples.
- **The search does not scale by raising the budget.** Each extra user action multiplied the state count by a factor between 30 and more than 1,000. Wider coverage must come from more small scenarios and from state-space reduction, not from a larger bound on one scenario.

State counts increased modestly over the proof of concept because the digest preserves per-object `resourceVersion` ordering across server, caches, watch streams, `config_map_rvs`, and `pending_lkg_cleanups`, and because `Gc` and `SyncParents` are explicitly explored; empty-cluster `MODEL_BUDGET=2` still finishes in under 24 s optimised, and all budget-1 scenarios finish in ~21 s total in debug mode.

### 4.3 Experiments Prompted by Review

Three one-off changes to the harness were run at budget 1 to test review comments. None is committed.

| Experiment | Result |
|:---|:---|
| **Termination check.** Count cycles of system steps that have no `Timer` step or lie outside a closed component. | None in either graph. The settled world has 3 cyclic closed components and the empty cluster has 1. Each contains a `Timer` step. Check 1 of Section 2.2 already holds at this bound. |
| **Clean oracle input.** Remove `TCPRoute` status from the snapshot before the fresh controller starts. | The settled world fails: 2 of 5 resting places are wrong. The shortest trace has 13 steps and starts with a plain `User(DeleteGateway)`. The controller rests with `Accepted=True` for the deleted Gateway. The fresh controller writes no status. This is the leftover status of Section 2.3. |
| **Gateway status in the observable** (run by a reviewer). | Both budget-1 runs pass with unchanged graph counts. |

### 4.4 Further Findings From Review

Review of this MIP pointed at two more places where the same class of defect can occur. Both were then reproduced with a unit test on `main` and filed.

- **Prune bypasses the eviction path ([minkgw/minkgw#51](https://github.com/minkgw/minkgw/issues/51)) — reproduced and fixed in Phase 2b.** `PruneReaders::prune` removed stale Gateways, ListenerSets, ReferenceGrants, routes, and BackendTLSPolicies without running each kind's eviction event publication. Once Phase 2b modelled `EndpointSlice` (eliminating Gateway's 1 s `ADDRESS_PROBE_INTERVAL` poll that previously masked the missing wake-up), the model reproduced #51 with a 4-step counterexample (`User(Delete tcproutes apps/r)` → `Watch(TcpRoute)` → `Prune` → `Reconcile(TcpRoute, ("apps", "r"))`), leaving `Gateway.status.listeners[].attachedRoutes` stuck at `1`. Unified eviction paths across reconcilers, `Gone` hooks, and `PruneReaders::prune` fixed it, and `mutation_issue_51_raw_prune_fails_with_known_trace` pins the exact 4-step trace.
- **Route status comparison ignores the parent ([minkgw/minkgw#52](https://github.com/minkgw/minkgw/issues/52)).** The route reconcilers skip the status patch when the flattened conditions of our existing entries equal the desired conditions. The comparison does not look at `parentRef`. A route with two parent references whose known parent changes from one Gateway to the other, with no spec edit, keeps a status entry that names the old parent. Reproduced for HTTPRoute; targeted for Phase 2c.

### 4.5 Bugs Found in Phase 2b

Modelling `EndpointSlice` and the Phase 2b fault steps surfaced three additional production bugs, each filed and fixed test-first before continuing:

- **`store.endpoints` never evicted on Service or EndpointSlice delete ([minkgw/minkgw#64](https://github.com/minkgw/minkgw/issues/64)).** Found immediately on Gateway and Service deletion once `EndpointSlice` was modelled: `store.endpoints` had no eviction path when a Service or EndpointSlice disappeared, and sibling slices for the same Service overwrote each other. Fixed by tracking per-slice endpoints in `service_slice_endpoints`, recomputing aggregated `store.endpoints`, and routing `evict_endpointslice` / `Service::forget` / `Prune` through unified eviction.
- **`registry::spec_changes` drops own status echo after a stale-cache skip ([minkgw/minkgw#65](https://github.com/minkgw/minkgw/issues/65)).** Found by `route_cleanup_cold_restart_live_gateway_makes_no_writes` with a 15-step counterexample: a cold Gateway reconcile wrote `attachedRoutes: 0`, then a second reconcile on the stale reflector snapshot (`attachedRoutes: 1`) saw desired `1 == 1` and skipped patching, and `spec_changes` dropped the incoming watch echo of the earlier `attachedRoutes: 0` write, leaving Gateway status permanently stale. Fixed via an RV-validated echo gate (`ConfigStore::status_watch_gate`, tracking `latest_rv` and a bounded `expected_rvs` queue cleared on stale skips, with immediate requeue if `latest_rv` already moved past the cached RV); pinned by `mutation_issue_65_blind_spec_changes_fails`.
- **`Controller::watches` with `cache_then` resurrects deleted Secrets, ConfigMaps, and EndpointSlices ([minkgw/minkgw#66](https://github.com/minkgw/minkgw/issues/66)).** Found while auditing `Controller::watches` + `registry::cache_then` for `EndpointSlice`: `Controller::watches` passes `&K` to the mapper without distinguishing `Apply` from `Delete`, so a plain delete (with `deletionTimestamp: None`) ran the cache reconciler and re-inserted the deleted object into `ConfigStore`. Fixed by replacing `cache_then` with `registry::watch_cache_then`, which inspects `watcher::Event<O>` directly across all six watch sites in `main.rs` (caching on `Apply`/`InitApply` and evicting on `Delete`).

The world with a named `targetPort`, whose manual slices outlive the Service, surfaced one more:

- **A restarted controller takes a deleted Service for an existing one ([minkgw/minkgw#130](https://github.com/minkgw/minkgw/issues/130)).** After `User(Delete services apps/backend)`, a running controller remembered the deletion, and a fresh one published the ownerless slices and resolved the route. Fixed by publishing slices only for the Services in `ConfigStore::live_services`, which leaves nothing to remember about a deleted one; pinned by `mutation_slices_stand_for_their_service_fails`.

### 4.6 Which Backend Gets a Request While Something Is Rejected

Three bugs of 0.9.0 could not show in the scenarios above, because a fresh controller has them too. `esr_model::request_scenarios` therefore asks the route tables that a data plane builds from the compiled config, and has the expected answer for each request.

- **A rejected listener keeps its hostname.** The listener `admin.example.com` has an `ExternalAuth` filter, and a listener for `*.example.com` or for every hostname covers it. While the filter is rejected and repaired, and its Service comes and goes, no state serves `admin.example.com` without the filter. The faults are the two causes: overlapping hostnames count as a conflict, and a rejected listener is left out.
- **An object that cannot be read does not stop the others.** An `HTTPRoute` or `Gateway` with a value of an unknown type is there at a restart, or is created, changed, repaired and deleted. The model takes each event through the production `readable_event`. In the runs that begin with a settled controller, another route is served in every state. A run that begins with a restart does not check this, because the controller does not know the route at first. In both, every watch has delivered all its events at rest (`check_watches_ready`), and the result is that of a fresh controller. The fault is a watch that lists again and again. The model does not make an object unreadable that it could read before: the last version stays in use then, and a fresh controller does not know it. Unit tests of `readable_event` cover that case.
- **A route without room is answered with an error.** Three routes need more than their Gateway may have, and the oldest one grows over the limit of a route, shrinks, and is deleted. In every state the compiled routes are within the limits, and the requests of a route get that route or an error, not the less specific route behind it. The limits are about a thousand times smaller than in production, so that three routes reach them. The faults are a controller without limits, and one that leaves out what does not fit.

---

## 5. Abstraction-Gap & Failure-Mode Matrix

A passing run means: for this world, this budget, and this model, every schedule ends in a resting place whose observable is stable and equal to the fresh-controller result. The table lists what can still go wrong and how this proposal addresses it.

| Gap | A bug that would be missed | Mitigation |
|:---|:---|:---|
| **Atomic reconcile** | Two reconciles that interleave at an `.await` and overwrite each other's store entry. | Phase 4 makes each API call inside a reconcile a step. Until then, rely on `kube-runtime` never running two reconciles of the same object at once, and on review. |
| **Thread-level races in the store** | A torn read across two `DashMap` entries. | Out of scope for this tier. Candidate for a Shuttle or loom test of `ConfigStore` in isolation. |
| **Apply is a deep merge** | A field that server-side apply would not remove, or an ownership conflict with another manager. | Templates that depend on `managedFields` are modelled before their scenario is added (Section 3.3). Phase 5 replays selected traces against a real API server. |
| **No API errors** | Wrong recovery after a failed status patch or apply (the `ERROR_REQUEUE` path). | Phase 2 adds the `Fault` step under the fault budget. |
| **No watch restart** | State that is wrong after a controller restart in mid-flight. | The oracle already runs a cold start on every resting place. Phase 2 adds the `Restart` step under the fault budget. |
| **Time is coarse** | A decision that depends on a deadline passing between two specific steps. | Phase 3 injects a clock so deadlines become explicit steps. |
| **Bounded world** | A bug that needs two Gateways, two routes, or more than `budget` user actions. | More scenarios (Phase 2). No completeness claim is made beyond the bound. |
| **Oracle limits** | A status that is wrong in the same way for every schedule. A write that damages another controller's status entry. | Declarative properties (Phase 4). Conformance tests remain the reference for required status. |
| **State identity too coarse** | A behaviour that is reachable only from a state the search merged with a different one. | The digest keeps every relationship that affects future behaviour (Section 3.4). Any state-space reduction is checked against the full search (Section 8, decision 6). |
| **Model drift** | The model encodes behaviour that the API server or `kube-runtime` no longer has. | The dependency contract (Section 3.3) is reviewed on every `kube` upgrade. Phase 5 cross-checks traces against a real cluster. |
| **Harness bug** | A check that passes because the model disables too much or compares too little. | Mutation tests: the #49 defect behind a test-only switch must fail with the known trace, and a change to each part of the observable (for example Gateway status) must be seen. Checker tests on hand-built graphs (Section 2.2). |

---

## 6. CI Integration & Developer Workflow

### 6.1 Tiers

| Tier | When | Scope | Wall-time budget | Status |
|:---|:---|:---|:---|:---|
| **Fast** | Every pull request, inside the existing `cargo test --workspace` step | Phase 1 3-kind settled & route-cleanup checks; 4-kind (`+EndpointSlice`) empty-cluster, spec-edit, cold-restart, and Gateway-delete checks; scoped `Prune`, `Fault`, and `Restart` checks; all mutations (#49, #51, #65, Gateway status, route cleanup, 4 election mutations); checker tests; scaled `9s/6s/3s` two-instance leader election & shutdown sweeps plus digest/task-drop tests (`esr_model::election::`, `33.74 s` debug); offline `esr_replay::tests::` (`12` tests, `3.83 s`); dataplane identity scenarios and their 10 mutations (`esr_model::identity_scenarios::`). | Under 30 s added for Phase 1 core; election fast tier adds ~34 s | Required from Phase 1 |
| **Deep** | Nightly on `main`, optimised profile (`.github/workflows/esr-deep.yml`, `#[ignore]`) | Full 4-kind (`+EndpointSlice`) settled-world and shared-route sweeps; full fault-budget sweeps (`deep_converges_through_*`); Phase 2c/2d settled-world sweeps; selected Phase 2c/2d scenarios at `MODEL_BUDGET=2`; reduced 3-kind settled-world sweep at `MODEL_BUDGET=2` (`deep_converges_from_a_settled_world_budget_2`); production `15s/10s/2s` two-instance leader election sweeps (3 pairwise combined sweeps + stalled GET + pod shutdown, `245.69 s` release); dataplane identity sweeps (`identity_deep_*`). | Under 15 minutes | Advisory until runtime is stable |
| **Replay** | Nightly on `main` (`.github/workflows/esr-replay.yml`, `esr_replay::live:: --ignored`) | 10 selected traces covering all 12 modelled kinds (`27` settled `DrainSystem` checkpoints) replayed against real disposable `rancher/k3s:v1.37.2-k3s1` with Gateway API `v1.7.1` experimental CRDs | `20.60 s` measured replay time (plus k3s startup and build) | Advisory |

The fast tier needs no new job, because the scenarios are ordinary `#[test]` functions in a job that is already required. Three properties of the existing workflow constrain it.

- **Tests run serially and unoptimised.** CI runs `cargo test` with `--test-threads=1` in the debug profile. One settled search takes about 8 s there and 1.1 s optimised. The 30 s budget is therefore measured in CI, not on a developer machine. Phase 2b measured Remedy #1 (`[profile.test.package."*"] opt-level = 2`) and did not adopt it: compiling dependencies at `opt-level = 2` added ~8 min cold build time for only an ~18% speedup (`75.9 s → 62.4 s`), because the hot loops live in `minkgw-controller` itself (excluded by `"*"`) and `[profile.test]` must stay unoptimised for `cargo coverage`. Instead, Phase 2b adopted Remedy #2 — a hybrid fast/deep split where the full 4-kind (`+EndpointSlice`) settled-world and full fault-budget sweeps are marked `#[ignore = "deep tier: ..."]` (~3 min total in release mode; override `[profile.release]`'s `lto = "fat"` / `codegen-units = 1` with `CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16` when running locally or in nightly CI).
- **The coverage job runs every test a second time.** `cargo coverage` (`cargo llvm-cov`) runs on every non-docs pull request and enforces 85% line coverage. An exhaustive search is slow under instrumentation. It would also credit reconciler lines that no unit test covers on unverified or mixed modules, which weakens the gate that Section 1 says this tier does not replace. The model is therefore compiled out of coverage builds with `#[cfg(all(test, not(coverage)))]`. `cargo-llvm-cov` sets `cfg(coverage)`, and the crate declares it as an expected `cfg`. A `cfg` on the module was chosen over a `--skip` filter in the workflow so that a local `cargo coverage` behaves like CI. Separately, modules whose entire production behavior is exhaustively verified by `esr_model` / `esr_replay` (`reconcilers/{namespace,configmap,secret,reference_grant}.rs` and `leader_election/lease_protocol.rs`), plus test-only `test_support.rs`, are excluded via `--ignore-filename-regex` in `.cargo/config.toml` (mirrored by `cargo coverage-report` for CI summaries) so the 85% gate tracks unverified production code.
- **A cap hit is never a pass.** A search that reaches the state cap fails with an `INCONCLUSIVE` message that is distinct from a violation. In the fast tier this fails the pull request. In the deep tier it marks the nightly run as inconclusive.

Phase 1 may make the fast tier required only when all of these hold in the pull request that lands it: the #49 mutation fails with the stale-route observable and the known trace length, the Gateway-status mutation fails, no scenario hits the cap, and the added time is under 30 s in CI.

### 6.2 Reading a Failure

A failing scenario prints three things: the shortest sequence of steps, the observable the controller rested on, and the observable of a fresh controller. A termination failure prints the cycle instead. Following the zero-regressions policy, the fix for any such failure starts with a unit test that replays the relevant steps against the reconcilers directly, as was done for #49.

A failure can also mean that a pull request changed controller behaviour in a way that a simplification of the model no longer matches. That pull request then updates the model and Section 3.3 in the same change.

### 6.3 Adding a Kind or Scenario

A new scenario supplies the objects of its world, its user actions, and the kinds involved. Per kind, convergence depends on a descriptor with six parts:

| Part | In `main.rs` today | Why the model needs it |
|:---|:---|:---|
| **Reconcile entry point** | The closure passed to the controller | The step under test. |
| **Spec filter** | `spec_controller` for Gateway API kinds, `controller` for core kinds | Decides which watch events are dropped. A wrong choice silently hides data changes of core kinds. |
| **Owned kinds** | `Controller::owns` (a Gateway owns its Service and Deployment) | A change to an owned object wakes the owner. |
| **Extra watches** | `Controller::reconcile_on` with `registry::watch_cache_then` (#66) | Some wake-ups never pass through the event bus. Normal EndpointSlice updates wake a Gateway through its watch mapper (with store events reserved for eviction/prune or relabel readiness flips and effective Service existence changes). Rotation of the gRPC TLS source Secret is wired only in the Gateway's Secret watch. `watch_cache_then` caches on `Apply`/`InitApply` and evicts on `Delete` before enqueueing dependents. |
| **Trigger function** | `triggers::*_for` | Maps store events to keys. |
| **Eviction hook** | The "object gone" closure | Must be the same code that the `deletionTimestamp` branch and the prune use. |

From Phase 3 the binary (`main.rs`), the prune (`prune.rs`), and the harness (`esr_model::kinds`) all read these 15 controller descriptors from one table in the library (`crate::descriptors`: `spawn_controller`, `prune_with_descriptor`, and `KindModel`). A controller cannot be wired in production without being available to the model, and eviction across reconcilers, `ObjectNotFound`, and `PruneReaders::prune` shares one implementation.

---

## 7. Phased Implementation & Verification Plan

| Phase | Scope | Key Verification |
|:---|:---|:---|
| **0. Proof of concept (done, on a branch)** | Harness for Gateway, TCPRoute, and Service. Fix for #49 with its unit test. | Search fails on `main` with the 10-step trace and passes with the fix. `cargo fmt`, `cargo clippy -D warnings`, and the full workspace test suite pass on the branch. |
| **1. Land a sound tier (done)** | Merge the fix for #49 and the harness, split into a module tree (model API server, scheduler, explorer, checker, scenarios). Close every row of Section 2.4: termination check, full observable, clean oracle input, version order in the digest, faithful no-op writes. Fix the leftover route status that the clean oracle exposes (Section 8, decision 1). Exclude the model from coverage builds. | The gates of Section 6.1 hold. Section 4.2 is measured again. The settled world passes with the clean oracle after the status fix and fails without it. |
| **2. Widen the world (done: 2a, 2b, 2c, & 2d)** | **2a (done):** subresource isolation, `generation`, `world.rs`, descriptor table `kinds.rs`. **2b (done):** fault budget (`Restart`, `Fault`, `Prune` incl. `Service`), minimal `EndpointSlice` modelling + `watch_cache_then`, test-first fixes for #51, #64, #65, #66, hybrid fast/deep split (`#[ignore]` deep tier). **2c (done):** `GatewayClass`, `ListenerSet`, `HTTPRoute`, and `ReferenceGrant` descriptors/worlds; cluster-scoped `/status` routing in `api_server.rs`; `SyncParents` gating on initial `ListenerSet`s; scenarios for HTTPRoute hostname intersection, two-parent HTTPRoute (#52, already closed & fixed via `status::patch_route_parent_status`), ListenerSet, ReferenceGrant cross-namespace backend, and Gateway under a deleted LKG class with/without owned Deployment recovery evidence (Section 2.3). **2d (done):** `Secret`, `ConfigMap`, `BackendTLSPolicy`, and `Namespace` descriptors/worlds; generalized `watch_cache_then` across all six `main.rs` watch sites; Stage 0 `policy_sync_gated` & Stage 0.5 `synthesize_deleted_class_lkg_states`; merge-patch `404` and cluster-scoped Namespace `/status` routing; nightly `.github/workflows/esr-deep.yml`; re-measured Section 4.2. | Fast-tier `minkgw-controller` debug suite `85.54 s` (`741` passed, `11` ignored); all 10 `#[ignore]` deep-tier tests pass in release mode (~`6–7 min`, `4m38s` `thin`-LTO build; see `docs/mip-0003-phase2d-notes.md`). #51, #52, #64, #65, #66 verified. |
| **3. Seams in production code (done)** | Single descriptor table (`crate::descriptors`) shared by `main.rs`, `prune.rs`, and `esr_model::kinds` (Section 6.3). Split Gateway reconcile into pure `reconcile_gateway_pre` / `reconcile_gateway_post` around unchanged async provisioning (Section 8, decision 3). Injectable `MonotonicClock` (`clock.rs`) wired into `ConfigStore` (`PROGRAMMED_GRACE`) and `compiler.rs` (`COMPILE_QUIET`, `COMPILE_DEBOUNCE`). | Zero clippy warnings (std & `--cfg coverage`); `minkgw-controller --lib` `758` passed, `0` failed, `11` ignored; release `thin` LTO baselines unchanged (`1,596` / `5,462` / `4` empty; `2,116` / `7,023` / `4` settled; `2.64 s`). New direct unit tests in `clock.rs`, `descriptors.rs`, `reconcilers/gateway.rs`, `compiler.rs`, and `store.rs` (see `docs/mip-0003-phase3-notes.md`). |
| **4. Stronger properties and a larger reach (done)** | Declarative properties (`esr_model/properties.rs`): foreign status entries preserved verbatim on every `/status` write, no dangling store parents (incl. `provisioned_gateways`), and resting `CompiledConfig` + fingerprint + withheld set equals fresh compile. Per-API-call interleaving via `Step::Continue(kind, key)` (`TransportMode::Step` replay + Gateway pre/post seams). Sleep-set + ample-set reduction (`Bus` independence, ignored-bus and unowned-`Service` `Watch` ample singletons, `sleep_blocked` tracking, `MODEL_CHECK_INDEPENDENCE=1` in release) per Section 8, decision 6. | Seeded defect tests for all 3 properties pass (in both `Full` and `Reduced` modes with full-model trace replay). Budget-1 `Reduced` matches `Full` (`385/827/4` vs `1,596/5,462/4` empty; `1,205/2,751/4` vs `2,116/7,023/4` 3-kind settled). `deep_converges_from_a_settled_world_budget_2` converges in `338.93 s` release (`281,443` states, `908,466` transitions, `10` resting places; see `docs/mip-0003-phase4-notes.md`). |
| **5. Protocol and fidelity (done)** | Injectable `MonotonicClock` seam wired into `leader_election.rs` and `shutdown.rs` (keeping public `new` / `with_options` signatures unchanged). Two-instance leader election + shutdown explorer (`esr_model::election`) with per-instance `TestClock`, bounded drift, wall-clock skew (`±30s`), two-stage HTTP interception, sound digest (bounded write age, pending `Lease` payload, standby `LeaseObservation`), and full task reclamation on drop per Section 8, decision 4. Isolated real-API-server trace replay (`esr_replay`, outside `esr_model::`) covering 10 traces across all 12 modelled kinds (`27` settled `DrainSystem` checkpoints, direct persisted LKG Secret comparison, strict LIST error propagation) plus advisory nightly `.github/workflows/esr-replay.yml`. | Fast `esr_model::election::` (`10` passed, `0` failed, `2` ignored, `33.74 s` debug; all 4 mutations caught); release `thin` LTO deep election sweeps (`2` tests / `5` sub-sweeps passed, `0` failed, `245.69 s`: pairwise `54,576 / 117,348`, `70,314 / 153,413`, `69,775 / 146,551`, stalled GET `2,525 / 4,906`, pod shutdown `4,538 / 9,415`); baselines unchanged (`1,596 / 5,462 / 4` empty, `2,116 / 7,023 / 4` settled, `2.65 s`); offline `esr_replay::tests::` **`12/12` pass** (`3.83 s`); live k3s `v1.37.2+k3s1` + Gateway API `v1.7.1` replay **`10/10` pass across `27` checkpoints** (`20.60 s`) with all differences recorded in Section 3.3 (see `docs/mip-0003-phase5-notes.md`). |

Phase 1 changes production code in three small ways: the fix for #49, the route status cleanup, and an injectable clock for condition timestamps. Phase 3 is the first phase that restructures production code, and it is justified on its own by Gap 3. Phases 4 and 5 are independent of each other.

**Ordering with #47.** [minkgw/minkgw#47](https://github.com/minkgw/minkgw/pull/47) adds `ConfigStore::evict_gateway`, which removes a Gateway with its derived state and publishes `Event::Gateway`. If #47 merges first, the fix for #49 calls `evict_gateway` from the `deletionTimestamp` branch and the eviction hook instead of adding a second helper, and keeps the regression test. The harness uses the same function.

---

## 8. Resolved Design Decisions

The first draft listed six open questions. Two reviews of [minkgw/minkgw#50](https://github.com/minkgw/minkgw/pull/50) answered each of them. Where the reviews agreed, the decision follows them. Where they differed, the decision below is the tiebreak, with its reason.

1. **Status cleanup after parent deletion: clean up.** When a route has no known parent, the controller removes the `status.parents` entries that carry its own `controllerName`. Gateway API asks for this[^gwstatus], and the controller already does it for `BackendTLSPolicy` ancestors and for a route that keeps at least one other known parent. Both reviews agreed on the direction. They differed on the condition and on the test, and both conditions are adopted because they guard different failures:
   - **No write on routes we never reported on.** If the route has no entry of ours, the reconcile returns without an API call. Entries of other controllers are never touched.
   - **No cleanup from a cold cache.** A parent that is merely not loaded yet is not a deleted parent. Cleanup runs only after the Gateway and ListenerSet controllers have finished their initial pass, and a route that was reconciled before that point is reconciled again after it. Otherwise every controller restart would remove and rewrite the status of every route.
   - **Entries are compared by parent.** The status comparison includes `parentRef`, which also closes the second finding of Section 4.4.
   - **Empty status is defined.** The controller writes the merged list. When the removed entry was the last one, that list is empty and the route has `status.parents: []`, which Gateway API defines as not attached to any Gateway. A route that never had an entry of ours has no status at all and gets no write. The two are the same to a user, so the observable treats a missing list and an empty list as equal. This cannot hide an unwanted write, because the no-write rule is asserted separately.
   - **Test.** The clean oracle catches leftover entries (Section 4.3). Declarative properties cover what it cannot: entries of other controllers are preserved, and no write happens on a route without an entry of ours. Scenarios: plain delete, delete under a finalizer, cold restart, and a route shared with another controller. Each runs from both starts: a route that was reported on and then lost its parent, and a route that never had a known parent.
2. **Where the harness lives: a `#[cfg(test)]` module tree in `minkgw-controller`.** Both reviews agreed. It reaches `pub(crate)` items without widening any interface. It is compiled out of coverage builds (Section 6.1). A separate crate or an integration test target is reconsidered only after Phase 3 has produced the seams it would need, and only if measured build time justifies it.
3. **Shape of the Gateway split: two pure functions around unchanged provisioning.** The reviews differed. One proposed explicit planning steps, where each step returns the next read or write and receives its response. The other proposed to extract only what is already synchronous. The decision is the second:
   - **Before provisioning:** a synchronous function for deletion handling, class lookup, TLS resolution, listener evaluation, store writes, and event publication. This gives the Gateway the `*_inner` seam that nine other kinds have. It performs no API call. Where the decision needs a live object, the asynchronous caller reads it and passes the result in. #47 adds such a read: the conditional `GET` of the owned Deployment that decides whether a Gateway under a deleted class is kept.
   - **Provisioning:** unchanged, asynchronous, over `kube::Client`. It consists of multi-step exchanges whose next request depends on the previous response.
   - **After provisioning:** a synchronous function from the Gateway, the store, the provisioning outcome, and reachability to listener status, addresses, conditions, and the requeue decision.
   - **Reason.** This removes Gap 3 with the smallest change to code that works, and it does not touch the Service replacement logic. The explicit-step design has one real advantage: a reconcile that is suspended between two API calls would be plain data that the explorer can copy. Phase 4 first tries to get the same effect without that rewrite, by splitting at requests in the model transport and re-running the reconcile from its start to reach a mid-flight state. If that replay proves too slow or not deterministic, provisioning is converted to explicit steps then.
4. **Election model tool: the Rust explorer.** Both reviews agreed. Two controller instances run the real `leader_election` and `shutdown` code against a shared modelled Lease, with one discrete monotonic clock per instance, bounded drift between them, and delayed responses. The property is that at most one instance can still issue a leader-only write, including a write whose response arrives late. The bugs of interest are in the implementation (deadline anchoring, drain timeouts, cancellation of a write already sent), not in the lease arithmetic that a TLA+ model would restate. TLA+ is not added as a CI artefact. It is the fallback only if the two-instance search cannot cover the existing stalled-renewal, late-success, and clock-skew timelines within the deep tier. **Implemented in Phase 5 (`esr_model::election`):** checks `NO_DUAL_WRITER`, `NO_PREMATURE_RELEASE`, `NO_STALE_WRITE_COMMIT`, and `NO_LEASE_CLOBBER` across scaled fast-tier sweeps (`32.75 s` debug) and production `15s/10s/2s` deep-tier sweeps (`245.69 s` release `thin` LTO across 3 pairwise combined sweeps up to `70,314` states, stalled GET, and pod shutdown), with all four mutations (`anchor_lease_at_response_time`, `release_lease_despite_unconfirmed_drain`, `compare_wall_clock_for_takeover`, and `7s` excessive drift) caught at their expected invariants. The TLA+ fallback was not needed.
5. **Required check or advisory: required from Phase 1, behind entry gates.** The reviews differed. One proposed two advisory weeks first. The decision is to require the fast tier from the pull request that lands it, provided the gates of Section 6.1 hold in that pull request. Reasons:
   - The search is deterministic, so it cannot flake. A waiting period adds little that the gates do not already show.
   - The fast tier is a set of ordinary tests inside a job that is already required. Making it advisory would need extra machinery, and advisory checks tend to be ignored.
   - The one false-alarm mode is a behaviour change that the model does not match. That is best found on the pull request that causes it (Section 6.2).
   - The concerns behind the advisory proposal are kept as the gates. The deep tier and the replay tier start as advisory.
6. **State-space reduction: the full search stays the reference.** The reviews were compatible. One supplied the technique and the other the discipline.
   - **Scope.** The fast tier always runs the full search. Reduction is used only in the deep tier.
   - **First step.** One pair of independent steps: `Bus(K1)` and `Bus(K2)` for different kinds. They take from disjoint queues and write no store state. `Watch` steps are not part of the first step. The first draft said that they write the pending event queues, which was wrong, but they are not independent of other kinds either: `Watch(Service)` already adds the owning Gateway to the Gateway queue as well as delivering the Service, and `Watch` steps for Secrets and ConfigMaps will publish events once `cache_then` watches are modelled.
   - **Technique.** Sleep sets first. Priority for `Bus` steps (an ample set) only together with the usual on-stack cycle condition, so that reduction neither hides a livelock nor invents one.
   - **Soundness guard.** Different kinds alone do not establish independence. For every pair declared independent and enabled together, test builds assert that each step stays enabled after the other and that both orders reach the same digest. This depends on the stricter digest of Section 3.4. In addition, reduced and full searches at budget 1 must agree on resting places, observables, and seeded failures, and a failing trace from a reduced search is replayed in the full model.
   - **Implemented in Phase 4 (`esr_model/explorer.rs`).** Sleep-set independence (`are_independent_in`) covers `(Bus(K1), Bus(K2))` for `K1 != K2` and `(Bus(_), User | Finalize | Endpoints)`. `ample_singleton` prioritizes unconditionally-ignored `Bus` events (`is_ignored_bus_event`, verified against `triggers::*_for` by `ignored_bus_events_match_triggers_no_ops` and a runtime queue-equality check), unowned-`Service` `Watch` updates, and C1/C3-guarded `Bus` steps when `user_budget == 0` (using per-kind `finalize_can_affect`). `GraphNode::sleep_blocked` prevents sleep-pruned stubs from counting as resting places. `assert_independence_sound` always runs on debug builds (and opt-in in release via `MODEL_CHECK_INDEPENDENCE=1`).

---

## References

[^issue49]: [minkgw/minkgw#49](https://github.com/minkgw/minkgw/issues/49), "Gateway deleted under a finalizer does not notify attached routes and ListenerSets". Root cause, impact, both reproductions, and the proposed fix.
[^anvil]: Xudong Sun et al., "Anvil: Verifying Liveness of Cluster Management Controllers", OSDI 2024. <https://www.usenix.org/conference/osdi24/presentation/sun-xudong>. Defines eventually stable reconciliation and proves it for three controllers written for the framework.
[^anvilrepo]: Anvil source and verified controllers. <https://github.com/anvil-verifier/anvil>
[^kani]: Kani Rust Verifier, "Limitations". <https://model-checking.github.io/kani/limitations.html>. Measurements in this document used Kani 0.68.0 on copies of the two functions in a scratch crate.
[^kivi]: Bingzhe Liu et al., "Kivi: Verification for Cluster Management", 2023. <https://arxiv.org/abs/2311.02800>. Model checking of controller interactions with hand-written controller models in SPIN.
[^shuttle]: Shuttle, a library for testing concurrent Rust code by randomized scheduling. <https://github.com/awslabs/shuttle>
[^loom]: loom, a permutation testing tool for concurrent Rust code. <https://github.com/tokio-rs/loom>
[^sieve]: Xudong Sun et al., "Automatic Reliability Testing for Cluster Management Controllers", OSDI 2022. <https://www.usenix.org/conference/osdi22/presentation/sun>
[^poc]: Harness at commit `107946e6` on branch `claude/jolly-galileo-1sgk0v`: [`crates/minkgw-controller/src/esr_model.rs`](https://github.com/minkgw/minkgw/blob/107946e60401f6ee59fb3e7b16995b6d07825ce1/crates/minkgw-controller/src/esr_model.rs).
[^gwstatus]: Gateway API v1.7.0, `RouteParentStatus.ControllerName`: "Controllers should ensure that entries to status populated with their ControllerName are cleaned up when they are no longer necessary." <https://github.com/kubernetes-sigs/gateway-api/blob/v1.7.0/apis/v1/shared_types.go#L489-L503>
[^fix]: Fix and regression test `reconcile_gateway_being_deleted_tells_its_dependents` at commit [`42fa5ed1`](https://github.com/minkgw/minkgw/commit/42fa5ed1888b1daad626d44a789e531ca108d5ba).
[^uidprefix]: Found in review of [minkgw/minkgw#53](https://github.com/minkgw/minkgw/pull/53): with UIDs `gateways-gw-1` and `gateways-gw-2`, both incarnations provisioned `minkgw-gw-gateways`. The regression tests are `recreated_gateway_provisions_the_same_objects_whatever_its_predecessor_provisioned` and `cold_start_never_reuses_the_uid_of_a_model_created_object`.
[^uidkey]: Found in review of [minkgw/minkgw#55](https://github.com/minkgw/minkgw/pull/55): with UIDs that left out the namespace, `infra/gw` and `other/gw` both got `00000001-gateways-gw`, and deleting `infra/gw` collected a Deployment owned by `other/gw`. The regression test is `deleting_an_object_never_collects_children_of_a_same_named_object_elsewhere`.
