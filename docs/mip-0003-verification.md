# MIP-0003: Verification of the Controller Reconciliation Loop

- **MIP:** 0003
- **Title:** Verification of the Controller Reconciliation Loop
- **Status:** Draft
- **Created:** 2026-12-14
- **Affected Components:** `minkgw-controller` (tests, plus small structural seams in `reconcilers/gateway.rs`, `registry.rs`, and `main.rs`), `.github/workflows`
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
- **Time is read directly.** The compile loop (`COMPILE_QUIET`, `COMPILE_DEBOUNCE`), the Programmed grace period (`PROGRAMMED_GRACE`), and the address probe (`ADDRESS_PROBE_INTERVAL`) read the clock in place. A test cannot choose when a deadline passes relative to other steps.

### Gap 4: Assumptions About Dependencies Are Unwritten
- The controller relies on specific behaviour of the API server and of `kube-runtime`: per-kind watch ordering, `resourceVersion` conflicts, how a finalizer splits a delete into two notifications, garbage collection of owned objects, and the deduplication of pending reconciles.
- These assumptions are not recorded anywhere. #49 was a wrong assumption of this type (that a delete arrives as one notification).

### Gap 5: Leader Election Is Tested by Scenario Only
- [`leader_election.rs`](../crates/minkgw-controller/src/leader_election.rs) implements Lease-based election with fencing (MIP-0001). Its tests replay chosen timelines against a mocked Lease.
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
- **Replacement of unit or conformance tests.** This is an additional tier. The zero-regressions policy still requires a unit test for every bug fix, including bugs this tier finds.

---

## 2. Verification Approach

### 2.1 Options Considered

| Option | What it would give | Assessment |
|:---|:---|:---|
| **Deductive proof (Verus, Anvil)** | A machine-checked proof of eventually stable reconciliation for all worlds[^anvil]. | Rejected. Anvil verifies controllers written in Verus against its own state-machine API and its own model of the API server[^anvilrepo]. The minkgw controller is about 19,500 lines of non-test Rust built on `kube-runtime`, `tokio`, and `DashMap`. Adopting Anvil means rewriting the controller, not annotating it. |
| **Kani (bounded proofs of Rust code)** | Proofs of panic freedom and arithmetic bounds for all inputs up to a size. | Narrow use only. A harness for `static_address_conflict_backoff` verified bounds and monotonicity for every `u32` in 0.14 s. A symmetry harness for `hostname_matches` produced no verdict in 10 minutes for strings of at most 3 bytes. Kani does not support the async runtime or concurrency that the loop is made of[^kani]. |
| **Hand-written model (TLA+, P, SPIN)** | Exhaustive checking of a specification of the controller[^kivi]. | Rejected for the reconcile loop. The model is a second implementation that drifts from the code. #49 was a difference between two near-identical branches, which a hand-written model would have abstracted into one. Kept as an option for leader election (Section 7, Phase 5), where the protocol is small and stable. |
| **Schedule exploration of threads (Shuttle, loom)** | Random or exhaustive interleavings at synchronisation points[^shuttle][^loom]. | Not sufficient alone. These tools control scheduling only at their own primitives. `DashMap`, `tokio::sync::broadcast`, and the kube client are not instrumented. They also do not model the API server, which is where the interesting nondeterminism comes from. |
| **Fault injection against a real cluster (Sieve)** | Bugs found by perturbing what a controller observes on a live API server[^sieve]. | Complementary, not chosen as the first tier. It needs a cluster per run, takes minutes per schedule, and samples schedules instead of enumerating them. |
| **Bounded model checking of the real reconcilers (chosen)** | Every interleaving of a small world, executed against production code, with a modelled API server and scheduler. | Chosen. It needs no new toolchain, checks the code that ships, and found a real bug at the smallest bound. Its limits are the bound and the fidelity of the model (Section 5). |

### 2.2 Property: Eventually Stable Reconciliation

The property is the one Anvil names *eventually stable reconciliation* (ESR)[^anvil], restated for a bounded search:

> Once the cluster stops changing, every schedule of the controller's own steps ends in the same place, and that place is what a controller started fresh on the same cluster would compute.

Three definitions make this checkable.

- **Observable.** The part of the state that must agree: a canonical dump of every `ConfigStore` map plus the status of the objects in the model's API server. Fields that legitimately differ between runs (`resourceVersion`, `managedFields`, `lastTransitionTime`) are removed first.
- **Resting place.** A set of states that the controller can reach and never leave. In graph terms it is a bottom strongly connected component of the transition graph. A resting place may contain several states when a timed requeue keeps firing without changing anything.
- **Oracle.** For each resting place, a fresh controller is started on the same API server contents and run until it rests. Its observable is the expected value.

The check passes when every resting place has exactly one observable and that observable equals the oracle's.

```mermaid
flowchart TD
    A["Initial state<br/>(empty or settled world)"] --> B["Depth-first search<br/>over all enabled steps"]
    B --> C["Transition graph<br/>(states keyed by 128-bit digest)"]
    C --> D["Strongly connected components<br/>(Tarjan)"]
    D --> E{"For each bottom component:<br/>one observable?"}
    E -- "no" --> F["Fail: livelock or<br/>schedule-dependent result"]
    E -- "yes" --> G["Run a fresh controller<br/>on the same cluster contents"]
    G --> H{"Observable equals<br/>fresh controller?"}
    H -- "yes" --> I["Resting place converges"]
    H -- "no" --> J["Fail: print shortest trace<br/>(breadth-first search)"]
```

### 2.3 What the Oracle Does and Does Not Establish

The oracle detects **history dependence**: the controller ended in a state that depends on the order of past events. Missed events, lost updates, and stale store entries all have this shape, and #49 is one of them.

The oracle does not detect a result that is wrong but consistent. If a fresh controller and a long-running controller agree on a wrong status, the check passes. One such case was observed during the study. After any Gateway delete, an attached route keeps its `status.parents` entry with `Accepted=True`, because route reconcilers return before writing status when no parent is known. A fresh controller does the same. Whether this is intended is a product question (recorded in #49), and catching it needs an explicit declarative property (Section 7, Phase 4).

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
| `User(action)` | Create or delete the Gateway, route, or Service. Includes delete under a finalizer. | User budget remains and the action applies. |
| `Finalize` | The API server removes an object whose finalizer has been cleared, and garbage-collects objects it owns. | An object carries `deletionTimestamp`. |
| `Watch(kind)` | Deliver the oldest undelivered watch event of one kind to that kind's reflector and enqueue the key. Applies the spec-change filter of `registry::spec_changes`. | That kind's stream is non-empty. |
| `Bus(kind)` | Deliver pending store events to one controller through the real `triggers` function and enqueue the resulting keys. | That controller has pending events. |
| `Reconcile(kind, key)` | Run the real reconcile function for one key to completion, then apply the result as `registry` does (evict on not-found, timed requeue on error or `Action::requeue`). | The key is pending. |
| `Timer(kind, key)` | A timed requeue comes due. | Nothing else is enabled. |

### 3.3 Dependency Contract

This table is the written form of Gap 4. Each row is an assumption that the harness encodes. A reviewer should challenge any row that does not match production behaviour.

| Dependency | Modelled behaviour | Not modelled |
|:---|:---|:---|
| **API server: storage** | Objects as JSON, a global `resourceVersion` counter, `409 Conflict` on a stale `resourceVersion`, `409 AlreadyExists` on a duplicate create, `404` on a missing object. | Admission, defaulting, CRD schema validation, API errors and timeouts. |
| **API server: apply** | Server-side apply is a deep merge of the applied document. | Field ownership, managed-field conflicts, forced apply semantics. |
| **API server: watch** | One ordered stream per kind. Streams of different kinds are independent. | Disconnects, relists, bookmarks, `410 Gone`. |
| **API server: deletion** | A delete under a finalizer is an update that sets `deletionTimestamp`, followed later by removal. Owned objects are removed in the same step as the owner. | Background versus foreground ordering among dependents, orphaning. |
| **`kube-runtime` scheduler** | A set of pending keys per kind (duplicates collapse). A key absent from the reflector yields `ObjectNotFound`. | Concurrent reconciles of different keys, backoff timing, relist on restart. |
| **Reconcile execution** | One reconcile runs to completion as a single step. | Interleavings at `.await` points and between threads inside the store. |
| **Event bus** | Every subscriber receives every event, in order. Delivery to different subscribers is independent. | Overflow of the broadcast channel. Production handles `Lagged` by reconciling every object of the kind. |
| **Time** | A timed requeue fires only when no other step is enabled. | Deadlines that pass in the middle of other activity (`PROGRAMMED_GRACE`, compile debounce). |
| **Cluster network** | None. | Address assignment for the provisioned Service and the TCP reachability probe. |
| **User** | At most `budget` actions, at any point in the schedule. | Spec edits, label changes, concurrent writers such as other controllers. |

### 3.4 Exploration

- **State.** The model API server, the per-kind scheduler state, and a deep copy of the `ConfigStore`. A state is identified by a 128-bit digest of its canonical form.
- **Search.** Depth-first with an explicit stack. Each step forks the state, applies the step, and records the edge. Breadth-first search was tried first and exhausted memory, because the frontier holds full states.
- **Runtime.** A single-threaded `tokio` runtime with paused time. No sleeps, no real network, no ports.
- **Counterexample.** When a resting place fails, a breadth-first pass over the recorded graph yields the shortest path from the initial state. The failure message prints the steps, the observable reached, and the oracle's observable.
- **Bound.** The world is fixed (one Gateway with a TCP listener, one TCPRoute, one backend Service). The user budget is the tunable bound, set with `MODEL_BUDGET`. A hard cap of 12 million states stops a run that would not finish.

---

## 4. Proof-of-Concept Results

The harness is 1,315 lines in one test module[^poc]. All numbers below were measured on the proof-of-concept branch.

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

| Start | User budget | States | Transitions | Resting places | Result | Time (debug) | Time (optimised) |
|:---|:---:|---:|---:|:---:|:---|---:|---:|
| Empty cluster | 1 | 73 | 167 | 4 | All converge | not measured | not measured |
| Settled world | 1 | 1,385 | 4,164 | 5 | All converge | about 8 s | 1.1 s |
| Empty cluster | 2 | 40,268 | 141,669 | 10 | All converge | 250 s | about 38 s |
| Settled world | 2 | over 1.5 million | not completed | not completed | **No verdict** (stopped after about 22 minutes) | | |
| Empty cluster | 3 | over 500,000 | not completed | not completed | **No verdict** (stopped) | | |

Two conclusions follow.

- **The smallest bound is already useful.** The bug appeared at budget 1. This matches the common experience with model checking that most defects have short counterexamples.
- **The search does not scale by raising the budget.** Each extra user action multiplied the state count by a factor between 30 and more than 1,000. Wider coverage must come from more small scenarios and from state-space reduction, not from a larger bound on one scenario.

---

## 5. Abstraction-Gap & Failure-Mode Matrix

A passing run means: for this world, this budget, and this model, every schedule converges to the fresh-controller result. The table lists what can still go wrong and how this proposal addresses it.

| Gap | A bug that would be missed | Mitigation |
|:---|:---|:---|
| **Atomic reconcile** | Two reconciles that interleave at an `.await` and overwrite each other's store entry. | Phase 4 splits reconcile at API calls so each call is a step. Until then, rely on `kube-runtime` never running two reconciles of the same object at once, and on review. |
| **Thread-level races in the store** | A torn read across two `DashMap` entries. | Out of scope for this tier. Candidate for a Shuttle or loom test of `ConfigStore` in isolation. |
| **Apply is a deep merge** | A field that server-side apply would not remove, or an ownership conflict with another manager. | Phase 5 replays selected traces against a real API server. |
| **No API errors** | Wrong recovery after a failed status patch or apply (the `ERROR_REQUEUE` path). | Phase 2 adds a bounded fault budget: the model may fail one request with a retryable error. |
| **No watch restart** | State that is wrong after a relist or a controller restart with a warm cluster. | The oracle already runs a cold start on every resting place. Phase 2 adds a `Restart` step for the mid-flight case. |
| **Time is coarse** | A decision that depends on a deadline passing between two specific steps. | Phase 3 injects a clock so deadlines become explicit steps. |
| **Bounded world** | A bug that needs two Gateways, two routes, or more than `budget` user actions. | More scenarios (Phase 2). No completeness claim is made beyond the bound. |
| **History-independence oracle** | A status that is wrong in the same way for every schedule. | Declarative properties (Phase 4). Conformance tests remain the reference for required status. |
| **Model drift** | The model encodes behaviour that the API server or `kube-runtime` no longer has. | The dependency contract (Section 3.3) is reviewed on every `kube` upgrade. Phase 5 cross-checks traces against a real cluster. |
| **Harness bug** | A check that passes because the model disables too much. | A mutation check in CI: revert the fix for #49 behind a test-only switch and require the search to fail with the known trace length. |

---

## 6. CI Integration & Developer Workflow

### 6.1 Tiers

| Tier | When | Scope | Budget for wall time |
|:---|:---|:---|:---|
| **Fast** | Every pull request, inside the existing `cargo test --workspace` step | Every scenario at user budget 1 | Under 30 s added in the debug profile across all scenarios |
| **Deep** | Nightly on `main`, optimised profile | Selected scenarios at `MODEL_BUDGET=2` | Under 15 minutes |
| **Mutation** | Nightly | Known-bad variants must fail (Section 5, last row) | Under 2 minutes |

The fast tier needs no workflow change, because the scenarios are ordinary `#[test]` functions. The deep and mutation tiers add one scheduled job. A scenario that cannot finish inside its tier's limit is split or moved, never silently capped: reaching the state cap is a test failure, not a pass.

### 6.2 Reading a Failure

A failing scenario prints three things: the shortest sequence of steps, the observable the controller rested on, and the observable of a fresh controller. Following the zero-regressions policy, the fix for any such failure starts with a unit test that replays the relevant steps against the reconcilers directly, as was done for #49.

### 6.3 Adding a Kind or Scenario

A new scenario supplies the objects of its world, its user actions, and the kinds involved. Per kind, the harness needs the reconcile entry point, the trigger function, and the eviction hook. After Phase 3 these three come from the same table that `main.rs` uses, so a new controller cannot be wired in production without also being available to the model.

---

## 7. Phased Implementation & Verification Plan

| Phase | Scope | Key Verification |
|:---|:---|:---|
| **0. Proof of concept (done, on a branch)** | Harness for Gateway, TCPRoute, and Service. Fix for #49 with its unit test. | Search fails on `main` with the 10-step trace and passes with the fix. `cargo fmt`, `cargo clippy -D warnings`, and the full workspace test suite pass on the branch. |
| **1. Land the tier** | Merge the fix and the harness. Split the harness into a small module tree (model API server, scheduler, explorer, scenarios). Add the mutation check for #49. Add the nightly job. | Fast tier adds under 30 s to the test step. The mutation check fails in the expected way. |
| **2. Widen the world** | Scenarios for HTTPRoute with hostname intersection, ListenerSet, ReferenceGrant with a cross-namespace backend, Secret with a TLS listener, BackendTLSPolicy with a ConfigMap, and Namespace label selection. Add the `Restart` step and a bounded API fault budget. | Each scenario converges at budget 1 from the empty and the settled start. Any counterexample is filed as an issue and fixed test-first. |
| **3. Seams in production code** | Move the trigger and eviction wiring from `main.rs` into the library as one table used by both the binary and the harness. Split Gateway reconcile into a synchronous planning function (store writes, desired objects, status) and an applying function. Inject a clock into the compile loop and the Programmed grace logic. | No behaviour change: conformance report unchanged for all five profiles. The harness no longer restates any wiring. New unit tests call the Gateway planning function directly. |
| **4. Stronger properties and a larger reach** | Declarative properties that do not depend on the oracle (for example: no store entry refers to a parent that is absent from the store, and the compiled config equals the compile of a fresh store). Treat each API call inside a reconcile as a step. State-space reduction for steps that commute. | A seeded defect for each property is detected. Settled world at budget 2 completes inside the deep tier. |
| **5. Protocol and fidelity** | A model of Lease-based leader election with two controllers and bounded clock drift, checked for mutual exclusion of the acting leader. Replay of selected model traces against a real API server (k3d) to compare observables. | The election model reproduces the timelines of the existing scenario tests and finds no violation at the chosen bound. Replayed traces match the model's observables, or each difference is recorded in Section 3.3. |

Phases 1 and 2 need no change to production code beyond bug fixes. Phase 3 is the first phase that restructures production code, and it is justified on its own by Gap 3. Phases 4 and 5 are independent of each other.

---

## 8. Open Design Questions

1. **Status cleanup after parent deletion.** Should a route drop the `status.parents` entry written by this controller when its Gateway is deleted? The answer decides whether Phase 4 adds a property for it. It is tracked in #49.
2. **Where the harness lives.** A `#[cfg(test)]` module can reach private items, which the proof of concept uses. A separate `minkgw-controller-model` crate would keep build times of the main test binary down but needs a wider `pub(crate)` surface or a test feature. This draft assumes the module form until build time becomes a problem.
3. **Shape of the Gateway split (Phase 3).** A pure planning function is the cleanest seam, but provisioning reads back live objects (existing Service addresses, replacement state). The alternative is to keep one function and make every API call go through a trait the model can interleave. The first is simpler to test, the second changes less code.
4. **Election model tool (Phase 5).** Reuse the explorer with two controller instances and a modelled clock, or write the protocol in TLA+. The explorer checks the real code but must model time carefully. TLA+ is the standard tool for this class of property but is a second artefact to maintain.
5. **Required check or advisory.** This draft makes the fast tier a required check from Phase 1. If the harness produces false alarms in practice, the alternative is an advisory period of fixed length first.
6. **State-space reduction (Phase 4).** Partial-order reduction needs a sound independence relation between steps. Watch deliveries of different kinds look independent, but both write the pending sets that `Bus` steps read. The relation must be derived carefully or checked by comparing reduced and full searches on small bounds.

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
[^fix]: Fix and regression test `reconcile_gateway_being_deleted_tells_its_dependents` at commit [`42fa5ed1`](https://github.com/minkgw/minkgw/commit/42fa5ed1888b1daad626d44a789e531ca108d5ba).
