# MIP-0004: Verification of the Dataplane

- **MIP:** 0004
- **Title:** Verification of the Dataplane
- **Status:** Draft
- **Created:** 2026-12-20
- **Affected Components:** `minkgw-dataplane-core`, `minkgw-dataplane`, `minkgw-controller`, proposed test library `minkgw-model-check`, CI
- **Schema Impact:** None. No changes to the wire protocol, CRDs or Helm values.

---

## 1. What should the dataplane guarantee?

[MIP-0003](mip-0003-verification.md) asks whether the controller settles on the right configuration. This proposal starts when one Gateway's dataplane receives a `CompiledConfig`. It asks three questions.

1. **What did we install and acknowledge?** After a lost report or rollback, the next reconnect must advertise the correct identity and policy digests, including when it must withhold the ACK. Once the listener manager starts and transient failures stop, the listeners for the current configuration must become available without another publication.
2. **What did each request observe?** A request can wait for authorization while a new configuration arrives. Its route, backend pool and TLS policy must still agree. The sequence of calls it made matters even if its final HTTP status is correct.
3. **What happens after a failure?** A listener must recover when its port becomes available. A cancelled request must release its resources. Two workers finishing together must respect the same pool limits as one worker.

**Proposal.** Explore small, finite sets of event orders against the Rust implementation. Start with the listener manager, then the config receiver and request path. Replay selected traces through the real Rama adapter. Keep the first required checks in `cargo test` with **zero vendored code**. Section 6 gives a separate, optional path for checking private HTTP/2 transitions.

The scope of an exhaustive result is one named scenario, its inputs, scheduling points and dependency assumptions. Existing pipeline tests, Gateway API conformance, load tests and real socket tests remain necessary. TLS negotiation and cryptographic operations are trusted dependencies here.

## 2. First case — a port that never comes back

The [listener manager](../crates/minkgw-dataplane-core/src/l4_proxy.rs) wakes once a second. It reconciles sockets when the config `Arc` changes or a tracked task finishes. A failed *first* bind creates no handle. The loop still records `last_cfg = Some(cfg)`.

| Step | Desired | Tracked handles | What the next tick sees |
|---|---|---|---|
| Publish a listener | TCP 8000 | None | New config |
| Bind fails once | TCP 8000 | None | Same config, no dead handle |
| Port becomes available | TCP 8000 | None | Same config, no dead handle |
| Tick again | TCP 8000 | None | Same state repeats |

A test that publishes a second config to trigger recovery misses this case. A failed rebind of a **dead** handle also behaves differently because the finished handle can still trigger another pass. Exercise both cases for TCP and UDP.

### 2.1 A bounded experiment

The experiment modelled the branch conditions in [`run_l4_proxy` at `e260cc0`](https://github.com/minkgw/minkgw/blob/e260cc0c5a2659cf716e422456f310d29c5c2384/crates/minkgw-dataplane-core/src/l4_proxy.rs#L853-L960). It started with the manager running and used one TCP socket and one UDP socket, up to two config publications, one failed bind and one task death. A tick completes a whole pass. A healthy tick is always possible, including after the last fault.

| Condition for running a pass | Reachable states | Edges | Wrong steady states |
|---|---:|---:|---:|
| Config changed or a handle finished | 148 | 344 | 12 |
| Also run when a desired handle is missing | 155 | 375 | 0 |
| Also run when a retry flag records a failed bind in the last pass | 187 | 431 | 0 |

The last two rows are independent changes to the first row. In all 187 states of the flag model, both variants agreed on whether to run a pass. Removing the flag from the state keys and deduplicating the resulting labelled edges reproduced all 375 edges of the second model. This comparison covers only the stated bounds.

**Reproducing the trace in Rust is the first implementation task.** The experiment treats abort as immediate and cannot establish when the OS releases a socket.

<details>
<summary>State and transition rules for reproducing the counts</summary>

Use two-bit sets `W` (wanted), `H` (handles) and `D` (dead handles). Start with all three empty, `changed = true` and budgets `(publish, fail, die) = (2, 1, 1)`. Explore breadth first, including budgets in the key. Count each enabled labelled transition, including a self-loop.

- **Publish** any of the four desired sets, even the same one in a new `Arc`. Replace `W`, set `changed` and spend one publication.
- **Die** on any one member of `H − D`. Add it to `D` and spend one death.
- **Tick** with no fault. If the pass condition is false, leave the state alone. Otherwise set `H = W`, clear `D` and clear `changed`.
- **Tick with failure** when the pass runs and the fault budget remains. Choose one `p` in `W − (H − D)`. Keep its previous handle and death bits. Set every other handle bit to its desired value, clear all other death bits, clear `changed` and spend one failure.

Count a wrong steady state when a fault-free tick leaves the entire state unchanged and `H − D ≠ W`. The first row runs a pass when `changed` or `D ≠ ∅`. The second row adds `W − H ≠ ∅` to that condition.

For the third row add one Boolean `retry` to the key, initially false. Run a pass when `changed`, `D ≠ ∅` or `retry`. A completed pass sets `retry` to whether **any** bind failed. A successful bind later in the same pass cannot clear an earlier failure. Publish, die and skipped ticks preserve the bit. Include publications that remove a failed port before the retry.

</details>

### 2.2 First implementation

Extract one iteration of `run_l4_proxy`. Keep the decision to skip a pass, removal of obsolete handles, bind results and update of `last_cfg` in production code. Supply a real or scripted implementation of bind, task completion and abort. Drive the **same iteration** from the loop and from the test. A test that calls only `desired_l4_ports` cannot exercise the failing branch.

Check the live set against a table of expected sockets supplied by the scenario. Include equal TCP and UDP port numbers, port zero, and TCP ports 8081 and 9090 reserved for health and metrics. Exercise a publication that removes a port while a retry is outstanding. Model delayed socket release separately and replay the original trace with a loopback socket held by the test, then released without another publication.

If reproduced, add the regression test and implement the third row of Section 2.1. Accumulate failures across both TCP and UDP in a local flag, then replace `retry` once at the end of the pass. On retry, read the latest desired sets. A removed port must never be rebound from a saved failure list. This keeps the one-second interval and avoids rebuilding both port sets on healthy, unchanged ticks.

### 2.3 Delayed socket release in the deep tier

Removing a handle and freeing its socket can happen on different ticks. For example, a [UDP reply pump](../crates/minkgw-dataplane-core/src/udp_proxy.rs) holds its own `Arc<UdpSocket>` until cancellation finishes. Start with a running manager, a bound UDP port and one live session. Keep TCP bound on the same port number to check that the transports remain independent.

Run the scenario once for each fixed release delay (0, 1 or 2 ticks). On abort, remove the live handle immediately. Release immediately for zero. Otherwise store the remaining tick count in `held[(transport, port)]` in the state key. A bind while held returns `AddrInUse`. In the retry variant this sets `retry` just like an external failure. It consumes no external fault budget and cannot restart the countdown. At the end of every tick, even a skipped pass, decrement only entries held at the start of that tick. Release at zero. There is no separate wait step.

With a one-tick delay, publish a config removing UDP and tick. Re-add the UDP port and tick again. The bind must fail on the old socket, which is released at the end of that tick. **The first tick after release must bind the port without another publication.** Require this trace with no injected failures.

As a separate model check, start the manager empty as in Section 2.1. Allow up to three publications of any desired set, including the initial request for the sockets, and no task deaths or injected failures. With immediate release, both the original and retry rules had zero wrong steady states. With a delay of one or two ticks, the original rule had **five wrong steady states at each delay**. The retry rule had zero and bound each still-wanted port on the first tick after release. These bounds model cancellation delay only. They give no OS timing guarantee.

## 3. How the checks work

Add `crates/minkgw-model-check` as a fifth [workspace](../Cargo.toml) member with `publish = false` and `version.workspace = true`. The controller and both dataplane crates take it only as a path dev-dependency. Neither binary links it in production. The controller's [`esr_model`](../crates/minkgw-controller/src/lib.rs) is private to its test build, so extract the reusable routines from its [checker](../crates/minkgw-controller/src/esr_model/checker.rs) into the library. Leave the Kubernetes scheduler, API server and fresh-cluster oracle in the controller.

Share the graph representation, strongly connected components (SCCs), shortest paths and cycle witnesses. Parameterize edge effects by `E` and accept `forbidden_at_rest: Fn(&E) -> bool`. The controller adapter keeps its string observables and oracle, uses the existing `mutated_server` bit as its predicate result and retains its verdicts and diagnostics. The listener adapter flags a bind or abort at rest. Section 3.2 defines its progress check separately.

Gate each `dp_model` module and its private hooks with `#[cfg(all(test, not(coverage)))]`, matching the controller. Use `#![cfg(not(coverage))]` at the helper library root to exclude its graph checks from coverage too. Add `unexpected_cfgs = { level = "warn", check-cfg = ['cfg(coverage)'] }` under `[lints.rust]` in both dataplane manifests and the helper, following the [controller manifest](../crates/minkgw-controller/Cargo.toml). The normal serial test job runs these checks. Ordinary regression tests stay in [coverage](../.cargo/config.toml) with the existing 85% line gate.

### 3.1 Safety on every transition

For each reachable state, enumerate every enabled input, worker step and timer. Run one transition and check its emitted effects **before** merging equivalent successor states. For example, a denied request that already sent a mirror has failed even if a later transition drops all evidence of the send. Track that obligation in a small per-request monitor.

Use breadth-first search and store a parent and step for each state. A failure prints a shortest prefix, the violating effect, expected and observed values, and a cycle if relevant. A scenario must also reach its intended branches. An authorization test in which every request misses its route is inconclusive.

| Part of a scenario | What the harness supplies |
|---|---|
| Initial state | Cold start or a specified warm state, synthetic config messages, peers and expected outcomes |
| Environment actions | Finite budgets for publications, disconnects, new requests, externally injected bind failures, peer failures and cancellations |
| System actions | One production decision, a visible store, a worker checkpoint, a timer firing or an I/O completion |
| State key | Remaining budgets, config identities and sharing, per-worker phase and saved reads, ordered queues, pool membership and cursors, timers, socket release countdowns, leases and monitor state |
| Observable | The specific decision, effect, resource count or stable projection the property constrains |

Use structural equality after hashing. Assign small IDs to allocations, preserving aliasing and `Arc::ptr_eq`. Equal contents in a fresh allocation can wake the listener manager. Two snapshots can share one endpoint pool. Keep both distinctions. Advance time to a finite set of instants just before, at and after each deadline. Preserve remaining durations and ties. Once no deadline is pending, an uneventful tick can return to the same state. Never merge states on the HTTP response alone.

For tiny scenarios, cross-check the state key against an unmerged enumeration to the same depth. States with equal keys must have the same enabled actions, emitted effects and successor keys for each action.

Start with cloneable synchronous decisions. For an async operation, replay its input prefix from a clean fixture to the next controlled suspension point. Require the same enabled steps and effects on replay. If hidden state can change future behaviour, keep distinct prefixes under an explicit step bound and report only bounded safety for that run. Do not infer convergence from a truncated tree.

#### Inputs to control on replay

- Pass the Gateway namespace and name, node ID, gRPC TLS settings, readiness grace, TCP idle period (`L4_IDLE_TIMEOUT_SECS`), UDP idle period and auth timeout as fixture data. Parse environment variables once at the production boundary. Use `Readiness::new`, `Sessions::new` and `ExtAuthzClient::with_timeout` in tests. Never mutate the process environment between steps.
- Give each fixture a private Prometheus registry or unregistered collectors. Separate construction of the client pool's counters from global registration in `Pool::new`. Read any asserted counters from that fixture, and exclude process-wide totals from state equality.
- Script external bind faults on free sockets by `(transport, port)` with a queue per socket. The desired sets already iterate in sorted order. For `evict_oldest`, enumerate all targets tied for the oldest timestamp and record the chosen key. Inject that choice only among tied candidates in the test. A randomized `DashMap` iteration order must never decide replay.
- Record timer registration and wakeups as separate steps. In particular, drive the task spawned by `Outliers::eject` until it has armed its sleep before advancing time in an expiry test. Finish or cancel all fixture tasks before replay. Section 4.4 covers clocks and sampling.

### 3.2 Progress after inputs stop

Construct the full reachable graph first. Then remove environment edges **from every reachable state**, including states with unused fault budget. This asks what happens if the environment stops changing right there. For a running listener manager, remove ticks with an externally injected bind failure. Keep all other ticks as system edges, including failed binds caused by `held` in Section 2.3. Assume the loop continues to tick and a free socket binds successfully once external faults stop. A permanent port conflict is a separate safety case with no recovery deadline.

For the running manager, let `good` mean that the live sockets equal the expected sockets and no old socket is awaiting release. From every reachable state, **every continuation of system ticks must eventually reach `good` and stay there**. With a tick always enabled and a finite graph, a counterexample is a reachable system cycle containing a bad state. Even a cycle with an exit to a good state fails if it can repeat forever.

Use a dataplane-specific verdict over the shared graph routines. Check every cyclic system SCC, including singletons with a self-loop. A bad member gives a counterexample. Print a path to that member and a cycle through it. Also fail a bad terminal state or a resting cycle with forbidden socket effects. A timer self-loop with the correct live set and no socket changes is legal.

The controller already [rejects cycles with an exit in check 1A](https://github.com/minkgw/minkgw/blob/e260cc0c5a2659cf716e422456f310d29c5c2384/crates/minkgw-controller/src/esr_model/checker.rs#L239-L266). Its later check of closed components serves a different purpose. The listener graph in Section 2.1 has one system successor per state, so every cycle is closed. Test branching graphs separately. A repeatable bad retry loop with an exit fails. A loop of good states with a harmless exit and no forbidden effects satisfies the listener property, even though the controller's termination rule would reject it.

For requests, check completion only when every outstanding wait has a scripted completion, cancellation or finite deadline and each ready worker is scheduled. Encode those assumptions as a bounded schedule, for example one turn per ready worker per round in every possible order. An unbounded peer stall with no deadline carries no completion claim.

### 3.3 Independent expectations

Compare a settled routing table with a fresh install of the last accepted slice to catch leftover entries. Compare **only** history-independent fields. Round-robin positions, active ejections, existing UDP sessions, held snapshots and the disconnect timestamp have their own history-dependent rules. A clean install also runs the same compiler-facing code, so hand-written expectations for listener selection, namespace, policy and effects are still required.

## 4. Receiver and request properties

### 4.1 Keep serving, bookkeeping and reporting distinct

Extract the per-message logic from [`stream_from_client`](../crates/minkgw-dataplane-core/src/config_receiver.rs). Feed it a scripted transport and keep `apply_decision`, validation, capability checks, `apply_config` and construction of reconnect requests in the tested path. Record the installed snapshot, `AppliedConfig.live_*`, the identity and digests advertised on reconnect, outgoing reports and readiness independently. A report attempt can fail after publication.

| Input at the current capability level | Expected effect |
|---|---|
| Version zero or incompatible schema major | Skip before publication. Preserve the previous identity. |
| Nonzero fingerprint | Compare with the live fingerprint. Equal fingerprints mean heartbeat. A different fingerprint for supported content triggers an apply even at a lower version. |
| Legacy fingerprint zero | An older version is stale. The same nonzero version is a heartbeat. An applied legacy message sends no `ReportApplied` RPC. |
| Validation warning or `validate_config` error | Continue through the capability checks under the current warning policy. |
| Unsupported enforce policy or invalid policy | Retain the installed config, reset `AppliedConfig` including the live identity and withhold the report. |
| Unsupported external auth with otherwise supported policy | Install the fail-closed snapshot, track its live identity, clear the advertised identity and digests, and skip `mark_configured` for this message. |
| Unsupported audit only, with supported auth | Apply, advertise the default enforce digest and leave the audit digest empty. |
| Supported update, failed report | Keep the installed state and advertise the applied identity on reconnect. |

Use distinct nonzero fingerprints and a supported A. Drive **A → B → reconnect → A** twice. With unsupported auth in B, the middle request sees B's fail-closed behaviour. With unsupported enforcement in B, it still sees A. Both reconnects must carry zero version and fingerprint and empty digests. Both final A messages must be applied. Also send B twice in the unsupported-auth case. The second B must leave the snapshot allocation unchanged. Check the actual reconnect payload and a probe request after each step. A heartbeat alone must never make a cold dataplane ready.

Use [`Readiness::is_ready_at`](../crates/minkgw-dataplane-core/src/readiness.rs) to check cold start, first successful configuration, repeated disconnects, reconnect and drain. Repeated failed reconnects preserve the first disconnect instant. A positive grace period expires at equality. Zero means unbounded after configuration. Draining overrides every other readiness state.

#### Phase 2 property — acknowledged listeners eventually bind

An ACK reports installation and the supported policy digests. The receiver can send `ReportApplied` before the first bind. At [startup](../crates/minkgw-dataplane-core/src/bootstrap.rs), the listener manager starts only after `mark_configured`. The pod can therefore be ready and the controller's [fingerprint check](../crates/minkgw-controller/src/store.rs) for `Programmed` can pass while a port is missing. This proposal permits that transient gap and keeps the existing ACK timing.

For each nonzero fingerprint F in a report or reconnect request, take the expected `(transport, port)` pairs from the fixture for F. Schedule each enabled startup poll or listener tick independently of any pending report RPC. While F remains installed and the listener manager is running, **the live listener set must eventually equal F's expected set and stay equal** under Section 3.2. A newer installation supersedes the old obligation. In the running phase, Phase 1 applies to every installed snapshot, including one whose ACK is withheld.

Require a trace that acknowledges F, becomes ready, fails the first bind on TCP 8000 and then frees the port without a new config. The next fault-free pass must bind it. A permanently missing listener fails even if readiness and the ACK stay unchanged. Repeat with a lost report and F advertised on reconnect.

#### Startup gate

Extract the polling decision from `bootstrap()` so production and the harness use the same startup gate. Record the startup phase (`waiting`, `running` or `exited`), `config_received`, first-config deadline, receiver status and any pending report with its RPC deadline in the Phase 2 state key. While waiting, drive the 100 ms polls with explicit logical time. Check `config_received` first and start the manager exactly once when set. Otherwise exit on `now > deadline` or a finished receiver, in that order. Only `running` enables listener ticks.

- **Cold pod.** Deliver only a snapshot with unsupported external auth and a desired TCP port. Keep the receiver alive. `apply_config` publishes the port, but this path skips `mark_configured`. Expect no ACK, no readiness, no bind attempts and no Gateway listeners. At exactly `FIRST_CONFIG_TIMEOUT` (60 s) the pod is still waiting. At the first poll past it, `bootstrap()` returns an error and the [binary](../crates/minkgw-dataplane/src/main.rs) exits with status 1.
- **Warm pod.** First install a supported config with a different port and observe the manager start. Then deliver the same unsupported-auth snapshot as in the cold case. The ACK is withheld again, but the running manager must converge to the new port set.

**First report near the startup deadline.** At 59 s, install the first supported snapshot with a nonzero fingerprint and a free TCP port. Have the controller receive `ReportApplied` immediately and hold the reply. The receiver waits up to 5 s before calling `mark_configured()`. In both traces the poll at 60 s must still see `config_received = false` and keep waiting. Vary only the order of events around the next scripted poll at 60.1 s.

- **Poll first.** Keep the RPC pending. The startup deadline has passed, so the process exits without a bind even though the controller saw the report.
- **Reply first.** Release the reply and run `mark_configured()` just before the poll. The poll sees `config_received = true` before checking the deadline. Expect one manager start and a successful bind on its first tick.

### 4.2 One snapshot per HTTP request

Pause request R after [`ProxyService::handle`](../crates/minkgw-dataplane/src/rama/proxy.rs) loads snapshot A and before listener auth completes. Publish B with the same host and path but a different endpoint and policy. Resume R, then start S. Assert that R uses A's route, pool identity, backend TLS settings and mirror configuration and S uses B's. Repeat with an unchanged backend group so pool reuse is required. Mutable endpoint availability can change within the selected pool.

`apply_config` publishes certificate material conditionally, then the separate LB map, HTTP `ProxySnapshot` and `L4Config` through distinct stores. Allow a reader between stores in the publication scenario. Record which generation each reader actually loaded. The single-snapshot assertion covers HTTP request maps. A prior TLS handshake, a raw TCP lookup and the listener manager each have their own observation point. Check their settled results independently and make no global atomic cutover claim.

### 4.3 From a plan to observable effects

Exercise [`resolve_listener` and `plan_request_with_listener`](../crates/minkgw-dataplane-core/src/plan.rs) using `RequestFacts`. Run the same fixtures against the core's `http::HeaderMap` and the Rama `RequestHeaders` and `HeaderSink` implementations. Capture ordered calls at the auth client, mirror dispatcher and upstream send boundary. Include status, target, relevant header values, body chunks and trailers in the expected trace.

| Scenario | Required observation |
|---|---|
| Exact and wildcard listeners on one port | The most specific claiming listener wins. A route miss cannot fall through to a different listener. A misdirected TLS request returns 421 before auth. |
| Pre-routing auth mutates a routing header | The route match sees the updated header within the original listener. A denial ends the chain. |
| Route auth with a mirror or redirect | No primary send or deferred mirror occurs before an allow. A denial suppresses both and cannot emit a successful redirect. Cover CORS preflight separately. |
| Two namespaces contain the same Service name and port | A qualified backend selects only its own pool and TLS entry. An invalid backend TLS entry yields the configured error path without a plaintext attempt. |
| Retry after connect failure, reset or selected response status | At most `1 + max_retries` sends. Streaming bodies get one attempt. Retrying a reset requires an idempotent method. Replay buffered bytes and trailers exactly. |
| Slow authorization, retry and slow response body | The post-routing request deadline is shared. `attempt_timeout` takes the tighter remaining limit and expires at equality. Receiving headers does not grant a fresh body budget. |

### 4.4 One clock for deadlines

Use Tokio's monotonic clock for decisions driven by Tokio timers. Preserve existing `std::time::Instant` arguments by reading `tokio::time::Instant::now().into_std()` at the decision sites. Keep the existing `from_std` conversions at `timeout_at`. This needs no clock trait on the hot path.

- Use that read for request and attempt deadlines in `proxy.rs`, [auth deadlines and channel age](../crates/minkgw-dataplane-core/src/ext_authz.rs), ejection records, idle connection age and UDP activity. Replace `std::time::Instant::elapsed()` in those decisions with the difference from the same Tokio clock. Pass the resulting instant into `attempt_timeout`, which already takes `now`.
- For raw TCP, initialize `start` in [`copy_bidirectional_idle`](../crates/minkgw-dataplane-core/src/l4_proxy.rs) from the same clock. In both `pump` directions use `now.saturating_duration_since(start)` to record shared activity in milliseconds and to compute time since that activity when a read times out. With time paused, complete a write in one direction just before the other direction's timeout. The quiet direction's first wake must leave the session open. With both directions then quiet, require `TimedOut` on the first timeout wake where `since_last >= idle`.
- Outside the runtime, pass explicit timestamps to synchronous decisions such as the startup gate, `mark_disconnected_at` and `is_ready_at`. Keep wall time separate. Supply `SystemTime` to the receiver's timestamp writes (including a `mark_configured_at` helper) and to `build_check_request` in `ext_authz.rs`. Production reads the wall clock. Tests use a fixed epoch plus logical elapsed time, checking both `last_config_time` in Unix seconds and `CheckRequest.attributes.request.time` in the captured auth trace. Exclude logging and latency measurements from replay equality.
- Add `tokio = { workspace = true, features = ["test-util"] }` under `[dev-dependencies]` in [the adapter](../crates/minkgw-dataplane/Cargo.toml), as in [core](../crates/minkgw-dataplane-core/Cargo.toml). Verify the adapter package alone so another member cannot mask a missing feature.

For scripted I/O, use a current-thread runtime with `start_paused = true`. Tokio advances paused time automatically when idle. Keep the driver runnable until it observes each checkpoint, advance explicitly to the next boundary, then wait for the expected wakeup. Detect an unexpected clock jump as a replay mismatch. Run loopback, real socket handoff and shutdown tests on real time with a wall-clock timeout.

#### Selection inputs

The adapter builds core as a regular dependency, so it cannot use the [router's test-only `reset_weight_counter`](../crates/minkgw-dataplane-core/src/router.rs). Expose public generic variants of `plan_request_with_listener` and `fire_mirrors` in the normal core build. Keep the existing functions as wrappers. Pass one mutable choice provider from the adapter's request handler through planning and forwarding. Use it for weighted selection, immediate mirrors in the planner and deferred mirrors in `forward_inner` after route auth allows.

The production provider returns the worker's current counter before a wrapping increment and draws random rolls on demand. Core still computes the weighted interval and calls `should_mirror_with_roll` for fractional samples. Consume no counter value for empty or zero-total lists and no roll for deterministic sampling. The adapter fixture supplies scripted positions and rolls at these same call sites. Include the script cursors in the state key and reject unexpected draws. Record dispatches before spawning mirror tasks.

Replay each script twice on the same worker with fresh fixtures. With weights `[1, 1]`, position 1 must select the second backend. A 50% mirror must dispatch at 0.25 and skip at 0.50. For the sampled request, expect mirror dispatch then primary send. With route auth, require an allow first, followed by those same two calls. A denial consumes no deferred roll and suppresses both sends. Compare the selected backend, consumed choices and ordered effects across runs. Also enumerate interval boundaries and a zero-weight entry.

## 5. Concurrent workers and connection lifetimes

### 5.1 Two small schedules worth testing

The following experiments split each of two workers into a read and an update. There are six orders that preserve each worker's program order. In four orders both reads precede either update.

| Operation | Initial state and steps | Result in those four orders |
|---|---|---|
| [Eject an endpoint](../crates/minkgw-dataplane-core/src/outlier.rs) | Two distinct ready endpoints in one [pool](../crates/minkgw-dataplane-core/src/pool.rs). Each worker reads `ready_count() == 2`, then disables its own endpoint. | Zero ready endpoints before any timer fires. |
| [Return an HTTP/1 connection](../crates/minkgw-dataplane/src/rama/client.rs) | 1,023 idle connections across several targets. Two workers each see room below 1,024, then each inserts into a different non-full target and increments the count. | 1,025 idle connections after both returns. |

Making each guard and update indivisible in these models eliminates all four failing orders in each case. These results identify candidate schedules. They give neither a probability of failure nor a reproduction against the threaded Rust implementation.

Give each test instance of `Outliers` and the HTTP/1 client `Pool` an optional checkpoint. Compile both the field and the call only under `#[cfg(all(test, not(coverage)))]`. Leave it unset for other instances. Pause `eject` after the ready-count check and before entering the endpoint map. Pause `put` after the budget check and before acquiring the target shard. Neither worker holds a map guard while waiting.

Build the HTTP/1 connections with `block_on` around the async `conn()` helper before the rendezvous. Use two scoped OS threads and a coordinator outside Tokio. Each worker enters the same current-thread runtime with `Handle::enter` before calling the synchronous function, so `tokio::spawn` in `eject` has a runtime. Each worker signals its checkpoint and waits for its own release. The coordinator waits for both reads, releases both workers and joins them. Bound the rendezvous with a wall-clock timeout and release both on failure. For `eject`, leave the runtime undriven until after the assertions so re-enable tasks cannot run early. No runtime worker blocks on a barrier.

Keep endpoint membership fixed and assert that at least one endpoint remains ready. For returns, choose targets with room under the per-target cap of 256. After both operations finish, assert that `idle_total` equals the sum of shard lengths and stays at or below 1,024.

Also start `put` at 1,024 with exactly one expired entry. Pause A after its sweep frees that slot, before insertion. Let B take the slot on another target and finish, then resume A. Both targets have room. Repeat with no expired entries so A frees the slot through `evict_oldest`. Check the same count and limit after both returns.

If confirmed, try a per-pool conditional disable and a permit reserved before inserting an idle connection. Use the same atomic reservation on the fast path and after either eviction path. Pause A before that reservation in the two eviction tests. If B wins the slot, A must drop the return or evict and retry the reservation. Check permit release on rejection, checkout, sweep and eviction. Keep checkpoints outside any new critical section and rerun the tests. Benchmark contention before choosing a fix. For a small extracted synchronization primitive, a [Loom](https://docs.rs/loom/) test can explore memory orderings using its instrumented primitives. The barrier tests alone cover selected schedules.

### 5.2 Replay against Rama without vendoring

Extend the existing `TestIo` in [`rama/client.rs`](../crates/minkgw-dataplane/src/rama/client.rs). It already wraps `tokio::io::duplex` and implements `AsyncRead`, `AsyncWrite` and `ExtensionsRef`. Split the dial from the handshake so the production [HTTP/1][h1] and [HTTP/2][h2] builders and connection drivers can run over this stream. Use a `Send + Unpin + 'static` wrapper for both. Script the peer to split writes, hold a read, send trailers, close or reset. Drive two exchanges with distinct payloads so the test can detect a response delivered to the wrong request.

| Boundary | Assertion |
|---|---|
| Response headers, body pending, end of stream, body error or early drop | [`GuardedBody`][guard] holds the lease while pending and releases it exactly once on completion, error or drop. Check whether the connection may be reused separately. |
| Cancel a send after request headers and before response headers | HTTP/1 closes the connection. HTTP/2 resets only the cancelled stream. Require the same-connection trace below. |
| Drop a partially read HTTP/1 body, then issue another request | Observe the next exchange on the wire. It must never consume the previous response's remaining bytes. Allow a fresh connection. |
| Upgrade or change target | A successful upgrade transfers ownership to the byte streams. Reuse requires the same `(addr, tls, tls_key, h2)` and a usable sender. HTTP/2 connections never enter the HTTP/1 idle queues. |
| [Drain](../crates/minkgw-dataplane/src/rama/serve.rs) | After cancellation, the handoff loop must exit even with an open, empty input channel. In-flight work may finish within the drain limit. An idle keep-alive must not pin shutdown. Test the timeout path too. |

Two `Upstream::send` calls to one target can dial twice. `h2_pick` requests a dial until the set reaches 32 connections, then rotates through them. Extract the part of `send` after lease acquisition and drive it with two HTTP/2 leases sharing one `Arc<Conn>` from a single `TestIo` handshake. Set `reusable = false` on both as in the HTTP/2 lease path. Each send clones the shared sender.

1. Withhold both responses. Require the peer to see request `HEADERS` for two distinct paths on different stream IDs on that one transport. Without this witness the test is inconclusive.
2. Drop the first send future while it awaits response headers. Require the peer to observe `RST_STREAM(CANCEL)` on that request's stream.
3. Respond to the sibling on the original transport. Check its full payload and `END_STREAM`. Fail on an early connection close, sibling reset or redial.

Keep a loopback test for real socket handoff, ALPN and shutdown. [Rama's executor][exec] spawns Tokio tasks. A scripted peer controls wire events but leaves internal task scheduling to Tokio. Record these runs as integration tests.

For [UDP](../crates/minkgw-dataplane-core/src/udp_proxy.rs), use two peers and a session cap of one. A live peer keeps its chosen backend across a reload. Traffic in either direction refreshes activity. A dead or expired session releases its slot on reap, and the next new session uses the current config.

## 6. How much Rama to vendor

[The core](../crates/minkgw-dataplane-core/Cargo.toml) has no direct Rama dependency. [The adapter](../crates/minkgw-dataplane/Cargo.toml) selects `rama` with `http-full`, `rustls` and `ring`. [`Cargo.lock`](../Cargo.lock) contains 33 packages named `rama` or `rama-*`, including optional dependencies. That count says little about which source a proof needs to inspect.

| Question | Code under test | Source copied into minkgw |
|---|---|---|
| Did minkgw choose and execute the right action? | Core and adapter, with scripted external effects | None |
| What happens on the wire or when a body is dropped? | Locked registry crates through public APIs | None |
| Does an internal HTTP/2 window transition match its arithmetic contract? | The unchanged private transition in a separate verification crate | One Rust file plus license notices |
| Do multiple private stream queues agree after cancellation? | Instrumented `rama-http-core` in an isolated workspace, only if public replay cannot answer the question | At most one crate under this proposal |

### 6.1 Optional one-file experiment

Rama 0.4.0 exposes `h2::proto` under `unstable`, but [`streams`][proto] remains private. For a first bounded arithmetic check, copy only [`flow_control.rs`][flow] from the pinned `rama-http-core` release. The file at the linked revision is 8,517 bytes. Load it unchanged with `include!` under `crate::h2::proto::streams::flow_control`. Put the harness inside the visibility boundary. Supply the parent definitions `WindowSize = u32` and `MAX_WINDOW_SIZE = (1 << 31) - 1` from [`proto/mod.rs`][proto]. Pin `rama-core` and `rama-http-types` to `=0.4.0` for `rama_core::telemetry::tracing` and `rama_http_types::proto::h2::frame::Reason`. Their transitive dependencies stay in the registry.

Start with a signed `i64` reference model and bounded sequences of initial window changes, capacity assignment, DATA and WINDOW_UPDATE. Constrain inputs to the [HTTP/2 rules][rfc] and the caller's preconditions. In particular, a SETTINGS reduction can leave a negative stream window. Its usable credit is zero until restored. For example, a window of 10 with 8 bytes sent has 2 left. Reducing the initial size from 10 to 5 leaves −3. An increment of 4 then permits exactly 1 byte. A valid send consumes credit once. An increment beyond the maximum must report a flow-control error. Cover zero, one, the maximum and recovery from negative credit.

Run concrete vectors first, then evaluate [Kani](https://model-checking.github.io/kani/) on the same file. Record assumptions, unwind bounds and coverage witnesses. Require successful unwinding checks. A tool limitation or an unreachable test precondition leaves the result inconclusive. Check values against the independent model after each operation. This check would cover local arithmetic only. Scheduling DATA across connection and stream windows requires the callers.

### 6.2 Provenance and isolation

If private access is justified, use a separate `verification/rama/` workspace with its own lockfile and an explicit CI job. Keep it out of the release dependency graph.

1. Take the version and registry checksum from the root lockfile. For `rama-http-core 0.4.0` the archive SHA-256 is `bd832563002979754e619537a0d5861b1f1c8dfb505b71c314ccd781b2697324`. Verify the archive before extracting a file. Record its path, upstream revision and file checksum. Compare the copied bytes and parent definitions with that release in CI.
2. Preserve Rama's [MIT][mit] and [Apache-2.0][apache] licenses and the [original h2 notice][h2license]. Include all applicable third-party notices if the scope grows.
3. If a trace needs private stream state, replace the one-file copy with the published crate and its normalized manifest. Apply `[patch.crates-io]` only at the verification workspace root. Keep hooks in a reviewed, feature-gated patch over pristine sources. Verify the resolved source with `cargo tree` and replay identical wire traces with the stock and instrumented builds.
4. On any relevant lockfile change, fail the verification job on drift. Recheck features and assumptions, rerun both suites and review the upstream diff before updating the pin. Check advisories for both workspaces. Remove the copy when a public API suffices.

There is no production feature change in this design. Trimming `http-full` is a separate build experiment. It gates the [`rama::http::server` re-export][server] used by [the binary](../crates/minkgw-dataplane/src/rama/mod.rs). Measure the resolved graph with `cargo tree --locked -p minkgw-dataplane -e features` before proposing any change.

## 7. Implementation and CI gates

Land each phase independently. The following bounds and time budgets are proposed starting points. Measure them in the repository's [CI configuration](../.github/workflows/ci-checks.yml) before making them required.

| Phase | First scenarios | Evidence required to advance |
|---|---|---|
| 1. Listener recovery | The two-socket world in Section 2 and a real bind failure | Reproduce the failure or explain any difference from the model. Check the retry flag across removal and partial success. In the deep tier, rebind on the first tick after release. Restoring the faulty skip condition must produce the missing-port trace. |
| 2. Config and readiness | Two fingerprints, a legacy message, up to three deliveries, one reconnect, one delayed or failed report, one failed bind and one drain across focused scenarios | Both rollback traces pass. A repeated unsupported-auth message catches a comparison against the advertised identity. With unsupported auth, a cold pod times out without binding and a warm pod follows the new ports. Exercise both orders of the report reply and the first poll past the startup deadline. An acknowledged listener recovers without a new publication, including after reconnect. |
| 3. Request effects | Two snapshots, two requests, two backends, one mirror, one retry and one cancellation, split into focused scenarios | Reload during auth, denial, retry and deadline boundaries all have witnesses. Replay weighted and fractional mirror choices twice on one worker. Moving a deferred mirror ahead of auth fails the trace check. |
| 4. Worker and transport tests | Two-worker schedules including both eviction paths, two HTTP/2 streams on one connection, one UDP session and drain | Report Rust reproductions separately from model results. Check the idle cap, guard release, stream reset and sibling completion without a redial. |
| 5. Optional protocol internals | One private property with a documented reason public replay cannot observe it | Reproducible pinned source, an independent oracle, passing boundary vectors and a comparison with the registry build. |

**Fast tier.** Run the smallest complete worlds, checker tests and deliberate mutations in the normal serial workspace test job. Target under 30 seconds of added wall time for the dataplane checks combined. Require deterministic replay and complete searches within the declared bounds. Preserve the controller's checker tests and exact outcomes. Test the dataplane verdict on a correct timer loop, a missing listener with a self-loop, both good and bad loops with exits and a bad effect that leads to an already visited state.

**Deep tier.** Run larger budgets, the bounded release delays in Section 2.3, simultaneous faults, worker schedules and protocol replays in a separate scheduled or manually triggered job. Start advisory. Publish the commit, scenario, bounds, states, edges, runtime and verdict. Keep any optional model-checking toolchain out of normal builds.

**Failure handling.** Distinguish a counterexample from an incomplete search. A state cap, timeout or divergent replay fails a required check as `INCONCLUSIVE`. Print a replayable sequence of synthetic IDs and events, excluding credential material, real request bodies and user headers. Minimize a failing trace, turn it into a focused regression test and keep the scenario after the fix.

Once the proposed `dp_model` modules land, run the two suites locally with these commands.

```sh
cargo test --locked -p minkgw-dataplane-core dp_model -- --test-threads=1
cargo test --locked -p minkgw-dataplane dp_model -- --test-threads=1
```

## 8. Decisions for review

- **Start with listener recovery.** The entire failure fits in one port, one fault and an unchanged config. It exercises progress, state identity and replay before adding the HTTP runtime.
- **Treat the idle connection limits as hard bounds in the first tests.** If the pod-wide limit is intended as a soft target, specify the allowed overshoot and the event that restores the target before weakening the assertion.
- **Defer private Rama checks until a concrete property needs them.** The public adapter tests and all core checks can ship independently. This proposal adds no vendored files.

[h1]: https://github.com/plabayo/rama/blob/e588bafbf58afe5cf2ef8a26735bec563e518344/rama-http-core/src/client/conn/http1.rs
[h2]: https://github.com/plabayo/rama/blob/e588bafbf58afe5cf2ef8a26735bec563e518344/rama-http-core/src/client/conn/http2.rs
[guard]: https://github.com/plabayo/rama/blob/e588bafbf58afe5cf2ef8a26735bec563e518344/rama-http-types/src/body/guarded.rs
[exec]: https://github.com/plabayo/rama/blob/e588bafbf58afe5cf2ef8a26735bec563e518344/rama-core/src/rt/executor.rs
[proto]: https://github.com/plabayo/rama/blob/e588bafbf58afe5cf2ef8a26735bec563e518344/rama-http-core/src/h2/proto/mod.rs
[flow]: https://github.com/plabayo/rama/blob/e588bafbf58afe5cf2ef8a26735bec563e518344/rama-http-core/src/h2/proto/streams/flow_control.rs
[mit]: https://github.com/plabayo/rama/blob/e588bafbf58afe5cf2ef8a26735bec563e518344/LICENSE-MIT
[apache]: https://github.com/plabayo/rama/blob/e588bafbf58afe5cf2ef8a26735bec563e518344/LICENSE-APACHE
[h2license]: https://github.com/plabayo/rama/blob/e588bafbf58afe5cf2ef8a26735bec563e518344/docs/thirdparty/fork/licenses/h2
[server]: https://github.com/plabayo/rama/blob/e588bafbf58afe5cf2ef8a26735bec563e518344/src/http/mod.rs
[rfc]: https://www.rfc-editor.org/rfc/rfc9113.html#section-6.9
