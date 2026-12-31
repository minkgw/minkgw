# MIP-0004: Verification of the Dataplane

- **MIP:** 0004
- **Title:** Verification of the Dataplane
- **Status:** Implemented
- **Created:** 2026-12-20
- **Affected Components:** `minkgw-dataplane-core`, `minkgw-dataplane`, `minkgw-controller`, `minkgw-types`, proposed test library `minkgw-model-check`, CI
- **Schema Impact:** Phase 2 raised the config stream schema to `5.0.0` for strict handling of empty client CA lists and malformed HTTPS certificates. Reuse the existing protobuf fields. CRDs and Helm values stay unchanged.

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

Check the live set against a table of expected sockets supplied by the scenario. Exercise equal TCP and UDP port numbers and port zero. Test the raw port filters separately from the controller's admission decision in Section 4.1. Remove a port while a retry is outstanding. Replay the original trace with a loopback socket held by the test, then released without another publication.

If reproduced, add the regression test and implement the third row of Section 2.1. Accumulate failures across both TCP and UDP in a local flag, then replace `retry` once at the end of the pass. On retry, read the latest desired sets. A removed port must never be rebound from a saved failure list. This keeps the one-second interval and avoids rebuilding both port sets on healthy, unchanged ticks.

### 2.3 Delayed socket release in the deep tier

Removing a handle and freeing its socket can happen on different ticks. For example, a [UDP reply pump](../crates/minkgw-dataplane-core/src/udp_proxy.rs) holds its own `Arc<UdpSocket>` until cancellation finishes. Start with a running manager, a bound UDP port and one live session. Keep TCP bound on the same port number to check that the transports remain independent.

Run the scenario once for each fixed release delay (0, 1 or 2 ticks). On abort, remove the live handle immediately. Release immediately for zero. Otherwise store the remaining tick count in `held[(transport, port)]` in the state key. A bind while held returns `AddrInUse`. In the retry variant this sets `retry` just like an external failure. It consumes no external fault budget and cannot restart the countdown. At the end of every tick, even a skipped pass, decrement only entries held at the start of that tick. Release at zero. There is no separate wait step.

With a one-tick delay, publish a config removing UDP and tick. Re-add the UDP port and tick again. The bind must fail on the old socket, which is released at the end of that tick. **The first tick after release must bind the port without another publication.** Require this trace with no injected failures.

As a separate model check, start the manager empty as in Section 2.1. Allow up to three publications of any desired set, including the initial request for the sockets, and no task deaths or injected failures. With immediate release, both the original and retry rules had zero wrong steady states. With a delay of one or two ticks, the original rule had **five wrong steady states at each delay**. The retry rule had zero and bound each still-wanted port on the first tick after release. These bounds model cancellation delay only. They give no OS timing guarantee.

## 3. How the checks work

Add `crates/minkgw-model-check` as a fifth [workspace](../Cargo.toml) member with `publish = false` and `version.workspace = true`. The controller and both dataplane crates take it only as a path dev-dependency. Neither binary links it in production. Use the [controller checker at `6f2ac56`](https://github.com/minkgw/minkgw/blob/6f2ac56bb7d5afa2074065e158c806c90cdff866/crates/minkgw-controller/src/esr_model/checker.rs#L284-L489) as a reference. Take the regression baseline from the controller revision being extracted.

- **Shared library.** Move the graph types (`CheckGraph<E>`, `CheckNode<E>` and `CheckEdge<E>`), strongly connected component (SCC) and shortest path routines, and helpers that return indexed paths and cycles. Preserve node IDs, outgoing edge order, labels, system and timer flags, and `sleep_blocked`. Parameterize effects by `E` and take `forbidden_at_rest: Fn(&E) -> bool`. Return `(source node, outgoing edge index)` pairs for each path or cycle. Two edges with the same label can replay different steps.
- **Controller.** Keep `check_abstract_graph_with_properties`, its observable, oracle and resting-property callbacks, and its `(resting, outcome, witnesses)` result in the controller. Preserve `BadWitness` variants for cycles, writes, observable drift and resting violations. Keep the [explorer](../crates/minkgw-controller/src/esr_model/explorer.rs), sleep-set reduction, Kubernetes simulation, fresh-cluster comparisons, graph conversion and [full-model replay](https://github.com/minkgw/minkgw/blob/6f2ac56bb7d5afa2074065e158c806c90cdff866/crates/minkgw-controller/src/esr_model/checker.rs#L565-L634) there. Preserve the rule that a closed component containing any `sleep_blocked` node is skipped in the resting check. A pruned branch gives no evidence of rest.
- **Dataplane.** Start with unreduced searches and `sleep_blocked = false` throughout. Flag binds and aborts at rest and use the progress rule in Section 3.2. Never count a pruned state as a terminal state in a complete search.

**Controller regression check.** Use the controller’s current rule for forbidden effects at rest in both graph conversion and replay. Pass the Boolean result to the shared checker with `forbidden_at_rest = |forbidden| *forbidden`. At `6f2ac56` the rule is `mutated_server`. After [#75](https://github.com/minkgw/minkgw/pull/75), preserve `e.mutated_server || edge_writes_status(&e.writes)`. A redundant status patch can leave the resource version unchanged.

Before moving code, save controller outcomes, resting counts and witnesses. After extraction, compare them against the corresponding baseline for each reduction mode and replay every reported violation against the full model. Include a blocked component, a failing resting property and two equally labelled edges where only the second causes a violation. Run [`mutation_redundant_gateway_status_rewrite_fails`](../crates/minkgw-controller/src/esr_model/scenarios.rs) before and after extraction. Require `WRITE LOOP` for the repeated Gateway status patch in both full and reduced searches.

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

The controller already [rejects cycles with an exit in check 1A](https://github.com/minkgw/minkgw/blob/6f2ac56bb7d5afa2074065e158c806c90cdff866/crates/minkgw-controller/src/esr_model/checker.rs#L328-L357). Its later check of closed components serves a different purpose. The listener graph in Section 2.1 has one system successor per state, so every cycle is closed. Test branching graphs separately. A repeatable bad retry loop with an exit fails. A loop of good states with a harmless exit and no forbidden effects satisfies the listener property, even though the controller's termination rule would reject it.

For requests, check completion only when every outstanding wait has a scripted completion, cancellation or finite deadline and each ready worker is scheduled. Encode those assumptions as a bounded schedule, for example one turn per ready worker per round in every possible order. An unbounded peer stall with no deadline carries no completion claim.

### 3.3 Independent expectations

Compare the settled routing table, active frontend certificates and client validation policy on each HTTPS port with a fresh install of the last applied slice. An empty certificate set is a valid result. Compare synthetic server certificate identities, host mappings, explicit denials and default selection. Treat a generated bootstrap certificate as a distinct role. Derive each port's required validation mode from the Gateway fixture before resolving CA references. Check the mode and trusted client CA identities in the compiled slice and on **both** pods. The two installs can agree while both omit a required verifier.

Keep separate history-dependent checks for TLS configuration reuse (Section 4.2), round-robin positions (Section 4.5), active ejections and UDP sessions (Section 5), held snapshots and disconnect times. Use independent fixture expectations for listeners, namespaces, policy and effects.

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
| Supported update, failed report | Keep the installed state and advertise the applied identity on reconnect. Send the report again with backoff until it succeeds or the identity is replaced or withdrawn, also after a reconnect, where the controller may have had no room to record the claim. |

Use distinct nonzero fingerprints and a supported A. Drive **A → B → reconnect → A** twice. With unsupported auth in B, the middle request sees B's fail-closed behaviour. With unsupported enforcement in B, it still sees A. Both reconnects must carry zero version and fingerprint and empty digests. Both final A messages must be applied. Also send B twice in the unsupported-auth case. The second B must leave the snapshot allocation unchanged. Check the actual reconnect payload and a probe request after each step. A heartbeat alone must never make a cold dataplane ready.

Use [`Readiness::is_ready_at`](../crates/minkgw-dataplane-core/src/readiness.rs) to check cold start, first successful configuration, repeated disconnects, reconnect and drain. Repeated failed reconnects preserve the first disconnect instant. A positive grace period expires at equality. Zero means unbounded after configuration. Draining overrides every other readiness state.

#### Phase 2 property — acknowledged listeners eventually bind

An ACK reports installation and the supported policy digests. The receiver can send `ReportApplied` before the first bind. At [startup](../crates/minkgw-dataplane-core/src/bootstrap.rs), the listener manager starts only after `mark_configured`. The pod can therefore be ready and the controller's [fingerprint check](../crates/minkgw-controller/src/store.rs) for `Programmed` can pass while a port is missing. This proposal permits that transient gap for socket binding. Section 4.2 requires the frontend TLS policy to be installed before the report, even on a cold pod.

For each nonzero fingerprint F in a report or reconnect request, take the expected `(transport, port)` pairs from the fixture for F. Schedule each enabled startup poll or listener tick independently of any pending report RPC. While F remains installed and the listener manager is running, **the live listener set must eventually equal F's expected set and stay equal** under Section 3.2. A newer installation supersedes the old obligation. In the running phase, Phase 1 applies to every installed snapshot, including one whose ACK is withheld.

Require a trace that acknowledges F, becomes ready, fails the first bind on TCP 8000 and then frees the port without a new config. The next fault-free pass must bind it. A permanently missing listener fails even if readiness and the ACK stay unchanged. Repeat with a lost report and F advertised on reconnect.

#### Reserved listener ports

The [Gateway](../crates/minkgw-controller/src/reconcilers/gateway.rs) and [ListenerSet](../crates/minkgw-controller/src/reconcilers/listener_set.rs) reconcilers compute listener conditions separately. Today the [Service](../crates/minkgw-controller/src/reconcilers/provisioner.rs) omits 8081 and 9090 for both transports. The raw TCP filter also excludes them, but the UDP filter admits them. Use the same reserved-port rule in both reconcilers and check status, compiled listeners, Service ports and bound sockets independently.

Pair each reserved listener with a valid sibling on 8000. Run HTTP, HTTPS, TLS, TCP and UDP separately on a Gateway. Repeat HTTP, HTTPS, TLS and TCP with both listeners in an attached ListenerSet whose parent permits attachment and has no conflicting ports. Use valid references so the port is the only reason for rejection. ListenerSets currently reject UDP as `UnsupportedProtocol`. Check that separately.

Read the per-listener conditions on the object that owns the listener. For each supported protocol, require `Accepted=False` with reason [`PortUnavailable`](https://github.com/kubernetes-sigs/gateway-api/blob/v1.7.1/apis/v1/gateway_types.go#L1718-L1724) and `Programmed=False` on the reserved listener. Omit it from the compiled slice and Service, including when a fail-closed auth rule would otherwise keep an unaccepted listener in the slice. The sibling must remain accepted, exposed and bound. Recheck both after the Gateway ACK. The reserved listener must stay rejected even when the ListenerSet as a whole is accepted. Check the health and metrics endpoints separately.

#### Startup gate

Extract the polling decision from `bootstrap()` so production and the harness use the same startup gate. Record the startup phase (`waiting`, `running` or `exited`), `config_received`, the installed TLS generation, active HTTPS ports, verifier choices, blocked hostnames and each pending socket’s handoff stage and saved L4 generation, first-config deadline, receiver status and any pending report with its RPC deadline in the Phase 2 state key. While waiting, drive the 100 ms polls with explicit logical time. Check `config_received` first and start the manager exactly once when set. Otherwise exit on `now > deadline` or a finished receiver, in that order. Only `running` enables listener ticks.

- **Cold pod.** Deliver only a snapshot with unsupported external auth and a desired TCP port. Keep the receiver alive. `apply_config` publishes the port, but this path skips `mark_configured`. Expect no ACK, no readiness, no bind attempts and no Gateway listeners. At exactly `FIRST_CONFIG_TIMEOUT` (60 s) the pod is still waiting. At the first poll past it, `bootstrap()` returns an error and the [binary](../crates/minkgw-dataplane/src/main.rs) exits with status 1.
- **Warm pod.** First install a supported config with a different port and observe the manager start. Then deliver the same unsupported-auth snapshot as in the cold case. The ACK is withheld again, but the running manager must converge to the new port set.

**First report near the startup deadline.** At 59 s, install the first supported snapshot with a nonzero fingerprint and a free TCP port. Have the controller receive `ReportApplied` immediately and hold the reply. The receiver waits up to 5 s before calling `mark_configured()`. In both traces the poll at 60 s must still see `config_received = false` and keep waiting. Vary only the order of events around the next scripted poll at 60.1 s.

- **Poll first.** Keep the RPC pending. The startup deadline has passed, so the process exits without a bind even though the controller saw the report.
- **Reply first.** Release the reply and run `mark_configured()` just before the poll. The poll sees `config_received = true` before checking the deadline. Expect one manager start and a successful bind on its first tick.

### 4.2 One snapshot per HTTP request

Pause request R after [`ProxyService::handle`](../crates/minkgw-dataplane/src/rama/proxy.rs) loads snapshot A and before listener auth completes. Publish B with the same host and path but a different endpoint and policy. Resume R, then start S. Assert that R uses A's route, pool identity, backend TLS settings and mirror configuration and S uses B's. Repeat with an unchanged backend group so pool reuse is required. Mutable endpoint availability can change within the selected pool.

Today `apply_config` publishes certificate material conditionally, then the separate LB map, HTTP `ProxySnapshot` and `L4Config` through distinct stores. Allow a reader between stores in the publication scenario. Record which generation each reader actually loaded. The single-snapshot assertion covers HTTP request maps. A prior TLS handshake, a raw TCP lookup and the listener manager each have their own observation point. Check their settled results independently and make no global atomic cutover claim.

#### Install frontend TLS before the first report

[Bootstrap](../crates/minkgw-dataplane-core/src/bootstrap.rs) calls `frontend_tls` only after `config_received`. The [receiver](../crates/minkgw-dataplane-core/src/config_receiver.rs) sets that flag in `mark_configured()` after the report attempt. Waiting for `frontend_tls` before reporting would therefore block startup.

1. Before starting the receiver, have `bootstrap()` create a bootstrap certificate and an empty `Arc<PortServerConfigs>`. Give `ProxyState` and the `FrontendTls` passed to [`PortTlsAcceptor`](../crates/minkgw-dataplane/src/rama/tls.rs) the same slot. Keep that handle across the startup gate.
2. Move installation from the background reload thread into `apply_config`. Remove the two empty-set checks described in [MIP-0002](mip-0002-ca.md). Group HTTPS listeners by port before extracting certificates. Extend [`build_port_configs`](../crates/minkgw-dataplane-core/src/tls.rs) to build a resolver and verifier together for every port in `L4Config.https_ports`, even when `TlsCertData.entries` is empty. When the inputs change, publish the rebuilt table with one `PortServerConfigs::store` before updating the applied identity or sending `ReportApplied`.
3. If the table itself cannot be installed, withhold the report and the new fingerprint on reconnect. Keep a cold pod’s startup gate closed. Handle a malformed certificate locally as described below. On success, follow Section 4.1. For a supported slice with a nonzero fingerprint, finish the report attempt before `mark_configured()` allows the listener manager to start.

**Port selection.** The table keys are exactly the active HTTPS ports. Allow the default configuration only when an entry explicitly permits clients without authentication because the port has no validation policy. For a protected port, install its `ServerConfig` or reject if its verifier is unavailable. Replace `PortTlsAcceptor`’s `Fixed` provider with one that holds the shared slot and the local port from `SocketInfo`. Load the table once in `DynamicConfigProvider::get_config` when processing the ClientHello. Reject before HTTP if the local port is unknown or absent from that table, even when L4 accepted the socket earlier.

#### When to reuse the TLS table

Compare the set of active HTTPS ports. For each port, compare the exact names, wildcards and unnamed listener, including which chain and key, denial or empty certificate set each uses. Also compare the fallback certificate, frontend TLS policy digests, client validation mode and CA bundles. Distinguish an absent policy from one with an empty CA list. Today `tls_entries_fingerprint` omits the port. A hash can speed up comparison, but require equality of the full inputs before reuse.

If all inputs match, reuse the installed table without rebuilding or storing it. Keep the same `Arc<ServerConfig>` handles and session caches. Apply and report the rest of the update as usual. Otherwise rebuild before ACK with fresh [resumption state](https://github.com/rustls/rustls/blob/v/0.23.49/rustls/src/server/server_conn.rs#L269-L292). Extend MIP-0002’s isolation rule to changes in client trust roots even when the crypto policy digests stay the same. Compare against the last successful install so a failed build cannot suppress a retry.

Run three independent updates on a warm pod with distinct nonzero fingerprints.

- **Endpoint only.** Replace the sole backend endpoint while keeping all TLS inputs fixed. Count controller calls to the certificate validator and signing key loader during compilation. Require zero of each. At ACK, use `Arc::ptr_eq` to confirm that each port kept its `ServerConfig`, `session_storage` and any enabled `ticketer`. Require a new request to reach the new endpoint.
- **Port move.** Move the only listener on P to an unused port Q. Keep the same name, certificate and key, with no client validation on either port. At ACK, pass a ClientHello through the provider and resolver for each local port. Require rejection on P and selection of the original certificate on Q. Verify the certificate on Q’s first fresh handshake after binding under Section 4.1. Repeat with Q already serving a second name and require a live handshake for the moved name to serve its certificate at ACK.
- **New port without a certificate.** Add an HTTPS port with no validation policy and no certificate. At ACK, require its own entry with the bootstrap certificate. Check the first handshake after binding with a client that trusts that certificate.

#### Removing the last frontend certificate

Start with an HTTPS listener for `localhost`, server certificate C for that name and `AllowValidOnly` backed by a fixture client CA. Verify that a fresh authenticated connection sees C. Remove the last server certificate through Secret deletion or ReferenceGrant withdrawal. Keep the port, hostname, route and client policy fixed. Run the update on the warm pod and give it to a cold pod as its first snapshot. **An empty server certificate set must preserve client validation on every port.**

Replace the exact, wildcard and default server mappings on removal. For an intentionally empty set, use the bootstrap certificate as the new default on active ports. Keep the required client verifiers in the same publication.

On the warm pod, delay reload and require client validation throughout. Retire C before reporting or advertising the new fingerprint. Bound the wait so withholding the ACK forever cannot pass. At ACK and again after reload settles, use fresh, non-resumed handshakes with the old hostname and with no SNI. Neither may serve C. This assertion excludes handshakes completed before removal.

Check the warm pod before, during and after removal. Check the cold pod from its first handshake. On each, require the server to reject a client without a certificate during the handshake and observe zero backend requests. Have the test client trust C and the fixture's bootstrap certificate so a server trust error cannot satisfy this check. While the client CA is present, a client with a valid certificate from that CA must reach the backend on both pods.

#### Cross-namespace certificate permission

For [#77](https://github.com/minkgw/minkgw/issues/77), require a matching ReferenceGrant before a listener can use a cross-namespace Secret or its cached validation result. Both the Gateway and ListenerSet reconcilers must omit unpermitted references from `ListenerState.tls_cert_refs`. Only the original `certificateRefs[0]` may supply the certificate. If it is forbidden, leave `tls_cert_refs` empty. Compacting the list would promote a later reference. The [compiler](../crates/minkgw-controller/src/compiler.rs) must recheck permission before reading the certificate for the listener or its routes. Use [`is_reference_allowed`](../crates/minkgw-controller/src/reconcilers/mod.rs) with the listener owner’s kind and namespace and the target Secret’s namespace and name. A grant to the parent Gateway does not authorize a ListenerSet.

Put the Gateway, an attached ListenerSet and a Secret containing a valid synthetic certificate C in three different namespaces. Give the ListenerSet an HTTPS listener for `localhost` on its own port, no client validation and a single reference to C unless specified otherwise. Configure a pre-routing `ExternalAuth` filter pointing to a Service in the listener owner’s namespace. Repeat each case with the Gateway owning the listener.

- **Never granted.** Start without a matching grant and with the auth Service missing. Reconcile the owner and compile.
- **Revoked.** Start with a matching grant and a working auth Service. Verify C on a fresh handshake and a successful backend request. Remove the auth Service and reconcile. Verify that the filter denies requests while the owner still holds the permitted reference. Revoke the grant. Compile immediately after [grant eviction](../crates/minkgw-controller/src/reconcilers/reference_grant.rs), before the owner reconciles, and again after reconciliation.
- **Revoked with a secondary.** Repeat the revoked case with `certificateRefs = [C, D]`. D is a different valid pair for `localhost` in the listener owner’s namespace. Verify that C is served first. Revoke only C’s grant and leave both Secrets and the reference order unchanged.

After reconciliation without permission, require `ResolvedRefs=False` with `RefNotPermitted`, `Programmed=False` and an empty `tls_cert_refs`. Inspect every compilation without permission, including the one with stale listener state, even if the fingerprint repeats. Both the full config and the scoped slice must retain the listener and its `fail_closed_invalid = true` filter, omit `tls_cert_ref` and contain neither C nor its private key. In the two-reference case, exclude D and its key from both outputs as well. Compare in memory without printing the material.

Replay each post-revocation slice independently on a pod still serving C, even if the two slices have the same fingerprint. For the never-granted case, start with a cold pod. At ACK, require the installed table to contain neither C nor D and to select the fixture’s bootstrap leaf for `localhost`. Once bound, verify that exact leaf on a fresh, non-resumed handshake and send a request with matching SNI and Host. Observe the [pre-routing filter](../crates/minkgw-dataplane-core/src/ext_authz.rs) return HTTP 500 with zero calls to auth or the backend. A missing listener, handshake failure or route miss cannot satisfy this check.

#### One malformed server certificate

Today `load_certified_key_from_pem` decodes the PEM blocks and loads the key independently. Use the same two checks when the controller receives new certificate material and when the dataplane loads a pair for HTTPS or TLSRoute termination.

1. Require a nonempty chain and successful decoding of every certificate block. Run `x509_parser::parse_x509_certificate` on **each** decoded DER value, including every intermediate. Reject parse errors and trailing bytes.
2. Load the signing key with the same provider on both sides. Compare the parsed leaf’s [`public_key().raw`](https://github.com/rusticata/x509-parser/blob/eead55b060c4de02a3f0ff4dc5e62bf84b79e12c/src/x509.rs#L222-L230) with the DER bytes from [`SigningKey::public_key()`](https://github.com/rustls/rustls/blob/v/0.23.49/rustls/src/crypto/signer.rs#L66-L70). Require the complete `SubjectPublicKeyInfo` (SPKI), including the algorithm identifier, to match byte for byte. Reject a load failure, a missing public key (`None`) or a mismatch.

**Compatibility.** Avoid [`CertifiedKey::keys_match()`](https://github.com/rustls/rustls/blob/v/0.23.49/rustls/src/crypto/signer.rs#L188-L200) here. It reparses the leaf through [webpki, which requires X.509 v3](https://github.com/rustls/webpki/blob/v/0.103.17/src/cert.rs#L258-L274). Test a v1 leaf with the hostname in its common name and a v3 leaf with a critical `certificatePolicies` extension. Use matching keys and a policy that permits both. First establish that the current release serves each leaf to a client with CA and hostname verification enabled. After the upgrade, require `ResolvedRefs=True`, the same leaf on a fresh handshake and a successful backend request from the same client.

**Controller validation.** In the [Secret reconciler](../crates/minkgw-controller/src/reconcilers/secret.rs), validate each TLS pair on insertion, even if the Secret arrives before its listener. Repeat only when `tls.crt` or `tls.key` changes after applying `stringData` overrides. Store success or failure alongside those bytes in the same [`SecretState`](../crates/minkgw-controller/src/store.rs) update before notifying the compiler. Cache only the result of the structural and key checks. Evict it with the Secret. Skip key loading for ConfigMaps and Secrets without a complete pair.

The [Gateway](../crates/minkgw-controller/src/reconcilers/gateway.rs) and [ListenerSet](../crates/minkgw-controller/src/reconcilers/listener_set.rs) reconcilers use that result for listener status. Check permission first and evaluate policy separately. Keep a permitted primary reference even on validation failure. The [compiler](../crates/minkgw-controller/src/compiler.rs) must read the verdict and bytes from one current entry, including when it runs before either listener reconciler. Treat an incomplete pair in a referenced Secret as invalid. For HTTPS, a missing Secret follows the removal rule above.

Share a Secret between two listeners. Count one validation on insertion, zero on a metadata update and one per change to either TLS field. Replace only the key with a mismatched one, then restore it. Check that both listeners see the failure and the repair. Require zero additional pair validations during listener reconciliation and compilation.

**ListenerSet status on Secret changes.** Today [`listener_sets_for`](../crates/minkgw-controller/src/triggers.rs) ignores `Event::Secret`. For each such event, return every matching ListenerSet once. Share the predicate from `gateway_references_listener_cert_secret` between Gateways and ListenerSets. Scan every listener’s `tls.certificateRefs` in the cached spec, even when the Secret is missing. Match core Secrets by name and namespace, defaulting to the listener owner’s namespace. Keep the grant check in reconciliation and compilation.

Attach two ListenerSets in different namespaces to a Gateway in a third namespace. Give each an HTTPS listener on a distinct port. One references its local Secret with the namespace omitted. The other names that same Secret explicitly with a valid grant. Include a control ListenerSet referencing the same name in a different namespace. Before each Secret change, drain pending work and confirm that the Gateway’s slice is acknowledged. ACK each changed slice within `PROGRAMMED_GRACE` so the Gateway stays programmed and no `Event::Programmed` masks a missed trigger.

Change only the Secret. Drive its watch through insertion, update or eviction. Deliver the resulting `Event::Secret` through the [controller scheduler](../crates/minkgw-controller/src/esr_model/scheduler.rs) and the production [ListenerSet trigger](../crates/minkgw-controller/src/descriptors.rs). Before either owner runs, check that this event alone queued exactly the two matching ListenerSets. Let the scheduler run those reconciliations without direct calls or a resync.

Check each listener’s persisted conditions after its reconciliation and again once the current slice is acknowledged.

- **Fault and repair.** In separate runs, start healthy and introduce each of the three faults in the HTTPS rotation trace below. Require `ResolvedRefs=False` with `InvalidCertificateRef` and `Programmed=False` before restoring the valid pair. After repair require `ResolvedRefs=True`, `Programmed=True` and the restored certificate on both ports.
- **Deletion.** Delete the Secret while both listeners are healthy. Require the same error conditions and the removal behaviour above on both ports.
- **Late arrival.** Reconcile both owners while the permitted Secret is missing. Verify the error conditions, then create the valid Secret. Require the same recovery as for repair.

Dropping `Event::Secret` from the ListenerSet trigger must fail these checks even if the compiler emits the right bytes.

**Compiler output for a malformed pair.** For a listener that otherwise qualifies, keep `Accepted=True` and preserve its port, hostname and route attachments. Omit [`Listener.tls_cert_ref`](../proto/minkgw/v1/config.proto). Derive the listener and all its route entries from the same Secret read so a rotation during compilation cannot mix revisions.

| Listener | `Listener.tls_cert_blocked` | Route output |
|---|---|---|
| HTTPS | `true` under schema 5 | Keep attached HTTP and gRPC routes. |
| TLS in `Terminate` mode | `false` | Retain every `TlsPassthroughRoute` with `tls_mode = "Terminate"`, empty `cert_pem` and `key_pem`, and `tls_cert_blocked = false`. Preserve the SNI names, port and backend. |

Preserve MIP-0002’s markers for an independent `enforce` violation. Leave `Passthrough` unchanged. Today [`evaluate_tls_crypto_policy_support`](../crates/minkgw-dataplane-core/src/config_receiver.rs) rejects the entire slice if either marker is set. Extend support only to the HTTPS listener marker once the receiver can enforce its denial. Keep the Section 4.1 checks for unsupported policies and markers.

**HTTPS denial.** Install an explicit denial for the port and hostname using MIP-0002’s SNI tombstone rule. Do the same if the receiver encounters malformed material directly on HTTPS. Replace the old key with the denial, even if all names are blocked. Install denials and healthy entries together and ACK the fingerprint.

**HTTPS name precedence.** Store certificates and denials in the same per-port lookup. Look up the exact SNI first, then a matching single-label wildcard, then the listener without a hostname. With no SNI, start at the unnamed listener. Stop at the first entry. Return its certificate or, for a denial, return `None` immediately without trying a less specific name. Only a lookup with no matching entry may use a fallback certificate.

Test the resolver in both listener orders. Check the selected name and result for each lookup.

| Denied entry | Healthy entry | Must serve the healthy certificate | Must deny |
|---|---|---|---|
| `a.example.com` | `*.example.com` | `b.example.com` | `a.example.com` |
| `*.example.com` | `b.example.com` | `b.example.com` | `a.example.com` |
| Unnamed listener | `b.example.com` | `b.example.com` | `a.example.com` and no SNI |
| `*.example.com` | Unnamed listener | `example.com` and no SNI | `a.example.com` |
| Unnamed listener | `*.example.com` | `b.example.com` | `example.com` and no SNI |

**HTTPS rotation trace.** Start with valid HTTPS names A and B on the same port and a plain HTTP listener on another. In separate runs, rotate B’s certificate while introducing one fault in A. Corrupt a later PEM block, encode invalid X.509 bytes in a well-formed PEM block for an intermediate, or pair the valid chain with another leaf’s valid signing key. Run both listener orders on warm and cold pods. Repeat with A in an attached ListenerSet. For fault and repair, verify that A’s Secret event queues its ListenerSet before processing any events from B.

- **Controller.** Compile before and after reconciliation. Both slices must retain A with `tls_cert_blocked = true`, no `tls_cert_ref` and none of A’s private key material. Check A’s status on the owning Gateway or ListenerSet. Require `ResolvedRefs=False` with `InvalidCertificateRef` and `Programmed=False` after reconciliation and again after ACK.
- **Receiver.** Test the marked slice and a direct fixture carrying the faulty material without a marker. On cold start, use the update as the first slice. Require readiness and the new ACK. At ACK, inspect the installed resolver for A’s explicit denial. Once bound, observe that denial reject a fresh, non-resumed handshake for A before HTTP. A client trust error alone cannot pass.
- **Healthy traffic and repair.** B must serve the rotated certificate. Both B and plain HTTP must reach their backends. Repair A. Require the error conditions and denial to clear and A to serve again without disturbing B.

**TLSRoute rotation trace.** Repeat all three faults, both listener orders and the warm and cold runs with A as a TLS listener in `Terminate` mode on its own port. Give A a matching TLSRoute and a working backend. Keep B on HTTPS and retain the plain HTTP control. Run end to end with a Gateway parent and with a ListenerSet parent.

1. On the warm pod, verify that A serves its original certificate and forwards data to its backend. Compile A’s fault and B’s rotation together before and after listener reconciliation. Check the TLS row above in both scoped slices and require the same listener error conditions as for HTTPS. Use the faulty slice as the cold pod’s first install.
2. For each fault, start two independent receiver runs from the same state. Use the compiled slice with empty route PEM fields in one. In the other, put the faulty, nonempty `cert_pem` and `key_pem` directly in A’s `TlsPassthroughRoute`. Keep `tls_mode = "Terminate"`, both `tls_cert_blocked` flags false and `Listener.tls_cert_ref` absent. Compute a distinct nonzero fingerprint for each input. Instrument the [L4 builder](../crates/minkgw-dataplane-core/src/config_receiver.rs) for A. With the compiled input, the builder must skip `load_certified_key_from_pem`. With the direct input, verify that the builder calls the loader and receives an error.
3. For both inputs, require an ACK for the changed fingerprint and inspect the installed `L4Config` at that point. A’s listener must have `TlsMode::Terminate` and `cert = None`. Check that A’s SNI still selects the expected route and backend, since a missing route can also cause rejection. Once bound, require the [SNI mux](../crates/minkgw-dataplane-core/src/l4_proxy.rs) to return `MuxDecision::Reject` for a fresh connection to A with zero backend dials.
4. In both runs, require readiness, B’s rotated certificate and successful traffic on B and plain HTTP. Keep A’s route fields unchanged and update only B’s endpoint. Require the next ACK, traffic at the new endpoint and continued rejection on A. Repair A and verify its status, certificate and data flow recover without disturbing B.

As a regression check, restore the old PEM-only loader on the L4 path alone. The direct invalid-intermediate and mismatched-key cases must fail even when the compiler and HTTPS validation are correct.

**ListenerSet parent.** Run the same trace end to end with A in an attached ListenerSet in another namespace than the Gateway, with A’s Secret, TLSRoute and backend beside it. The Gateway’s listeners always precede those of a ListenerSet, so one listener order is enough. Require an accepted parent on the reconciled TLSRoute and its entry in the Gateway’s scoped slice, both throughout the fault. Separately, drive fault, repair, deletion and late arrival through A’s Secret events as for HTTPS, with a TLSRoute attached to each ListenerSet. Check the ListenerSet status with its `attachedRoutes`, and replay every compiled slice on a warm and a cold data plane core. The direct wire fixtures do not depend on the listener’s owner.

#### Removing the last client CA

Keep `AllowValidOnly` configured. Start with one Gateway HTTPS listener, C and a single client CA. Delete just the CA ConfigMap. In two more traces, delete both the ConfigMap and C's Secret, once in each order. Compile after each eviction and again after reconciling the Gateway. Include a schedule that evicts both objects before reconciling either change. Capture each scoped compiler result before publication can coalesce updates.

| Observation | Required result |
|---|---|
| [Listener reconciliation](../crates/minkgw-controller/src/reconcilers/gateway.rs) | Check the client CA even when the server certificate failed to resolve. When the listener’s owner reconciles with no usable CA, require `Accepted=False` with reason `NoValidCACertificate` and `ResolvedRefs=False` on that listener. Omit the rejected listener in these fixtures. |
| [Compilation](../crates/minkgw-controller/src/compiler.rs) | Preserve the configured mode even in [`ClientValidationOutcome::Invalid`](../crates/minkgw-controller/src/store.rs). While the CA is missing, every retained HTTPS listener for this port must carry `client_validation` with `mode = AllowValidOnly` and `ca_cert_pems = []`. Reserve an absent [policy block](../proto/minkgw/v1/config.proto) for ports without a policy. |
| [Receipt](../crates/minkgw-dataplane-core/src/config_receiver.rs) | Keep `PortClientValidation` even when no PEMs remain after filtering. On startup and reload, pass the empty list to [`build_client_cert_verifier`](../crates/minkgw-dataplane-core/src/tls.rs). With `AllowValidOnly` it already rejects every client when the root store is empty. |

**ListenerSet timing.** Repeat the CA-only deletion with the HTTPS listener in an attached [ListenerSet](../crates/minkgw-controller/src/reconcilers/listener_set.rs). Keep C present. The parent Gateway supplies `AllowValidOnly`, permits attachment and has no competing listener on the port. Pause the [ListenerSet reconciliation triggered by the parent](../crates/minkgw-controller/src/triggers.rs) until the second compile completes.

| Compile immediately after | Gateway owns the listener | ListenerSet owns the listener |
|---|---|---|
| ConfigMap eviction, before Gateway reconciliation | Retained with `AllowValidOnly` and `[]` | Retained with `AllowValidOnly` and `[]` |
| Gateway reconciliation | Withdrawn | **Still retained with `AllowValidOnly` and `[]`**. The parent’s outcome is invalid while the ListenerSet still records acceptance. |
| ListenerSet reconciliation | No further step | Withdrawn |

Inspect the second compiler result even if its fingerprint repeats. Restore each omission separately in `client_validation_for_listener`. Dropping an empty PEM list must fail the first check. Dropping an invalid outcome must fail the second check for the ListenerSet.

**Warm cache isolation.** Run the CA-only deletion for both listener owners. After a successful authenticated handshake, keep the original port’s `Arc<ServerConfig>` as `old`. Pause listener reconciliation before evicting the CA ConfigMap. Keep C, the port, `AllowValidOnly` and the crypto policy digests fixed. When the controller receives `ReportApplied` for the retained listener with `ca_cert_pems = []`, hold the reply and load `new` from `config_for_port(port)`.

- Require a new config and a fresh in-memory cache. Both `Arc::ptr_eq(&old, &new)` and `Arc::ptr_eq(&old.session_storage, &new.session_storage)` must be false. Verify that the check fails if a new `ServerConfig` uses a new verifier but shares the old session store.
- Keep the ticket setting fixed. When `ticketer.enabled()` is true, require a distinct ticketer and fresh ticket keys. Track key generations with synthetic IDs in the fixture. A new wrapper around old keys must fail.

Use the endpoint-only update as the positive reuse control. Release the reply and resume reconciliation after the checks.

Replay each sequence on a warm pod. Also use each slice as a cold pod's first install. For a retained listener with no CA, require the port to bind and reject fresh, non-resumed handshakes both without a client certificate and with the formerly valid one. Check from the first cold handshake and by the time the warm pod reports or advertises the new fingerprint. For a withdrawn listener, deny new handshakes on any remaining socket until it closes and check eventual removal under Section 4.1. Require zero backend requests in both cases. If C is gone, also check its retirement as above. Restore the deleted objects and require only the authenticated client to reach the backend again.

#### HTTPS withdrawal during handoff

On a warm pod, give HTTPS port P a per-port `AllowValidOnly` policy. Leave a second HTTPS port Q active without client validation. Verify that P rejects a client without a certificate. Run each case below with a new socket from that client. At the indicated pause, remove P’s sole client CA and reconcile until the last HTTPS listener on P is withdrawn. Resume only after the controller receives `ReportApplied` for the slice without P. An ACK for the intermediate empty CA list is too early.

- **Before ClientHello.** Observe [L4](../crates/minkgw-dataplane-core/src/l4_proxy.rs) load the old configuration and wait for the hello. Send the hello only after the ACK, within `CLIENT_HELLO_DEADLINE` (5 s).
- **After handoff.** Observe the socket enter the [Rama handoff queue](../crates/minkgw-dataplane/src/rama/serve.rs). Hold it before TLS configuration selection until the ACK.

In both runs, witness the TLS lookup on the updated table, require P to be absent and require server rejection before HTTP. A timeout or route miss cannot pass. Q must still complete TLS and serve a request without a client certificate.

Record any unexpected handshake success as a failure and keep that connection open. Restore P with its CA and route. Wait for the new ACK and confirm that a fresh authenticated request reaches the backend while an unauthenticated handshake fails. Then try the first request on any surviving connection. Require zero backend requests from the held sockets even after restoration.

#### Mixed versions and client validation

The [schema `4.0.0` receiver](https://github.com/minkgw/minkgw/blob/6f2ac56bb7d5afa2074065e158c806c90cdff866/crates/minkgw-dataplane-core/src/config_receiver.rs#L1083-L1101) drops an empty CA list. [`StreamConfig`](../crates/minkgw-controller/src/grpc_server.rs) compares only the major version. Follow [MIP-0002](mip-0002-ca.md) and reserve a new major for the changed semantics. Before enabling the new representation, update the compiler and receiver together and set [`SCHEMA_VERSION` and `SCHEMA_MAJOR`](../crates/minkgw-types/src/lib.rs) to `5.0.0` and `5`. Never send this representation on a `4.x` stream. Reject an incompatible connection with `FailedPrecondition` before recording the reconnect fingerprint or sending any slice.

Run the CA-only trace with C present against the previous receiver built at `6f2ac56` and the updated one. Start the old pod once cold and once with the healthy slice from its original controller. In the warm run, verify that only the authenticated client succeeds before switching controllers. Pause Gateway reconciliation after ConfigMap eviction so the empty-list slice stays current. Check the first connection and a reconnect for each pairing.

- **Old receiver.** Require the new controller to reject the stream. Record zero deliveries, no `ReportApplied` for the new fingerprint and no reconnect ACK credited to the old pod. The cold pod stays unconfigured. The warm pod must still reject an unauthenticated client under its previous policy.
- **New receiver.** Require delivery by the new controller and installation of the reject-all verifier before ACK. Run the cold trace below and verify the new fingerprint on reconnect. Pair this receiver with the old controller as well and require `FailedPrecondition`.

**Cold start with an empty CA list.** Use the slice that retains C and sets `AllowValidOnly` with `ca_cert_pems = []` as the first config. Give it a nonzero fingerprint, deliver it at 1 s and send no further updates.

1. Require the controller to receive the first `ReportApplied` within the startup deadline. Hold the reply and pause logical time at receipt. Check the fingerprint, `config_received == false`, a waiting startup gate and zero bind attempts.
2. At report receipt, load `config_for_port(port)` from the shared `PortServerConfigs`. Fail if the entry is missing. Use `Arc::ptr_eq` to match the installed handle to the `Arc<ServerConfig>` built with `RejectAllClientCerts` for this port. Capture the latter with a test-only observer at construction. Publishing only the raw `TlsCertData` must fail this check.
3. Release the reply before the 5 s RPC timeout and resume the clock. Require `mark_configured()`, one manager start and a successful bind. Check that `PortTlsAcceptor` selects the same handle. With clients that trust C, try fresh handshakes without a client certificate and with the formerly valid one. Require server-side rejection of both and zero backend requests. Repeat from cold in reverse order so each case runs first.

Stream rejection can leave old pods serving with their previous trust roots. During an [upgrade](deployment.md) or rollback, drain those pods and verify they have left the serving endpoints before declaring CA removal complete. Check every serving pod directly. [`Programmed`](../crates/minkgw-controller/src/store.rs) can reflect a single pod or a previous fingerprint during the grace period.

### 4.3 From a plan to observable effects

Exercise [`resolve_listener` and `plan_request_with_listener`](../crates/minkgw-dataplane-core/src/plan.rs) using `RequestFacts`. Run the same fixtures against the core's `http::HeaderMap` and the Rama `RequestHeaders` and `HeaderSink` implementations. Capture ordered calls at the auth client, mirror dispatcher and upstream send boundary. Include status, target, relevant header values, body chunks and trailers in the expected trace. Track proxy attempts and complete requests observed by each backend separately. A send can fail before a peer receives it.

| Scenario | Required observation |
|---|---|
| Exact and wildcard listeners on one port | The most specific claiming listener wins. A route miss cannot fall through to a different listener. A misdirected TLS request returns 421 before auth. |
| Pre-routing auth mutates a routing header | The route match sees the updated header within the original listener. A denial ends the chain. |
| Route auth with a mirror or redirect | No primary send or deferred mirror occurs before an allow. A denial suppresses both and cannot emit a successful redirect. Cover CORS preflight separately. |
| Two namespaces contain the same Service name and port | For HTTP, select only the qualified pool and TLS entry. An invalid backend TLS entry yields the configured error path without a plaintext attempt. Check TCPRoute and UDPRoute against both group orders in Section 4.5. |
| Retry after connect failure, reset or selected response status | At most `1 + max_retries` attempts. Require the scripted retry to reach the healthy backend. Streaming bodies get one attempt. Retrying a reset requires an idempotent method. Replay buffered bytes and trailers exactly. |
| Slow authorization, retry and slow response body | The post-routing request deadline is shared. `attempt_timeout` takes the tighter remaining limit and expires at equality. Receiving headers does not grant a fresh body budget. |

#### Retry while a response body is in flight

Use one HTTP/1 endpoint, `max_retries = 1`, `retry_codes = [503]` and a deadline long enough for both attempts. Run once with GET and once with a small buffered POST. Let the backend read the whole request and send 503 with `Content-Length: 65536` and only the first part of the body. Hold the rest while accepting a new connection. Require exactly two requests at the backend with identical method, target and payload. Reply to the second with 200 and a distinctive body. Require that status and the complete body at the client. A local second attempt ending in 502 fails. Section 5.2 checks the discarded response's lease.

#### Mirror payloads

Require a sampled mirror to carry the same body bytes as the primary. Before Phase 3, `fire_mirrors` passed headers alone and the mirror writer could forward `Content-Length` without the payload. Keep the selection and auth checkpoints. Hand off one mirror per selected target before the first primary attempt, then let the adapter feed the body once, even on a primary retry. Share buffered bytes or copy streaming chunks through a bounded queue. A stalled mirror must never stall the primary. Cancel the mirror on overflow and record the failure.

Use a healthy mirror and 100% sampling. Send a five-byte POST, then repeat with a chunked body. Test immediate selection and selection after route auth. At both peers, parse the wire framing and compare the complete decoded payload with the fixture. Check the length when present, the terminating chunk for chunked encoding and any promised trailers. Fail on a missing request or premature EOF even when dispatch was recorded. Keep the denied case at zero sends.

#### Empty values and spellings of a path

Two bugs of 0.9.0 let a client past what its route asks for, and the [request model](../crates/minkgw-dataplane/src/rama/dp_model/scenarios.rs) now has a scenario and deliberate faults for each.

- **An authorization server overwrites a header with an empty value.** The backend must get none of what the client sent under that name, on the first attempt and on a retry. Without an authorization server it gets the client's value.
- **A client spells `/admin` in another way,** such as `/public/../admin`, `//admin` or `/%61dmin/%2e/x`. The route for `/admin` and its authorization servers get the request, never the open route for `/`. The authorization servers and the backend are told the same path. `/public%2F..%2Fadmin` leads to one route or the other, depending on who reads it, and gets 400.

The faults are an adapter that skips the empty value, one that uses the path as it was sent, and one that shows only the backend that path. How the core matches a doubled or an encoded slash has no deliberate fault, because the test hooks of the core are not in the build that the adapter links. The scenarios do check the result.

### 4.4 One clock for deadlines

Use Tokio's monotonic clock for decisions driven by Tokio timers. Preserve existing `std::time::Instant` arguments by reading `tokio::time::Instant::now().into_std()` at the decision sites. Keep the existing `from_std` conversions at `timeout_at`. This needs no clock trait on the hot path.

- Use that read for request and attempt deadlines in `proxy.rs`, [auth deadlines and channel age](../crates/minkgw-dataplane-core/src/ext_authz.rs), ejection records, idle connection age and UDP activity. Replace `std::time::Instant::elapsed()` in those decisions with the difference from the same Tokio clock. Pass the resulting instant into `attempt_timeout`, which already takes `now`.
- For TCP and TLSRoute Terminate, initialize `start` in [`copy_bidirectional_idle`](../crates/minkgw-dataplane-core/src/l4_proxy.rs) from the same clock. In both `pump` directions use `now.saturating_duration_since(start)` to record shared activity in milliseconds and to compute time since that activity when a read, write or shutdown reaches the idle deadline. With time paused, complete a write in one direction just before the other direction's timeout. The quiet direction's first wake must leave the session open. With both directions then quiet, require `TimedOut` on the first timeout wake where `since_last >= idle`.
- Add a half-closed TCP case with one pump finished and the other blocked writing to a scripted sink. On each successful partial write, advance the offset and refresh shared activity. A wake must never resend a written prefix. Resume writes before expiry in a control run and compare the full byte stream.
- Use one idle deadline for reads, writes and the final `writer.shutdown()` after EOF, including the TLS flush. Calculate it as `last_activity + idle` on the shared timeline. Entering shutdown grants no fresh budget. Recheck the last activity on a timer wake. If the other direction has moved the deadline into the future, continue the pending operation with the remaining budget. Otherwise propagate `TimedOut` from `copy_bidirectional_idle` even on the shutdown path.
- Test a sink that accepts all writes but leaves shutdown pending. Repeat through TLSRoute Terminate with a real TLS stream over controlled I/O. Require evidence that the pump saw EOF from the backend and is pending in shutdown on the flush. A blocked write alone cannot cover this case. For both stalled writes and stalled shutdown, require timeout, teardown and release of the connection permit. Check the error before `proxy_streams` treats it as normal closure. Also let the flush complete before the deadline and require a clean close.
- Outside the runtime, pass explicit timestamps to synchronous decisions such as the startup gate, `mark_disconnected_at` and `is_ready_at`. Keep wall time separate. Supply `SystemTime` to the receiver's timestamp writes (including a `mark_configured_at` helper) and to `build_check_request` in `ext_authz.rs`. Production reads the wall clock. Tests use a fixed epoch plus logical elapsed time, checking both `last_config_time` in Unix seconds and `CheckRequest.attributes.request.time` in the captured auth trace. Exclude logging and latency measurements from replay equality.
- Add `tokio = { workspace = true, features = ["test-util"] }` under `[dev-dependencies]` in [the adapter](../crates/minkgw-dataplane/Cargo.toml), as in [core](../crates/minkgw-dataplane-core/Cargo.toml). Verify the adapter package alone so another member cannot mask a missing feature.

For scripted I/O, use a current-thread runtime with `start_paused = true`. Tokio advances paused time automatically when idle. Keep the driver runnable until it observes each checkpoint, advance explicitly to the next boundary, then wait for the expected wakeup. Detect an unexpected clock jump as a replay mismatch. Run loopback, real socket handoff and process drain tests on real time with a wall-clock timeout.

#### Selection inputs

The adapter builds core as a regular dependency, so it cannot use the [router's test-only `reset_weight_counter`](../crates/minkgw-dataplane-core/src/router.rs). Expose public generic variants of `plan_request_with_listener` and [`select_mirrors`](../crates/minkgw-dataplane-core/src/mirror.rs) in the normal core build. Keep the existing functions as wrappers. Pass one mutable choice provider from the adapter's request handler through planning and forwarding. Use it for weighted selection, immediate mirrors in the planner and deferred mirrors in `forward_inner` after route auth allows.

The production provider returns the worker's current counter before a wrapping increment and draws random rolls on demand. Core still computes the weighted interval and calls `should_mirror_with_roll` for fractional samples. Consume no counter value for empty or zero-total lists and no roll for deterministic sampling. The adapter fixture supplies scripted positions and rolls at these same call sites. Include the script cursors in the state key and reject unexpected draws. Record dispatches before spawning mirror tasks.

Replay each script twice on the same worker with fresh fixtures. With weights `[1, 1]`, position 1 must select the second backend. A 50% mirror must dispatch at 0.25 and skip at 0.50. For the sampled request, expect mirror dispatch then primary send. With route auth, require an allow first, followed by those same two calls. A denial consumes no deferred roll and suppresses both sends. Compare the selected backend, consumed choices and ordered effects across runs. Also enumerate interval boundaries and require `[0, 1]` to select only the second backend.

[Gateway API v1.7.1](https://github.com/kubernetes-sigs/gateway-api/blob/v1.7.1/apis/v1/shared_types.go#L316-L325) assigns no traffic to a zero-weight backend. Test `[0]` and `[0, 0]` on an otherwise valid HTTP route, with a usable default backend to expose accidental fallback. For a non-empty zero-total list, require HTTP 500 after any required auth allows, no primary send and no counter advance. The status is a proposed minkgw choice. Today `select_weighted_backend` returns the first entry. Keep this outcome distinct from an empty list. Returning `None` alone would make the planner fall back to the ordinary route backend.

### 4.5 TCP and UDP backend selection

**Namespace.** Carry `WeightedBackend.service_namespace` from [the existing wire type](../proto/minkgw/v1/config.proto) through `l4_targets` into `L4Backend`. Use `resolve_namespaced_backend` with the same `L4Config` that supplied the target in both the TCP path and [new UDP sessions](../crates/minkgw-dataplane-core/src/udp_proxy.rs). Pass that snapshot into UDP resolution. A qualified miss must fail closed even if the namespaced map is empty. Restrict the helper's name-only fallback to explicitly unqualified fixtures.

Give `a/db` and `b/db` the same port and distinct peers. Route to each in turn and reverse the order of the backend groups. Check the selected pool and which peer actually receives traffic for a new TCP connection and a new UDP session. Then remove the requested group while leaving the other one healthy. Expect no upstream connection or datagram.

**Weighted position.** Today `l4_targets` rebuilds each target with its counter at zero. Preserve the counter across applies when the Gateway, listener name, transport, port and ordered list of `(namespace, Service, port, weight)` tuples are unchanged. Retain this identity alongside the target. Reuse the target `Arc` and resolve endpoints from the current snapshot. A changed list starts at position zero. TCP and UDP have independent counters.

For each transport, start at zero with weights `[1, 1]`. Open four sequential TCP connections or four new UDP sessions. Publish an unrelated HTTP change between each pair of selections. Require `A, B, A, B` with and without the updates. An extra datagram on a live session between selections keeps its backend and consumes no position. Also check a weight change and a zero-total list, for which `L4RouteTarget::select` returns `None`.

### 4.6 Which listener gets a TLS name

HTTPS and TLS listeners can share a port. The most specific hostname gets the connection, whichever protocol its listener has. At the same hostname it is the TLS listener. Up to 0.9.0 a TLS listener got every name that it matches, so a TLSRoute on `*.example.com` took over the connections of an HTTPS listener for `shop.example.com`.

The model adds and removes nine listeners in every order. The production `apply_config` installs each config on top of the one before, and clients ask for three names. Two of the listeners are on another port and must never have a say. Which listener gets a name stands in a table of the scenario, so the harness does not repeat the comparison of the [mux](../crates/minkgw-dataplane-core/src/l4_proxy.rs).

### 4.7 An accept loop without files

An accept that fails because the process has no file left leaves the connection in the queue. The next one would fail at once, so the loop waits for 250 ms. It does not wait if only the client of one connection has gone, and the drain ends the wait.

The model runs the production `accept_until_drained` over a scripted listening socket. Like Linux, the socket needs a file before it looks at its queue. Clients connect, some of them close the connection before it is accepted, files run out and become free, and the drain starts. After every step, each client that has not closed its connection must be served or still wait, in the order of arrival. The model cannot reach how the limit of open files is raised at the start, because that is a property of the process. A [test](../crates/minkgw-dataplane/tests/open_files.rs) starts the binary with a low limit instead.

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

#### Ejection across pools

Keep the fixed-membership race above. Also run two sequential cases with a single `Outliers` instance. It currently indexes records by address while each pool owns its enable flags. Scope active ejections and their timers to a pool instance and address. Reusing the same pool preserves its ejection. A replacement pool has independent flags.

1. In pool P with endpoints A and B, report a connect failure on A. Verify that only B can be selected. Publish a changed set A, B, C and observe a distinct pool Q. Before P's ejection expires, fail A again in Q. Require a new ejection in Q and selection only from B and C.
2. Give two Services separate pools that share address A, each with another ready endpoint. Eject A in one pool. A must remain eligible in the other until its own failure, which must eject it there too.

In each case, stagger the failures and arm both timers. At the first expiry, A must still be disabled in the second pool. At its own expiry, A becomes eligible there. Check pool identity, `ready` and actual selections at each step.

### 5.2 Replay against Rama without vendoring

Extend the existing `TestIo` in [`rama/client.rs`](../crates/minkgw-dataplane/src/rama/client.rs). It already wraps `tokio::io::duplex` and implements `AsyncRead`, `AsyncWrite` and `ExtensionsRef`. Split the dial from the handshake so the production [HTTP/1][h1] and [HTTP/2][h2] builders and connection drivers can run over this stream. Use a `Send + Unpin + 'static` wrapper for both. Script the peer to split writes, hold a read, send trailers, close or reset. Drive two exchanges with distinct payloads so the test can detect a response delivered to the wrong request.

| Boundary | Assertion |
|---|---|
| Response headers, body pending, end of stream, body error or early drop | [`GuardedBody`][guard] holds the lease while pending and releases it exactly once on completion, error or drop. Check whether the connection may be reused separately. |
| Cancel a send after request headers and before response headers | HTTP/1 must retire the connection and pass the immediate follow-up test below. HTTP/2 resets only the cancelled stream. |
| Drop a partially read HTTP/1 body | Exclude the connection from the idle pool immediately. Require a successful next exchange with no bytes from the first response. |
| Upgrade or change target | A successful upgrade transfers ownership to the byte streams. Reuse requires the same `(addr, tls, tls_key, h2)` and a usable sender. HTTP/2 connections never enter the HTTP/1 idle queues. |
| [Drain](../crates/minkgw-dataplane/src/rama/serve.rs) | After cancellation, the handoff loop exits even with an open, empty input channel. An idle keep-alive cannot pin shutdown. Active sessions get the window in Section 5.3. |

#### HTTP/1 abandonment and the next exchange

Use a current-thread runtime, an empty pool and one target. Cancel a pending send after the peer sees the request. In a separate run, deliver response headers and a body prefix, hold the remainder and drop the partially read body. In both cases check `idle_total == 0` and no idle entry for the abandoned connection. **Immediately poll a second send to that target with retries disabled.** Do this in the same task without yielding, sleeping or waiting for the old driver to close. Require a fresh dial, exactly one follow-up request at the peer and its complete, distinct 200 response. Verify the old connection closes separately.

**HTTP/1 reuse requires both the request and the response to finish cleanly.** Today [`Lease::drop`](../crates/minkgw-dataplane/src/rama/client.rs) can return a connection while the first client is still uploading. Start each lease with `reusable = false`. Have the outgoing request body and the incoming response body record completion separately in state shared with the lease. At guard release, mark a healthy keep-alive connection reusable only if both have completed. If the upload is still pending, retire the connection from reuse even if the response was a complete 200. A later upload completion cannot put it back. Errors, upgrades, cancellation and early drops remain ineligible, including the discarded 503 in Section 4.3.

Wrap the response tracker inside [`GuardedBody`][guard] so it records completion before the guard releases the lease. Check each body at construction and on each poll. Count an initially empty body with `is_end_stream() == true`, `Poll::Ready(None)`, a successful data frame after which the inner body reports end of stream, or **a successful trailers frame** even if `is_end_stream()` stays false. [Rama's HTTP/1 server](https://github.com/plabayo/rama/blob/e588bafbf58afe5cf2ef8a26735bec563e518344/rama-http-core/src/proto/h1/dispatch.rs#L436-L472) can drop the body immediately after the final data or trailers frame without polling for `None`.

Body completion alone cannot establish sender readiness. At checkout, have `Pool::take` skip an idle candidate if `try_lock()` fails or [`is_ready()`][h1] is false. Decrement `idle_total` for each removal and count reuse only on a hit. Try the next entry or dial a new connection without waiting in `sender.ready()` for another client's exchange. A ready peer can still close, so retain the send error path.

**Early response with two clients.** Start with an empty pool, two downstream HTTP/1 connections, retries disabled and one backend that accepts connections independently. Stream A's POST through the real proxy and pause the upload after a prefix. The backend reads the prefix and returns a complete keep-alive 200. Confirm that A receives the full response and the guard releases the lease while the upload is pending. Require `idle_total == 0`. While the upload is still held, send B's GET to the same target. Require a fresh dial, one GET and B's complete, distinct 200 within a bounded schedule (Section 3.2). Only then finish A's upload. Repeat with A disconnecting instead. Fail on timeout, a 502 or a missing overlap.

**Reuse controls.** Run all nine pairs of the request and response cases below through the real HTTP/1 server and proxy. For each pair, start with a fresh pool, one keep-alive target and retries disabled. Send two sequential requests of the same kind over one downstream connection. Use distinct response bodies and, for POST, distinct uploads.

- **Requests.** Use a GET, a five-byte POST with `Content-Length: 5` and a chunked POST with a declared `Trailer: X-Upload` and a final `X-Upload` value. Stream the POSTs without pre-buffering. Have the backend verify each complete upload and any promised trailer before replying.
- **Responses.** Use nonempty `Content-Length`, chunked without trailers and chunked with trailers. For the last case, have the client send `Connection: TE` and `TE: trailers`. Have the backend declare `Trailer: X-Test` and send a distinctive trailer value. Verify both complete responses and any promised trailer at the client.

Require one idle entry after the first exchange, one backend dial and one reuse per pair. For each direction, witness drop without another poll after the last fixed-length data frame and after a successful trailers frame. A mutation that waits for `Poll::Ready(None)` on nonempty requests must fail the fixed-length and chunked POST controls even when the GET cases pass.

#### HTTP/2 cancellation on a shared connection

Two `Upstream::send` calls to one target can dial twice. `h2_pick` requests a dial until the set reaches 32 connections, then rotates through them. Extract the part of `send` after lease acquisition and drive it with two HTTP/2 leases sharing one `Arc<Conn>` from a single `TestIo` handshake. Set `reusable = false` on both as in the HTTP/2 lease path. Each send clones the shared sender.

1. Withhold both responses. Require the peer to see request `HEADERS` for two distinct paths on different stream IDs on that one transport. Without this witness the test is inconclusive.
2. Drop the first send future while it awaits response headers. Require the peer to observe `RST_STREAM(CANCEL)` on that request's stream.
3. Respond to the sibling on the original transport. Check its full payload and `END_STREAM`. Fail on an early connection close, sibling reset or redial.

Keep a loopback test for real socket handoff, ALPN and shutdown. [Rama's executor][exec] spawns Tokio tasks. A scripted peer controls wire events but leaves internal task scheduling to Tokio. Record these runs as integration tests.

For [UDP](../crates/minkgw-dataplane-core/src/udp_proxy.rs), use two peers and a session cap of one. A live peer keeps its chosen backend across a reload. Traffic in either direction refreshes activity. A dead or expired session releases its slot on reap, and the next new session uses the current config.

### 5.3 Drain active sessions together

Apply the [MIP-0001 drain window](mip-0001-ha.md) to established TCP, upgraded WebSocket and UDP sessions. The listener manager currently runs on a separate thread and [upgrade copying](../crates/minkgw-dataplane/src/rama/proxy.rs) uses a plain spawn. Include these sessions in the [shutdown guard](../crates/minkgw-dataplane/src/rama/mod.rs) lifetime. Register before handing off work and transfer ownership through the upgrade. Signal the listener thread when drain starts. Stop new connections and UDP peers, including on later reconciliation ticks. Keep the UDP socket and reply pumps for existing peers until reap or the shared deadline.

Run a subprocess test for each protocol alone, then with all three and a shorter HTTP request. Confirm bidirectional traffic before SIGTERM. Require readiness to go false, reject new work and exchange another payload on every established session after the short request finishes. In the single-session cases exchange it after drain starts. Finishing HTTP must never end a longer session.

Close TCP and WebSocket normally and let UDP expire using an idle period longer than the short HTTP request but short enough for expiry and reap within the drain window. Require exit status 0 after the last guard drops. Repeat with one session kept active through `MINKGW_DRAIN_SECONDS`. Expect the process to close its sockets and exit with status 1 at the shared deadline. Allow bounded scheduling slack and fail any early exit.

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
| 2. Config and readiness | Up to six snapshots per certificate trace. One previous and one updated receiver for version skew. For the other scenarios, two fingerprints, a legacy message, up to three deliveries, one reconnect, one delayed or failed report, one failed bind and one drain. | Require both rollback traces, repeated unsupported auth, cold and warm startup and both orders of the reply and the first poll past the deadline. Reject reserved ports on Gateways and attached ListenerSets. Recover valid listeners without another publication even after reconnect. Remove the server certificate, the client CA and both together. Check both owners between reconciliations. Check the installed policy during the held first reply and the first handshakes after binding. Reject pending sockets at both handoff stages and check them again after restoration ([#76](https://github.com/minkgw/minkgw/issues/76)). Check absent and revoked grants with an invalid auth filter ([#77](https://github.com/minkgw/minkgw/issues/77)). Rule out promotion of a secondary certificate. Verify that Secret events update local and cross-namespace ListenerSet status on fault, repair, deletion and late arrival. On endpoint updates, reuse TLS handles and skip pair validation. At ACK, check port moves, additions and fresh resumption state after CA removal. Keep serving compatible v1 and v3 leaves. Check SNI precedence and isolate all three certificate faults on HTTPS and terminating TLS listeners. For TLSRoute, require the end-to-end run with a Gateway and with a ListenerSet parent. Verify sibling rotation and the next endpoint update with both compiled and direct inputs on warm and cold pods. Exclude incompatible receivers from delivery and ACKs for the new policy. |
| 3. Request effects and L4 selection | Two HTTP snapshots and requests, two backends, one mirror, one retry and one cancellation. Separately, four L4 selections per transport with three intervening updates. | Check reload during auth, denial, retry delivery, mirror bytes, deadline boundaries, namespace isolation and weighted position. Replay choices twice on one worker. Catch premature mirror dispatch and all-zero forwarding. |
| 4. Worker and transport tests | Two workers, two pools, both eviction paths, two HTTP/1 clients, nine request and response pairs, two HTTP/2 streams on one connection, TCP, WebSocket and UDP drain | Verify ejection after reload, the idle cap, immediate HTTP/1 follow-up, progress during another client’s upload, reuse for all nine pairs including both POST cases, bounded TLS shutdown, stream reset and sibling completion without redial, and normal and timed-out drain. Report Rust reproductions separately from model results. |
| 5. Optional protocol internals | One private property with a documented reason public replay cannot observe it | Reproducible pinned source, an independent oracle, passing boundary vectors and a comparison with the registry build. |

**Fast tier.** Run the smallest complete worlds, checker tests and deliberate mutations in the normal serial workspace test job. Target under 30 seconds of added wall time for the dataplane checks combined. Require deterministic replay and complete searches within the declared bounds. Preserve the controller's checker tests and exact outcomes. Test the dataplane verdict on a correct timer loop, a missing listener with a self-loop, both good and bad loops with exits and a bad effect that leads to an already visited state.

**Deep tier.** Add a separate `.github/workflows/dp-deep.yml` with a nightly schedule and `workflow_dispatch`. Leave [`esr-deep.yml`](../.github/workflows/esr-deep.yml) scoped to the controller. Run the two dataplane packages separately with `cargo test --locked --release -p <package> -- dp_model:: --ignored --nocapture --test-threads=1`. Start advisory. Cover larger budgets, the bounded release delays in Section 2.3, simultaneous faults, worker schedules and protocol replays. Publish the commit, scenario, bounds, states, edges, runtime and verdict. Keep any optional model-checking toolchain out of normal builds.

**Failure handling.** Distinguish a counterexample from an incomplete search. A state cap, timeout or divergent replay fails a required check as `INCONCLUSIVE`. Print a replayable sequence of synthetic IDs and events, excluding credential material, real request bodies and user headers. Minimize a failing trace, turn it into a focused regression test and keep the scenario after the fix.

Once the proposed `dp_model` modules land, run the two suites locally with these commands.

```sh
cargo test --locked -p minkgw-dataplane-core dp_model -- --test-threads=1
cargo test --locked -p minkgw-dataplane dp_model -- --test-threads=1
```

### Performance gate

The `performance gate` job in [`ci-checks.yml`](../.github/workflows/ci-checks.yml) keeps the changes of each phase from slowing down the hot paths. [`scripts/ci/perf-gate.py`](../scripts/ci/perf-gate.py) builds the `perf_gate` benches of a change and of its parent commit with the release profile. It runs both under callgrind on the same machine and compares the instructions executed. A scenario that executes over 5% more fails the job.

It counts instructions because wall-clock times on shared runners vary by more than the regressions worth catching. Repeated runs of a scenario give the same count, or one within about 1% where hash maps use random seeds, so the gate takes the median of three. The count leaves out lock contention, cache misses, time in the kernel and network latency. Measure those separately when a change affects them.

| Scenario | Measured work |
|---|---|
| `plan_request_exact`, `plan_request_prefix_scan`, `plan_request_no_match` | Listener selection, route matching and planning for one request with 500 routes on 10 hosts |
| `apply_config_cold` | First config: 500 routes and 500 Services, without HTTPS listeners |
| `apply_config_endpoint_update` | One endpoint changes; certificates and all other endpoints stay the same |
| `frontend_tls_select` | `ServerConfig` and certificate for four ClientHellos, after the hello is parsed |
| `listener_manager_idle_100_ticks` | 100 passes of the listener manager with 16 bound ports and an unchanged config, including the Tokio timer |
| `compile_config` | Controller compile of 500 HTTPRoutes attached to an HTTP and an HTTPS listener |

The HTTP/1 idle pool is not covered: it is private to the `minkgw-dataplane` binary, which benches cannot link.

**Comparing across API changes.** Each commit runs its own version of the benches. A change to a benchmarked API therefore updates the bench in the same pull request and keeps the scenario name, and a change to the workload renames the scenario. New scenarios are reported and cannot fail. A removed scenario fails until it is accepted. When the parent has no benches at all, it is measured with those of the change. A commit that does not build its benches fails the job.

**Accepting a regression.** Add an entry with the new limit and the reason to [`scripts/ci/perf-gate.toml`](../scripts/ci/perf-gate.toml) in the same pull request, where reviewers see it. The entry counts only in the change that adds or edits it.

**Running it locally.** `make perf-gate` compares the working tree with its merge base on `main`. The gate cannot see several increases below 5% add up, so at the end of each phase also compare with a commit from before the phase using `make perf-gate PERF_BASE=<commit>`. That comparison ignores accepted regressions, because each is accepted relative to its own parent, so check its failures against the reasons in the file's history. A commit older than the gate has no benches of its own, so this works for it only if the current ones build against it.

## 8. Decisions for review

- **Start with listener recovery.** The entire failure fits in one port, one fault and an unchanged config. It exercises progress, state identity and replay before adding the HTTP runtime.
- **Gate the empty client CA list on a new schema major.** This prevents older receivers from acknowledging a policy they ignore. It also requires a coordinated upgrade across all Gateways because the version check applies to every stream.
- **Treat the idle connection limits as hard bounds in the first tests.** If the pod-wide limit is intended as a soft target, specify the allowed overshoot and the event that restores the target before weakening the assertion.
- **Defer private Rama checks until a concrete property needs them.** The public adapter tests and all core checks can ship independently. This proposal adds no vendored files.

### TLSRoute parents on ListenerSets

**Implemented** ([notes](mip-0004-followups-notes.md#tlsroute-parents-on-listenersets)). [`bind_to_parents_tls`](../crates/minkgw-controller/src/reconcilers/tls_route.rs) and the [TLSRoute compiler](../crates/minkgw-controller/src/compiler.rs) resolve a ListenerSet parent as for HTTPRoute, check attachment in its namespace and scope the emitted routes to the owning Gateway. The end-to-end ListenerSet rotation trace of [Section 4.2](#one-malformed-server-certificate) replaces the test that expected no binding.

## 9. Follow-ups and known limits

Phases 1 to 4 are implemented. Phase 5 was skipped, because no property needed private Rama state ([notes](mip-0004-phase5-notes.md)). The gaps in the tests that were listed here have been [closed](mip-0004-phase5-notes.md#gaps-closed-after-the-close-out). WebSocket connections now have an [idle timeout](mip-0004-followups-notes.md#websocket-idle-timeout), and the TCP connect and TLS handshake with a backend a [time limit](mip-0004-followups-notes.md#backend-connect-timeout). A TLSRoute can [attach to a ListenerSet](mip-0004-followups-notes.md#tlsroute-parents-on-listenersets). The items below were checked against the code. The cluster conformance suite was not part of that check.

**Follow-ups:** none are open.

**Known limits**

| Limit | From |
|---|---|
| A first report that is answered only after the startup deadline ends the process, although the controller counted the report (accepted in Section 4.1) | Phase 2 |
| The dataplane refuses a config with an `enforce` TLS policy, or with a TLSRoute or backend client certificate that such a policy blocks. Support belongs to [MIP-0002](mip-0002-ca.md) | Phase 2 |
| All HTTP routes of a worker share one position for weighted backends, so requests that alternate between two routes can always get the same backend of each | Phase 3 |
| At most 128 mirrors run per pod, 64 of them streaming. A mirror whose client pauses for 5 s is cancelled, and a streamed request without a primary endpoint is not mirrored | Phase 3 |
| A TLS connection keeps the client validation of its handshake when the policy changes later | Phase 3 |
| The run of 5xx responses is shared by all Services with the same endpoint address | Phase 4 |
| Two returns to an HTTP/1 target with one place left can both evict an idle connection, and one is then dropped. The budget holds | Phase 4 |
| A client that keeps sending to a UDP backend that vanished without an ICMP error keeps its session | Phase 4 |
| A connection that was accepted but not yet picked up by the HTTP stack when the drain starts is closed without an answer. `preStopSeconds` makes it rare | Phase 4 |
| A WebSocket whose client vanished stays open, and can hold a drain, until its idle timeout (1 hour by default) | Follow-up |
| A pod with a session that stays open, or with recent UDP clients at the default idle timeout, drains for the full 25 s and exits with status 1 | Phase 4 |
| The models cover only their bounds. The request model has HTTP/1 GETs without a body and sends one message through the tunnel of an upgrade, the startup model has no handshakes or requests, and the worker models treat the code between two checkpoints as one step and leave out memory orderings | Phases 2 to 4 |
| The drain tests do not run the dataplane as process 1, which needs a PID namespace | Phase 4 |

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
