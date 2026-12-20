# MIP-0003 Phase 5 Notes

Restart-survival pointers for Phase 5 of `docs/mip-0003-verification.md`.

## Branch & PR Stack

- **Branch:** `feat/mip-0003-phase-5`
- **Base branch:** `feat/mip-0003-phase-4` (PR #72 @ `25af355`, CI-green, 0 unresolved threads)
- **Parent stack:**
  - PR #71 (`feat/mip-0003-phase-3` @ `da93195`, CI-green, 0 unresolved threads)
  - PR #70 (`feat/mip-0003-phase-2d` @ `2831f01`, CI-green, 0 unresolved threads)
  - PR #69 (`feat/mip-0003-phase-2c` @ `4e660f5`, CI-green, 0 unresolved threads)
  - PR #67 (`feat/mip-0003-phase-2b` @ `6be5c9f`, base `main`, CI-green, `MERGEABLE`/`CLEAN`)

## Implemented Changes

### 1. Injectable `MonotonicClock` Seam & Election Mutation Hooks

- `crates/minkgw-controller/src/clock.rs`: added `sleep_until`, `Elapsed`, `timeout`, and `timeout_at`; updated `TestClock` to track active deadlines in a `BTreeMap` with `SleepGuard` drop cleanup, `next_deadline()` (returning the minimum future deadline), and `active_deadlines()`.
- `crates/minkgw-controller/src/status.rs`: added `api_write_timeout_error` helper.
- `crates/minkgw-controller/src/esr_model/api_server.rs`: exposed `pub(crate) fn status_failure_json`.
- `crates/minkgw-controller/src/esr_model/mod.rs`: exported `pub(crate) mod election;` and added `#[cfg(all(test, not(coverage)))]` mutation switches:
  - `anchor_lease_at_response_time` / `with_anchor_lease_at_response_time`
  - `release_lease_despite_unconfirmed_drain` / `with_release_lease_despite_unconfirmed_drain`
  - `compare_wall_clock_for_takeover` / `with_compare_wall_clock_for_takeover`
- `crates/minkgw-controller/src/leader_election.rs`: switched `LeaseObservation`, `LeaseAcquisition`, `spawn_renewal`, and `renew_until_lost` to `MonotonicInstant`; added `LeaderElector::with_clock` and `clock()` (keeping `new` and `with_options` signatures unchanged) plus optional `wall_origin`; replaced `tokio::time` calls in production paths with `self.clock` / `crate::clock::{timeout, timeout_at}`; wired response-time anchoring and wall-clock takeover mutation hooks; added `with_clock_uses_injected_monotonic_clock_and_wall_origin` unit test.
- `crates/minkgw-controller/src/shutdown.rs`: replaced `tokio::time::timeout` calls in `LeaderRuntime` with `crate::clock::timeout(self.elector.clock().as_ref(), ...)`; wired `release_lease_despite_unconfirmed_drain` mutation hook.

### 2. Two-Instance Leader Election & Shutdown Explorer (§8 Decision 4)

- Created `crates/minkgw-controller/src/esr_model/election.rs`:
  - Drives two real `LeaderElector` instances (`ctrl-a`, `ctrl-b`) and `LeaderRuntime::shutdown_with_timeout` against a shared modelled `Lease` / `Pod` / `Gateway /status` API server with per-instance `TestClock`, bounded monotonic drift, wall-clock skew (`±30s`), and two-stage (`OnWire` → `Committed` → `DeliverResponse`) HTTP interception tracking client cancellation via `oneshot::Sender::is_closed()`.
  - Checks four safety invariants: `NO_DUAL_WRITER`, `NO_PREMATURE_RELEASE`, `NO_STALE_WRITE_COMMIT`, and `NO_LEASE_CLOBBER`.
  - Parameterized initial `Lease` duration from `cfg.timing.lease_duration_secs` and checked voluntary shutdown write authority via live `write_in_progress || !grpc_shutdown.is_cancelled()` (clean voluntary shutdown intentionally does not call `cancel_forceful()`).
  - Fast-tier safe sweeps use scaled `9s / 6s / 3s` timing (exact 3:2 ratio of production `15s / 10s / 2s`) with `max_net_delay = 1s` (`2s` for no-drift voluntary shutdown); all 4 mutations and both `#[ignore]` deep-tier sweeps run production `15s / 10s / 2s` timing with `max_net_delay = 3s`.
  - TLA+ fallback was not needed.

### 3. Real-API-Server Trace Replay & Nightly Workflow (§3.3, §6.1, §7)

- Created `crates/minkgw-controller/src/esr_replay.rs` (exported at crate root under `#[cfg(all(test, not(coverage)))]`, outside `esr_model::` so `esr-deep.yml`'s `esr_model:: --ignored` never invokes live-cluster tests).
- Replays 9 selected traces covering all 12 modelled kinds (`tcp_empty_create_and_settle`, `tcp_foreground_delete_gateway`, `tcp_route_spec_edit_detach_reattach`, `http_two_parent_route_failover`, `listener_set_and_reference_grant`, `reference_grant_cross_namespace`, `backend_tls_policy_and_configmap_edit`, `namespace_label_selector_toggle`, `policy_gateway_class_and_lkg_secret`) against both `esr_model` and a real Kubernetes API server (`rancher/k3s:v1.37.2-k3s1` with Gateway API `v1.7.1` experimental CRDs).
- Added strict value-checked `is_allowed_provisioned_spec_default` (exact 13 `Deployment.spec` and 9 `Service.spec` defaults; zero status defaults) and 3 targeted `store_dump` normalizers (`creation_timestamp`, embedded LKG Secret JSON `cm_rv`, and Kubernetes-injected `kubernetes.io/metadata.name` label).
- Added advisory nightly workflow `.github/workflows/esr-replay.yml` (runs `esr_replay::live:: --ignored --nocapture --test-threads=1` on `cron: "0 5 * * *"` and `workflow_dispatch`, using verified action refs and pinned `RUST_VERSION: 1.100.1`, `K3S_VERSION: v1.37.2+k3s1`, `GATEWAY_API_VERSION: v1.7.1`).

## Observed k3s v1.37.2 + Gateway API v1.7.1 Replay Differences

Across all 9 traces, **zero** status, `metadata.generation`, controller-written spec, or semantic `ConfigStore` mismatches occurred. All differences were server-side admission defaults or injected metadata:

- **13 `Deployment.spec` defaults:** `progressDeadlineSeconds=600`, `revisionHistoryLimit=10`, `template.spec.{dnsPolicy="ClusterFirst", restartPolicy="Always", schedulerName="default-scheduler"}`, `template.spec.containers[0].{terminationMessagePath="/dev/termination-log", terminationMessagePolicy="File"}`, and `{livenessProbe,readinessProbe}.{failureThreshold=3, successThreshold=1, httpGet.scheme="HTTP"}`.
- **9 `Service.spec` (`LoadBalancer`) defaults:** `allocateLoadBalancerNodePorts=true`, `externalTrafficPolicy="Cluster"`, `internalTrafficPolicy="Cluster"`, `ipFamilies=["IPv4"]`, `ipFamilyPolicy="SingleStack"`, `sessionAffinity="None"`, plus dynamically assigned `clusterIP` (IPv4), `clusterIPs` (non-empty IPv4 array), and `ports[i].nodePort` (`30000..=32767`).
- **3 `ConfigStore` / metadata items:** `creation_timestamp: Some(Time(<RFC3339>))` on live routes / `BackendTLSPolicy` vs `None` in model templates; embedded `"cm_rv":"<digits>"` inside the LKG `Secret` JSON payload; automatic `kubernetes.io/metadata.name` label injected on `Namespace/apps`.

## Verified Measurements

- **Fast leader election sweeps (`esr_model::election::`, debug, `23.30 s` total, `8` passed, `0` failed, `2` ignored):**
  - `election_stalled_renewal_stalled_get_never_overlap`: `437` states, `742` edges — safe
  - `election_stalled_renewal_stalled_put_never_overlap`: `608` states, `1,029` edges — safe
  - `election_delayed_success_acquire_and_renew_never_overlap`: `578` states, `1,004` edges — safe
  - `election_wall_clock_skew_and_cas_race_never_overlap`: `809` states, `1,462` edges — safe
  - `election_voluntary_shutdown_drain_and_cancelled_write_never_overlap`: `1,229` states, `2,419` edges — safe
  - `mutation_election_excessive_drift_detects_overlap`: caught `NO_DUAL_WRITER` in `9` steps (`268` states, `369` edges, `t_a=8s, t_b=15s`)
  - `mutation_election_release_on_drain_timeout_fails`: caught `NO_PREMATURE_RELEASE` in `3` steps (`15` states, `15` edges)
  - `mutation_election_response_time_anchoring_fails`: caught `NO_DUAL_WRITER` in `12` steps (`311` states, `427` edges, `t_a=16s, t_b=16s`)
  - `mutation_election_wall_clock_takeover_fails`: caught `NO_DUAL_WRITER` in `0` steps (`1` state, `0` edges, `t_a=0ns, t_b=0ns`)
- **Deep leader election sweeps (`esr_model::election::tests::deep_election_`, release `thin` LTO, `126.06 s` total after `4m 05s` build, `2` passed, `0` failed):**
  - `deep_election_combined_drift_delays_errors_and_shutdown`: `91,448` states, `214,864` edges — safe
  - `deep_election_production_timing_stalled_get`: `1,355` states, `2,852` edges — safe
  - `deep_election_production_timing_pod_shutdown`: `4,054` states, `8,634` edges — safe
- **Phase 1–4 release `thin` LTO baselines (`2.65 s` total after `4m 13s` build):**
  - `converges_from_a_settled_world`: `2,116` states, `7,023` transitions, `4` resting places (unchanged)
  - `converges_from_an_empty_cluster`: `1,596` states, `5,462` transitions, `4` resting places (unchanged)
- **Trace replay (`esr_replay`):**
  - Offline unit tests (`esr_replay::tests::`): `3` passed, `0` failed (`3.83 s`).
  - Live k3s replay (`esr_replay::live:: --ignored`, `rancher/k3s:v1.37.2-k3s1` + Gateway API `v1.7.1` experimental CRDs): **`9` passed, `0` failed (`17.77 s`)**.

## Completion Status

All five phases of `docs/mip-0003-verification.md` (Phases 0–5) are implemented.
