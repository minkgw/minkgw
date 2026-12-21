# MIP-0003 Phase 5 Notes

Restart-survival pointers for Phase 5 of `docs/mip-0003-verification.md`.

## Branch & PR Stack

- **Branch:** `feat/mip-0003-phase-5`
- **Base branch:** `feat/mip-0003-phase-4` (PR #72 @ `ba0969d`, CI-green, 0 unresolved threads)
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
  - State digest hashes bounded `LeaderWrite` age (`age.min(max_net_delay + 1ns)`), pending `Lease` payload fields (including `renewTime`), and standby `LeaseObservation` (including `observed_at`, mirrored on `LeaderElector` under `#[cfg(all(test, not(coverage)))]`, with `set_last_observation_for_test` so the regression test exercises `ElectionDriver::digest()` directly).
  - `InstState::spawned_aborts` tracks every spawned task handle across all phases, and `ElectionDriver::drop` drains `insts` and clears `in_flight` before yielding so both aborted tasks and `kube::Client` `tower::buffer` workers finish cleanly before returning.
  - Fast-tier safe sweeps use scaled `9s / 6s / 3s` timing (exact 3:2 ratio of production `15s / 10s / 2s`) with `max_net_delay = 1s` (`2s` for no-drift voluntary shutdown); all 4 mutations and all 5 deep-tier sub-sweeps (3 pairwise combined sweeps + stalled GET + pod shutdown) run production `15s / 10s / 2s` timing with `max_net_delay = 3s`.
  - TLA+ fallback was not needed.

### 3. Real-API-Server Trace Replay & Nightly Workflow (§3.3, §6.1, §7)

- Created `crates/minkgw-controller/src/esr_replay.rs` (exported at crate root under `#[cfg(all(test, not(coverage)))]`, outside `esr_model::` so `esr-deep.yml`'s `esr_model:: --ignored` never invokes live-cluster tests).
- Replays **10 selected traces** covering all **12 modelled kinds** (asserted by offline test `selected_traces_cover_all_twelve_modelled_kinds_and_deliver_endpoint_slice`): `tcp_empty_create_and_settle`, `tcp_foreground_delete_gateway`, `tcp_route_spec_edit_detach_reattach`, `http_two_parent_route_failover`, `listener_set_and_reference_grant`, `reference_grant_cross_namespace`, `backend_tls_policy_and_configmap_edit`, `namespace_label_selector_toggle`, `policy_gateway_class_and_lkg_secret`, and `backend_endpoint_slice_lifecycle`.
- Compares observables after **every `DrainSystem` checkpoint** (`27/27` checkpoints across the 10 traces, reporting step index on diffs), including direct comparison of the persisted `minkgw-tls-policy-lkg` Secret presence and decoded `LkgPolicyRecord` (normalizing only numeric `cm_rv`, never dumping secret payload contents). Store mismatch diagnostics emit only differing sections and redact cached `secrets` payload values.
- Isolates live runs before any write: requires explicit `MINKGW_ESR_REPLAY_KUBECONFIG` (never calls `try_default()`), checks read-only `kube-system/minkgw-esr-replay-disposable` ConfigMap (`disposable=true`), uses run-owned namespaces (`esr-<run_id>-<logical>`) and unique `GatewayClass` (`esr-<run_id>-gc`), refuses collisions, propagates LIST errors in `sync_watch`/`snapshot_objects` (never synthesizing deletes), deletes only verified run-owned fixtures (owner label or owned Gateway `ownerReferences`, leaving namespaces and unlabelled objects including PVCs, Jobs, and unlabelled LKG Secrets to disposal of the disposable cluster), and propagates GET/PATCH/DELETE/confirmation failures and timeouts in `delete_if_exists_and_wait` and `cleanup_run`.
- Added `template.controller_namespace` parameterization in `descriptors.rs` (`reconcile_gateway_class_fut`), `provisioner.rs` (`DataplaneTemplate::from_env` initialized via `tls_policy::controller_namespace()` so `MINKGW_NAMESPACE` trimming matches watches/callbacks), `tls_policy.rs` (`parse_controller_namespace`), and `esr_model/kinds.rs` (`bus_with_lkg_ns`, `gone_with_lkg_ns`, `cache_then`) so live runs scope LKG Secrets without mutating process env.
- Added strict value-checked `is_allowed_provisioned_spec_default` (exact 13 `Deployment.spec` and 9 `Service.spec` defaults; zero status defaults) and targeted normalizers (`creation_timestamp`, `ListenerSet` integer `creation_timestamp`, embedded LKG Secret JSON `cm_rv`, numeric policy ConfigMap `(rv=<digits>)` / `cm_rv=<digits>,` in `GatewayClass` messages, Gateway-scoped provisioned names when `prefix8` repeats across model Gateways, and `kubernetes.io/metadata.name` / `minkgw.dev/esr-replay-run` namespace labels).
- Added advisory nightly workflow `.github/workflows/esr-replay.yml` (creates `kube-system/minkgw-esr-replay-disposable`, passes `MINKGW_ESR_REPLAY_KUBECONFIG: /etc/rancher/k3s/k3s.yaml`, and runs `esr_replay::live:: --ignored --nocapture --test-threads=1` on `cron: "0 5 * * *"` and `workflow_dispatch`).

## Observed k3s v1.37.2 + Gateway API v1.7.1 Replay Differences

Across all 10 traces (`27/27` checkpoints), **zero** status, `metadata.generation`, controller-written spec, persisted LKG Secret, or semantic `ConfigStore` mismatches occurred. All differences were server-side admission defaults or injected metadata:

- **13 `Deployment.spec` defaults:** `progressDeadlineSeconds=600`, `revisionHistoryLimit=10`, `template.spec.{dnsPolicy="ClusterFirst", restartPolicy="Always", schedulerName="default-scheduler"}`, `template.spec.containers[0].{terminationMessagePath="/dev/termination-log", terminationMessagePolicy="File"}`, and `{livenessProbe,readinessProbe}.{failureThreshold=3, successThreshold=1, httpGet.scheme="HTTP"}`.
- **9 `Service.spec` (`LoadBalancer`) defaults:** `allocateLoadBalancerNodePorts=true`, `externalTrafficPolicy="Cluster"`, `internalTrafficPolicy="Cluster"`, `ipFamilies=["IPv4"]`, `ipFamilyPolicy="SingleStack"`, `sessionAffinity="None"`, plus dynamically assigned `clusterIP` (IPv4), `clusterIPs` (non-empty IPv4 array), and `ports[i].nodePort` (`30000..=32767`).
- **`ConfigStore` / metadata items:** `creation_timestamp: Some(Time(<RFC3339>))` on live routes / `BackendTLSPolicy` vs `None` in model templates; `ListenerSet` integer `creation_timestamp: <digits>` vs `0`; embedded `"cm_rv":"<digits>"` inside the LKG `Secret` JSON payload; numeric policy ConfigMap `(rv=<digits>)` and `cm_rv=<digits>,` inside `GatewayClass` status messages; automatic `kubernetes.io/metadata.name` (and replay owner `minkgw.dev/esr-replay-run`) labels on `Namespace/apps`.

## Verified Measurements

- **Fast leader election sweeps (`esr_model::election::`, debug, `33.74 s` total, `10` passed, `0` failed, `2` ignored):**
  - `election_stalled_renewal_stalled_get_never_overlap`: `541` states, `902` edges — safe
  - `election_stalled_renewal_stalled_put_never_overlap`: `877` states, `1,399` edges — safe
  - `election_delayed_success_acquire_and_renew_never_overlap`: `1,002` states, `1,636` edges — safe
  - `election_wall_clock_skew_and_cas_race_never_overlap`: `1,131` states, `1,852` edges — safe
  - `election_voluntary_shutdown_drain_and_cancelled_write_never_overlap`: `1,303` states, `2,532` edges — safe
  - `mutation_election_excessive_drift_detects_overlap`: caught `NO_DUAL_WRITER` in `9` steps (`394` states, `485` edges, `t_a=8s, t_b=15s`)
  - `mutation_election_release_on_drain_timeout_fails`: caught `NO_PREMATURE_RELEASE` in `3` steps (`15` states, `15` edges)
  - `mutation_election_response_time_anchoring_fails`: caught `NO_DUAL_WRITER` in `12` steps (`711` states, `850` edges, `t_a=16s, t_b=16s`)
  - `mutation_election_wall_clock_takeover_fails`: caught `NO_DUAL_WRITER` in `0` steps (`1` state, `0` edges, `t_a=0ns, t_b=0ns`)
  - `election_digest_distinguishes_write_age_at_and_beyond_max_net_delay`: passed
  - `election_driver_drop_reclaims_all_tasks_across_phases`: passed
- **Deep leader election sweeps (`esr_model::election::tests::deep_election_`, release `thin` LTO, `245.69 s` total after `4m 21s` build, `2` tests / `5` sub-sweeps passed, `0` failed):**
  - `deep_election_combined_drift_delays_and_errors`: `54,576` states, `117,348` edges — safe
  - `deep_election_combined_drift_delays_and_shutdown`: `70,314` states, `153,413` edges — safe
  - `deep_election_combined_errors_delays_and_shutdown`: `69,775` states, `146,551` edges — safe
  - `deep_election_production_timing_stalled_get`: `2,525` states, `4,906` edges — safe
  - `deep_election_production_timing_pod_shutdown`: `4,538` states, `9,415` edges — safe
- **Phase 1–4 release `thin` LTO baselines (`2.65 s` total, unchanged):**
  - `converges_from_a_settled_world`: `2,116` states, `7,023` transitions, `4` resting places
  - `converges_from_an_empty_cluster`: `1,596` states, `5,462` transitions, `4` resting places
- **Trace replay (`esr_replay`):**
  - Offline unit tests (`esr_replay::tests::`): `12` passed, `0` failed (`3.83 s`).
  - Live k3s replay (`esr_replay::live:: --ignored`, `rancher/k3s:v1.37.2-k3s1` + Gateway API `v1.7.1` experimental CRDs): **`10` passed, `0` failed across `27` checkpoints (`20.60 s`)**.

## Completion Status

All five phases of `docs/mip-0003-verification.md` (Phases 0–5) are implemented.
