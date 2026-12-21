# MIP-0003 Phase 4 Notes

Restart-survival pointers for Phase 4 of `docs/mip-0003-verification.md`.

## Branch & PR Stack

- **Branch:** `feat/mip-0003-phase-4`
- **Base branch:** `feat/mip-0003-phase-3` (PR #71 @ `da93195`, CI-green, 0 unresolved threads)
- **Grandparent branch:** `feat/mip-0003-phase-2d` (PR #70 @ `2831f01`, CI-green, 0 unresolved threads)
- **Great-grandparent branch:** `feat/mip-0003-phase-2c` (PR #69 @ `4e660f5`, CI-green, 0 unresolved threads)
- **Root branch:** `feat/mip-0003-phase-2b` (PR #67 @ `6be5c9f`, CI-green, `MERGEABLE`/`CLEAN`)

## Implemented Changes

### 1. Declarative Properties & Seeded Defect Hooks

- Created `crates/minkgw-controller/src/esr_model/properties.rs`:
  - `check_foreign_status_preserved`: checks that every `/status` write on routes (`parents`) and `BackendTLSPolicy` (`ancestors`) preserves all foreign `controllerName` entries verbatim (`Vec<Value>`).
  - `check_no_dangling_store_parents`: checks at every resting place that no stored route, accepted `ListenerSet`, `Gateway`, `gateway_dataplane_service`, `gateway_tls`, or `provisioned_gateways` entry refers to an absent/unaccepted parent.
  - `check_compiled_config_matches_fresh`: compiles both resting and fresh-oracle `ConfigStore` via `compile_config_with_withheld`, computes `config_fingerprint` before sorting unordered collections (`prost::Message::encode_to_vec`), and verifies exact equality of `CompiledConfig`, fingerprint, and sorted withheld Gateway set.
- Exported `properties` and added `#[cfg(all(test, not(coverage)))]` mutation switches in `crates/minkgw-controller/src/esr_model/mod.rs`:
  - `drop_foreign_status_entries` (`crates/minkgw-controller/src/status.rs::merge_route_parents`)
  - `retain_dangling_route_parent` (`crates/minkgw-controller/src/reconcilers/l4_route.rs`)
  - `corrupt_compiled_config_on_non_fresh` + `compiling_fresh_oracle` (`crates/minkgw-controller/src/compiler.rs::compile_config_with_withheld`)
- Wired into `crates/minkgw-controller/src/esr_model/explorer.rs::check_step_properties` and `crates/minkgw-controller/src/esr_model/checker.rs::check_abstract_graph_with_properties` (sorting tied-distance violations so primary ESR failures remain ahead of supplementary property messages).

### 2. Per-API-Call Interleaving Steps (§8 Decision 3)

- `crates/minkgw-controller/src/reconcilers/gateway.rs`: exposed `fetch_owned_deployment_lookup`, extracted `GatewayProvisionPlan`, `plan_gateway_provisioning`, `map_provision_result`, and `apply_gateway_status_tail`, and derived `Clone` on `GatewayPrepared` and `GatewayPostReconcile`.
- `crates/minkgw-controller/src/esr_model/api_server.rs`: added `RecordedResponse`, `TransportMode::{Atomic, Step { execute_next, .. }}`, and `client_for_with_mode`; removed unused `client_for`.
- `crates/minkgw-controller/src/esr_model/kinds.rs`: added `ModelKind::{cached_value, reconcile_obj_async}`.
- `crates/minkgw-controller/src/store.rs`: added `ConfigStore::merge_status_watch_gate_from_replay` (takes explicit `cached_rv: Option<&str>` so live `latest_rv` is never clobbered during replay).
- `crates/minkgw-controller/src/esr_model/scheduler.rs`: added `Step::Continue(Kind, Key)`, `GatewayStage`, `InFlightReconcile`, `Sim.{split_api_calls, in_flight}` (defaults to `false` so Phase 1–3 baselines stay unchanged), `run_step_transport` (taking `cluster: &mut Cluster`), `apply_reconcile_split`, and `apply_continue`.

### 3. State-Space Reduction & Full-Model Replay (§8 Decision 6)

- `crates/minkgw-controller/src/esr_model/explorer.rs`:
  - `ReductionMode::{Full, Reduced}` and `explore_with_mode` (removed unused `explore`).
  - `are_independent_in`: `(Bus(K1), Bus(K2))` for `K1 != K2` and `(Bus(_), User | Finalize | Endpoints)`.
  - `ample_singleton` (with C1/C3 guards and `Option<Sim>` on singleton stack frames):
    1. Priority 1: unconditionally-ignored `Bus` events (`is_ignored_bus_event`, guarded by runtime queue-equality check and `ignored_bus_events_match_triggers_no_ops` unit test).
    2. Priority 2: unowned-`Service` `Watch` updates when `Service` queue is empty.
    3. Priority 3: non-ignored `Bus` steps when `user_budget == 0` with per-kind `finalize_can_affect` and `bus_trigger_reads_store`.
  - `GraphNode::sleep_blocked` / `CheckNode::sleep_blocked` so sleep-pruned stubs are never reported as resting places.
  - `assert_independence_sound` runs on every `Bus`-enabled `first_visit` in debug builds (and opt-in in release via `MODEL_CHECK_INDEPENDENCE=1`).
- `crates/minkgw-controller/src/esr_model/checker.rs`: added `check_sim_with_mode`, `check_reduced`, and `assert_trace_enabled_in_full_model` (replays every reduced-search counterexample step-by-step in the full model).

### 4. Phase 4 Tests (`esr_model/scenarios.rs` & `esr_model/explorer.rs`)

- `mutation_property_foreign_status_dropped`
- `mutation_property_dangling_store_parent`
- `mutation_property_compiled_config_mismatch`
- `per_api_call_steps_split_gateway_provisioning_and_route_status_patch`
- `converges_with_per_api_call_interleaving`
- `reduced_and_full_search_agree_at_budget_1`
- `reduced_search_detects_seeded_failures_and_replays_in_full_model`
- `ignored_bus_events_match_triggers_no_ops` (`explorer.rs`)
- `#[ignore]` `deep_converges_from_a_settled_world_budget_2` (automatically run by `.github/workflows/esr-deep.yml`)

## Verified Measurements

- `cargo fmt --all -- --check`: clean
- `cargo clippy --locked --workspace --all-targets -- -D warnings`: exit 0 (`7.59 s`)
- `RUSTFLAGS="--cfg coverage" cargo clippy --locked --workspace --all-targets -- -D warnings`: exit 0 (`0.49 s`)
- Workspace tests (`--test-threads=1`): `minkgw-controller --lib` `766` passed, `0` failed, `12` ignored (`131.76 s`); `minkgw-controller` bin `0`; `minkgw-dataplane` `64`; `minkgw-dataplane-core` `424`; `conformance_v1_7_rule_order` `1`; `minkgw-types` `9`.
- `python3 -W error .github/scripts/test_docs_and_release_drift.py -v`: `7` passed (`0.422 s`).
- Release `thin` LTO baselines (`2.68 s` total after `4m 01s` build):
  - `converges_from_a_settled_world`: `2,116` states, `7,023` transitions, `4` resting places (unchanged)
  - `converges_from_an_empty_cluster`: `1,596` states, `5,462` transitions, `4` resting places (unchanged)
- Budget-1 `Reduced` vs `Full` (`reduced_and_full_search_agree_at_budget_1`, debug with `assert_independence_sound` on):
  - Empty cluster (4-kind): `1,596 / 5,462 / 4` → `385 / 827 / 4` (`-75.9%` states, `-84.9%` transitions)
  - Settled world (3-kind): `2,116 / 7,023 / 4` → `1,205 / 2,751 / 4` (`-43.1%` states, `-60.8%` transitions)
- Per-API-call interleaving (`converges_with_per_api_call_interleaving`): `4,704` states, `13,948` transitions, `3` resting places (pass)
- Deep budget-2 settled (`deep_converges_from_a_settled_world_budget_2`, 3-kind, `Reduced`, release `thin` LTO): `281,443` states, `908,466` transitions, `10` resting places — all converge in `338.93 s` (`5m 39s`, compared to Phase 0 `>1.5M` states / no verdict after ~22 min)

## Next Steps (Phase 5)

- **Phase 5 (`feat/mip-0003-phase-5`):**
  - Two-instance leader election + shutdown verification using the Rust explorer with per-instance discrete `TestClock`s, bounded drift, and delayed responses (§8 Decision 4).
  - k3d/real API server trace replay comparing observables and recording any differences in `docs/mip-0003-verification.md` §3.3.
