# MIP-0003 Phase 3 Notes

Restart-survival pointers for Phase 3 of `docs/mip-0003-verification.md`.

## Branch & PR Stack

- **Branch:** `feat/mip-0003-phase-3`
- **Base branch:** `feat/mip-0003-phase-2d` (PR #70 @ `2831f01`, CI-green, 0 unresolved threads)
- **Grandparent branch:** `feat/mip-0003-phase-2c` (PR #69 @ `4e660f5`, CI-green, 0 unresolved threads)
- **Great-grandparent branch:** `feat/mip-0003-phase-2b` (PR #67 @ `6be5c9f`, CI-green, `MERGEABLE`/`CLEAN`)

## Seams Implemented

### 1. Injectable Monotonic Clock (`clock.rs`, `store.rs`, `compiler.rs`)

- Added `crates/minkgw-controller/src/clock.rs` (exported via `lib.rs`):
  - `MonotonicInstant`, `SleepFuture`, `MonotonicClock`
  - `TokioClock` (backed by `tokio::time::Instant::now()` / `tokio::time::sleep` so `#[tokio::test(start_paused = true)]` tests continue advancing with `tokio::time::advance`)
  - `TestClock` (`Mutex<MonotonicInstant>` + `watch::Sender<MonotonicInstant>` with deterministic `advance`)
  - 4 unit tests covering arithmetic, zero/multi-waiter sleep, initial instant, and `TokioClock`
- Wired `ConfigStore` (`crates/minkgw-controller/src/store.rs`):
  - `superseded_slices: DashMap<NamespacedName, Vec<(u64, MonotonicInstant)>>`
  - `ConfigStore::with_clock`, `ConfigStore::clock()`, `new_for_model` / `fork_for_model` using `TestClock`, `canonical_dump_for_model` / `hash_for_model` ignoring `clock`
  - Updated `programmed_lapses_when_the_grace_window_passes` to verify exact `PROGRAMMED_GRACE - 1ms` and `+ 1ms` boundaries
- Wired `compiler.rs` (`crates/minkgw-controller/src/compiler.rs`):
  - `compilation_loop_until` uses `store.clock()` for `COMPILE_QUIET`, `COMPILE_DEBOUNCE`, and eager `let grace_sleep = clock.sleep(PROGRAMMED_GRACE);` capture before `tokio::spawn`
  - Added `compilation_loop_with_test_clock_debounce_and_grace_expiry`
- Updated `crates/minkgw-controller/src/esr_model/scenarios.rs` to use `crate::clock::MonotonicInstant::ZERO`.

### 2. Gateway Pre/Post Pure Split (§8 Decision 3)

- Refactored `crates/minkgw-controller/src/reconcilers/gateway.rs` around unchanged async provisioning and status-patch tail:
  - `DeploymentLookup`, `needs_owned_deployment_lookup`, `fetch_owned_deployment_lookup`, `GatewayPrepared`, `GatewayPreReconcile` (including `NeedsDeploymentLookup` so stale `NotNeeded` never evicts a Gateway without checking ownership), `reconcile_gateway_pre`
  - `ProvisionFailure`, `ProvisioningOutcome` (boxed `service: Box<Service>` to satisfy `clippy::large_enum_variant`), `TcpProbeCheck`, `ProbeOutcome` (keeping `WaitingForEndpoints` distinct from `NoProbeRequired` so a skipped probe never turns into a successful probe), `needs_tcp_probe`, `GatewayPostReconcile`, `reconcile_gateway_post`
- Added 3 direct synchronous unit test suites:
  - `needs_owned_deployment_lookup_matrix`
  - `reconcile_gateway_pre_covers_validation_deletion_class_gates_and_writes` (including stale `NotNeeded` → `NeedsDeploymentLookup` transition)
  - `reconcile_gateway_post_covers_outcomes_probes_conflicts_and_unchanged_diff` (including `WaitingForEndpoints` race)

### 3. Single Descriptor Table (§6.3)

- Added `crates/minkgw-controller/src/descriptors.rs` (exported via `lib.rs`):
  - `ControllerKind` covering all 15 controllers, `OwnedResource`, `WatchScope`, `CacheWatch<K, W>` (with lazy `CacheWatchMapFn` taking `&dyn Fn() -> Vec<Arc<K>>` so `EndpointSlice` and other auxiliary watches skip reflector snapshots on fast paths), `KindDescriptor<K>`, all 15 static descriptors, `owners_of`, `WatchDependentCaches`, `dependents_for_{config_map,secret,endpoint_slice}`, `spawn_controller`
  - 3 unit test suites covering round-trips/ownership, `stored_keys`/`gone`/`evict_if_absent` across all descriptors, and dependent fan-out helpers (including counting loader assertions for `EndpointSlice`)
- Refactored `crates/minkgw-controller/src/main.rs` to spawn all 15 controllers via `descriptors::spawn_controller(&descriptors::*, ...)`.
- Refactored `crates/minkgw-controller/src/prune.rs` (`prune_with_descriptor`, descriptor-driven `prune_routes`, `SERVICE`/`ENDPOINT_SLICE` `stored_keys` and `evict_if_absent`, `GATEWAY_CLASS.stored_keys`), preserving readiness checks, test hooks, and deleted-class LKG cleanup.
- Refactored `crates/minkgw-controller/src/esr_model/api_server.rs` (`pub(crate) use crate::descriptors::ControllerKind as Kind;`) and `crates/minkgw-controller/src/esr_model/kinds.rs` (thin adapter over `&'static KindDescriptor<K>` with zero restated descriptors or wiring, returning woken keys from `ModelKind::bus`).

## Verified Measurements

- `cargo fmt --all -- --check`: clean
- `cargo clippy --locked --workspace --all-targets -- -D warnings`: exit 0
- `RUSTFLAGS="--cfg coverage" cargo clippy --locked --workspace --all-targets -- -D warnings`: exit 0
- Workspace tests (`--test-threads=1`): `minkgw-controller --lib` `758` passed, `0` failed, `11` ignored; `minkgw-controller` bin `0`; `minkgw-dataplane` `64`; `minkgw-dataplane-core` `424`; `conformance_v1_7_rule_order` `1`; `minkgw-types` `9`.
- Section 4.2 baselines (release `thin` LTO, `2.69 s` total):
  - `converges_from_a_settled_world`: `2,116` states, `7,023` transitions, `4` resting places (unchanged from Phase 2d)
  - `converges_from_an_empty_cluster`: `1,596` states, `5,462` transitions, `4` resting places (unchanged from Phase 2d)
- Conformance report note: conformance runs only on the `conformance` workflow; Phase 3 changes are structural seams with unchanged ESR baseline counts and zero behavioral changes.

## Next Steps (Phases 4 & 5)

- **Phase 4 (`feat/mip-0003-phase-4`):** declarative properties + seeded defect tests (preserve foreign controller status entries, no dangling parent entries in store, compiled config equals fresh store compile), per-API-call interleaving steps inside reconciles, sleep-set + `Bus`-priority state-space reduction with independence soundness assertions and budget-1 full-vs-reduced equivalence check (§8 Decision 6), and budget-2 settled-world sweep inside the deep tier.
- **Phase 5 (`feat/mip-0003-phase-5`):** two-instance leader election + shutdown verification using the Rust explorer with per-instance discrete `TestClock`s, bounded drift, and delayed responses (§8 Decision 4), plus k3d/real API server trace replay comparing observables and recording differences in §3.3.
