# MIP-0003 Phase 2d Notes

Restart-survival pointers for Phase 2d of `docs/mip-0003-verification.md`.

## Branch & PR Stack

- **Branch:** `feat/mip-0003-phase-2d`
- **Base branch:** `feat/mip-0003-phase-2c` (PR #69 @ `8e6749e`, `MERGEABLE`/`CLEAN`)
- **Grandparent branch:** `feat/mip-0003-phase-2b` (PR #67 @ `fae4816`, `MERGEABLE`/`CLEAN`)
- **Nightly workflow:** `.github/workflows/esr-deep.yml` (`schedule: "0 4 * * *"`, `workflow_dispatch`, `thin` LTO, `codegen-units=16`, scoped to `esr_model:: --ignored`)

## Key Files & Symbols

- `crates/minkgw-controller/src/esr_model/api_server.rs`
  - Added `Kind::{Secret, ConfigMap, BackendTLSPolicy, Namespace}` and `Kind::of_resource` mappings.
  - Added cluster-scoped `["namespaces", name, "status"]` route before `["namespaces", ns, res]`.
  - Added `Cluster::handle_with_content_type` returning `404 NotFound` on absent `application/merge-patch+json` / `application/strategic-merge-patch+json` PATCH (matching Kubernetes and `tls_policy::{persist_lkg_active, delete_lkg_entry}`).
  - Unit test: `phase_2d_kinds_status_subresource_namespace_and_merge_patch_404`.
- `crates/minkgw-controller/src/esr_model/kinds.rs`
  - Generalized `CacheThen<K>` and `ModelKind::cache_then` with `WatchCaches<'a>` returning `Vec<(Kind, Key)>`.
  - Added `BACKEND_TLS_POLICY`, `SECRET`, `CONFIG_MAP`, and `NAMESPACE` descriptors mirroring all six `main.rs` `watch_cache_then` sites (`EndpointSlice`, `ConfigMap`, `Secret`).
  - `NAMESPACE.pruned` is `None` (matching `PruneReaders`, which has no `Namespace` reflector store).
- `crates/minkgw-controller/src/esr_model/scheduler.rs`
  - Enabled `policy_sync_gated` when `Kind::GatewayClass` is paired with initial `ConfigMap`/`Secret` LIST items; called `mark_policy_inputs_synced` when initial `ConfigMap`/`Secret` LISTs drain (Stage 0).
  - Added `synthesized_lkg_classes` calling `synthesize_deleted_class_lkg_states` once policy inputs sync and `GatewayClass` LIST drains (Stage 0.5).
  - Guarded `seed_secrets` fill in `Sim::prune` when `Kind::Secret` is modeled.
  - Added `cached_of<K>` helper and fanned out `WatchCaches` wake-ups to all dependent kinds in `Step::Watch`.
  - Normalized `GatewayClass.status.conditions[].message` provenance phrase (`"retaining LKG policy from minkgw-tls-policy-lkg ("` → `"retaining prior policy ("`) in `Sim::observable` (paired with `format_redacted_gc` in `store.rs`).
- `crates/minkgw-controller/src/store.rs`
  - In `format_redacted_gc` (test-only ESR observable), normalized `"retaining LKG policy from minkgw-tls-policy-lkg ("` → `"retaining prior policy ("` and redacted `generation` to `<deleted>` when `gc.deleted == true` (`GatewayClassState.generation` is never read in production for deleted classes).
- `crates/minkgw-controller/src/esr_model/world.rs`
  - Added `tls_secret`, `backend_tls_policy`, `namespace_selector`, and `policy_gateway_class` worlds reusing `TEST_CERT_PEM`, `TEST_KEY_PEM`, and `MISMATCHED_KEY_PEM`.
- `crates/minkgw-controller/src/esr_model/scenarios.rs`
  - Fast tier: `observable_detects_mutations_to_phase_2d_kinds`, `converges_tls_listener_secret_lifecycle`, `converges_backend_tls_policy_and_ca_configmap`, `converges_namespace_label_selector`, `converges_policy_gateway_class_configmap_and_lkg`.
  - Deep tier (`#[ignore]`): `deep_converges_phase_2d_settled_worlds`.
- `.github/workflows/esr-deep.yml`
  - Nightly release deep-tier workflow using only verified Node 24 actions (`actions/checkout@v7`, `dtolnay/rust-toolchain@v1`, `Swatinem/rust-cache@v2`).

## Production Findings & Notes

- **`prune_with_lkg_ns` audit:** already calls `reconcile_deleted_class(store, key, lkg_ns, Some(referenced_by_gateway))` for every stale deleted `GatewayClass` right after `evict_secret` (strictly more informed than `main.rs`, which passes `None`).
- **`PruneReaders` omits `Namespace`:** documented in `docs/mip-0003-verification.md` §3.3 (`NAMESPACE.pruned = None`).
- **`Retained` provenance & deleted `GatewayClassState.generation`:** when a policy-bearing `GatewayClass` transitions in memory vs loads from `minkgw-tls-policy-lkg` after restart, all semantic fields match identically; only the provenance wording (`"retaining prior policy"` vs `"retaining LKG policy from minkgw-tls-policy-lkg"`) and deleted-class `generation` (`1` vs `0`) differ. Both are normalized strictly in the test-only ESR observable.

## Verified Measurements

### Fast tier (`minkgw-controller` debug: `85.54 s`, `741` passed, `11` ignored)

| Scenario | States | Transitions | Resting Places |
|:---|---:|---:|---:|
| `converges_tls_listener_secret_lifecycle` (valid → edit/delete) | 55 | 107 | 3 |
| `converges_tls_listener_secret_lifecycle` (missing → create) | 41 | 81 | 2 |
| `converges_tls_listener_secret_lifecycle` (invalid → valid) | 16 | 28 | 2 |
| `converges_backend_tls_policy_and_ca_configmap` (settled) | 810 | 3,039 | 4 |
| `converges_backend_tls_policy_and_ca_configmap` (recover) | 396 | 1,500 | 2 |
| `converges_namespace_label_selector` (alpha → beta/delete) | 248 | 590 | 3 |
| `converges_namespace_label_selector` (beta → alpha) | 125 | 296 | 2 |
| `converges_policy_gateway_class_configmap_and_lkg` | 430 | 1,342 | 3 |

### Section 4.2 baselines (release `thin` LTO, `2.65 s` total)

| Scenario | States | Transitions | Resting Places |
|:---|---:|---:|---:|
| `converges_from_a_settled_world` | 2,116 | 7,023 | 4 |
| `converges_from_an_empty_cluster` (with `EndpointSlice`) | 1,596 | 5,462 | 4 |

### Full deep tier (`esr_model:: --ignored`, release `thin` LTO, `4m38s` build)

| Test | States | Transitions | Resting Places |
|:---|---:|---:|---:|
| `deep_converges_from_a_settled_world_with_endpoint_slice` | 29,504 | 132,820 | 4 |
| `deep_converges_gateway_class_and_gateway_lifecycle` (1a/1b/1c/2) | 11 / 17 / 12 / 104,880 | 15 / 20 / 17 / 400,190 | 2 / 3 / 2 / 2 |
| `deep_converges_listener_set_full` | 30,983 | 136,419 | 4 |
| `deep_converges_phase_2d_settled_worlds` (1: deleted policy GC) | 16 | 26 | 2 |
| `deep_converges_phase_2d_settled_worlds` (2: BTLS + CA CM) | 846 | 3,128 | 5 |
| `deep_converges_through_a_prune` | 84,593 | 390,237 | 7 |
| `deep_converges_through_a_restart` (1/2/3/4) | 11,434 / 119,554 / 1,649 / 3,864 | 42,886 / 458,671 / 5,184 / 11,784 | 11 / 5 / 4 / 5 |
| `deep_converges_through_an_api_fault` (1/2) | 6,331 / 124,848 | 24,481 / 615,048 | 13 / 15 |
| `deep_converges_two_parent_http_route_from_empty` | 2,073 | 6,976 | 3 |
| `deep_converges_two_parent_http_route_settled` | 2,939 | 10,015 | 3 |

## Resume & Pending Review Rounds

- **PR #67 (`feat/mip-0003-phase-2b`)** has 3 new review comments (`4992318427` P1 `evict_endpointslice_if_absent`, `4992318429` `service_port_names` stale removal, `4992318433` optional test cleanup removing raw pointer).
- **PR #69 (`feat/mip-0003-phase-2c`)** has 3 new review comments (`4992319520` literal `budget` in deterministic tests, `4992319524` allow `delete(gc_key())` in Case 1c, `4992319528` reuse `status::conditions_equal`).
- **Next Phase (3):** single descriptor table `descriptors.rs` wired into `main.rs`, `prune.rs`, and `esr_model/kinds.rs`; split `reconcilers/gateway.rs` into sync pre/post + async provisioning pure functions (§8 Decision 3); injectable `MonotonicClock` (`clock.rs`) wired into `ConfigStore` and `compiler.rs` with `TestClock` unit tests (keep coverage ≥85%).
