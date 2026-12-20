# MIP-0003 Phase 2c Notes

Restart-survival pointers for Phase 2c of `docs/mip-0003-verification.md`.

## Branch & PR Stack

- **Branch:** `feat/mip-0003-phase-2c`
- **Base branch:** `feat/mip-0003-phase-2b` (PR #67 @ `6be5c9f`, rebased after review fixes)
- **Related issues:** #52 (already closed on GitHub; fix in `status::patch_route_parent_status` with unit tests across `http_route.rs`, `grpc_route.rs`, `tls_route.rs`, `l4_route.rs`, and `status.rs`), #47 (deleted-class LKG recovery).

## Key Files & Symbols

- `crates/minkgw-controller/src/esr_model/api_server.rs`
  - Added `Kind::{GatewayClass, ListenerSet, HttpRoute, ReferenceGrant}`.
  - Fixed cluster-scoped `[res, name, sub]` URL routing so `PATCH /apis/gateway.networking.k8s.io/v1/gatewayclasses/<name>/status` succeeds while `ReferenceGrant` `/status` returns `404`.
  - Unit test: `cluster_scoped_gatewayclass_status_patch_and_referencegrant_404`.
- `crates/minkgw-controller/src/esr_model/kinds.rs`
  - Added `GATEWAY_CLASS`, `LISTENER_SET`, `HTTP_ROUTE`, and `REFERENCE_GRANT` descriptors matching `main.rs`.
  - `REFERENCE_GRANT.spec_filter` is `false` to match `main.rs` (`controller::<ReferenceGrant>`).
- `crates/minkgw-controller/src/esr_model/scheduler.rs`
  - Added `initial_listener_sets` / `settled_initial_listener_sets` to `SyncParents` gating and `digest()`.
  - Gated the synthetic `"minkgw"` class in `fresh_store` / `prune` on `!world.kinds.contains(&Kind::GatewayClass)`.
  - Added `with_seed_secrets` calling `reconcilers::secret::reconcile_inner`, `gateway_class::synthesize_deleted_class_lkg_states`, and `gateway_class::refresh_deleted_classes_from_lkg` (preserving `seed_secrets` across `fresh_controller_on`).
- `crates/minkgw-controller/src/esr_model/world.rs`
  - Added `http_hostname`, `http_two_parents`, `listener_set`, `reference_grant`, and `gateway_with_class` worlds and fixture helpers.
- `crates/minkgw-controller/src/esr_model/scenarios.rs`
  - Fast tier: `observable_detects_mutations_to_phase_2c_kinds`, `converges_http_route_hostname_intersection`, `converges_two_parent_http_route`, `converges_reference_grant_cross_namespace`, `converges_listener_set`, `converges_gateway_under_deleted_class_with_and_without_deployment`, `converges_phase_2c_from_empty`.
  - Deep tier (`#[ignore]`): `deep_converges_gateway_class_and_gateway_lifecycle`, `deep_converges_listener_set_full`, `deep_converges_two_parent_http_route_from_empty`, `deep_converges_two_parent_http_route_settled`.
- `docs/mip-0003-verification.md`
  - Updated §3.3 (`SyncParents` for `ListenerSet`, `Service` in `Prune`, deleted `GatewayClass` oracle boundary) and §7 (marked Phase 2c done).

## Design Notes & Boundaries

- **Policy-free vs policy-bearing deleted `GatewayClass`:** Deleting a policy-free Default `GatewayClass` while a `Gateway` references it intentionally keeps cached Gateways serving on the running leader while a restart ends adoption (`docs/mip-0002-ca.md`). `deep_converges_gateway_class_and_gateway_lifecycle` therefore covers policy-free class create from empty (1a), Gateway delete under a policy-free class (1b), Gateway create OR policy-free class delete as separate single-action forks so `MODEL_BUDGET>=2` cannot combine them (1c), and deleted policy-bearing class with LKG Secret + owned Deployment `recovery_evidence` + `Service` + `EndpointSlice` (2). Live deletion of a policy-bearing `GatewayClass` awaits Phase 2d (`ConfigMap` and `Secret` watches).
- **`withheld_gateways`:** Intentionally cleared only by `compiler.rs::commit_compiled_withheld` (not by `evict_gateway`). In `converges_gateway_under_deleted_class_with_and_without_deployment`, the LKG fixture uses canonicalized `CanonicalRuleSet` via `minkgw_types::validate_and_canonicalize_rule_set`.

## Verified Measurements (rebased on `c363c48`; Case 1c split verified at `MODEL_BUDGET=2`)

Release deep-tier builds use `CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16`.

### Batch A (`136.16 s` runtime, `4m51s` build; Case 1c split `MODEL_BUDGET=2` rerun `68.90 s`, `4m37s` build)

| Test | States | Transitions | Resting Places |
|:---|---:|---:|---:|
| `deep_converges_from_a_settled_world_with_endpoint_slice` | 28,662 | 128,596 | 4 |
| `deep_converges_gateway_class_and_gateway_lifecycle` (1a, `MODEL_BUDGET=2`) | 52 | 106 | 3 |
| `deep_converges_gateway_class_and_gateway_lifecycle` (1b, `MODEL_BUDGET=2`) | 17 | 20 | 3 |
| `deep_converges_gateway_class_and_gateway_lifecycle` (1c create GW, `MODEL_BUDGET=2`) | 12 | 17 | 2 |
| `deep_converges_gateway_class_and_gateway_lifecycle` (1c delete GC, `MODEL_BUDGET=2`) | 7 | 7 | 2 |
| `deep_converges_gateway_class_and_gateway_lifecycle` (2, `MODEL_BUDGET=2`) | 104,880 | 400,190 | 2 |
| `deep_converges_listener_set_full` | 30,983 | 136,419 | 4 |
| `deep_converges_two_parent_http_route_from_empty` | 2,073 | 6,976 | 3 |
| `deep_converges_two_parent_http_route_settled` | 2,939 | 10,015 | 3 |

### Batch B (`266.16 s` runtime, `0.47 s` cached build)

| Test | States | Transitions | Resting Places |
|:---|---:|---:|---:|
| `deep_converges_through_a_prune` | 81,231 | 371,998 | 7 |
| `deep_converges_through_a_restart` (1: 4-kind empty) | 11,434 | 42,886 | 11 |
| `deep_converges_through_a_restart` (2: GW+Svc+EPS delete) | 120,121 | 459,711 | 5 |
| `deep_converges_through_a_restart` (3: GW+TCPRoute delete) | 1,649 | 5,184 | 4 |
| `deep_converges_through_a_restart` (4: GW+Svc fg delete) | 3,864 | 11,784 | 5 |
| `deep_converges_through_an_api_fault` (1: 3-kind empty) | 6,331 | 24,481 | 13 |
| `deep_converges_through_an_api_fault` (2: 4-kind settled) | 121,209 | 595,287 | 15 |

## Resume Commands

```bash
# Fast gate + drift checks
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
RUSTFLAGS="--cfg coverage" cargo clippy --locked --workspace --all-targets -- -D warnings
python3 -W error .github/scripts/test_docs_and_release_drift.py -v
cargo test --locked --workspace --no-fail-fast -- --test-threads=1 -q

# Release deep-tier (always scope to esr_model:: to skip live-apiserver ignored tests)
CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
  cargo test --locked --release -p minkgw-controller --lib -- \
  esr_model::scenarios::deep_converges_from_a_settled_world_with_endpoint_slice \
  esr_model::scenarios::deep_converges_listener_set_full \
  esr_model::scenarios::deep_converges_gateway_class_and_gateway_lifecycle \
  esr_model::scenarios::deep_converges_two_parent_http_route_from_empty \
  esr_model::scenarios::deep_converges_two_parent_http_route_settled \
  --ignored --nocapture --test-threads=1

CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
  cargo test --locked --release -p minkgw-controller --lib -- \
  esr_model::scenarios::deep_converges_through_a_prune \
  esr_model::scenarios::deep_converges_through_a_restart \
  esr_model::scenarios::deep_converges_through_an_api_fault \
  --ignored --nocapture --test-threads=1
```

## Next Phase (2d)

- Branch `feat/mip-0003-phase-2d` stacked on `feat/mip-0003-phase-2c` (or `main` after merge).
- Add `Kind::{Secret, ConfigMap, BackendTLSPolicy, Namespace}`, generalize `watch_cache_then` for `Secret` and `ConfigMap`, add TLS/BackendTLSPolicy/Namespace scenarios, audit `prune_with_lkg_ns` for `refresh_deleted_classes_from_lkg` on LKG Secret eviction, add `.github/workflows/esr-deep.yml`, and re-measure §4.2.
