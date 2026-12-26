# MIP-0002 Phase 3 Notes (PR 3a + PR 3b)

This document records the commits, verification counts, and invariants for MIP-0002 Phase 3 (`audit` mode, upfront `ClientHello` classification, compliance telemetry, rate-limited logging, and stale-policy connection tracking) across sandbox restarts.

## Stacked Commits

- **Base (Phase 2):** `9651bfe` (`chore(dataplane): handle Result from intersect_rule_sets after PR #123 rebase`)
- **PR 3a:** `a5f8f3b` (`feat(tls): add MIP-0002 Phase 3a compliance metrics, logger, stale tracker, and audit callbacks`)
- **PR 3b branch:** `agy/mip-0002-p3b-wire-audit-and-telemetry` (stacked on `a5f8f3b`; PR against `main` deferred until Phase 2 + PR 3a merge)

## Scope Delivered in PR 3b

1. **`ProxyMetrics::tls_compliance`:** Embedded `Arc<TlsComplianceRecorder>` inside `ProxyMetrics::register_in` so `ProxyMetrics::isolated()` automatically provides a private-registry recorder with zero changes to `ProxyState { ... }` literals.
2. **Audit-Only & Enforce-Recording Verifiers (`tls_policy.rs`):**
   - `PolicyClientCertVerifier::enforce` and `PolicyServerCertVerifier::enforce` changed to `Option<Arc<CompiledRuleSet>>`.
   - Added `PolicyClientCertVerifier::audit_only`, `PolicyServerCertVerifier::audit_only_verified`, `PolicyServerCertVerifier::audit_only_no_chain_check`, and `.with_recorder(...)` on `PolicySigningKey`, `PolicyClientCertVerifier`, and `PolicyServerCertVerifier`.
   - Audit-only mode leaves `supported_verify_schemes()` and `root_hint_subjects()` unfiltered and never rejects handshakes.
   - Removed duplicate leaf-SPKI audit check from `audit_handshake_scheme_and_spki` (now audits only `dss.scheme`; SPKI auditing happens once in `verify_*_cert`).
   - Added `CompiledTlsPolicy::frontend_enforce_digest(&self) -> &str` and `CompiledTlsPolicy::audit_backend_key(&self) -> u64`.
3. **Shared Compliance Helpers (`tls_compliance.rs`):**
   - Refined `attribute_tls_error` inside `attribute_frontend_handshake_error` (`trust anchor` -> `TrustAnchorKey`; peer/client/chain policy rejections -> `ClientCertKey`; SNI/server rejections -> `ServerCertKey`).
   - Added `attribute_backend_handshake_error`.
   - Added `TlsComplianceRecorder::record_handshake_success_opt` (records `"resumed"` when `kx_group` is `None`).
   - Added `BackendAuditContext`, `audit_negotiated_backend_params`, and `TrackedTlsStream<S>`.
4. **Frontend HTTPS, `TLSRoute` `Terminate`, Backend `Upstream`, `RequestMirror`, `ext_authz`:**
   - `PortServerConfigs` stores `PortTlsEntry { config, enforce, audit, resolver }` and `SniCertResolver::lookup_entry` distinguishes `PolicyBlocked(Option<&'static str>)` from policy-free `Malformed` tombstones and pre-classified `Cert(CertKeyInfo)`.
   - `PortTlsAcceptor` classifies `ClientHello` upfront via shared `OnceLock<ClientHelloCapture>`, records success/failure/audit/rejected events, and attaches `FrontendStalePolicyGuard` (cloned into WebSocket upgrade tasks in `rama/proxy.rs`).
   - `l4_proxy.rs` (`TLSRoute` `Terminate` only; `Passthrough` untouched) captures `ClientHelloSummary` from the existing peek buffer (zero extra socket reads), records frontend/backend telemetry, and holds both `_frontend_stale` and `_backend_stale` guards across `copy_bidirectional_idle`.
   - `UpstreamTlsIo<S>` holds `Option<StalePolicyGuard>` covering HTTP/1 pool, HTTP/2 multiplexed, gRPC, and upgraded WebSocket backend sockets. `audit_backend_key` is mixed into `UpstreamTarget::tls_key` while keeping `policy_key` strictly `enforce`-only so audit-only changes dial fresh audited connections without marking old connections stale.
   - `mirror.rs` and `ext_authz.rs` wrap TLS streams in `TrackedTlsStream`, include `audit_digest` in `ext_authz::tls_fingerprint`, and record handshake/withheld/audit telemetry.
   - `ClientIdentity` caches pre-classified `cert_info: Option<CertKeyInfo>` at config load time.
5. **Dual-Digest ACKs & Non-Compliant Cert Inventory (`config_receiver.rs`, `bootstrap.rs`):**
   - Removed `TlsCryptoPolicySupport::UnsupportedAuditOnly`; valid `audit` rulesets (and valid `enforce ∩ audit` intersections) return `TlsCryptoPolicySupport::Supported`.
   - `publish_config_for_gateway_with_recorder` updates `on_enforce_policy_swap`, `set_applied_policy`, and `set_noncompliant_certs` immediately after the 4 ordered `ArcSwap::store` calls (`FrontendTls` -> `Lbs` -> `ProxySnapshot` -> `L4Config`).
   - `minkgw_tls_noncompliant_certs` short-circuits to empty when `tls_policies.is_empty()` and excludes the self-signed bootstrap placeholder.
   - `handle_config` reads both `installed_enforce_digest` and `installed_audit_digest` straight from `state.snapshot.load().tls_policy`.
   - `dp_model::startup::Config::Audit.audit_digest()` updated to `"0123456789abcdef"`.

## Key Invariants

- **Zero `unsafe`, zero `.unwrap()` in production code, zero dead code.**
- **Zero-regression policy-free fast path:** `apply_config` passes `recorder: None` so `perf-gate` sees no telemetry overhead.
- **No `webpki` or `CertifiedKey::keys_match()` on MinkGW's own server/client certificates.** Own certificates are classified via `x509-parser` (`CertKeyInfo`).
- **Stale-policy gauge never dips negative:** `StalePolicyEpoch` uses packed `STALE_BIT | live_count` with `stale_mu` serializing stale transitions and gauge updates.
- **Audit-only never rejects and never marks enforce connections stale:** `policy_key` remains strictly `enforce`-only across `Upstream`, `ext_authz`, and `StalePolicyTracker`.
- **No double-counting:**
  - `verify_tls12_signature` / `verify_tls13_signature` audit only `dss.scheme` (SPKI auditing runs once in `verify_*_cert`).
  - `PolicySigningKey` and `PolicyClientCertVerifier` emit `ComplianceAction::Rejected` directly; `PortTlsAcceptor` emits `Rejected` only for `PolicyBlocked`, `KxGroup`, `TlsVersion`, and `CipherSuite` (not `SignatureScheme`, `ClientCertKey`, or `TrustAnchorKey`, and never for policy-free `Malformed` tombstones).
- **Ordered publication preserved:** `FrontendTls` -> `Lbs` -> `ProxySnapshot` -> `L4Config` -> compliance recorder updates.

## `dp_model::startup` Fast-Tier Results

Command:
```bash
CARGO_TARGET_DIR=/home/antigravity/minkgw/target-p2c cargo test -p minkgw-dataplane-core --lib dp_model::startup -- --test-threads=1 --nocapture
```

Result: `13 passed; 0 failed; 2 ignored` (`143.27s`)

| Scenario | States | Edges | Runtime | Verdict |
|---|---:|---:|---:|---|
| `cold start` | 1057 | 3802 | 2.71s | PASS |
| `rollback` | 1274 | 4414 | 3.81s | PASS |
| `skipped and failed configs` | 3047 | 9965 | 11.54s | PASS |
| `lost controller` | 2500 | 11912 | 12.74s | PASS |
| `acknowledged listener` | 6732 | 23335 | 22.66s | PASS |
| `policy outcomes` | 2559 | 8961 | 10.11s | PASS |

`equal_startup_keys_have_equal_futures`:
- `cold start unmerged to depth 6: 192 keys, 697 revisits`
- `lost controller unmerged to depth 5: 157 keys, 2134 revisits`

## Integration Tests Added (`crates/minkgw-dataplane/src/rama/tls_compliance_tests.rs`)

All tests use `ProxyMetrics::isolated()` for parallel/process isolation:
1. `live_audit_to_enforce_flip_tracks_stale_policy_and_zero_allowed_semantics`
2. `websocket_upgrade_over_https_holds_frontend_stale_policy_guard_until_closed`
3. `audit_only_mode_covers_mtls_upstream_tlsroute_mirror_ext_authz_and_noncompliant_certs`
4. `applied_policy_info_label_swap_and_bootstrap_exclusion`

## Performance Gate (vs `9db811d`, callgrind 3-run median)

Measured split across `minkgw-dataplane-core` (`761791666bbf9803` vs `108dc2a3b46e991b`) and `minkgw-controller` (`92a9d0ff18049d8a` vs `38faea0ea64a458b`, `perf-gate.py` `measure()`):

| Crate | Scenario | Baseline (`9db811d`) | Current (`81e8486`) | Delta | Budget | Verdict |
|---|---|---:|---:|---:|---:|---|
| `minkgw-controller` | `compile_config` | `73,092,125` | `73,019,674` | `-0.10%` | `≤ +5%` | PASS |
| `minkgw-dataplane-core` | `plan_request_exact` | `1,571,011` | `1,617,011` | `+2.93%` | `≤ +5%` | PASS |
| `minkgw-dataplane-core` | `plan_request_prefix_scan` | `4,638,011` | `4,652,011` | `+0.30%` | `≤ +5%` | PASS |
| `minkgw-dataplane-core` | `plan_request_no_match` | `3,448,011` | `3,442,011` | `-0.17%` | `≤ +5%` | PASS |
| `minkgw-dataplane-core` | `apply_config_cold` | `38,876,191` | `38,901,375` | `+0.06%` | `≤ +5%` | PASS |
| `minkgw-dataplane-core` | `apply_config_endpoint_update` | `50,712,401` | `50,746,760` | `+0.07%` | `≤ +5%` | PASS |
| `minkgw-dataplane-core` | `frontend_tls_select` | `1,290,011` | `1,305,011` | `+1.16%` | `≤ +5%` | PASS |
| `minkgw-dataplane-core` | `listener_manager_idle_100_ticks` | `5,030,481` | `5,043,481` | `+0.26%` | `≤ +5%` | PASS |
