# MIP-0002 Phase 3 Notes (PR 3a + PR 3b)

This document records the commits, verification counts, and invariants for MIP-0002 Phase 3 (`audit` mode, upfront `ClientHello` classification, compliance telemetry, rate-limited logging, and stale-policy connection tracking) across sandbox restarts.

## Stacked Commits

- **Base (Phase 2 / PR 2d):** **Merged** ([PR #141](https://github.com/minkgw/minkgw/pull/141), `10d9fb890cfedbc9232a073bcb38ebaa1589764f`)
- **PR 3a:** **Merged** ([PR #144](https://github.com/minkgw/minkgw/pull/144), `77a2445d1b587e21a08d6576db507a0eb4fe4c60`)
- **PR 3b branch:** `agy/mip-0002-p3b-wire-audit-and-telemetry` (rebased onto `origin/main` `77a2445d1b587e21a08d6576db507a0eb4fe4c60`)

## Scope Delivered in PR 3b

1. **`ProxyMetrics::tls_compliance`:** Embedded `Arc<TlsComplianceRecorder>` inside `ProxyMetrics::register_in` so `ProxyMetrics::isolated()` automatically provides a private-registry recorder with zero changes to `ProxyState { ... }` literals. Preserves the monotonic-epoch help text on `minkgw_tls_connections_stale_policy`.
2. **Audit-Only & Enforce-Recording Verifiers (`tls_policy.rs`):**
   - `PolicyClientCertVerifier::enforce` and `PolicyServerCertVerifier::enforce` changed to `Option<Arc<CompiledRuleSet>>`.
   - Added `PolicyClientCertVerifier::audit_only`, `PolicyServerCertVerifier::audit_only_verified`, `PolicyServerCertVerifier::audit_only_no_chain_check`, and `.with_recorder(...)` on `PolicySigningKey`, `PolicyClientCertVerifier`, and `PolicyServerCertVerifier`.
   - Preserves `main`'s typed `TlsPolicyRejection`, `reclassify_filtered_anchor_error`, unconditional `unfiltered_anchors`, `ServerVerifyMode::NoChainCheck { skip_inner_sig_verify }`, and cross-signed alternate-path check in **both** `verify_path_policy` and `audit_verified_path_only`.
   - Audit-only mode leaves `supported_verify_schemes()` and `root_hint_subjects()` unfiltered and never rejects handshakes.
   - Single-count `audit_handshake_scheme` (audits only `dss.scheme`; SPKI auditing happens once in `verify_*_cert`).
   - Added `CertKeyInfo::leaf_signature_algorithm(&self) -> Option<rustls::SignatureAlgorithm>`, `CompiledTlsPolicy::frontend_enforce_digest(&self) -> &str`, and `CompiledTlsPolicy::audit_backend_key(&self) -> u64`.
3. **Shared Compliance Helpers (`tls_compliance.rs`):**
   - Preserves `main`'s typed `attribute_tls_error` (`incompatible signing key` -> `SignatureScheme`, `no server certificate` -> `ServerCertKey`, other `General` -> `Other`).
   - `attribute_backend_tls_error` checks `extract_tls_policy_rejection_reason` first for exact `BackendCertKey` / `TrustAnchorKey` / `SignatureScheme` attribution.
   - Two-part post-handshake version verification (Claude PR #144 review `5069391405`):
     1. `evaluate_client_hello_audit` checks `!audit_rule_set.protocol_versions.iter().any(|v| v.version == ProtocolVersion::TLSv1_2)` instead of `min_tls_version == TLS1_3` so a TLS 1.3-only cipher suite list paired with `min_tls_version: TLS1_2` also flags `TlsVersion`.
     2. Both `rama/tls.rs::record_frontend_audit_on_accept` and `l4_proxy.rs` (`TLSRoute` `Terminate`) clone `ClientHelloSummary`, override `offers_tls13 = (ver == ProtocolVersion::TLSv1_3)`, pass `CertKeyInfo::leaf_signature_algorithm()` to `evaluate_client_hello_audit`, and emit `TlsVersion` when `!emitted_tls_version && protocol_version.is_some_and(|v| !audit.protocol_versions.iter().any(|pv| pv.version == v))`.
   - Added `TlsComplianceRecorder::record_handshake_success_opt` (records `"resumed"` when `kx_group` is `None`), `BackendAuditContext`, `audit_negotiated_backend_params`, and `TrackedTlsStream<S>`.
4. **Frontend HTTPS, `TLSRoute` `Terminate`, Backend `Upstream`, `RequestMirror`, `ext_authz`:**
   - `PortServerConfigs` stores `PortTlsEntry { handshake: PortHandshake, enforce, audit, resolver }` preserving `PortHandshake::client_cert_validates`, and `SniCertResolver::lookup_entry` distinguishes `PolicyBlocked(Option<&'static str>)` from policy-free `Malformed` tombstones and `Option<CertKeyInfo>`.
   - `PortTlsAcceptor` allocates `OnceLock<ClientHelloCapture>` only when `compliance_recorder()` is `Some` (zero-alloc recorder-less fast path), records success/failure/audit/rejected events, and attaches `FrontendStalePolicyGuard` (cloned into WebSocket upgrade tasks in `rama/proxy.rs`).
   - `l4_proxy.rs` (`TLSRoute` `Terminate` only; `Passthrough` untouched) captures `ClientHelloSummary` from the existing peek buffer (zero extra socket reads), records frontend/backend telemetry, and holds both `_frontend_stale` and `_backend_stale` guards across `copy_bidirectional_idle`. `config_receiver.rs` skips SPKI denial for unclassifiable `TLSRoute` `Terminate` intermediates when `enforce` is `None`.
   - `UpstreamTlsIo<S>` preserves vectored write forwarding and holds `Option<StalePolicyGuard>` covering HTTP/1 pool, HTTP/2 multiplexed, gRPC, and upgraded WebSocket backend sockets. `audit_backend_key` is mixed into `UpstreamTarget::tls_key` while keeping `policy_key` strictly `enforce`-only so audit-only changes dial fresh audited connections without marking old connections stale.
   - `mirror.rs` (preserving `Result<CachedBackendTlsConfig, BackendTlsConfigError>`) and `ext_authz.rs` (preserving `policy_generation`, `evict_superseded_policy_at`, TTL-only prune) wrap TLS streams in `TrackedTlsStream`, include `audit_digest` in `ext_authz::tls_fingerprint`, and record handshake/withheld/audit telemetry.
   - `ClientIdentity` caches pre-classified `cert_info: Option<CertKeyInfo>` at config load time.
5. **Single-Pass Preflight, Dual-Digest ACKs & Non-Compliant Cert Inventory (`config_receiver.rs`, `bootstrap.rs`, Helm):**
   - Implemented `preflight_tls_crypto_policies(config) -> (TlsCryptoPolicySupport, HashMap<...>)` (Astra PR #141 deferred cleanup `5066193516`) so `handle_config` -> `publish_config_for_gateway_with_recorder` compiles each `CompiledTlsPolicy` once instead of twice. `evaluate_tls_crypto_policy_support(config)` delegates to `.0`.
   - Valid `audit` rulesets (and valid `enforce ∩ audit` intersections) return `TlsCryptoPolicySupport::Supported` and ACK both `applied_enforce_digest` and `applied_audit_digest`. `UnsupportedAuditOnly` is retained solely for legacy `v0.8.0` cross-version-incompatible `audit` rules (applies `enforce`, leaves `applied_audit_digest` empty).
   - `publish_config_for_gateway_with_recorder` updates `on_enforce_policy_swap`, `set_applied_policy`, and `set_noncompliant_certs` immediately after the 4 ordered `ArcSwap::store` calls (`FrontendTls` -> `Lbs` -> `ProxySnapshot` -> `L4Config`).
   - `minkgw_tls_noncompliant_certs` short-circuits to empty when `tls_policies.is_empty()` and excludes the self-signed bootstrap placeholder.
   - `dp_model::startup::Config::Audit.audit_digest()` updated to `"0123456789abcdef"`.
   - Updated `deploy/helm/values.yaml` and `deploy/helm/templates/tls-policy-configmap.yaml` comments for live Phase 3 `audit` dry-run telemetry.

## Key Invariants

- **Zero `unsafe`, zero `.unwrap()` in production code, zero dead code.**
- **Zero-regression policy-free fast path:** `apply_config` passes `recorder: None` and `PortTlsAcceptor` skips `OnceLock` allocation when no recorder is attached.
- **No `webpki` or `CertifiedKey::keys_match()` on MinkGW's own server/client certificates.** Own certificates are classified via `x509-parser` (`CertKeyInfo`).
- **Stale-policy gauge never dips negative:** `StalePolicyEpoch` uses packed `STALE_BIT | live_count` with `stale_mu` serializing stale transitions and gauge updates.
- **Audit-only never rejects and never marks enforce connections stale:** `policy_key` remains strictly `enforce`-only across `Upstream`, `ext_authz`, and `StalePolicyTracker`.
- **No double-counting:**
  - `verify_tls12_signature` / `verify_tls13_signature` audit only `dss.scheme` (SPKI auditing runs once in `verify_*_cert`).
  - `PolicySigningKey` and `PolicyClientCertVerifier` emit `ComplianceAction::Rejected` directly; `PortTlsAcceptor` and `TLSRoute` `Terminate` emit `Rejected` only for `PolicyBlocked`, `KxGroup`, `TlsVersion`, and `CipherSuite` (not `SignatureScheme`, `ClientCertKey`, or `TrustAnchorKey`, and never for policy-free `Malformed` tombstones).
- **TLS 1.2-only cipher-suite audit caveat:** When `audit` excludes TLS 1.3 (e.g. lists only TLS 1.2 cipher suites) while the active listener still permits TLS 1.3, dual-version clients negotiate TLS 1.3 and emit `tls_version` / `TLSv1.3`; this means "negotiated TLS 1.3", not guaranteed rejection under `enforce` (filtering by offered TLS 1.2 suites would hide TLS 1.3-only clients that also list TLS 1.2 suites).
- **Ordered publication preserved:** `FrontendTls` -> `Lbs` -> `ProxySnapshot` -> `L4Config` -> compliance recorder updates.

## `dp_model::startup` Fast-Tier Results

Command:
```bash
CARGO_TARGET_DIR=/home/antigravity/minkgw/target-p2c cargo test -p minkgw-dataplane-core --lib dp_model::startup -- --test-threads=1 --nocapture
```

Result: `13 passed; 0 failed; 2 ignored` (`124.97s`)

| Scenario | States | Edges | Runtime | Verdict |
|---|---:|---:|---:|---|
| `cold start` | 1057 | 3802 | 2.56s | PASS |
| `rollback` | 1274 | 4414 | 3.52s | PASS |
| `skipped and failed configs` | 3047 | 9965 | 8.38s | PASS |
| `lost controller` | 2500 | 11912 | 8.59s | PASS |
| `acknowledged listener` | 6732 | 23335 | 18.64s | PASS |
| `policy outcomes` | 2559 | 8961 | 8.56s | PASS |

`equal_startup_keys_have_equal_futures`:
- `cold start unmerged to depth 6: 192 keys, 697 revisits`
- `lost controller unmerged to depth 5: 157 keys, 2134 revisits`

## Integration Tests Added (`crates/minkgw-dataplane/src/rama/tls_compliance_tests.rs`)

All 6 tests use `ProxyMetrics::isolated()` for parallel/process isolation:
1. `live_audit_to_enforce_flip_tracks_stale_policy_and_zero_allowed_semantics`
2. `websocket_upgrade_over_https_holds_frontend_stale_policy_guard_until_closed`
3. `audit_only_mode_covers_mtls_upstream_tlsroute_mirror_ext_authz_and_noncompliant_certs`
4. `applied_policy_info_label_swap_and_bootstrap_exclusion`
5. `tls12_only_client_audited_post_handshake_without_false_negatives_or_positives`
6. `min_tls12_with_tls13_only_cipher_suites_flags_tls_version_for_tls12_client`

## Rebased Verification Counts (on `origin/main` `77a2445`)

- `cargo fmt --all -- --check`: PASS
- `cargo clippy --workspace --all-targets -- -D warnings`: PASS (0 warnings)
- `cargo test -p minkgw-types -q`: `15 passed; 0 failed` (`1.42s`)
- `cargo test -p minkgw-dataplane-core -- --test-threads=1 -q`: `647 passed; 0 failed; 11 ignored` (`169.11s`), `conformance_v1_7_rule_order.rs`: `1 passed; 0 failed` (`0.00s`)
- `cargo test -p minkgw-dataplane-core --lib dp_model::startup -- --test-threads=1 --nocapture`: `13 passed; 0 failed; 2 ignored` (`124.97s`)
- `cargo test -p minkgw-dataplane --bins -- --test-threads=1 -q`: `187 passed; 0 failed; 16 ignored` (`186` full run + `6/6` `tls_compliance_tests`)
- `cargo test -p minkgw-controller -q`: `976 passed; 0 failed; 33 ignored` (`297.41s`)
- `python3 .github/scripts/test_docs_and_release_drift.py`: `7/7 OK`
- `python3 .github/scripts/test_helm_chart.py`: `25/25 OK (skipped=173)`

## Performance Gate (vs `9db811d`, callgrind 3-run median)

Measured split across `minkgw-dataplane-core` (`761791666bbf9803` vs `108dc2a3b46e991b`) and `minkgw-controller` (`92a9d0ff18049d8a` vs `38faea0ea64a458b`, `perf-gate.py` `measure()`):

| Crate | Scenario | Baseline (`9db811d`) | Pre-rebase (`81e8486`; refresh from PR 3b CI) | Delta | Budget | Verdict |
|---|---|---:|---:|---:|---:|---|
| `minkgw-controller` | `compile_config` | `73,092,125` | `73,019,674` | `-0.10%` | `≤ +5%` | PASS |
| `minkgw-dataplane-core` | `plan_request_exact` | `1,571,011` | `1,617,011` | `+2.93%` | `≤ +5%` | PASS |
| `minkgw-dataplane-core` | `plan_request_prefix_scan` | `4,638,011` | `4,652,011` | `+0.30%` | `≤ +5%` | PASS |
| `minkgw-dataplane-core` | `plan_request_no_match` | `3,448,011` | `3,442,011` | `-0.17%` | `≤ +5%` | PASS |
| `minkgw-dataplane-core` | `apply_config_cold` | `38,876,191` | `38,901,375` | `+0.06%` | `≤ +5%` | PASS |
| `minkgw-dataplane-core` | `apply_config_endpoint_update` | `50,712,401` | `50,746,760` | `+0.07%` | `≤ +5%` | PASS |
| `minkgw-dataplane-core` | `frontend_tls_select` | `1,290,011` | `1,305,011` | `+1.16%` | `≤ +5%` | PASS |
| `minkgw-dataplane-core` | `listener_manager_idle_100_ticks` | `5,030,481` | `5,043,481` | `+0.26%` | `≤ +5%` | PASS |
