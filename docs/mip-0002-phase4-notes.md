# MIP-0002 Phase 4 Notes

This document records the complete [MIP-0002](./mip-0002-ca.md) PR stack, performance gate results, Phase 2–4 verification summary, and deferred optional follow-ups.

## MIP-0002 PR Stack

| Phase / Slice | PR | `main` Squash Commit | Content |
|---|---|---|---|
| Phase 1 | [#47](https://github.com/minkgw/minkgw/pull/47) | — | Control surface (`GatewayClass.spec.parametersRef`), `minkgw-tls-policy-lkg` Secret persistence, Stage 0/0.5 startup ordering, controller SPKI auditing, `GatewayTlsCryptoPolicy` wire schema, and dataplane `evaluate_tls_crypto_policy_support` |
| Proposal refresh | [#119](https://github.com/minkgw/minkgw/pull/119) | `9db811d` | Updated MIP-0002 for MIP-0003 and MIP-0004 verification harnesses and schema `5.0.0` |
| `2.0` (`v0.8.0` auth & notes) | [#122](https://github.com/minkgw/minkgw/pull/122) | `dde7c57` | Updated MIP-0002 for `v0.8.0` (`b15b5f1`) ServiceAccount bearer-token config-stream auth and added [`mip-0002-phase2-notes.md`](./mip-0002-phase2-notes.md) |
| `4a-helm` (`parametersRef`) | [#124](https://github.com/minkgw/minkgw/pull/124) | `d7d329b` | Opt-in `controller.parametersRef.*` and decoupled starter `tlsPolicy.*` `ConfigMap` in `deploy/helm`, strict `values.schema.json`, RSA-2048 `grpcTls` note, and `test_helm_chart.py` coverage |
| `2a` (SPKI & policy core) | [#123](https://github.com/minkgw/minkgw/pull/123) | `96623d2` | Shared `minkgw_types::spki` classification, `CompiledTlsPolicy`, `PolicySigningKey`, `PolicyClientCertVerifier`, `PolicyServerCertVerifier`, `NoChainCheckVerifier`, and version-compatible `kx_groups` validation |
| `2b` (frontend HTTPS & L4 enforce) | [#125](https://github.com/minkgw/minkgw/pull/125) | `a6f1c9e` | Frontend HTTPS and `TLSRoute` `Terminate` enforcement, `SniCertResolver` `PolicyBlocked`/`Malformed` tombstones, `P-384` bootstrap cert, and prebuilt L4 `ServerConfig`s |
| `2c` (unified backend TLS enforce) | [#134](https://github.com/minkgw/minkgw/pull/134) | `f65abdd` | Unified `tokio_rustls::TlsConnector` across HTTP/1, HTTP/2, gRPC, `RequestMirror`, and `ext_authz`, `client_identity_withheld` + `Resumption::disabled()`, and prompt H2/H1 policy-key retirement |
| `2d` (enable enforce & skew tests) | [#141](https://github.com/minkgw/minkgw/pull/141) | `10d9fb8` | Flipped `CONTROLLER_SUPPORTS_ENFORCE = true` and added real `v0.8.0` (`b15b5f1`) mixed-version skew tests |
| `3a` (compliance metrics & audit core) | [#144](https://github.com/minkgw/minkgw/pull/144) | `77a2445` | `ProxyMetrics`-scoped compliance metrics, rate-limited `minkgw_dataplane::tls_compliance` logger, `StalePolicyTracker`, and upfront audit callbacks |
| `3b` (wire audit & telemetry) | [#145](https://github.com/minkgw/minkgw/pull/145) | `e80be57` | Concurrent `enforce ∩ audit` evaluation, `ClientHelloCapture`, dual-digest `ReportApplied` ACKs, `TrackedTlsStream`/`UpstreamTlsIo` stale-policy tracking, and `tls_compliance_tests.rs` |
| `4a-e2e` (live k3s e2e) | [#148](https://github.com/minkgw/minkgw/pull/148) | `0f16aeb` | Live k3s suite `tests/e2e/crypto_agility_e2e.py` (Stages 1–4), offline unit tests `tests/e2e/test_crypto_agility_e2e.py`, `conformance.yml` `crypto agility e2e` job, `ci-checks.yml` wiring, and `Makefile` target |
| `4b` (docs & `Implemented` status) | [#150](https://github.com/minkgw/minkgw/pull/150) | *(this PR)* | Docs updates (`SECURITY.md`, `docs/architecture.md`, `docs/deployment.md`, `CHANGELOG.md` `[Unreleased]`), `docs/mip-0002-ca.md` marked `Implemented (Phases 1–4)`, and these Phase 4 notes |

## Performance Gate Summary

### Final PR #145 CI Performance Gate (Run `52407469306`, Job `162111051942`)

Measured on the PR #145 merge ref `1369d86` (`Merge 50733c8866fe46d5c0a8d630353b541d43b31a42 into 1ebf5ea4d47d258554ceccb821258b46617b092f`) against its first parent `1ebf5ea` (`scripts/ci/perf-gate.py --base HEAD^1`, budget `≤ +5%`):

| Scenario | Base (`1ebf5ea`) | Tested Merge Ref (`1369d86`) | Difference | Verdict |
|---|---:|---:|---:|---|
| `plan_request_exact` | `1,611,011` | `1,666,011` | `+3.41%` | ok |
| `plan_request_prefix_scan` | `4,638,011` | `4,811,011` | `+3.73%` | ok |
| `plan_request_no_match` | `3,442,011` | `3,477,011` | `+1.02%` | ok |
| `apply_config_cold` | `38,904,709` | `38,905,360` | `+0.00%` | ok |
| `apply_config_endpoint_update` | `50,874,994` | `50,892,737` | `+0.03%` | ok |
| `frontend_tls_select` | `1,324,011` | `1,325,011` | `+0.08%` | ok |
| `listener_manager_idle_100_ticks` | `5,006,481` | `5,018,481` | `+0.24%` | ok |
| `compile_config` | `70,631,426` | `70,446,168` | `-0.26%` | ok |

### Cumulative Local Callgrind Measurement (vs `9db811d`)

Recorded in [`mip-0002-phase3-notes.md`](./mip-0002-phase3-notes.md) (3-run median, pre-rebase `81e8486` vs `9db811d`):

| Crate | Scenario | Baseline (`9db811d`) | Measured (`81e8486`) | Delta | Budget | Verdict |
|---|---|---:|---:|---:|---:|---|
| `minkgw-controller` | `compile_config` | `73,092,125` | `73,019,674` | `-0.10%` | `≤ +5%` | PASS |
| `minkgw-dataplane-core` | `plan_request_exact` | `1,571,011` | `1,617,011` | `+2.93%` | `≤ +5%` | PASS |
| `minkgw-dataplane-core` | `plan_request_prefix_scan` | `4,638,011` | `4,652,011` | `+0.30%` | `≤ +5%` | PASS |
| `minkgw-dataplane-core` | `plan_request_no_match` | `3,448,011` | `3,442,011` | `-0.17%` | `≤ +5%` | PASS |
| `minkgw-dataplane-core` | `apply_config_cold` | `38,876,191` | `38,901,375` | `+0.06%` | `≤ +5%` | PASS |
| `minkgw-dataplane-core` | `apply_config_endpoint_update` | `50,712,401` | `50,746,760` | `+0.07%` | `≤ +5%` | PASS |
| `minkgw-dataplane-core` | `frontend_tls_select` | `1,290,011` | `1,305,011` | `+1.16%` | `≤ +5%` | PASS |
| `minkgw-dataplane-core` | `listener_manager_idle_100_ticks` | `5,030,481` | `5,043,481` | `+0.26%` | `≤ +5%` | PASS |

## Phase 2–4 Verification Summary

- **Phase 2 (`#122`, `#123`, `#125`, `#134`, `#141`):** See [`mip-0002-phase2-notes.md`](./mip-0002-phase2-notes.md) for SPKI classification, frontend/L4/backend enforcement, `PolicySigningKey` fail-closed resumption handling, and real `v0.8.0` (`b15b5f1`) mixed-version skew testing.
- **Phase 3 (`#144`, `#145`):** See [`mip-0002-phase3-notes.md`](./mip-0002-phase3-notes.md) for `dp_model::startup` fast-tier results, `tls_compliance_tests.rs`, workspace tests, clippy, coverage, and performance gate runs.
- **Phase 4a-e2e (`#148`, `0f16aeb`):**
  - Offline unit tests (`tests/e2e/test_crypto_agility_e2e.py`): 16 passed.
  - Conformance CI run `52419756394` on `5875604`: 9/9 jobs `SUCCESS`, including live k3s `crypto agility e2e` (job `162155648227`): Stages 1–4 PASS (`302/302` requests served with zero failures during `P-256`→`P-384` rotation, live `audit`→`enforce` cutover with isolated Pod B and held `secp256r1` keep-alive, malformed ConfigMap LKG retention & recovery, and UID-preconditioned `--cleanup-on-success` cleanup).
  - `main` CI run `52434505853` on `0f16aeb`: completed `SUCCESS` (all 8 active jobs `SUCCESS`; `verify README badges` skipped).
- **Phase 4b (docs):** Verified with `test_docs_and_release_drift.py`, `test_helm_chart.py`, and `test_conformance_scripts.py` (with `-W error`).

## Deferred Optional Follow-Ups

Non-blocking suggestions from Claude's review of [#148](https://github.com/minkgw/minkgw/pull/148) (`5875604`):

1. **Stage 4 active-push verification (comment `5081206885`):** Mutate the `HTTPRoute` (for example, adding a response header) during Stage 4's invalid-policy window and poll `Programmed` after reconciliation to prove a freshly compiled and pushed config retains the last-known-good policy.
2. **E2E helper cleanup (comment `5081206891`):** Replace the Python protobuf digest builder with `EXPECTED_BLOCK_P256_DIGEST = "c0e86b3113812cac"` paired with a Rust pin test, drop unused symbols (`CONTROLLER_GRPC_PORT`, `ca_cert_pem`, `_tunnel_host`, `include_shared_fixtures`), and share kubectl/polling helpers with `ha_upgrade_and_failover_e2e.py`.
