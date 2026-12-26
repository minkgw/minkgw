# MIP-0002 Phase 2 Notes

Restart-survival notes for Phase 2 of [MIP-0002](./mip-0002-ca.md).
Modeled after the [MIP-0004 Phase 1](./mip-0004-phase1-notes.md) and
[MIP-0004 Phase 2](./mip-0004-phase2-notes.md) notes.

## Process

- **Branch naming:** `agy/mip-0002-<task-id>-<short-description>`, for example
  `agy/mip-0002-p2-0-v080-auth-notes`.
- **Merge gate:** green CI, at least 2 distinct LGTMs from external reviewers
  (`Gemini` / `Claude` / `Astra`), and zero unresolved review threads.
- **Follow-up commits:** push linear follow-up commits after review; do not
  force-push once a PR is under review.
- **Protected release files:** do not touch `CHANGELOG.md`, `Cargo.toml`
  package versions, or `deploy/helm/Chart.yaml` version.
- **Toolchain (observed in this sandbox):**
  - `rustc 1.100.1`
  - `cargo 1.100.1`
  - `libprotoc 3.21.12`
  - `valgrind-3.22.0` (`make perf-gate`)
  - `cargo-llvm-cov`, `cargo-deny`, and `helm` are not installed locally; CI
    runs them.

## Phase 2 PR plan

| PR | Branch | Content |
|---|---|---|
| `2.0` | `agy/mip-0002-p2-0-v080-auth-notes` | **Merged ([PR #122](https://github.com/minkgw/minkgw/pull/122), `dde7c57de3139492dbbf32f0492ccb2d9bb0fc79`):** Docs: `v0.8.0` SA-token config-stream auth updates in [`mip-0002-ca.md`](./mip-0002-ca.md) and these Phase 2 notes |
| `4a-helm` | `agy/mip-0002-p4a-helm-parameters-ref` | **Merged ([PR #124](https://github.com/minkgw/minkgw/pull/124), `d7d329bcc11ef926d4e6356f9194929df1ac9012`):** Opt-in Helm `controller.parametersRef` and starter `tlsPolicy` `ConfigMap` |
| `2a` | `agy/mip-0002-p2a-spki-policy-core` | **Merged ([PR #123](https://github.com/minkgw/minkgw/pull/123), `96623d282810276355497c21afead2e5d750deff`):** Shared `minkgw_types::spki`, `CompiledTlsPolicy`, `PolicySigningKey`, `PolicyClientCertVerifier`, `PolicyServerCertVerifier`, `NoChainCheckVerifier` |
| `2b` | `agy/mip-0002-p2b-frontend-https-l4-enforce` | **Merged ([PR #125](https://github.com/minkgw/minkgw/pull/125), `a6f1c9eb6665aea529d6d603d4e87e496a7b9a62`):** Frontend HTTPS `PortServerConfigs`, `SniCertResolver` multi-cert-ready map + tombstones, `P-384` bootstrap cert, fresh resumption keys, prebuilt `TLSRoute` Terminate `ServerConfig` + upstream leg, legacy `v0.8.0` `audit` ignore-with-warning in `CompiledTlsPolicy::compile_from_proto`, `PortHandshake::client_cert_validates` policy enforcement, and `PolicySigningKey` scheme-recording assertion in the PKCS#1 TLS 1.2 cap test |
| `2c` | `agy/mip-0002-p2c-unified-backend-tls` | **Merged ([PR #134](https://github.com/minkgw/minkgw/pull/134), `f65abddcb2d120bc5ae5af1cdc8d5334fb0ea607`):** Unified `tokio_rustls::TlsConnector`, `PolicyServerCertVerifier::with_no_chain_check` for unverified backends, `RequestMirror`/`ext_authz`, `Tls12Resumption::Disabled` + `Resumption::disabled()` with `client_identity_withheld`, carrying `cert_blocked` (`backend_client_cert_blocked`) and `tls_policy` in `ProxySnapshot` so HTTP, gRPC, `RequestMirror`, and `ext_authz` upstream dials fail closed before dialing, prompt `Upstream::h2` policy-key retirement |
| `2d` | `agy/mip-0002-p2d-enable-enforce-and-verification` | **Merged ([PR #141](https://github.com/minkgw/minkgw/pull/141), `10d9fb890cfedbc9232a073bcb38ebaa1589764f`):** Flip `CONTROLLER_SUPPORTS_ENFORCE = true`, enable dataplane `enforce` gate (preserving `v0.8.0` legacy `audit` fallback and reporting `enforce_digest` from installed snapshot policy), `esr_model`/`esr_replay`/`dp_model`/real `v0.8.0` skew tests, Helm comment update, `ext_authz` TTL-only prune assertion, `perf-gate` |

## Baseline & rollout notes

- **`v0.8.0` (`b15b5f1`) baseline:**
  - `v0.8.0` is the first released schema-`5.0.0` baseline. Phase 2 stays
    within schema `5.x` via
    [`evaluate_tls_crypto_policy_support`](../crates/minkgw-dataplane-core/src/config_receiver.rs).
  - Phase 2 mixed-version skew tests target a real `v0.8.0` (`b15b5f1`)
    dataplane binary refusing Phase 2 `enforce` (retaining its prior policy,
    resetting `AppliedConfig::default()`, and withholding `ReportApplied`).
    Commit `6f2ac56` remains pinned in
    [`scripts/ci/mixed-versions.sh`](../scripts/ci/mixed-versions.sh) for
    schema-`4.0.0` major-version rejection tests.
    - **Test setup note for `2d`:** `previous_dataplane` in
      [`mixed_version_tests.rs`](../crates/minkgw-dataplane/src/rama/mixed_version_tests.rs)
      (lines 117–127) sets `GRPC_TLS_INSECURE` without `GRPC_TOKEN_PATH`,
      whereas the `v0.8.0` receiver requires a token even over plaintext and
      otherwise never dials. Reuse the `TokenFile` fixture (from
      [`grant_tests.rs`](../crates/minkgw-dataplane/src/rama/grant_tests.rs))
      for the `v0.8.0` child, use `Tap` to confirm an accepted stream, a
      baseline ACK, and delivery of the `enforce` fingerprint before asserting
      a missing ACK, then force a reconnect to verify
      `last_applied_fingerprint == 0` while a traffic probe confirms the prior
      policy still applies.
  - Controller ↔ dataplane config-stream auth uses per-Gateway Kubernetes
    **ServiceAccount bearer tokens** (verified via `TokenReview` in
    [`dataplane_auth.rs`](../crates/minkgw-controller/src/dataplane_auth.rs) and
    model-checked in
    [`esr_model/identity.rs`](../crates/minkgw-controller/src/esr_model/identity.rs))
    over server-authenticated `grpcTls` (only `ca.crt`, never private keys, is
    copied into Gateway namespaces; see
    [`grpc-tls-secret.yaml`](../deploy/helm/templates/grpc-tls-secret.yaml)).
- **`CONTROLLER_SUPPORTS_ENFORCE` gate (flipped in PR `2d`):**
  - [`CONTROLLER_SUPPORTS_ENFORCE`](../crates/minkgw-controller/src/tls_policy.rs)
    remained `false` across PRs `2.0`–`2c` so the controller rejected
    non-empty `enforce:` rules with `InvalidParameters` until dataplane
    enforcement (`2a`–`2c`), the dataplane `enforce` gate, and the full
    verification suite (`esr_model`, `esr_replay`, `dp_model`, real `v0.8.0`
    skew tests, and `make perf-gate`) all landed together in PR `2d`.
- **Upgrade / rollback order (`0.8.x` compatibility, noted in PR #141 review):**
  - Upgrade both controller and dataplane images first before enabling
    `enforce:`.
  - Before rolling back to `0.8.x`, remove/empty `enforce:` from the policy
    `ConfigMap` first so the persisted last-known-good record is deleted
    (otherwise a rolled-back `0.8.x` controller falls back to the stored
    `enforce` record and `0.8.x` dataplane pods refuse it and stay unready).
    To be documented in `docs/deployment.md` in Phase 4 (`PR 4b`).
- **Deferred Phase `3b` cleanup (noted in PR #141 review):**
  - Return the compiled policy map and audit-support outcome together from
    [`evaluate_tls_crypto_policy_support`](../crates/minkgw-dataplane-core/src/config_receiver.rs)
    and pass the map into `publish_config` (avoiding double compilation while
    keeping the wire-level audit presence flag so legacy `v0.8.0`
    cross-version-incompatible `audit` leaves `applied_audit_digest` empty).
