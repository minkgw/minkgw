# MIP-0002: Cryptographic Agility for Gateway TLS

- **MIP:** 0002
- **Title:** Cryptographic Agility for Gateway TLS
- **Status:** Draft
- **Created:** 2026-12-14
- **Affected Components:** `minkgw-types`, `minkgw-controller`, `minkgw-dataplane-core`, `minkgw-dataplane`, `deploy/helm`
- **Schema Impact:** Major bump `3.0.0` → `4.0.0` in **Phase 1** together with the dataplane capability gate (`has_unsupported_tls_crypto_policy`), preventing already-released `3.0.0` (`v0.7.0`) dataplanes from silently ignoring `GatewayTlsCryptoPolicy` on `CompiledConfig` while supporting independent `enforce` and `audit` rule sets

---

## 1. Context & Current Cryptographic Agility Gaps

`minkgw` already provides a strong baseline for modern TLS and zero-downtime credential rotation:

- All TLS terminates and originates in pure Rust via `rustls` (`0.23`) backed by `aws-lc-rs` (`1.18`), with no OpenSSL dependency, TLS 1.2+ only, and private key material zeroized on drop ([`SECURITY.md`](../SECURITY.md)).
- Listener certificates (`Secret`s referenced by `certificateRefs`), frontend mTLS client CAs (`Gateway.spec.tls.frontend`), `BackendTLSPolicy` CA bundles, and Gateway backend client certificates (`Gateway.spec.tls.backend.clientCertificateRef`) stream over `StreamConfig` and hot-swap atomically via `ArcSwap` ([`ReloadableCertResolver::swap_map`](../crates/minkgw-dataplane-core/src/tls.rs), [`PortServerConfigs::store`](../crates/minkgw-dataplane-core/src/tls.rs), [`apply_config`](../crates/minkgw-dataplane-core/src/config_receiver.rs)).
- Upstream HTTP/1 connection pools shard by TLS policy fingerprint ([`UpstreamTarget::tls_key`](../crates/minkgw-dataplane/src/rama/client.rs), [`ext_authz::tls_fingerprint`](../crates/minkgw-dataplane-core/src/ext_authz.rs)), so a backend TLS change isolates new requests onto fresh TLS connections while in-flight requests drain cleanly.

However, rotating certificates is only **half** of cryptographic agility. When an operator needs to **block a cryptographic algorithm** (for example, deprecating NIST `P-256` / `secp256r1` for compliance or incident response, raising minimum TLS to `1.3`, or prioritizing post-quantum key exchange like `X25519MLKEM768`) **with zero dataplane downtime**, the current implementation has **five concrete gaps**:

### Gap 1: Hardcoded `aws_lc_rs` Provider Defaults Across Every TLS Stack Boundary
- Process-wide defaults are installed once at startup via `install_default()` in [`crates/minkgw-dataplane/src/main.rs`](../crates/minkgw-dataplane/src/main.rs) and [`crates/minkgw-controller/src/main.rs`](../crates/minkgw-controller/src/main.rs). Note that `ring` is also linked into `minkgw-dataplane` through `rama`'s `ring` Cargo feature, so `main.rs`'s `install_default()` is what currently routes process-default builders to `aws-lc-rs`.
- Every `ServerConfig`, `ClientConfig`, and verifier builder hardcodes TLS 1.2 + TLS 1.3 and either calls `aws_lc_rs::default_provider()` explicitly or relies on that process default — Phase 2 must replace every one explicitly:
  - Frontend HTTPS (no client auth): [`build_reloadable_tls_config`](../crates/minkgw-dataplane-core/src/tls.rs) *(process default)*
  - Frontend HTTPS (mTLS): [`build_client_cert_verifier`](../crates/minkgw-dataplane-core/src/tls.rs) *(explicit `aws_lc_rs::default_provider()`)* and [`build_client_auth_tls_config`](../crates/minkgw-dataplane-core/src/tls.rs) *(process default)*
  - `TLSRoute` Terminate (downstream): [`handle_tls_terminate`](../crates/minkgw-dataplane-core/src/l4_proxy.rs) *(explicit `aws_lc_rs::default_provider()`, constructed per connection)*
  - Upstream `TLSRoute` Terminate, `RequestMirror`, and `ext_authz` gRPC: [`build_backend_tls_client_config`](../crates/minkgw-dataplane-core/src/tls.rs) *(explicit `aws_lc_rs::default_provider()`)*
  - Upstream HTTP/gRPC via Rama: [`Upstream::new`](../crates/minkgw-dataplane/src/rama/client.rs) (`TlsClientConfig::default_http()`, *process default*) and [`build_upstream_tls`](../crates/minkgw-dataplane/src/rama/tls.rs) *(process default via `WebPkiServerVerifier::builder`)*
- `aws_lc_rs::default_provider()` always enables `SECP256R1` (`P-256`) key exchange and `ECDSA_NISTP256_*` signature schemes, and (because `rustls` is built without `prefer-post-quantum`) places `X25519MLKEM768` **last** in `DEFAULT_KX_GROUPS`. There is no runtime mechanism to disable any key exchange group, signature algorithm, cipher suite, or TLS 1.2.

### Gap 2: Asynchronous Cert Reload, Dual Empty-Entries Gates & Immutable Default `ServerConfig`
- In [`crates/minkgw-dataplane-core/src/bootstrap.rs`](../crates/minkgw-dataplane-core/src/bootstrap.rs), [`FrontendTls`](../crates/minkgw-dataplane-core/src/bootstrap.rs) holds `server_config: Arc<ServerConfig>` constructed once during startup (with a `P-256` placeholder from [`generate_self_signed_cert`](../crates/minkgw-dataplane-core/src/tls.rs)) rather than an `ArcSwap<ServerConfig>`.
- Even worse for enforcement synchronization, [`apply_config`](../crates/minkgw-dataplane-core/src/config_receiver.rs) gates writing `TlsCertData` behind `!tls_entries.is_empty()` (`config_receiver.rs:1529-1541`), wakes a separate [`start_tls_cert_hot_reload`](../crates/minkgw-dataplane-core/src/tls.rs) worker (which has a second `entries.is_empty()` skip) asynchronously, and immediately advances the applied fingerprint and sends `ReportApplied` without waiting for HTTPS configs to rebuild. Also, `Upstream::h2` in [`crates/minkgw-dataplane/src/rama/client.rs`](../crates/minkgw-dataplane/src/rama/client.rs) retains retired target keys indefinitely until broken.

### Gap 3: No X.509 Key-Algorithm or Local-Signing Enforcement — and Why Blocking a CA Does Not Suffice
- Controller Secret checks in [`crates/minkgw-controller/src/reconcilers/gateway.rs`](../crates/minkgw-controller/src/reconcilers/gateway.rs) only confirm that `tls.crt` and `tls.key` parse as PEM; [`load_certified_key_from_pem`](../crates/minkgw-dataplane-core/src/tls.rs) accepts any key supported by `aws-lc-rs`; [`SanCheckingVerifier`](../crates/minkgw-dataplane-core/src/tls.rs) checks only `SubjectAltName` values.
- **Why simply removing a CA from `caCertificateRefs` is insufficient:**
  1. **Key exchange is independent of the CA:** Even when all leaf and CA certs are RSA-3072 or `P-384`, clients and upstreams still negotiate `ECDHE` over `secp256r1` (`P-256`) unless the `CryptoProvider` excludes it.
  2. **Mixed-algorithm leaves under one CA:** Public and enterprise CAs (including cert-manager/Vault setups) routinely issue `P-256`, `P-384`, and `RSA` leaf certificates under the same root CA. Removing the root CA breaks compliant peers; keeping it allows `P-256` leaves.
  3. **No intermediate or trust-anchor key/signature enforcement:** `RootCertStore` + `webpki` verify issuer chains against `WebPkiSupportedAlgorithms::all`, so a `P-384` leaf signed directly by an omitted `P-256` root still validates unless trust anchors and verified-path issuer signatures/SPKIs are also constrained.
  4. **Local signing & server/backend-client certs are unchecked:** `caCertificateRefs` does not prevent a Gateway listener `Secret` or `spec.tls.backend.clientCertificateRef` from holding a `P-256` key, nor does a client-cert verifier govern `SigningKey::choose_scheme` for RSA/ECDSA signatures produced by `minkgw` itself.

### Gap 4: No Policy Control Surface, Startup Ordering, or Durable Failover Persistence
- [`GatewayClassSpec`](../crates/minkgw-controller/src/gateway_types.rs) already defines `parameters_ref: Option<ParametersReference>`, but [`crates/minkgw-controller/src/reconcilers/gateway_class.rs`](../crates/minkgw-controller/src/reconcilers/gateway_class.rs) ignores it and [`GatewayClassState`](../crates/minkgw-controller/src/store.rs) does not store policy state.
- [`GatewayState`](../crates/minkgw-controller/src/store.rs) does not record `gateway_class_name`, `gc_ctrl` starts without an event stream or `ConfigMap` / `Secret` sync guard ([`crates/minkgw-controller/src/main.rs`](../crates/minkgw-controller/src/main.rs)), [`promotion.rs`](../crates/minkgw-controller/src/promotion.rs) settles `GatewayClass` in parallel with `ConfigMap` in Stage 0, and controller restarts or MIP-0001 cold standbys have no persisted last-known-good policy across leader changes.
- [`proto/minkgw/v1/config.proto`](../proto/minkgw/v1/config.proto) carries no TLS cryptographic policy message, and [`crates/minkgw-controller/src/compiler.rs`](../crates/minkgw-controller/src/compiler.rs) reads only `listener.tls_cert_refs[0]` (multi-cert support is deferred per §8.2).

### Gap 5: No Cryptographic Compliance Telemetry or Per-Endpoint Cutover Proof
- Neither dataplane metrics ([`crates/minkgw-dataplane-core/src/metrics.rs`](../crates/minkgw-dataplane-core/src/metrics.rs)) nor controller metrics ([`crates/minkgw-controller/src/health.rs`](../crates/minkgw-controller/src/health.rs)) report negotiated TLS parameters, non-compliant loaded Secrets/CA ConfigMaps, live stale-policy connections, or rejected/audited connections.
- Nor does `Programmed=True` ([`ConfigStore::is_programmed_for`](../crates/minkgw-controller/src/store.rs)) prove every serving replica has installed the target policy, because `is_programmed_for` checks only a single replica and permits a `PROGRAMMED_GRACE` window.

---

### Goals & Non-Goals

#### Goals
1. **Standard, CRD-free control surface:** Configure deployment-wide (and per-class) cryptographic policy via `GatewayClass.spec.parametersRef` pointing to a core `ConfigMap`, using RBAC permissions `minkgw-controller` already holds.
2. **Zero dataplane downtime & graceful connection preservation:** Policy changes propagate over `StreamConfig`, build synchronously before `ArcSwap` publication and `ReportApplied` ACK, and swap atomically with no pod restarts. **Existing TLS connections finish serving cleanly**; only **new handshakes** (including session resumptions) enforce the updated policy.
3. **Independent `enforce` and `audit` staging:** Operators can keep an active `enforce` baseline (e.g., `minTlsVersion: "1.3"`) live while dry-running stricter candidate rules (e.g., `blockedKeyAlgorithms: ["P-256"]`) under `audit` (`enforce ∩ audit`) on the same `GatewayClass` and traffic.
4. **End-to-end semantic enforcement:** A rule such as `blockedKeyAlgorithms: ["P-256"]` enforces consistently across TLS key exchange (`NamedGroup`, including hybrid PQ groups containing a blocked component), local and peer TLS handshake `SignatureScheme`s, and the full verified X.509 path (leaf, intermediates, and omitted root trust anchors) on both frontend and backend TLS paths.
5. **Compliance observability & verifiable cutover:** Provide accurate `ClientHello`-aware `audit` reporting, bounded-cardinality Prometheus metrics (including `minkgw_tls_connections_stale_policy` to measure open pre-policy connection drain), rate-limited structured logs, Gateway/Listener status diagnostics, and per-endpoint policy digest reporting before and after cutover.
6. **Fail-closed upgrade & durable failover safety:** Bump `SCHEMA_VERSION` `3.0.0` → `4.0.0` in Phase 1 alongside `has_unsupported_tls_crypto_policy`, and persist last-known-good `Active` class policy state in an admin-owned controller-namespace `Secret` (`minkgw-tls-policy-lkg`) so controller restarts/failovers never drop serving traffic or freeze scale-ups on malformed `ConfigMap` edits.

#### Non-Goals
- Introducing custom `minkgw.dev` CRDs.
- Per-listener `listeners[].tls.options` or per-service `BackendTLSPolicy.spec.options` in this MIP (composes cleanly as an additive Tier 2 in a future MIP via monotonic intersection).
- Multi-certificate dual-algorithm selection on a single listener (`certificateRefs[0..N]`; deferred per §8.2).
- Automatically resetting already-established HTTP/2, gRPC, WebSocket, or L4 TLS connections on policy updates (instead, `minkgw_tls_connections_stale_policy` tracks remaining pre-policy connections, and `kubectl rollout restart deployment/<gateway>` gives operators an explicit hard cutover for urgent incident response using existing graceful drain).
- Inspecting or blocking `TLSRoute` `Passthrough` connections (where `minkgw` never terminates TLS and clients routinely offer multiple groups including `secp256r1` alongside `X25519`).
- Controlling the shared controller ↔ dataplane `grpcTls` config stream from per-`GatewayClass` `ConfigMap`s (deferred per §8.4).
- CRL/OCSP certificate revocation checking or FIPS-140-3 validated module build packaging (though the design composes cleanly with `aws-lc-rs` FIPS builds).

---

## 2. Control Surface & Controller Design (`minkgw-controller`)

### 2.1 Control Surface Options Considered

| Option | Surface | Outcome / Tradeoff |
|---|---|---|
| **A (Recommended)** | `GatewayClass.spec.parametersRef` → core `ConfigMap` | Standard Gateway API v1 field (already deserialized in [`gateway_types.rs`](../crates/minkgw-controller/src/gateway_types.rs)); zero new CRDs; zero new RBAC (`configmaps` `get/list/watch` already granted in [`controller-rbac.yaml`](../deploy/helm/templates/controller-rbac.yaml)); live-watched with zero restarts; supports both a single deployment-wide `GatewayClass` (`minkgw`) and multi-class staged rollouts (`minkgw-strict`); surfaces parameter validation state natively on `GatewayClass.status.conditions`. |
| **B** | Controller env-named `ConfigMap` (`MINKGW_TLS_POLICY_CONFIGMAP`) | **Rejected as primary:** Works only globally across all Gateways with no `GatewayClass` status visibility and cannot stage policy changes via a second `GatewayClass`. |
| **C** | `listeners[].tls.options` + `BackendTLSPolicy.spec.options` | **Deferred as optional Tier 2:** Useful for per-listener tightening, but lacks a cluster-wide admin kill-switch and requires monotonic intersection rules across every `ListenerSet` and policy object. |
| **D** | Helm `dataplane.*` values / container env vars | **Rejected:** Mutating `Deployment` pod templates in [`provisioner.rs`](../crates/minkgw-controller/src/reconcilers/provisioner.rs) triggers rolling dataplane pod restarts, violating zero-churn live updates and dropping active connections during rollout. |

### 2.2 `GatewayClass.spec.parametersRef` and `ConfigMap` Schema

`GatewayClass` is cluster-scoped and owned by cluster administrators; application teams owning `Gateway`, `ListenerSet`, and `BackendTLSPolicy` resources cannot weaken it. Because `GatewayClass` sits at the root of the resource graph, referencing a `ConfigMap` in the controller namespace requires no `ReferenceGrant`. Note also that **`Gateway.spec.infrastructure.parametersRef` remains rejected with `InvalidParameters`** ([`reconcilers/gateway.rs`](../crates/minkgw-controller/src/reconcilers/gateway.rs)): `GatewayClass` cryptographic policy is an **admin-owned security floor**, deliberately not per-Gateway overridable defaults.

Following the Kubernetes Pod Security Admission (`enforce` / `audit`) and CSP `Report-Only` pattern, `tlsPolicy.yaml` defines two **independent optional rule sets** (`enforce:` and `audit:`), each using the same rule schema:

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: GatewayClass
metadata:
  name: minkgw
spec:
  controllerName: github.com/minkgw/minkgw
  parametersRef:
    group: ""
    kind: ConfigMap
    namespace: minkgw
    name: minkgw-tls-policy
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: minkgw-tls-policy
  namespace: minkgw
data:
  tlsPolicy.yaml: |
    # Active enforcement baseline (rejects non-compliant new handshakes & certs):
    enforce:
      # "1.2" (default) or "1.3"
      minTlsVersion: "1.2"
      # Semantic key-algorithm denylist applied across kxGroups (including hybrid groups
      # containing a blocked component), local/peer signatureSchemes, and verified X.509 chains.
      blockedKeyAlgorithms:
        - P-256
      # Optional minimum RSA modulus bit length (0/unset = 2048 webpki floor; 3072+ enforces stricter RSA):
      # minRsaBits: 3072
      # Optional explicit allowlists (intersected with minTlsVersion and blockedKeyAlgorithms).
      # kxGroups list ORDER defines preference order (critical for X25519MLKEM768 because
      # minkgw-dataplane's rustls is built without prefer-post-quantum):
      # kxGroups: ["X25519MLKEM768", "X25519", "secp384r1"]
      # signatureAlgorithms: ["ecdsa_secp384r1_sha384", "rsa_pss_rsae_sha384", "ed25519"]
      # cipherSuites: ["TLS13_AES_256_GCM_SHA384", "TLS13_CHACHA20_POLY1305_SHA256"]
      scope:
        frontend: true   # HTTPS listeners + TLSRoute Terminate downstream
        backend: true    # BackendTLSPolicy (HTTP/gRPC/TLSRoute/Mirror/ext_authz) + Gateway backend client cert
    # Optional independent dry-run rule set (evaluated on top of enforce: enforce ∩ audit):
    # audit:
    #   minTlsVersion: "1.3"
    #   blockedKeyAlgorithms: ["P-256", "RSA"]
    #   minRsaBits: 3072
```

- **Why independent `enforce:` + `audit:` rule sets (and `enforce ∩ audit` semantics) matter:** A class already enforcing `minTlsVersion: "1.3"` (or `blockedKeyAlgorithms: ["P-256"]`) can stage a stricter next rule (e.g., adding `X25519` or `minRsaBits: 3072`) in `audit:` without relaxing `enforce:` or migrating Gateways onto a second `GatewayClass`. **`audit` is evaluated on top of `enforce` (effective allowed set = `enforce ∩ audit`)**: for example, when `enforce` blocks `P-256` and `audit` blocks `X25519`, a client offering `[X25519, secp256r1]` has zero allowed members in `enforce ∩ audit` and is flagged as `audited` before promoting `X25519` into `enforce` (§4.3 step 4).
- **`kxGroups` preference order:** In `rustls` `0.23` without the `prefer-post-quantum` Cargo feature, `aws_lc_rs::default_provider().kx_groups` places `X25519MLKEM768` **last** — meaning upstream dials send only an `X25519` key share unless the server triggers a `HelloRetryRequest`. `CompiledTlsPolicy` therefore builds `provider.kx_groups` in the **exact order listed in `kxGroups`** (subtracting any group blocked by `blockedKeyAlgorithms`), rather than filtering `DEFAULT_KX_GROUPS` in place. On the server side, `rustls` still selects in the client's preference order among enabled groups.
- **`minRsaBits` behavior:** `rustls-webpki`'s RSA verification algorithms already enforce a 2048-bit floor, so `minRsaBits: 2048` changes nothing; setting `3072` or `4096` enforces stricter RSA key sizes via `inspect_cert_spki`.

#### Semantic Mapping of `blockedKeyAlgorithms` (Including Hybrid Groups & TLS 1.2 Caveat)

Blocking a canonical key algorithm name ensures no layer silently bypasses policy. For key exchange, **`blockedKeyAlgorithms` excludes every group that uses a blocked component — including hybrid post-quantum groups — in both `enforce` and `audit`**:
- Blocking `X25519` blocks **both** standalone `X25519` and hybrid `X25519MLKEM768` (since `aws_lc_rs::kx_group::X25519MLKEM768` performs an X25519 exchange internally).
- Blocking `MLKEM768` (or `X25519MLKEM768`) blocks `X25519MLKEM768` while leaving standalone `X25519` allowed.
- Operators who want to **require** hybrid PQ key exchange (dropping classical-only `X25519`) use the allowlist `kxGroups: ["X25519MLKEM768"]` rather than `blockedKeyAlgorithms: ["X25519"]`.

| Canonical Name | Blocked TLS Key Exchange (`NamedGroup`) | Blocked TLS `SignatureScheme`s | Blocked X.509 SPKI Key Types & Verification Algorithms |
|---|---|---|---|
| `P-256` (`secp256r1`, `prime256v1`) | `secp256r1` | `ECDSA_NISTP256_SHA256` | EC (`1.2.840.10045.2.1`) curve `secp256r1` (`1.2.840.10045.3.1.7`); all `ECDSA_P256_*` `SignatureVerificationAlgorithm`s |
| `P-384` (`secp384r1`) | `secp384r1` | `ECDSA_NISTP384_SHA384` | EC (`1.2.840.10045.2.1`) curve `secp384r1` (`1.3.132.0.34`); all `ECDSA_P384_*` `SignatureVerificationAlgorithm`s |
| `P-521` (`secp521r1`) | — *(not in `aws_lc_rs` default `kx_groups`)* | `ECDSA_NISTP521_SHA512` | EC (`1.2.840.10045.2.1`) curve `secp521r1` (`1.3.132.0.35`); all `ECDSA_P521_*` `SignatureVerificationAlgorithm`s |
| `X25519` | `X25519`, `X25519MLKEM768` *(hybrid contains X25519)* | — | — |
| `MLKEM768` / `X25519MLKEM768` | `X25519MLKEM768` | — | — |
| `RSA` | — | All `RSA_PKCS1_*` and `RSA_PSS_*` | RSA (`1.2.840.113549.1.1.1` / `1.2.840.113549.1.1.10`); all `RSA_*` `SignatureVerificationAlgorithm`s |
| `Ed25519` | — | `ED25519` | Ed25519 (`1.3.101.112`); `ED25519` `SignatureVerificationAlgorithm` |

> **TLS 1.2 `SignatureScheme` vs. Curve Binding Note:** In **TLS 1.2**, `SignatureScheme` fixes the hash algorithm and **not** the EC curve — `rustls` maps `ECDSA_NISTP384_SHA384` to P-256, P-384, and P-521 verification algorithms (`aws_lc_rs` scheme mapping), so a `P-256` key can sign TLS 1.2 under `ECDSA_NISTP384_SHA384`, and blocking `ECDSA_NISTP256_SHA256` also blocks a `P-384` key signing with SHA-256. Similarly, X.509 `ecdsa-with-SHA256` does not identify curve size. **Layer 3** (SPKI checks on the verified chain + filtering `webpki` `SignatureVerificationAlgorithm`s by `public_key_alg_id()`) is therefore what guarantees key-algorithm/curve enforcement; **Layer 2** (`supported_verify_schemes()`) provides `CertificateRequest` / `ClientHello` advertisement filtering and the strict TLS 1.3 curve-scheme binding.

### 2.3 Validation, Controller-Namespace LKG Persistence & Fail-Closed Failover

Parsing `tlsPolicy.yaml` in [`reconcilers/gateway_class.rs`](../crates/minkgw-controller/src/reconcilers/gateway_class.rs) validates `enforce` and `audit` strictly while separating **new Gateway admission** from **durable continued service**:

1. **Strict schema validation (`#[serde(deny_unknown_fields)]` on top-level and rule sets):**
   - Reject unknown YAML keys, missing `tlsPolicy.yaml` key, non-zero `minRsaBits < 2048` (e.g. `1024`), or unrecognized `minTlsVersion`, `blockedKeyAlgorithms`, `kxGroups`, `signatureAlgorithms`, or `cipherSuites`.
   - Reject any rule set whose intersection leaves zero valid `kxGroups`, zero valid `signatureAlgorithms`, or zero valid `cipherSuites` for its enabled TLS versions (e.g., `minTlsVersion: "1.3"` combined with a TLS 1.2-only `cipherSuites` list).
   - Reject `parametersRef` targeting any `group`/`kind` other than `("", "ConfigMap")` or omitting `namespace` / `name` (`GatewayClass` is cluster-scoped, so `namespace` is mandatory).

2. **Admin-owned last-known-good persistence (`minkgw-tls-policy-lkg` Secret in `MINKGW_NAMESPACE`):**
   - Persist resolved **`Active`** class state in a **single controller-namespace `Secret` (`minkgw-tls-policy-lkg`)** in `MINKGW_NAMESPACE` (default `"minkgw"`, [`provisioner.rs:423`](../crates/minkgw-controller/src/reconcilers/provisioner.rs)), keyed directly by the raw **`<gateway-class-name>`** (avoiding a `.json` suffix that would exceed Kubernetes' 253-character key limit on valid 249–253 character `GatewayClass` names), and **delete** that key if a class transitions back to `Default`. Storing only `Active` means policy-free installs and Gateway API conformance classes never create or write this `Secret`, while provably `Default` live classes retain `Default` on invalid first-adoption edits (below). Storing one record per class in `MINKGW_NAMESPACE` avoids tenant tampering (since `provisioner.rs:1204,1905` copies `Gateway.spec.infrastructure.annotations` onto `Deployment.metadata.annotations`), avoids server-side apply clobbering (`provisioner.rs:1560`), eliminates multi-Gateway drift, requires **zero new RBAC** (`secrets` `get/list/watch/create/patch/update/delete` is already granted in [`controller-rbac.yaml:71-74`](../deploy/helm/templates/controller-rbac.yaml)), causes zero pod restarts, and is already settled in **Stage 0** (`Secret` cache in [`promotion.rs`](../crates/minkgw-controller/src/promotion.rs), including preserving non-UTF-8 key names in `secret_invalid_utf8_keys` so corrupt binary LKG data never silently disappears).
   - **Write ordering & failed-write handling:** Persist (or delete on return to `Default`) the `<gateway-class-name>` entry **before calling `store.notify_change()`** so LKG is never behind what dataplanes received. If that `Secret` write/delete fails (API error, conflict, quota, or admission webhook), **hold the state transition (do NOT call `store.notify_change()`), keep serving the previous class state**, increment `minkgw_controller_tls_policy_errors_total{gateway_class, reason="lkg_write_failed"}`, and requeue the `GatewayClass` with backoff until the write succeeds. When a `GatewayClass` is deleted while Gateways still reference it, share the deletion decision across `on_deleted`, LKG `Secret` updates/`Gone`, and periodic `prune`: keep `<gateway-class-name>` LKG entries and retain a known in-memory policy (or stay `Unresolved` withholding updates if prior policy was unknown/corrupt) even if `minkgw-tls-policy-lkg` disappears, until no Gateways remain on that class — after which periodic pruning queues durable single-key CAS cleanup (`metadata.resourceVersion` + live `GatewayClass` ownership and record-content recheck, retryable on transient errors or `409 Conflict`) so keys do not accumulate across class churn.
   - On controller restart, upgrade, or MIP-0001 cold standby failover when a `GatewayClass`'s `ConfigMap` is malformed/missing (or the class was deleted):
     - If `<gateway-class-name>` exists as a valid LKG record in `minkgw-tls-policy-lkg`, the new leader enters **`Retained`** directly with that recorded `Active` policy (preventing silent `P-256` fallback).
     - If the in-memory `GatewayClass` state on the running leader is provably **`Default`** (`GatewayClassPolicyState::Default`) during a first-adoption typo on `parametersRef`, existing provisioned `Deployment`s stay in `Retained` under provider **`Default`** while unprovisioned new Gateways pause until fixed.
     - If **no** valid LKG entry exists and prior class state is **unknown** (e.g., cold restart/failover with an invalid `ConfigMap` and a missing or corrupt/non-UTF-8 LKG record), fail closed to **`Unresolved`** (`Accepted=False`, withholding `StreamConfig` pushes so running pods keep their last local snapshot rather than silently relaxing prior enforcement until repaired).

3. **Status conditions (`minkgw.dev/ParametersValid`), "existing Gateway" definition & deleted-class ownership (§8.1):**
   - Add domain-prefixed **`minkgw.dev/ParametersValid`** to `OWNED_CONDITION_TYPES` in [`reconcilers/gateway_class.rs`](../crates/minkgw-controller/src/reconcilers/gateway_class.rs) (emitted only when `parametersRef` is configured, keeping default conformance classes untouched).
   - A Gateway is **"existing"** only when **confirmed provisioned for its `metadata.uid`** (either cached in `store.provisioned_gateways` after provisioning succeeds, or verified on demand via `deployments.get_opt` + `is_controlled_by_gateway` when the class is `Retained` / `Unresolved` / `deleted` — never merely cached in `store.gateways`, so rejected Gateways stay rejected across repeated reconciles).
   - **Existing class in `Retained` (`Accepted=False` / `InvalidParameters`):**
     - **Existing Gateways remain `Accepted=True` and `Programmed=True`** (decoupled from `!gc_accepted` in [`evaluate_gateway`](../crates/minkgw-controller/src/reconcilers/gateway.rs)), **continue reconciling spec, listener, `certificateRef`, route, and `EndpointSlice` updates normally**, and scale-ups / replacement pods start Ready under the retained policy.
     - **New Gateways** (no UID-controlled `Deployment`) stop at `Accepted=False` (`Reason=InvalidGatewayClass`) until the `ConfigMap` is repaired.
   - **Deleted class ownership vs. foreign controller takeover:** If `reconcile_gateway` still skipped Gateways whenever `store.gateway_classes` lacked the class (`reconcilers/gateway.rs`), a cold-start leader after a `GatewayClass` deletion would never adopt those Gateways and `scope_config` would emit empty slices. Therefore:
     - `GatewayClassState.deleted: bool` is tracked **independently of `policy_state`** (covering both `Retained` and `Unresolved` corrupt/missing-LKG deleted classes). When `<class>` exists in `minkgw-tls-policy-lkg` **and no `GatewayClass` object with that name exists in the cluster** (or the class was deleted while an in-memory `Active`/`Retained` policy or `Unresolved` recovery state existed), Stage 0.5 / `gateway_class::reconcile_deleted_class` synthesizes a `GatewayClassState { accepted: false, deleted: true, .. }` (`Retained` when valid LKG or known in-memory policy exists, `Unresolved` when corrupt/unknown) so **existing Gateways (`Deployment` controlled by Gateway UID)** stay adopted under the retained policy (or withheld safely if `Unresolved`) across controller restarts/failovers, while **new Gateways** naming the absent class (`gc_state.deleted && !is_existing`) are skipped **without writing status** (never writing `InvalidGatewayClass` or patching status onto a Gateway whose class isn't ours).
     - If a `GatewayClass` with that name exists or later appears under a **different `controllerName`**, immediately drop `<class>` from `minkgw-tls-policy-lkg` and call `gateway_class::release_foreign` to evict the class, its Gateways, and attached `ListenerSet`s from `store` (stopping dataplane config publication without writing status to the foreign objects).
     - For a deleted policy-free (`Default`, no LKG record) class, `store.gateways` keeps serving cached Gateways on the running leader while new/unowned Gateways are skipped; note that across a restart with neither a `GatewayClass` nor an LKG entry, another controller may own that class name so cold adoption stops.

4. **Four-state `GatewayClassPolicyState` in [`store.rs`](../crates/minkgw-controller/src/store.rs) (plus independent `GatewayClassState.deleted` flag):**

   | State | Trigger | `GatewayClass.status` | Existing Gateways (`Deployment` UID-owned) | New Gateways |
   |---|---|---|---|---|
   | `Default` | Class exists; `parametersRef` omitted or explicit valid empty `tlsPolicy.yaml` | `Accepted=True` (`Accepted`) | Served with provider defaults (`Accepted=True`); LKG key deleted if previously `Active` | Accepted & provisioned |
   | `Active { policy, cm_rv, digests }` | Class exists; `ConfigMap` resolved and valid | `Accepted=True` (`Accepted`), `minkgw.dev/ParametersValid=True` | Served with `GatewayTlsCryptoPolicy` + `Active` LKG persisted before `notify_change()` | Accepted & provisioned |
   | `Retained { policy, cm_rv, digests, reason, msg }` | (a) Runtime invalid/missing `ConfigMap` after `Active`/`Default`/`Retained`, or cold-start recovery with valid `<class>` LKG entry; **(b)** deleted `Active` class (`deleted: true`, from LKG or retained in-memory policy even if LKG disappears while Gateways remain) | **(a)** `Accepted=False` (`InvalidParameters`; cites retained `cm_rv`/digests), `minkgw.dev/ParametersValid=False`; **(b)** class absent (no status write) | **(a)** Stay `Accepted=True` / `Programmed=True`, keep serving, reconcile spec/route/endpoint/cert edits, scale Ready; **(b)** Stay adopted & compiled under retained policy across restarts | **(a)** Paused (`Accepted=False`, `InvalidGatewayClass`); **(b)** Skipped without status writes |
   | `Unresolved { reason, msg }` | (1) Pre-`cm_sync` / pre-`secret_sync` startup window (ends before first compile), **or** (2) corrupt/binary LKG entry (including `deleted: true` deleted-class records), **or** missing LKG when prior state is unknown (`ConfigMap`/class cannot resolve) | **(1)** Hold status writes (no `Accepted=False` flap on restart); **(2)** `Accepted=False` (`InvalidParameters`), or absent (`deleted: true`, no status write) | **Withhold `StreamConfig` updates** until compiled repaired snapshot publishes (§2.4): running pods keep last local snapshot; resolved to `Active` (or `Retained` if `deleted: true`) automatically once `ConfigMap` / LKG is valid | **(a)** Paused / held; **(b)** `deleted: true` skipped without status writes |

5. **Why `Unresolved` narrows to pre-sync startup and unrecoverable LKG/unknown-prior fallback:**
   - Because `StreamConfig` withholding freezes route, endpoint, and cert pushes for affected Gateways and causes fresh pods to exit after `FIRST_CONFIG_TIMEOUT` ([`bootstrap.rs`](../crates/minkgw-dataplane-core/src/bootstrap.rs), 60 s), `Active` LKG persistence in `minkgw-tls-policy-lkg` + `Default` retention on provably `Default` live classes ensure valid/invalid runtime edits, first-adoption typos, controller restarts/failovers with valid LKG, and deleted `Active` classes all enter `Retained` cleanly without freezing, while missing/corrupt LKG records with unknown prior state fail closed to `Unresolved` so enforcement cannot be silently relaxed. A valid `ConfigMap` always recovers straight to `Active` (overwriting any corrupt LKG), and the brief pre-`cm_sync`/`secret_sync` window holds `GatewayClass.status` writes so restarts never flap `Accepted=False`. Unrelated healthy `GatewayClass`es always compile and stream normally.

### 2.4 Controller Reconciliation, Ordered Promotion & Gateway/Cert Diagnostics

- **Store ([`crates/minkgw-controller/src/store.rs`](../crates/minkgw-controller/src/store.rs)):**
  - Replace `GatewayClassState`'s boolean acceptance with `GatewayClassPolicyState` (`Default`, `Active`, `Retained`, `Unresolved`), `accepted: bool` (used for Gateway API `GatewayClass` status and **new**-Gateway admission), `deleted: bool` (tracked independently of `policy_state` for both `Retained` and `Unresolved` deleted classes), `provisioned_gateways` (confirmed UID cache), `secret_invalid_utf8_keys`, `endpointslice_service` reverse index, and `cm_synced` / `secret_synced` startup flags.
  - Add `gateway_class_name: String` to `GatewayState`, and check `deployments.get_opt(name)` + `is_controlled_by_gateway` on demand inside `reconcile_gateway` ([`reconcilers/gateway.rs`](../crates/minkgw-controller/src/reconcilers/gateway.rs), re-using the existing `deployments` `get` RBAC in [`controller-rbac.yaml:56-59`](../deploy/helm/templates/controller-rbac.yaml), matching [`provisioner.rs:1568`](../crates/minkgw-controller/src/reconcilers/provisioner.rs)) only when the class is `Retained` or `Unresolved` (including `deleted: true`) and the UID is not yet in `provisioned_gateways` (zero extra API calls on normal `Default`/`Active` paths).
  - In [`evaluate_gateway`](../crates/minkgw-controller/src/reconcilers/gateway.rs), keep existing UID-owned Gateways `Accepted=True` when their existing class is `Retained` (only pausing unprovisioned Gateways when `!gc_accepted`, and skipping unowned Gateways cleanly without writing status when `gc_state.deleted && !is_existing`), and reject `Gateway.spec.infrastructure.parametersRef` as `InvalidParameters` (existing behavior).
- **Informer Watches, `cm_sync`/`secret_sync` Guard & Event Triggers ([`main.rs`](../crates/minkgw-controller/src/main.rs), [`triggers.rs`](../crates/minkgw-controller/src/triggers.rs)):**
  - Wire `.watches(Api::<ConfigMap>::all(client.clone()), ...)` via `cache_then(ctx.store.clone(), reconcile_configmap_inner, ...)` and `.reconcile_on(on_events_tracked(..., gateway_classes_for))` onto `gc_ctrl` (matching `gw_ctrl` and `btls_ctrl`), mapping `Event::ConfigMap` (and updates to `MINKGW_NAMESPACE/minkgw-tls-policy-lkg` `Secret`) to matching `GatewayClass`es while refreshing `deleted: true` classes via `refresh_deleted_classes_from_lkg` on both `LKG_SECRET_NAME` watch updates and `Secret` `Gone` eviction.
  - Guard [`reconcile_gateway_class`](../crates/minkgw-controller/src/reconcilers/gateway_class.rs) so until `cm_sync && secret_sync`, it records pre-sync `Unresolved` without patching `GatewayClass.status` (`Accepted=False`) and requeues/awaits Stage 0 completion.
  - Write/delete `minkgw-tls-policy-lkg` **before** calling `store.notify_change()` (holding transitions with `lkg_write_failed` on error), waking `compilation_loop` within `COMPILE_DEBOUNCE` (100 ms); `Event::GatewayClass` triggers `Gateway` re-reconciliation when `accepted` or existence flips (or when non-compliant cert status/events need recomputation).
- **Ordered Startup Promotion ([`crates/minkgw-controller/src/promotion.rs`](../crates/minkgw-controller/src/promotion.rs)):**
  - Split Stage 0 so initial promotion sees settled policy and LKG state on the very first compiled snapshot:
    - **Stage 0 (leaf caches):** Settle `Namespace`, `Service`, `EndpointSlice`, `Secret` (including `minkgw-tls-policy-lkg`), `ConfigMap`, and `ReferenceGrant` caches at sequence `0`, then mark `cm_sync = true`, `secret_sync = true`, and capture `seq_0 = store.event_seq()`.
    - **Stage 0.5 (`GatewayClass` & deleted-class LKG synthesis):** Settle `syncs.gateway_class.wait_initial_settled(gc_keys, seq_0)` so `GatewayClass` has processed all `ConfigMap` and LKG `Secret` events — and synthesize `GatewayClassState { accepted: false, deleted: true, .. }` (`Retained` when valid LKG exists or `Unresolved` if corrupt/binary) entries for any `<class>` key in `minkgw-tls-policy-lkg` whose `GatewayClass` is absent from the cluster — before Gateways run, then capture `seq_gc = store.event_seq()`.
    - **Stage 1 (`Gateway`):** Run `syncs.gateway.wait_initial_settled(gw_keys, seq_gc)` (followed by existing Stages 2+ for `ListenerSet`, routes, and policies).
- **Compiler & Scoping ([`crates/minkgw-controller/src/compiler.rs`](../crates/minkgw-controller/src/compiler.rs)):**
  - Emit `GatewayTlsCryptoPolicy` per Gateway (paralleling `compile_gateway_backend_tls`), preserving per-Gateway slice isolation inside `scope_config()` and including it in `config_fingerprint()` via commutative `wrapping_add`.
  - Track `withheld_gateways: HashSet<NamespacedName>` monotonically (`mark_unresolved_gateways`) during pre-sync startup or unrecoverable LKG/unknown-prior fallback, and release (`commit_compiled_withheld`) only **after** `compilation_loop_until` publishes the repaired snapshot onto the `watch` channel (enforced atomically inside [`grpc_server.rs`](../crates/minkgw-controller/src/grpc_server.rs) so waiting and reconnecting pods never receive a stale snapshot).
- **Controller-Side Cert/CA Audit, Status Surfacing & Blocked Wire Markers:**
  - Add `x509-parser` (already a workspace dependency) to `minkgw-controller` to inspect **both** `Secret`s (listener `certificateRefs` on Gateway/ListenerSet and `spec.tls.backend.clientCertificateRef`) **and** CA `ConfigMap`s (`Gateway.spec.tls.frontend` `caCertificateRefs` and `BackendTLSPolicy` `caCertificateRefs`), populating `minkgw_controller_noncompliant_certs{gateway_class, role}` (`role`: `listener | backend_client | frontend_ca | backend_ca`).
  - Surface blocked certs/anchors cleanly without dropping dataplane tombstones:
    - **`enforce` rule violations:** Set listener `ResolvedRefs=False` (`InvalidCertificateRef`) for blocked listener `Secret`s, Gateway `ResolvedRefs=False` (`InvalidCertificateRef`) for blocked `clientCertificateRef`, and `ResolvedRefs=False` (`InvalidCACertificateRef`) on the Gateway listener or `BackendTLSPolicy` when CA filtering leaves zero compliant anchors (naming the blocked algorithm and `GatewayClass` policy in the condition message). **Crucially**, unlike ordinary missing/unparseable Secrets (where `compiler.rs:412-430` emits `tls_cert_ref: None`), the controller records the blocked hostname/marker so the compiler emits `Listener.tls_cert_blocked = true`, `TlsPassthroughRoute.tls_cert_blocked = true` (when `Terminate`), and `GatewayBackendTls.cert_blocked = true` **with private key material omitted** — keeping listener status and dataplane SNI tombstones in lockstep without shipping rejected private keys!
    - **`audit`-only violations:** Emit Kubernetes `Warning` Events on the owning `Gateway` / `BackendTLSPolicy` naming the ref, algorithm, and class policy while keeping `ResolvedRefs=True` and continuing to stream certs normally (default installs without policy are unaffected, preserving conformance). Also warn when unused `certificateRefs[1..]` entries are ignored per §8.2.

---

## 3. Wire Protocol & Data Plane Enforcement (`minkgw-types`, `minkgw-dataplane-core`, `minkgw-dataplane`)

### 3.1 Protobuf Schema, Capability Gate & Phase 1 `SCHEMA_VERSION` Bump (`3.0.0` → `4.0.0`)

Extend [`proto/minkgw/v1/config.proto`](../proto/minkgw/v1/config.proto):

```protobuf
message CompiledConfig {
  // ... existing fields 1..12, reserved 13, 14 ...

  // Per-Gateway cryptographic policy derived from GatewayClass.spec.parametersRef.
  // Absent entry = default rustls/aws-lc-rs policy.
  repeated GatewayTlsCryptoPolicy gateway_tls_crypto_policies = 15;
}

message Listener {
  // ... existing fields 1..9 ...
  // Set true by controller when listener cert SPKI violates active `enforce` policy;
  // private key material (`tls_cert_ref`) is omitted while dataplane installs an SNI tombstone.
  bool tls_cert_blocked = 10;
}

message TlsPassthroughRoute {
  // ... existing fields 1..13 ...
  // Set true for `tls_mode == "Terminate"` when listener cert violates `enforce` policy.
  bool tls_cert_blocked = 14;
}

message GatewayBackendTls {
  // ... existing fields 1..4 ...
  // Set true when `spec.tls.backend.clientCertificateRef` violates `enforce` policy;
  // private key material is omitted and upstream dials fail closed (502).
  bool cert_blocked = 5;
}

message ConfigRequest {
  // ... existing fields 1..8 ...
  // Digests of the enforce ("default" if none) and audit ("none" if none) rulesets installed on this pod.
  string last_applied_enforce_digest = 9;
  string last_applied_audit_digest = 10;
}

message AppliedReport {
  // ... existing fields 1..5 ...
  // Digests of the enforce ("default" if none) and audit ("none" if none) rulesets installed on all TLS paths.
  string applied_enforce_digest = 6;
  string applied_audit_digest = 7;
}

message GatewayTlsCryptoPolicy {
  string gateway_namespace = 1;
  string gateway_name = 2;
  // Independent optional rulesets (omitted = not enforced / not audited).
  TlsCryptoRuleSet enforce = 3;
  TlsCryptoRuleSet audit = 4;
  // Canonical 16-hex truncated SHA-256 digests ("default" / "none" when omitted).
  string enforce_policy_digest = 5;
  string audit_policy_digest = 6;
}

message TlsCryptoRuleSet {
  // Empty defaults to "TLS1_2"; recognized values: "TLS1_2", "TLS1_3".
  string min_tls_version = 1;
  // Canonical names, e.g. ["P-256"]
  repeated string blocked_key_algorithms = 2;
  // Optional minimum RSA modulus bit length (0 = unset; non-zero must be >= 2048).
  uint32 min_rsa_bits = 3;
  // Optional explicit allowlists (kx_groups list order = preference order).
  repeated string kx_groups = 4;
  repeated string signature_algorithms = 5;
  repeated string cipher_suites = 6;
  // Inverted scope booleans so proto zero values (..Default::default()) enforce on both paths.
  bool exempt_frontend = 7;
  bool exempt_backend = 8;
}
```

#### Phased Schema Versioning & Zero-Value Safety Rules

1. **Bump `SCHEMA_VERSION` `"3.0.0"` → `"4.0.0"` in Phase 1 alongside `has_unsupported_tls_crypto_policy(config)`:** Already-released `3.0.0` (`v0.7.0`) dataplanes lack capability checking, pass a `"3.0.0"` major check, ignore unknown field `15`, and ACK fail-open. Bumping to `"4.0.0"` in Phase 1 immediately rejects `3.x` dataplanes with `FailedPrecondition` on `StreamConfig` (keeping running `3.x` pods on their last local snapshot until upgraded), while `has_unsupported_tls_crypto_policy` handles minor-version skew inside `4.x` (and incremental Phase 1 → 2 → 3 development):
   - **Unsupported or unbuildable `enforce` (or unrecognized `min_tls_version`, unknown algorithm/group/scheme/suite name, `0 < min_rsa_bits < 2048`, or empty valid intersection):**
     - On an **already-serving pod**: refuse the invalid/unsupported `CompiledConfig`, **keep the current working policy and listeners intact**, increment `proxy_watcher_errors_total{watcher="tls_crypto_policy"}`, and withhold `ReportApplied` + reconnect `last_applied_fingerprint` / digests.
     - On a **fresh pod with no prior snapshot**: fail closed / stay unready (`/readyz = 503`) and withhold `ReportApplied` + reconnect `last_applied_fingerprint` (`fingerprint = 0`, digests `""`).
     - *(Note: if phases release independently, a Phase-1 controller also reports `InvalidParameters` for `enforce:` rules no Phase-1 dataplane supports yet so the controller never accepts rules that freeze class delivery.)*
   - **Unsupported `audit`-only (e.g., Phase 2 dataplane receiving an `audit` ruleset before Phase 3 lands, or `4.x` skew affecting only `audit`):** Keep serving under the supported `enforce` policy (or provider defaults) so a dry-run feature never causes an outage, increment `proxy_watcher_errors_total{watcher="unsupported_tls_crypto_audit"}`, and **still send `ReportApplied` with the snapshot `fingerprint` and `applied_enforce_digest`** (so `Gateway` remains `Programmed=True` past `PROGRAMMED_GRACE`) while **leaving `applied_audit_digest` unset** (and on reconnect leaving `last_applied_audit_digest` empty) so `minkgw_controller_dataplane_policy_pending_pods` flags the un-upgraded replica.
2. **Proto zero-value safety:** Setting `exempt_frontend = false` / `exempt_backend = false` (default) enforces both directions; an empty `min_tls_version` defaults to `"TLS1_2"`; any unrecognized non-empty `min_tls_version` or unknown allowlist/blocklist entry fails validation as above.

### 3.2 Zero-Downtime Synchronous Reload Pipeline

```mermaid
sequenceDiagram
    participant Op as "Operator (kubectl apply)"
    participant K8s as "Kubernetes API (ConfigMap)"
    participant Ctrl as "minkgw-controller (Leader)"
    participant DP as "minkgw-dataplane (config_receiver)"
    participant Existing as "Existing TLS Connections"
    participant NewConn as "New TLS Handshakes & Resumptions"

    Op->>K8s: Update ConfigMap (enforce/audit tlsPolicy.yaml)
    K8s-->>Ctrl: ConfigMap watch -> persist minkgw-tls-policy-lkg Secret -> compile_config()
    Ctrl-->>DP: StreamConfig (CompiledConfig vN + enforce/audit digests + blocked markers)
    DP->>DP: apply_config() builds ALL TLS state synchronously<br/>(CompiledTlsPolicy, Frontend ServerConfig w/ fresh ticketer,<br/>PortServerConfigs w/ tombstones, L4Config, ProxySnapshot + tokio_rustls Connector)
    DP->>DP: ArcSwap::store() atomically swaps every slot (even when tls_entries empty)
    DP-->>Ctrl: ReportApplied(fingerprint, applied_enforce_digest, applied_audit_digest)
    Note over Existing,DP: Existing TLS streams finish serving (tracked via stale_policy gauge)
    NewConn->>DP: New P-256 handshake OR pre-flip session ticket
    DP-->>NewConn: Enforce: rejected + failure/violation metrics + rate-limited log<br/>Audit: allowed (when ClientHello/peer has no (enforce∩audit)-allowed option -> audited)
```

### 3.3 End-to-End Cryptographic Enforcement (`CompiledTlsPolicy`)

In [`crates/minkgw-dataplane-core/src/tls.rs`](../crates/minkgw-dataplane-core/src/tls.rs), `apply_config()` compiles `GatewayTlsCryptoPolicy` synchronously into an immutable `Arc<CompiledTlsPolicy>` enforcing across **four boundaries** (for both peer verification and local signing):

1. **Key Exchange & Cipher Suites (Preference-Ordered Dynamic `CryptoProvider`):**
   - In `rustls` `0.23`, `CryptoProvider.kx_groups` and `CryptoProvider.cipher_suites` are owned `Vec`s.
   - Start from `aws_lc_rs::default_provider()`. When `enforce.kx_groups` is specified, construct `provider.kx_groups` in the **exact user-specified order** (so listing `["X25519MLKEM768", "X25519", "secp384r1"]` puts `X25519MLKEM768` first despite `rustls` lacking `prefer-post-quantum`), then filter out every group excluded by `enforce.blocked_key_algorithms` (excluding `X25519MLKEM768` whenever `X25519` or `MLKEM768` is blocked).
   - Filter `cipher_suites` by `enforce.min_tls_version` and `enforce.cipher_suites`; select `&[&rustls::version::TLS13]` when `enforce.min_tls_version == "TLS1_3"`, else `&[&rustls::version::TLS12, &rustls::version::TLS13]`.

2. **Local Signing Enforcement & Backend Client Fail-Closed Guard (`PolicySigningKey`):**
   - `rustls` invokes `SigningKey::choose_scheme` directly on both frontend server `CertifiedKey`s and backend Gateway `ClientIdentity` signing keys (a non-mTLS HTTPS server never consults a `ClientCertVerifier` to constrain its own RSA/ECDSA signature scheme). Wrap both in `PolicySigningKey`:
   - **Frontend server signing:** In `enforce`, `choose_scheme(offered)` filters `offered` to schemes allowed by `enforce` before delegating; returning `None` aborts the TLS handshake in `rustls` (`reason="signature_scheme", action="rejected"`).
   - **Backend client identity (`ClientAuthDetails::Empty` & TLS 1.2 resumption guards):** In `rustls` `0.23` (`client/common.rs`), returning `None` from `choose_scheme` on a `ClientConfig` falls through to `ClientAuthDetails::Empty` — sending an empty `Certificate` instead of aborting, so a backend with **optional** client auth would accept an unauthenticated connection! Furthermore, on a shared `ClientConfig`, `rustls` `ExpectFinished::save_session` (`client/tls12.rs:1182`) caches a TLS 1.2 session before post-handshake checks run, allowing a second dial to resume TLS 1.2 without a `CertificateRequest` (never invoking `choose_scheme`).
     - **Fix:** (1) Reject blocked `clientCertificateRef` SPKIs (`GatewayBackendTls.cert_blocked` or dataplane `inspect_cert_spki`) **before** dialing (`502`); (2) whenever a backend `ClientConfig` configures a client identity (`clientCertificateRef`) under a backend `enforce` rule set, build `ClientConfig` with **`Tls12Resumption::Disabled`** (while TLS 1.3 resumption is already prevented because post-handshake NewSessionTicket messages are never read when the connection drops before the first read); (3) per dial, clone the lightweight `ClientConfig` swapping only `client_auth_cert_resolver` with a fresh `Arc<AtomicBool>` (`client_identity_withheld`) on `PolicySigningKey` (sharing heavy `Arc` provider/verifier/cert state). If `choose_scheme` returns `None`, set `client_identity_withheld = true`, and have the upstream/mirror/`ext_authz` dial path drop the connection immediately after the TLS handshake before writing any request bytes (`502`, incrementing `reason="signature_scheme", action="rejected"`).
   - **`audit` mode (usable-scheme check, not preference-order bias):** Checking whichever scheme the inner key picks in its own preference order would falsely over-report an RSA key that prefers `RSA_PSS_SHA512` (first in `aws-lc-rs`'s `ALL_RSA_SCHEMES`) even when `RSA_PSS_SHA384` is also offered and permitted by `audit`. Instead, inside `choose_scheme(offered)`, check whether **any** `(enforce ∩ audit)`-allowed scheme in `offered` is usable by the key (`inner.choose_scheme(&audit_allowed_offered).is_some()`); only when **none** is usable record `reason="signature_scheme", action="audited"` + rate-limited warning.

3. **Composed Handshake & Chain Validation (`PolicyClientCertVerifier`, `PolicyServerCertVerifier`, `rustls-webpki` `0.103`):**
   - Rather than replacing `WebPkiClientVerifier` / `WebPkiServerVerifier` (and losing stock key-usage selection, name checks, or future `rustls` revocation checks), **compose** with them: `PolicyClientCertVerifier` and `PolicyServerCertVerifier` wrap the stock `rustls` verifier (and `SanCheckingVerifier` when `subjectAltNames` is non-empty), accepting a peer certificate **only if both the stock verifier accepts AND the policy-filtered chain check succeeds**.
   - **Signature & Trust-Anchor Enforcement:**
     1. **Trust-anchor SPKI filtering:** Inspect every anchor in `caCertificateRefs` (`RootCertStore`) with `inspect_cert_spki` at config build time. Exclude `enforce`-blocked anchors (failing closed if zero compliant anchors remain), and count/warn on `(enforce ∩ audit)`-blocked anchors.
     2. **`public_key_alg_id()` filtering + `VerifiedPath` SPKI check (`rustls-webpki` pinned to `0.103`):** Filter `&aws_lc_rs::default_provider().signature_verification_algorithms.all` by **`alg.public_key_alg_id()`** (removing every verification algorithm keyed by a blocked algorithm — e.g., every `ECDSA_P256_SHA256/384/512` variant at once, covering both intermediate and anchor signatures). Run `webpki::EndEntityCert::verify_for_usage` using those filtered algorithms and the compliant `RootCertStore`, then inspect the SPKI bytes exposed on the returned `VerifiedPath` (leaf, selected intermediates, and chosen trust anchor) without a second full parse (`min_rsa_bits` + blocked curves). Because this inspects **`VerifiedPath`**, a peer sending a compliant cross-signed alternate chain intentionally succeeds while an omitted `P-256` root CA is reliably caught.
     3. **Handshake scheme advertisement & `audit`:** Filter `supported_verify_schemes()` by `enforce` for `CertificateRequest` / `ClientHello`, enforce allowed `dss.scheme` in `verify_tls12_signature` / `verify_tls13_signature`, and inspect `dss.scheme` against `(enforce ∩ audit)` directly inside those callbacks. As noted in §2.2, filtering `supported_verify_schemes()` alters what conforming peers send (`CertificateRequest` / `ClientHello`), causing P-256-only mTLS clients to send no cert (`no_client_cert`) and P-256-only backends to abort (`peer_alert`) rather than reaching `verify_*_cert()`; `audit` (unfiltered) is where exact `client_cert_key` / `backend_cert_key` attribution fires cleanly.
   - **Placement relative to `InsecureFallbackVerifier` (§8.3):** For `AllowInsecureFallback`, wrap `PolicyClientCertVerifier` **outside** [`InsecureFallbackVerifier`](../crates/minkgw-dataplane-core/src/tls.rs) (`InsecureFallbackVerifier::verify_client_cert` converts inner errors to `Ok`, so policy must sit on the outside). Under `enforce`, this yields two explicit outcomes:
     - Conforming P-256-only client sees P-256 excluded from `CertificateRequest`, sends no cert, and is accepted as anonymous (by design for `AllowInsecureFallback`).
     - Client that presents a P-256 cert anyway (TLS 1.2 or non-conforming stack) is **rejected** before reaching `InsecureFallbackVerifier`. Missing certs and ordinary expiry/untrusted-CA failures on permitted keys preserve fallback behavior; in `audit`, violations are recorded while keeping existing fallback behavior.

4. **Pre-Classified Own Certs, Wire Tombstones, Bootstrap Cert & Upfront `ClientHello` Classification:**
   - **Pre-classified own certs:** Leaf and intermediate SPKIs (`P-256`, `P-384`, `P-521`, `RSA` + bits, `Ed25519`) are classified once during [`load_certified_key_from_pem`](../crates/minkgw-dataplane-core/src/tls.rs) and `build_backend_client_cert_from_proto` (and trust anchors when building `RootCertStore`). Thus "zero ASN.1 parsing on the handshake hot path" applies to **our own certificates**; peer chains (mTLS clients and backends) are parsed once per handshake, reusing `VerifiedPath` SPKI slices for policy checks.
   - **Multi-cert-ready map value & SNI tombstones:** Store [`ReloadableCertResolver`](../crates/minkgw-dataplane-core/src/tls.rs) entries as `Vec<(CertKeyInfo, Arc<CertifiedKey>)>` (future-proofing Phase 2 for a follow-up multi-cert MIP without changing this MIP's single `certificateRefs[0]` rule). Whenever a listener carries **`Listener.tls_cert_blocked == true`** (or `TlsPassthroughRoute.tls_cert_blocked == true` for `Terminate`) from the controller — or triggers dataplane SPKI block checks under `enforce` — install an explicit **tombstone** entry for that hostname in the cert map/L4 SNI table (without shipping blocked private keys over gRPC!). When a matching SNI hits a tombstone, `resolve()` returns `None` (producing TLS `access_denied`, recorded under `reason="server_cert_key", action="rejected"`) instead of falling through to a wildcard match or default certificate (`tls.rs:155-176`).
   - **Compliant bootstrap placeholder cert:** Update [`generate_self_signed_cert`](../crates/minkgw-dataplane-core/src/tls.rs) (`tls.rs:552`, which currently uses `rcgen`'s P-256 default) to generate with a compliant algorithm (e.g., `P-384`), exempt the internal bootstrap placeholder from `minkgw_tls_noncompliant_certs`, and resolve `None` whenever it is the only cert under an active policy blocking its algorithm.
   - **Upfront `ClientHello` classification (fixing `audit` over-reporting & `enforce` error attribution):** A `rustls 0.23` server picks `kx_group` in **client** preference order (`choose_suite_and_kx_group` walks `client_groups` and takes the first supported group). A client offering `[secp256r1, x25519]` would negotiate `secp256r1` under permissive `audit` defaults and falsely fail the §4.3 step 3 "zero audited violations" gate even though it would connect cleanly under `enforce`!
     - Solve upfront inside [`DynamicConfigProvider::get_config`](../crates/minkgw-dataplane/src/rama/tls.rs) (`Fixed::get_config`, constructed per connection in `PortTlsAcceptor::serve`) and `TLSRoute` Terminate's acceptor/resolver by scanning `client_hello.named_groups()`, `signature_schemes()`, and `cipher_suites()` (inferring TLS 1.3 capability from a TLS 1.3 suite in `cipher_suites()`, since `rustls` `0.23.43` `ClientHello` has no supported-versions accessor):
       - **For `audit`:** Evaluate against `enforce ∩ audit`, recording `action="audited"` **only when the offered set contains NO `(enforce ∩ audit)`-allowed member** (avoiding false positives on dual-capable clients; post-handshake `protocol_version()` stays exact for `tls_version` audit since `rustls` picks the highest common version, and backend `audit` uses negotiated `kx_group`/`cipher_suite`/`tls_version`).
       - **For `enforce` failure attribution:** Retain the lightweight `ClientHelloSummary` (offered groups, schemes, suites, inferred TLS 1.3 support, SNI) across the handshake attempt so when `TlsAcceptorService` fails with `rustls::Error::PeerIncompatible(_)` or `General(_)` (from `resolve() -> None`), `minkgw-dataplane` attributes exact `kx_group` / `tls_version` / `server_cert_key` failure counters and logs without attempting impossible post-`into_stream` re-inspection.

### 3.4 Synchronous Hot-Swap, Unified Upstream Connector, Resumption & Scope Boundaries

1. **Synchronous Build Before `ArcSwap::store()` and `ReportApplied` ACK:**
   - Remove **both** empty-entries gates ([`config_receiver.rs:1529-1541`](../crates/minkgw-dataplane-core/src/config_receiver.rs) and [`tls.rs`](../crates/minkgw-dataplane-core/src/tls.rs)) so policy-only updates and Gateways with zero or all-blocked listener certs always rebuild unconditionally.
   - Move `ServerConfig` / `PortServerConfigs` / `ReloadableCertResolver` construction **directly into `apply_config()`** (or wait synchronously on the rebuild barrier), advancing `applied.fingerprint` / digests and sending `ReportApplied` **only after** every `ArcSwap::store()` completes.
   - **Session-cache isolation invariant:** Every `ServerConfig` rebuilt for a new policy digest **must never inherit `session_storage` or `ticketer` from its predecessor** (each uses `rustls`'s fresh default resumption state), guaranteeing neither TLS 1.2 session IDs nor TLS 1.3 tickets issued under `audit` (or permissive `enforce`) can resume across an `enforce` upgrade.
   - Update [`FrontendTls.server_config`](../crates/minkgw-dataplane-core/src/bootstrap.rs) from `Arc<ServerConfig>` to `Arc<ArcSwap<ServerConfig>>` (loaded per connection in [`PortTlsAcceptor`](../crates/minkgw-dataplane/src/rama/tls.rs)).
2. **Frontend `TLSRoute` Terminate ([`l4_proxy.rs`](../crates/minkgw-dataplane-core/src/l4_proxy.rs)):**
   - Prebuild each `Terminate` listener's `Arc<ServerConfig>` inside [`build_l4_config_from_proto_with_lbs`](../crates/minkgw-dataplane-core/src/config_receiver.rs) with `CompiledTlsPolicy`, upfront `ClientHello` classification, and fresh resumption state instead of constructing `aws_lc_rs::default_provider()` per connection in `handle_tls_terminate`. Active `copy_bidirectional_idle` streams finish undisturbed.
3. **Unified `tokio_rustls::TlsConnector` for Backend HTTP/gRPC, Snapshot Atomicity & H2 Retirement ([`rama/client.rs`](../crates/minkgw-dataplane/src/rama/client.rs), [`rama/proxy.rs`](../crates/minkgw-dataplane/src/rama/proxy.rs)):**
   - In `rama-tls-rustls` `0.4.0`, Rama builds `ClientConfig` per dial from the process-default provider (no typed `CryptoProvider` hook outside `ModifyRustlsClientConfig`), and `ServerVerifyMode::Disable` ([`rama/proxy.rs:1161`](../crates/minkgw-dataplane/src/rama/proxy.rs), used for `upstream_tls` without `BackendTLSPolicy`) bypasses `RustlsServerCertVerifier` altogether.
   - **Commit to one unified [`tokio_rustls::TlsConnector`](../crates/minkgw-dataplane-core/src/tls.rs) builder fed by `build_backend_tls_client_config`** across **all** upstream TLS paths (HTTP/1, HTTP/2, gRPC, `TLSRoute` Terminate, `RequestMirror`, and `ext_authz`), stored alongside `tls_policy_digest` on the immutable `Arc<ProxySnapshot>` used for `UpstreamTarget.tls_key`. For `upstream_tls` without a `BackendTLSPolicy` (`verify_cert == false`), wrap a no-chain-check delegate inside `PolicyServerCertVerifier` so cryptographic policy still enforces on key exchange, handshake signatures, and server SPKI keys.
   - **Retire superseded HTTP/2 pool entries:** On `ProxySnapshot` swap (and in the periodic `Upstream` sweep), evict `Upstream::h2` (`h2_pick` / `h2_add`) map entries whose `tls_policy` fingerprint is no longer active. Active gRPC/HTTP/2 streams hold `Arc<Conn>` via `Lease`/`GuardedBody` and drain cleanly, while idle senders and obsolete keys are freed immediately.
4. **Backend `ext_authz` gRPC & `RequestMirror`:**
   - Thread `&CompiledTlsPolicy` and `client_identity_withheld` check into [`build_backend_tls_client_config`](../crates/minkgw-dataplane-core/src/tls.rs) and include both policy digests in [`ext_authz::tls_fingerprint`](../crates/minkgw-dataplane-core/src/ext_authz.rs) (evicting superseded cached channels on sweep).
5. **Explicit Scope Boundaries:**
   - **`TLSRoute` Passthrough:** `Passthrough` only peeks SNI (`classify_client_hello`) and forwards encrypted TCP untouched; it remains out of enforcement scope.
   - **Control-plane `grpcTls` config stream (§8.4):** Kept strictly outside `GatewayClass` policy so the shared controller ↔ dataplane stream can always deliver a corrective policy. Both endpoints use `default_provider()` and negotiate **TLS 1.3 + `X25519`** today (verified by a Phase 2 test). Note for strict audits that the Helm chart's auto-generated [`grpc-tls-secret.yaml`](../deploy/helm/templates/grpc-tls-secret.yaml) uses sprig `genSignedCert` (**RSA-2048**), so deployments enforcing `blockedKeyAlgorithms: ["RSA"]` or `minRsaBits: 3072` must configure a BYO `grpcTls.secretName` (e.g., `P-384` or `RSA-3072`) for cluster-wide consistency.

---

## 4. Compliance Observability (Metrics, Logs & Verifiable Cutover)

### 4.1 Prometheus Metrics

#### Dataplane Metrics (`crates/minkgw-dataplane-core/src/metrics.rs`, `:9090/metrics`)
All labels are strictly bounded enums (no peer IPs, hostnames, or SNIs), with `with_label_values` handles pre-resolved once (as `Pool` already does for request counters) and IANA names used for protocol/group/suite labels:

| Metric | Type | Labels | Description |
|---|---|---|---|
| `minkgw_tls_policy_applied_info` | Gauge | `enforce_digest`, `audit_digest` | Set to `1` for the pod's currently installed `(enforce_digest, audit_digest)` after synchronous swap, calling `remove_label_values` on the previous `(enforce_digest, audit_digest)` pair so stale policy series do not accumulate (`"default"` / `"none"` when omitted). |
| `minkgw_tls_handshakes_total` | Counter | `direction`, `protocol_version`, `kx_group` | **Successful** dataplane TLS handshakes (`direction`: `frontend` \| `backend`; IANA `protocol_version` / `kx_group`; `cipher_suite` omitted per §8.5). |
| `minkgw_tls_negotiated_cipher_suites_total` | Counter | `direction`, `cipher_suite` | **Successful** dataplane TLS negotiations by IANA `cipher_suite` name (`direction`: `frontend` \| `backend`) for baseline inventory prior to setting `cipherSuites`. |
| `minkgw_tls_handshake_failures_total` | Counter | `direction`, `reason` | **Failed** dataplane TLS handshakes (`reason`: `kx_group` \| `signature_scheme` \| `tls_version` \| `cipher_suite` \| `server_cert_key` \| `client_cert_key` \| `backend_cert_key` \| `trust_anchor_key` \| `no_client_cert` \| `peer_alert` \| `other`), avoiding empty/unknown cross-product series on errors. |
| `minkgw_tls_policy_violations_total` | Counter | `direction`, `action`, `reason`, `algorithm` | Policy violations (`action`: `rejected` \| `audited`; `reason`: `kx_group` \| `signature_scheme` \| `server_cert_key` \| `client_cert_key` \| `backend_cert_key` \| `trust_anchor_key` \| `tls_version` \| `cipher_suite`; e.g., `algorithm`: `p256`). |
| `minkgw_tls_noncompliant_certs` | Gauge | `role`, `algorithm` | Non-compliant certificates/anchors loaded in the dataplane (`role`: `listener` \| `backend_client` \| `frontend_ca` \| `backend_ca`; excludes the internal bootstrap placeholder). |
| `minkgw_tls_connections_stale_policy` | Gauge | `direction` | Live TLS connections accepted/dialed under an **earlier** `enforce_policy_digest` (stamped on accept/connect, decremented on close) so operators know when pre-flip connections have finished draining. |

#### Controller Metrics (`crates/minkgw-controller/src/health.rs`, `:8082/metrics`)

| Metric | Type | Labels | Description |
|---|---|---|---|
| `minkgw_controller_tls_policy_invalid` | Gauge | `gateway_class` | `1` when `GatewayClass.spec.parametersRef` cannot be resolved or fails validation, `0` otherwise. |
| `minkgw_controller_tls_policy_errors_total` | Counter | `gateway_class`, `reason` | Total policy resolution/validation/persistence errors (`invalid_kind`, `not_found`, `parse_error`, `empty_algorithms`, `lkg_write_failed`). |
| `minkgw_controller_noncompliant_certs` | Gauge | `gateway_class`, `role` | Count of referenced Kubernetes `Secret`s and CA `ConfigMap`s (`role`: `listener` \| `backend_client` \| `frontend_ca` \| `backend_ca`) violating the class's active `enforce` or `audit` policy. |
| `minkgw_controller_dataplane_policy_pending_pods` | Gauge | `gateway_namespace`, `gateway_name` | Count of active `EndpointSlice` pods for a Gateway that have not yet ACKed both `applied_enforce_digest` and `applied_audit_digest` matching the compiled policy (disconnected/missing report = pending). |

### 4.2 Structured Compliance Logs & Upfront Failure Attribution

- **Log target:** `minkgw_dataplane::tls_compliance` at `WARN` level (visible under default `RUST_LOG=info`).
- **Fields logged:** `direction`, `action` (`rejected` | `audited`), `reason`, `algorithm`, `listener_port` / `backend_service` + `backend_port`, `sni`, `peer_ip`, `tls_version`, `kx_group`, `signature_scheme`, `cert_serial`, `cert_subject_cn` (never private keys, PEM material, or request payloads).
- **Upfront `ClientHello` classification + error mapping:** Because Rama's `TlsAcceptorService` drops the buffered hello if `into_stream` fails, frontend compliance classifies `ClientHello::named_groups()`, `signature_schemes()`, and `cipher_suites()` (inferring TLS 1.3 capability from TLS 1.3 suites in `cipher_suites()`, since `rustls` `0.23.43` `ClientHello` exposes no `supported_versions()` accessor) inside `DynamicConfigProvider::get_config` (`Fixed::get_config`) / `TLSRoute` Terminate acceptor **before** the handshake executes. Disallowed offered sets drive `audit` violations (`minkgw_tls_policy_violations_total{action="audited"}`), while mapping `rustls::Error::PeerIncompatible(_)` (group/version/scheme/cipher mismatch) and `rustls::Error::General(_)` (produced by `ReloadableCertResolver::resolve() -> None`, TLS `access_denied`) attributes failures cleanly in `minkgw_tls_handshake_failures_total` and logs.
- **Rate-limited logging (DoS protection):** Prometheus counters increment on every event without throttling, while `minkgw_dataplane::tls_compliance` log lines pass through a per-`(direction, reason, algorithm)` token bucket (e.g., burst 10, refill 1/s, emitting periodic `suppressed=N` summaries).

### 4.3 Zero-Downtime Cutover Runbook & Per-Endpoint Verification

1. **Stage candidate rules under `audit:` (without relaxing existing `enforce:`):** Attach or update the `ConfigMap` on `GatewayClass.spec.parametersRef` with `blockedKeyAlgorithms: ["P-256"]` under `audit:` (keeping any existing `enforce:` block active).
   - Monitor `minkgw_controller_noncompliant_certs > 0` (covering listener `Secret`s, `clientCertificateRef` `Secret`s, **and** CA `ConfigMap`s) plus `Warning` Events on Gateways/`BackendTLSPolicy`.
   - Monitor `sum by (direction, reason, algorithm) (rate(minkgw_tls_policy_violations_total{action="audited"}[5m]))` and `minkgw_dataplane::tls_compliance` logs — note that `audit` runs unfiltered `CertificateRequest`/`ClientHello`, making it the reliable phase for diagnosing exact `client_cert_key` / `backend_cert_key` issues (before `enforce` scheme filtering turns them into `no_client_cert` / `peer_alert`).
2. **Rotate credentials with zero downtime:** Replace non-compliant listener `Secret`s with `P-384` or `RSA-3072` (avoiding `Ed25519` for public/browser HTTPS listeners since `Ed25519` is disallowed by CA/B Baseline Requirements and unsupported in browsers; reserve `Ed25519` for internal mTLS and backend certs), and rotate non-compliant `clientCertificateRef`, backend server certs, and CA bundles. (If enforcing `RSA` / `minRsaBits: 3072` deployment-wide, also replace the chart's RSA-2048 `grpcTls` Secret via `grpcTls.secretName`.)
3. **Verify zero audited violations:** Confirm `sum(rate(minkgw_tls_policy_violations_total{action="audited"}[15m])) == 0` and `sum(minkgw_controller_noncompliant_certs) == 0`.
4. **Promote to `enforce:` and verify every active endpoint:** Move the validated rules into `enforce:` (removing or keeping only next-wave rules in `audit:`).
   - **Important:** `Gateway` `Programmed=True` ([`is_programmed_for`](../crates/minkgw-controller/src/store.rs)), container image version checks alone, and a zero violation rate are **not** sufficient proof of cutover — a disconnected `4.x` replica could still be running the prior snapshot while peers hit another pod!
   - Before declaring cutover complete, verify:
     1. `sum(minkgw_controller_dataplane_policy_pending_pods) == 0` (every active `EndpointSlice` target for every Gateway has ACKed matching digests), **and**
     2. Every active dataplane pod's `:9090/metrics` exposes `minkgw_tls_policy_applied_info{enforce_digest="<expected>",audit_digest="<expected>"} == 1` (treating missing pods as pending).
   - Monitor `minkgw_tls_connections_stale_policy` draining to `0` as pre-flip HTTP/2, gRPC, WebSocket, and L4 sessions complete. Note: if a blocked listener cert remains under `enforce`, `resolve() -> None` produces TLS `access_denied` alerts alongside listener `ResolvedRefs=False`. For **urgent incident response** where long-lived pre-flip connections cannot wait to drain naturally, run `kubectl rollout restart deployment/<gateway-deployment>` to execute an immediate hard cutover using `minkgw`'s graceful pod drain.

---

## 5. Failure-Mode & Lifecycle Matrix

| Scenario | Proposed Behavior (MIP-0002) |
|---|---|
| **`audit` → `enforce` live flip with active `P-256` connections + session tickets** | Existing TLS sessions finish serving cleanly (tracked via `minkgw_tls_connections_stale_policy`; optional `kubectl rollout restart` for hard cutover); `ReportApplied` ACK waits until every HTTPS/L4/upstream path swaps synchronously; **new** handshakes and **pre-flip session tickets** are rejected against `enforce`. |
| **One of two dataplane replicas disconnected during `audit` → `enforce`** | Disconnected replica keeps serving its last-known-good snapshot without readiness blackout; controller keeps `minkgw_controller_dataplane_policy_pending_pods >= 1` until it reconnects, swaps synchronously, and ACKs `applied_enforce_digest`. |
| **Listener `Secret`, `clientCertificateRef`, or CA `ConfigMap` blocked by active policy** | Controller increments `minkgw_controller_noncompliant_certs`; under `enforce`, sets `ResolvedRefs=False` (`InvalidCertificateRef` / `InvalidCACertificateRef`), omits blocked private key material and sets wire `tls_cert_blocked=true` / `cert_blocked=true`, dataplane creates SNI tombstone (no wildcard/default fall-through), and `resolve() -> None` yields TLS `access_denied` for **new** handshakes; under `audit`, preserves `ResolvedRefs=True`, streams certs normally, and emits a `Warning` Event. |
| **Malformed/missing `ConfigMap` edit (on provable live `Default` or after `Active`), controller restart/failover with valid LKG, OR deleted `Active` class (`<class>` in LKG & absent from cluster)** | Class enters `Retained` from `minkgw-tls-policy-lkg` (or `Default` when prior live state on the leader is provably `Default`): if class exists, `GatewayClass` reports `Accepted=False` (`InvalidParameters`, citing retained `cm_rv`/digests) + `minkgw.dev/ParametersValid=False`, existing Gateways (`provisioned_gateways` or `deployments.get_opt` + `is_controlled_by_gateway`) reconcile spec/route/endpoint/cert edits (`Accepted=True`, `Programmed=True`) and new Gateways get `InvalidGatewayClass`. If class was deleted while a valid `Active` LKG entry exists (and is unclaimed by another `controllerName`), existing Gateways stay adopted under the retained policy across restarts, while new Gateways naming the absent class are skipped without writing status (another controller claiming the class calls `release_foreign` to evict class, Gateway, and ListenerSet state cleanly; for a deleted policy-free `Default` class, cached Gateways serve on the running leader and a restart ends adoption). |
| **Controller fails writing/deleting `minkgw-tls-policy-lkg` Secret on transition** | Transition is held **before `store.notify_change()`**: controller keeps serving the previous state, increments `minkgw_controller_tls_policy_errors_total{reason="lkg_write_failed"}`, and requeues the `GatewayClass` with backoff until the Secret write succeeds (policy-free conformance classes never write this Secret). |
| **Startup before Stage 0.5 `cm_sync`/`secret_sync` completes, OR corrupt/binary/missing LKG entry when prior state is unknown and `ConfigMap`/class cannot resolve** | Class enters `Unresolved`: controller withholds `StreamConfig` pushes for affected Gateways (unrelated classes run normally) and only releases after `compilation_loop` publishes the repaired snapshot (`commit_compiled_withheld`); during pre-sync startup, controller holds `GatewayClass.status` writes so restarts never flap (`Accepted=False` is written only post-sync if corrupt/missing LKG blocks fallback); when the `ConfigMap` is valid, controller reconciles to `Active` and overwrites any corrupt LKG entry cleanly. |
| **`3.x` dataplane, OR `4.x` dataplane unable to build a policy (minor skew / Phase 1–2 partial support)** | `4.0.0` controller rejects `3.x` on `StreamConfig` (`FailedPrecondition`). On a `4.x` dataplane: if `enforce` or an algorithm/version/rule is unrecognized, serving pods **keep current policy** and withhold `ReportApplied` + reconnect fingerprint, while cold-start pods fail closed (`/readyz=503`); if **only `audit`** is unsupported, pods keep serving under `enforce`/defaults and still send `ReportApplied` with `fingerprint` + `applied_enforce_digest`, leaving only `applied_audit_digest` unset (preserving `Programmed=True`). |
| **Backend client `PolicySigningKey` filters all server-offered schemes (`choose_scheme -> None`)** | `ClientConfig` is built with `Tls12Resumption::Disabled` whenever a client identity is configured under backend `enforce` (preventing TLS 1.2 session reuse without `CertificateRequest`); `PolicySigningKey` marks `client_identity_withheld = true`, and dial path drops the connection before writing request bytes (also preventing TLS 1.3 resumption and `ClientAuthDetails::Empty` on optional-client-auth backends), returning `502`. |
| **Frontend mTLS `AllowInsecureFallback` with blocked `P-256` client cert** | `PolicyClientCertVerifier` wraps **outside** `InsecureFallbackVerifier`: under `enforce`, (1) a conforming P-256-only client sees P-256 omitted from `CertificateRequest`, sends no cert, and is accepted as anonymous (expected fallback behavior); (2) a client sending a P-256 cert anyway (TLS 1.2 or non-conforming stack) is **rejected** before fallback. Missing certs and ordinary trust failures on permitted keys keep fallback behavior (§8.3). |
| **Legacy client retry storm against blocked `P-256`** | `minkgw_tls_handshake_failures_total` & `minkgw_tls_policy_violations_total` record exact counts; `minkgw_dataplane::tls_compliance` logs are token-bucket rate-limited with `suppressed` summaries. |
| **`TLSRoute` Passthrough traffic** | Unaffected: `Passthrough` never terminates TLS and continues forwarding ClientHellos untouched. |

---

## 6. Helm Chart Integration (`deploy/helm`)

Extend [`deploy/helm/values.yaml`](../deploy/helm/values.yaml) and [`deploy/helm/templates/gatewayclass.yaml`](../deploy/helm/templates/gatewayclass.yaml) with opt-in `GatewayClass` parameters support (disabled by default so default installs and Gateway API conformance remain completely unchanged):

```yaml
controller:
  gatewayClassName: minkgw
  controllerName: "github.com/minkgw/minkgw"
  # Optional GatewayClass.spec.parametersRef (e.g., to a ConfigMap holding tlsPolicy.yaml).
  parametersRef:
    group: ""
    kind: ""        # set to "ConfigMap" to attach
    namespace: ""
    name: ""
```

Optionally allow rendering a starter `ConfigMap` from `tlsPolicy.*` values (similar to `grpcTls`), decoupled from Deployment pod specs so `helm upgrade` or `kubectl patch configmap` updates cryptographic policy with **zero controller or dataplane pod restarts**. Document in chart values that [`grpc-tls-secret.yaml`](../deploy/helm/templates/grpc-tls-secret.yaml) generates an RSA-2048 secret by default, so classes blocking `RSA` or requiring `minRsaBits: 3072` should provide `grpcTls.secretName`.

---

## 7. Phased Implementation & Verification Plan

| Phase | Scope | Key Verification |
|---|---|---|
| **Phase 1: `"4.0.0"` Schema, Capability Gate & Durable Controller Wiring** | Bump `SCHEMA_VERSION` `"3.0.0"` → `"4.0.0"` and extend [`config.proto`](../proto/minkgw/v1/config.proto) (`GatewayTlsCryptoPolicy` with independent optional `enforce` & `audit` `TlsCryptoRuleSet`s, `exempt_frontend`/`exempt_backend`, separate digests, and `Listener.tls_cert_blocked` / `TlsPassthroughRoute.tls_cert_blocked` / `GatewayBackendTls.cert_blocked`); implement `has_unsupported_tls_crypto_policy` (fail-closed / retain-current on unsupported `enforce` or unknown rules; keep serving and send `ReportApplied` with `fingerprint` + `applied_enforce_digest` leaving only `applied_audit_digest` unset on unsupported `audit`-only); implement `GatewayClassPolicyState` (`Default`/`Active`/`Retained`/`Unresolved`) with `minkgw.dev/ParametersValid` in `OWNED_CONDITION_TYPES`, `cache_then` ConfigMap watch, pre-`cm_sync`/`secret_sync` guard (holding status writes so restarts do not flap), Stage 0.5 `promotion.rs` ordering, controller-namespace `Active`-only LKG persistence (`Secret` `minkgw-tls-policy-lkg` keyed by raw `<class>` supporting 253-char names, preserving non-UTF-8 keys in `secret_invalid_utf8_keys`, deleting keys on return to `Default`, holding transitions + requeuing with `lkg_write_failed` on API write errors), deleted-class ownership recovery (re-adopting existing Gateways with UID-owned `Deployment` via `provisioned_gateways` or `deployments.get_opt` + `is_controlled_by_gateway` while `<class>` is in LKG and absent from cluster, skipping new Gateways without status writes, releasing Gateways and attached `ListenerSet`s via `release_foreign` if another `controllerName` claims the class, and queueing retryable single-key CAS LKG cleanup once the deleted class and its last Gateway are gone), `commit_compiled_withheld` snapshot-bound withholding release, EndpointSlice reverse-index pod eviction on relabeling and deletion, `x509-parser` Secret+CA-ConfigMap audit (`minkgw_controller_noncompliant_certs`), `ResolvedRefs=False` / `Warning` Event reporting, and Phase-1 controller `InvalidParameters` guard for unshipped `enforce` rules. | Unit & mock tests verifying: (a) `4.0.0` controller rejects released `3.0.0` receivers (`FailedPrecondition`), Phase-1 receiver refuses `enforce`/unknown rules & withholds `ReportApplied` (and keeps `Programmed=True` + leaves `applied_audit_digest` unset on `audit`-only), and Phase-1 controller marks unshipped `enforce` rules `InvalidParameters` without freezing class delivery; (b) `promotion.rs` Stage 0.5 + pre-sync guard prevents status flapping and handles delayed `ConfigMap`/`Secret` sync; (c) LKG Secret writes use raw `<class>` keys (verified at 253 chars) only for `Active` (deleted on `Default`, untouched for conformance), simulated LKG write failures hold `notify_change()`, increment `lkg_write_failed`, and requeue without dropping current service, and periodic prune executes CAS single-key LKG cleanup (rechecking ownership, version, and retry on `409`/transient failures) so deleted classes do not resurrect on cold restart; (d) runtime invalid edit, live `Default` typo, controller restart/failover with valid LKG, and deleted `Active` class recover `Retained` (with existing `Deployment` checked by Gateway UID across repeated reconciles), foreign takeover releases class + Gateways + ListenerSets without foreign status writes, and missing/corrupt/binary LKG with unknown prior state fails closed to `Unresolved` (never leaking stale snapshots before repaired snapshot publishes; valid ConfigMap overwrites it to `Active`); (e) blocked listener Secrets emit `ResolvedRefs=False` + `tls_cert_blocked=true` with no private key material (or `Warning` Event in `audit`), CA `ConfigMap`s report `InvalidCACertificateRef`, and EndpointSlice relabeling/deletion evicts stale pod membership. |
| **Phase 2: Dataplane `enforce`, Composed Verifiers, Tombstones & Unified Connector** | Replace all process-default & explicit `aws_lc_rs` builders (`tls.rs`, `l4_proxy.rs`, `bootstrap.rs`, `rama`); implement `CompiledTlsPolicy` (`kxGroups` list preference order, hybrid blocking), `PolicySigningKey` (server + backend `client_identity_withheld` post-handshake fail-closed guard + `Tls12Resumption::Disabled` whenever client identity is configured under backend `enforce`), composed `PolicyClientCertVerifier` (wrapping outside `InsecureFallbackVerifier`) & `PolicyServerCertVerifier` using `rustls-webpki 0.103` `public_key_alg_id()` filtering + `VerifiedPath` SPKIs + SPKI-filtered `RootCertStore`; `Vec<(CertKeyInfo, Arc<CertifiedKey>)>` cert map building tombstones from wire `tls_cert_blocked` (`resolve() -> None` / `access_denied`, no wildcard/default fall-through); `P-384`/exempt bootstrap cert; remove both empty-entries gates; synchronous rebuild inside `apply_config()` before `ArcSwap` + `ReportApplied`; fresh `ticketer`/`session_storage` per digest; `FrontendTls.server_config` `ArcSwap`; prebuilt `TLSRoute` Terminate `ServerConfig`; unified `tokio_rustls::TlsConnector` on `ProxySnapshot` (with no-chain-check delegate when `verify_cert == false`) + `Upstream::h2` eviction. | Handshake & integration tests verifying: (a) `P-256` blocked across kx, sigs, mTLS cert, `BackendTLSPolicy` cert (empty SANs), `upstream_tls` without policy, listener cert, backend client cert, omitted `P-256` root CA signing `P-384` leaf (plus compliant cross-signed path); (b) both `AllowInsecureFallback` outcomes under `enforce` (anonymous when no cert sent; rejected when P-256 cert sent); (c) backend `PolicySigningKey` with `choose_scheme -> None` fails closed (`502`) on **both dial 1 and dial 2 (TLS 1.2 session resumption disabled)** against an **optional-client-auth** backend; (d) controller-blocked listener tombstone (`tls_cert_blocked=true`) does NOT fall through to wildcard/default cert (`access_denied`), and bootstrap cert on HTTP-only Gateway stays out of noncompliant gauge; (e) `kxGroups` order sends `X25519MLKEM768` upfront & `blockedKeyAlgorithms: ["X25519"]` drops hybrid; (f) synchronous ACK barrier + fresh resumption cache stops pre-flip tickets; (g) `grpcTls` negotiates TLS 1.3 + X25519; (h) `Upstream::h2` key retirement across rotations with active gRPC streams. |
| **Phase 3: Upfront `audit` Mode, Failure Attribution & Compliance Telemetry** | Implement concurrent `enforce ∩ audit` evaluation: upfront `ClientHello` classification in `Fixed::get_config` / `TLSRoute` Terminate acceptor (inferring TLS 1.3 from `cipher_suites()`, no over-reporting `[secp256r1, x25519]` clients), usable-scheme `audit` check in `PolicySigningKey::choose_scheme`, verifier / `VerifiedPath` anchor `audit`; add `minkgw_tls_policy_applied_info` (removing old label sets on swap), `minkgw_tls_handshakes_total` + `minkgw_tls_negotiated_cipher_suites_total` (successful only, IANA names, pre-resolved handles), `minkgw_tls_handshake_failures_total` (`no_client_cert`, `peer_alert`, `PeerIncompatible`/`General`), `minkgw_tls_policy_violations_total`, `minkgw_tls_noncompliant_certs`, `minkgw_tls_connections_stale_policy`, and rate-limited `minkgw_dataplane::tls_compliance` logs. | Tests verifying: (a) `[secp256r1, x25519]` ClientHello is NOT flagged in `audit` while `secp256r1`-only IS audited; (b) `enforce: blockedKeyAlgorithms: ["P-256"]` + `audit: blockedKeyAlgorithms: ["X25519"]` flags `[X25519, secp256r1]` (`enforce ∩ audit` intersection); (c) RSA `PolicySigningKey` `choose_scheme` does NOT over-report when an `audit`-allowed scheme is usable in `offered`; (d) callback `audit` for `rsa_pss_rsae_sha256` vs `384`, peer `dss.scheme`, and omitted `P-256` root; (e) `minkgw_tls_connections_stale_policy` increments on pre-flip stream and returns to `0` on close, while `minkgw_tls_policy_applied_info` removes old label sets on swap. |
| **Phase 4: Helm Integration, Live E2E & Docs** | Add optional `controller.parametersRef` (and optional chart `ConfigMap`) in `deploy/helm` + `test_helm_chart.py`; add live k3s e2e verifying zero-downtime `audit` → cert rotation → `enforce` cutover with one of two dataplane replicas disconnected (checking `dataplane_policy_pending_pods` and `connections_stale_policy`); update [`architecture.md`](./architecture.md), [`deployment.md`](./deployment.md) (explicitly documenting per Gateway API v1.7 that `GatewayClass` parameter changes propagate **live** to existing Gateways), and [`SECURITY.md`](../SECURITY.md); mark MIP-0002 `Implemented`. | `helm lint`, `test_helm_chart.py`, `test_docs_and_release_drift.py`, full `cargo test --workspace`, and live k3s crypto-agility e2e. |

---

## 8. Resolved Design Decisions

All five open design questions from initial review were resolved for MIP-0002:

1. **`GatewayClass` status & failover handling on invalid `ConfigMap`:** On missing or malformed `parametersRef`, set `GatewayClass` `Accepted=False` (`Reason=InvalidParameters`, citing retained `cm_rv` and digests) plus `minkgw.dev/ParametersValid=False` (added to `OWNED_CONDITION_TYPES`) and pause new Gateway provisioning (`InvalidGatewayClass`). Decouple existing Gateways (confirmed provisioned by UID via `provisioned_gateways` or `deployments.get_opt` + `is_controlled_by_gateway`) from `!gc_accepted` and persist resolved **`Active`** class policies atomically per class in controller-namespace `Secret` `minkgw-tls-policy-lkg` keyed by raw `<class>` before `notify_change()` (deleting on return to `Default`, holding transitions + requeuing if the write fails, and leaving policy-free conformance classes untouched): when a class enters `Retained` (via runtime invalid edit, live `Default` typo, cold-start/failover recovery with valid LKG, or deleted `Active` class ownership recovery while absent from the cluster and unclaimed by another `controllerName`), existing Gateways stay adopted and `Accepted=True`/`Programmed=True` under the retained policy, while another `controllerName` claiming the class triggers `release_foreign`. `Unresolved` withholding covers pre-sync startup (holding `GatewayClass.status` writes so restarts never flap) plus missing/corrupt/binary LKG fallback when prior policy state is unknown, released only after the repaired snapshot publishes (`commit_compiled_withheld`). `deployment.md` will explicitly document live parameter propagation in Phase 4, and `Gateway.spec.infrastructure.parametersRef` remains rejected (`InvalidParameters`).
2. **Multi-certificate listeners (`certificateRefs[0..N]`):** Defer to a follow-up MIP. Phase 2 stores cert-map values as `Vec<(CertKeyInfo, Arc<CertifiedKey>)>` (avoiding rework later) while enforcing `certificateRefs[0]` and warning on unused `certificateRefs[1..]` entries. §4.3 notes `Ed25519` is for internal mTLS and backend certs only (CA/B Baseline Requirements and browsers exclude it).
3. **`AllowInsecureFallback` vs. blocked client certificate key algorithms:** Wrap `PolicyClientCertVerifier` **outside** [`InsecureFallbackVerifier`](../crates/minkgw-dataplane-core/src/tls.rs) and document both `enforce` outcomes: conforming P-256-only clients see P-256 filtered from `CertificateRequest`, send no cert, and are accepted as anonymous, while clients presenting a P-256 cert anyway (TLS 1.2 or non-conforming stacks) are rejected before fallback.
4. **Control-plane `grpcTls` config stream scope:** Keep `grpcTls` strictly separate from `GatewayClass` policy with no extra env knobs so the shared stream can always push corrective updates. Both ends negotiate TLS 1.3 + `X25519` today (verified by a Phase 2 test), and deployments blocking `RSA` or setting `minRsaBits: 3072` should supply a BYO `grpcTls.secretName` to replace the Helm chart's auto-generated RSA-2048 secret.
5. **`minkgw_tls_handshakes_total` label cardinality:** Omit `cipher_suite` from `minkgw_tls_handshakes_total{direction, protocol_version, kx_group}` and track cipher baselines in a separate `minkgw_tls_negotiated_cipher_suites_total{direction, cipher_suite}` counter — scoped to **successful** handshakes using IANA names and pre-resolved handles — while splitting **failed** handshakes into `minkgw_tls_handshake_failures_total{direction, reason}` so error paths never create empty/unknown cross-product series.
