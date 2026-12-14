# MIP-0002: Cryptographic Agility for Gateway TLS

- **MIP:** 0002
- **Title:** Cryptographic Agility for Gateway TLS
- **Status:** Draft
- **Created:** 2026-12-14
- **Affected Components:** `minkgw-types`, `minkgw-controller`, `minkgw-dataplane-core`, `minkgw-dataplane`, `deploy/helm`
- **Schema Impact:** Major bump `3.0.0` → `4.0.0` (`GatewayTlsCryptoPolicy` on `CompiledConfig` is fail-closed; prevents `3.x` dataplanes from silently ignoring active algorithm blocks)

---

## 1. Context & Current Cryptographic Agility Gaps

`minkgw` already provides a strong baseline for modern TLS and zero-downtime credential rotation:

- All TLS terminates and originates in pure Rust via `rustls` (`0.23`) backed by `aws-lc-rs` (`1.18`), with no OpenSSL dependency, TLS 1.2+ only, and private key material zeroized on drop ([`SECURITY.md`](../SECURITY.md)).
- Listener certificates (`Secret`s referenced by `certificateRefs`), frontend mTLS client CAs (`Gateway.spec.tls.frontend`), `BackendTLSPolicy` CA bundles, and Gateway backend client certificates (`Gateway.spec.tls.backend.clientCertificateRef`) stream over `StreamConfig` and hot-swap atomically via `ArcSwap` ([`ReloadableCertResolver::swap_map`](../crates/minkgw-dataplane-core/src/tls.rs), [`PortServerConfigs::store`](../crates/minkgw-dataplane-core/src/tls.rs), [`apply_config`](../crates/minkgw-dataplane-core/src/config_receiver.rs)).
- Upstream HTTP/gRPC connection pools shard by TLS policy fingerprint ([`UpstreamTarget::tls_key`](../crates/minkgw-dataplane/src/rama/client.rs), [`ext_authz::tls_fingerprint`](../crates/minkgw-dataplane-core/src/ext_authz.rs)), so a backend TLS change isolates new requests onto fresh TLS connections immediately while in-flight requests drain cleanly.

However, rotating certificates is only **half** of cryptographic agility. When an operator needs to **block a cryptographic algorithm** (for example, deprecating NIST `P-256` / `secp256r1` for compliance or incident response, raising minimum TLS to `1.3`, or transitioning toward post-quantum key exchange like `X25519MLKEM768`) **with zero dataplane downtime**, the current implementation has **five concrete gaps**:

### Gap 1: Hardcoded `aws_lc_rs::default_provider()` Across Every TLS Stack Boundary
- Process-wide defaults are installed once at startup in [`crates/minkgw-dataplane/src/main.rs`](../crates/minkgw-dataplane/src/main.rs) and [`crates/minkgw-controller/src/main.rs`](../crates/minkgw-controller/src/main.rs).
- Every `ServerConfig`, `ClientConfig`, and verifier builder constructs `rustls::crypto::aws_lc_rs::default_provider()` and hardcodes TLS 1.2 + TLS 1.3 directly:
  - Frontend HTTPS (no client auth): [`build_reloadable_tls_config`](../crates/minkgw-dataplane-core/src/tls.rs)
  - Frontend HTTPS (mTLS): [`build_client_cert_verifier`](../crates/minkgw-dataplane-core/src/tls.rs) and [`build_client_auth_tls_config`](../crates/minkgw-dataplane-core/src/tls.rs)
  - `TLSRoute` Terminate (downstream): [`handle_tls_terminate`](../crates/minkgw-dataplane-core/src/l4_proxy.rs) (also constructs a new `ServerConfig` per connection)
  - Upstream `TLSRoute` Terminate, `RequestMirror`, and `ext_authz` gRPC: [`build_backend_tls_client_config`](../crates/minkgw-dataplane-core/src/tls.rs)
  - Upstream HTTP/gRPC via Rama: [`Upstream::new`](../crates/minkgw-dataplane/src/rama/client.rs) (`TlsClientConfig::default_http()`) and [`build_upstream_tls`](../crates/minkgw-dataplane/src/rama/tls.rs)
- `aws_lc_rs::default_provider()` always enables `SECP256R1` (`P-256`) key exchange and `ECDSA_NISTP256_*` signature schemes. There is no runtime mechanism to disable any key exchange group, signature algorithm, cipher suite, or TLS 1.2.

### Gap 2: Immutable Default Frontend `ServerConfig`
- In [`crates/minkgw-dataplane-core/src/bootstrap.rs`](../crates/minkgw-dataplane-core/src/bootstrap.rs), [`FrontendTls`](../crates/minkgw-dataplane-core/src/bootstrap.rs) holds `server_config: Arc<ServerConfig>` constructed once during startup rather than an `ArcSwap<ServerConfig>`.
- Even when [`start_tls_cert_hot_reload`](../crates/minkgw-dataplane-core/src/tls.rs) wakes on config updates, it can only swap certificates (`ReloadableCertResolver`) and mTLS port overrides (`PortServerConfigs`), and currently skips rebuilding when `entries.is_empty()`. Non-mTLS HTTPS listeners cannot hot-reload protocol/algorithm policy without pod restarts.

### Gap 3: No X.509 Key-Algorithm Inspection — and Why Blocking a CA Does Not Suffice
- Controller Secret checks in [`crates/minkgw-controller/src/reconcilers/gateway.rs`](../crates/minkgw-controller/src/reconcilers/gateway.rs) only confirm that `tls.crt` and `tls.key` parse as PEM; [`load_certified_key_from_pem`](../crates/minkgw-dataplane-core/src/tls.rs) accepts any key supported by `aws-lc-rs`; [`SanCheckingVerifier`](../crates/minkgw-dataplane-core/src/tls.rs) checks only `SubjectAltName` values.
- **Why simply removing a CA from `caCertificateRefs` is insufficient:**
  1. **Key exchange is independent of the CA:** Even when all leaf and CA certs are RSA-4096 or `P-384`, clients and upstreams still negotiate `ECDHE` over `secp256r1` (`P-256`) unless the `CryptoProvider` excludes it.
  2. **Mixed-algorithm leaves under one CA:** Public and enterprise CAs (including cert-manager/Vault setups) routinely issue `P-256`, `P-384`, and `RSA` leaf certificates under the same root CA. Removing the root CA breaks compliant peers; keeping it allows `P-256` leaves.
  3. **No intermediate denylisting or CRL/OCSP:** `RootCertStore` is a positive trust-anchor allowlist only.
  4. **Server & backend-client certs are unchecked:** `caCertificateRefs` does not prevent a Gateway listener `Secret` or `spec.tls.backend.clientCertificateRef` from holding a `P-256` key.

### Gap 4: No Policy Control Surface & Single-Certificate Listener Compilation
- [`GatewayClassSpec`](../crates/minkgw-controller/src/gateway_types.rs) already defines `parameters_ref: Option<ParametersReference>`, but [`crates/minkgw-controller/src/reconcilers/gateway_class.rs`](../crates/minkgw-controller/src/reconcilers/gateway_class.rs) ignores it and [`GatewayClassState`](../crates/minkgw-controller/src/store.rs) does not store policy state.
- [`GatewayState`](../crates/minkgw-controller/src/store.rs) does not record `gateway_class_name`, so the compiler cannot attribute a `GatewayClass`-level policy per Gateway.
- [`proto/minkgw/v1/config.proto`](../proto/minkgw/v1/config.proto) carries no TLS cryptographic policy message.
- Additionally, [`crates/minkgw-controller/src/compiler.rs`](../crates/minkgw-controller/src/compiler.rs) reads only `listener.tls_cert_refs[0]`, preventing dual-certificate (e.g., RSA + `P-384`) serving during transitions (tracked in §8).

### Gap 5: No Cryptographic Compliance Telemetry
- Neither dataplane metrics ([`crates/minkgw-dataplane-core/src/metrics.rs`](../crates/minkgw-dataplane-core/src/metrics.rs)) nor controller metrics ([`crates/minkgw-controller/src/health.rs`](../crates/minkgw-controller/src/health.rs)) report negotiated TLS versions/curves, non-compliant loaded Secrets, or rejected/audited connections. Operators cannot tell whether `P-256` traffic remains before switching from dry-run to enforcement.

---

### Goals & Non-Goals

#### Goals
1. **Standard, CRD-free control surface:** Configure deployment-wide (and per-class) cryptographic policy via `GatewayClass.spec.parametersRef` pointing to a core `ConfigMap`, using RBAC permissions `minkgw-controller` already holds.
2. **Zero dataplane downtime & graceful connection preservation:** Policy changes propagate over `StreamConfig` and swap atomically via `ArcSwap` with no pod restarts. **Existing TLS connections finish serving cleanly**; only **new handshakes** enforce the updated policy.
3. **Unified semantic blocking:** A single rule such as `blockedKeyAlgorithms: ["P-256"]` blocks the algorithm consistently across (a) TLS key exchange (`NamedGroup`), (b) TLS handshake/certificate signature schemes (`SignatureScheme`), and (c) X.509 certificate public keys (`SubjectPublicKeyInfo`) on both frontend and backend TLS paths.
4. **Compliance observability & safe migration:** Provide an `audit` dry-run mode, Prometheus counters/gauges, and rate-limited structured logs identifying out-of-compliance handshakes and Secrets before and after enforcement cutover.
5. **Fail-closed upgrade safety:** Bump `SCHEMA_VERSION` from `3.0.0` to `4.0.0` so older dataplanes cannot accept configs while silently dropping active cryptographic restrictions.

#### Non-Goals
- Introducing custom `minkgw.dev` CRDs.
- Per-listener `listeners[].tls.options` or per-service `BackendTLSPolicy.spec.options` in this phase (see §2.1 on why `GatewayClass.spec.parametersRef` is primary and cleanly extensible later via monotonic intersection).
- Forcibly resetting already-established HTTP/2, gRPC, WebSocket, or L4 TLS connections on policy updates.
- Inspecting or blocking `TLSRoute` `Passthrough` connections (where `minkgw` never terminates TLS and clients routinely offer multiple groups including `secp256r1` alongside `X25519`).
- CRL/OCSP certificate revocation checking or FIPS-140-3 validated module build packaging (though the design composes cleanly with `aws-lc-rs` FIPS builds).

---

## 2. Control Surface & Controller Design (`minkgw-controller`)

### 2.1 Control Surface Options Considered

| Option | Surface | Outcome / Tradeoff |
|---|---|---|
| **A (Recommended)** | `GatewayClass.spec.parametersRef` → core `ConfigMap` | Standard Gateway API v1 field (already deserialized in [`gateway_types.rs`](../crates/minkgw-controller/src/gateway_types.rs)); zero new CRDs; zero new RBAC (`configmaps` `get/list/watch` already granted in [`controller-rbac.yaml`](../deploy/helm/templates/controller-rbac.yaml)); live-watched with zero restarts; supports both a single deployment-wide `GatewayClass` (`minkgw`) and multi-class staged rollouts (`minkgw-strict`); surfaces validation state natively on `GatewayClass.status.conditions`. |
| **B** | Controller env-named `ConfigMap` (`MINKGW_TLS_POLICY_CONFIGMAP`) | **Rejected as primary:** Works only globally across all Gateways with no `GatewayClass` status visibility and cannot stage policy changes via a second `GatewayClass`. |
| **C** | `listeners[].tls.options` + `BackendTLSPolicy.spec.options` | **Deferred as optional Tier 2:** Good for per-listener tightening, but lacks a cluster-wide admin kill-switch and requires monotonic intersection rules across every ListenerSet and policy object. Composes cleanly *under* Option A in a future MIP if needed. |
| **D** | Helm `dataplane.*` values / container env vars | **Rejected:** Mutating `Deployment` pod templates in [`provisioner.rs`](../crates/minkgw-controller/src/reconcilers/provisioner.rs) triggers rolling dataplane pod restarts, violating zero-churn live updates and dropping active connections during rollout. |

### 2.2 `GatewayClass.spec.parametersRef` and `ConfigMap` Schema

`GatewayClass` is cluster-scoped and owned by cluster administrators; application teams owning `Gateway`, `ListenerSet`, and `BackendTLSPolicy` resources cannot weaken it. Because `GatewayClass` sits at the root of the resource graph, referencing a `ConfigMap` in the controller namespace requires no `ReferenceGrant`.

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
    # "enforce" (default) rejects non-compliant new handshakes;
    # "audit" allows handshakes while emitting compliance metrics and warning logs.
    enforcementMode: enforce
    # "1.2" (default) or "1.3"
    minTlsVersion: "1.2"
    # Semantic key-algorithm denylist applied to kxGroups, signatureSchemes, and X.509 SPKI keys.
    blockedKeyAlgorithms:
      - P-256
    # Optional minimum RSA modulus bit length (e.g., 2048 or 3072).
    # minRsaBits: 2048
    # Optional explicit allowlists (intersected with minTlsVersion and blockedKeyAlgorithms):
    # kxGroups: ["X25519MLKEM768", "X25519", "secp384r1"]
    # signatureAlgorithms: ["ecdsa_secp384r1_sha384", "rsa_pss_rsae_sha384", "ed25519"]
    # cipherSuites: ["TLS13_AES_256_GCM_SHA384", "TLS13_CHACHA20_POLY1305_SHA256"]
    # Scope controls (both default to true):
    scope:
      frontend: true   # HTTPS listeners + TLSRoute Terminate downstream
      backend: true    # BackendTLSPolicy (HTTP/gRPC/TLSRoute/Mirror/ext_authz) + Gateway backend client cert
```

#### Semantic Mapping of `blockedKeyAlgorithms`

Blocking a single canonical algorithm name ensures no layer silently bypasses the policy:

| Canonical Name | Blocked TLS Key Exchange (`NamedGroup`) | Blocked TLS `SignatureScheme`s | Blocked X.509 SPKI Key Types |
|---|---|---|---|
| `P-256` (`secp256r1`, `prime256v1`) | `secp256r1` | `ECDSA_NISTP256_SHA256` | EC (`1.2.840.10045.2.1`) with named curve `secp256r1` (`1.2.840.10045.3.1.7`) |
| `P-384` (`secp384r1`) | `secp384r1` | `ECDSA_NISTP384_SHA384` | EC (`1.2.840.10045.2.1`) with named curve `secp384r1` (`1.3.132.0.34`) |
| `P-521` (`secp521r1`) | — *(not in `aws_lc_rs` default `kx_groups`)* | `ECDSA_NISTP521_SHA512` | EC (`1.2.840.10045.2.1`) with named curve `secp521r1` (`1.3.132.0.35`) |
| `X25519` | `X25519` | — | — |
| `X25519MLKEM768` | `X25519MLKEM768` | — | — |
| `RSA` | — | All `RSA_PKCS1_*` and `RSA_PSS_*` | RSA (`1.2.840.113549.1.1.1` / `1.2.840.113549.1.1.10`) |
| `RSA-SHA1` / `SHA1` | — | `RSA_PKCS1_SHA1`, `ECDSA_SHA1_Legacy` | — *(or explicit `signatureAlgorithms`)* |
| `Ed25519` | — | `ED25519` | Ed25519 (`1.3.101.112`) |

> **X.509 Signature Algorithm vs. SPKI Key Curve Note:** In X.509 certificates, `ecdsa-with-SHA256` (`1.2.840.10045.4.3.2`) does not uniquely identify a `P-256` key (a `P-384` issuer may also sign with SHA-256). Therefore, certificate enforcement inspects the **SPKI public key algorithm and curve parameters** across the entire chain (`end_entity` + `intermediates`), while `SignatureScheme` filtering blocks `ECDSA_NISTP256_SHA256` on TLS handshake signatures (`CertificateVerify` / `ServerKeyExchange`).

### 2.3 Validation, Last-Known-Good Retention & `GatewayClass` Status

Parsing `tlsPolicy.yaml` in [`reconcilers/gateway_class.rs`](../crates/minkgw-controller/src/reconcilers/gateway_class.rs) must fail closed on typos while never dropping live traffic on an accidental runtime edit:

1. **Strict schema validation (`#[serde(deny_unknown_fields)]`):**
   - Reject unknown YAML keys, missing `tlsPolicy.yaml` key, unrecognized `enforcementMode`, `minTlsVersion`, `blockedKeyAlgorithms`, `kxGroups`, `signatureAlgorithms`, or `cipherSuites`.
   - Reject policies whose intersection leaves zero valid `kxGroups`, zero valid `signatureAlgorithms`, or zero valid `cipherSuites` for the enabled TLS versions (for example, `minTlsVersion: "1.3"` combined with a TLS 1.2-only `cipherSuites` list).
   - Reject `parametersRef` targeting any `group`/`kind` other than `("", "ConfigMap")` or omitting `namespace` / `name` (`GatewayClass` is cluster-scoped, so `namespace` is mandatory).
2. **Cold-start vs. runtime invalid edits:**
   - **Never valid (initial `GatewayClass` reconciliation fails validation or ConfigMap missing):** Set `GatewayClass` `Accepted=False` (`Reason=InvalidParameters`) and do not store an accepted class, preventing a strict `GatewayClass` from ever starting in a permissive fallback state.
   - **Previously valid `GatewayClass` whose `ConfigMap` becomes malformed or is deleted:** **Retain the last-known-good `TlsCryptoPolicyState`** in `store.gateway_classes` so dataplanes keep enforcing the last valid policy with zero disruption. Set condition `ParametersValid=False` (`Reason=InvalidParameters` or `ParametersNotFound`) while preserving `Accepted=True`, emit a Kubernetes `Warning` Event, increment `minkgw_controller_tls_policy_errors_total`, and set `minkgw_controller_tls_policy_invalid{gateway_class} = 1`.
   - **Intentional removal:** Clearing `spec.parametersRef` from `GatewayClass` or applying an empty/default `tlsPolicy.yaml` intentionally resets `active_policy` to `None` (default `rustls` settings).

### 2.4 Controller Reconciliation, Store & Compilation Changes

- **Store ([`crates/minkgw-controller/src/store.rs`](../crates/minkgw-controller/src/store.rs)):**
  - Extend `GatewayClassState` with `parameters_ref: Option<NamespacedName>`, `active_policy: Option<TlsCryptoPolicyState>`, and `policy_valid: bool`.
  - Add `gateway_class_name: String` to `GatewayState` ([`crates/minkgw-controller/src/reconcilers/gateway.rs`](../crates/minkgw-controller/src/reconcilers/gateway.rs)).
- **Informer & Event Triggers ([`crates/minkgw-controller/src/main.rs`](../crates/minkgw-controller/src/main.rs), [`crates/minkgw-controller/src/triggers.rs`](../crates/minkgw-controller/src/triggers.rs)):**
  - Wire `.watches(Api::<ConfigMap>::all(client.clone()), Default::default(), cache_then(ctx.store.clone(), reconcile_configmap_inner, ...))` onto `gc_ctrl` (matching `gw_ctrl` and `btls_ctrl`), queuing any `GatewayClass` whose `parametersRef` matches `(namespace, name)`.
  - Add `triggers::gateway_classes_for(&Event::ConfigMap(...))` so ConfigMap updates/evictions immediately re-reconcile referencing `GatewayClass`es.
  - Because `PromotionSyncs` in [`main.rs`](../crates/minkgw-controller/src/main.rs) already waits for both `cm_sync` (`ConfigMap`) and `gc_sync` (`GatewayClass`) before leader promotion and first compilation, a newly promoted controller never emits a config missing an active `ConfigMap` policy.
  - Note: Gateways themselves do **not** need re-reconciliation just because the `ConfigMap` edited `blockedKeyAlgorithms` (unless `GatewayClass` `Accepted` flips); updating `store.gateway_classes` calls `store.notify_change()`, waking `compilation_loop` within `COMPILE_DEBOUNCE` (100 ms).
- **Compiler & Scoping ([`crates/minkgw-controller/src/compiler.rs`](../crates/minkgw-controller/src/compiler.rs)):**
  - Add `compile_gateway_tls_crypto_policies(store: &ConfigStore)` (paralleling `compile_gateway_backend_tls`), resolving each Gateway's `gateway_class_name` → `active_policy`.
  - Filter `gateway_tls_crypto_policies` inside `scope_config()` so each dataplane receives only its own Gateway's policy (and changes to Class B never perturb Class A's `fingerprint`).
  - Include `gateway_tls_crypto_policies` in `config_fingerprint()` using commutative `wrapping_add` over proto-encoded bytes.
- **Controller-side Secret Compliance Audit:**
  - Add `x509-parser` (already a workspace dependency) to `minkgw-controller` so the controller inspects every Gateway/ListenerSet TLS `Secret` and `spec.tls.backend.clientCertificateRef` against its `GatewayClass` policy during reconciliation / `ConfigMap` updates, populating `minkgw_controller_noncompliant_secrets` and logging proactive `WARN` diagnostics before traffic hits the dataplane.

---

## 3. Wire Protocol & Data Plane Enforcement (`minkgw-types`, `minkgw-dataplane-core`, `minkgw-dataplane`)

### 3.1 Protobuf Schema & `SCHEMA_VERSION` Bump (`3.0.0` → `4.0.0`)

Add the compiled policy to [`proto/minkgw/v1/config.proto`](../proto/minkgw/v1/config.proto):

```protobuf
message CompiledConfig {
  // ... existing fields 1..12, reserved 13, 14 ...

  // Per-Gateway cryptographic policy derived from GatewayClass.spec.parametersRef.
  // Absent entry = default rustls/aws-lc-rs policy.
  repeated GatewayTlsCryptoPolicy gateway_tls_crypto_policies = 15;
}

message GatewayTlsCryptoPolicy {
  string gateway_namespace = 1;
  string gateway_name = 2;
  TlsCryptoPolicy policy = 3;
}

message TlsCryptoPolicy {
  // "ENFORCE" or "AUDIT"
  string enforcement_mode = 1;
  // "TLS1_2" or "TLS1_3"
  string min_tls_version = 2;
  // Canonical names, e.g. ["P-256"]
  repeated string blocked_key_algorithms = 3;
  // Optional minimum RSA modulus bit length (0 = unset)
  uint32 min_rsa_bits = 4;
  // Optional explicit allowlists (empty = provider defaults minus blocked_key_algorithms)
  repeated string kx_groups = 5;
  repeated string signature_algorithms = 6;
  repeated string cipher_suites = 7;
  bool apply_frontend = 8;
  bool apply_backend = 9;
}
```

#### Fail-Closed `SCHEMA_VERSION` Bump (`3.0.0` → `4.0.0`)

Following the precedent established in [`auth-design.md` §5](./auth-design.md):
- [`grpc_server.rs`](../crates/minkgw-controller/src/grpc_server.rs) and [`config_receiver::is_schema_compatible`](../crates/minkgw-dataplane-core/src/config_receiver.rs) validate **major** schema version equality (`SCHEMA_MAJOR`).
- If `SCHEMA_VERSION` remained `"3.0.0"`, an older `3.x` dataplane would ignore unknown proto3 field `15` and **silently continue accepting `P-256`** while ACKing `ReportApplied` (`Programmed=True`).
- Bumping [`SCHEMA_VERSION`](../crates/minkgw-types/src/lib.rs) from `"3.0.0"` to `"4.0.0"` (`SCHEMA_MAJOR = "4"`) forces `3.x` dataplanes to fail `StreamConfig` with `FailedPrecondition` rather than silently failing open, while still serving their last-known-good config until the Gateway's Deployment rolls to `4.0.0` (remembering [`MIP-0001`](./mip-0001-ha.md): verify every active endpoint in the Gateway's `EndpointSlice` runs the `4.0.0` dataplane image before relying on active enforcement).
- **Rollback rule:** Clear or remove blocking rules in the `ConfigMap` / `parametersRef` before downgrading from `4.0.0` to `3.x`.

### 3.2 Zero-Downtime Reload Pipeline

```mermaid
sequenceDiagram
    participant Op as "Operator (kubectl apply)"
    participant K8s as "Kubernetes API (ConfigMap)"
    participant Ctrl as "minkgw-controller (Leader)"
    participant DP as "minkgw-dataplane (Per-Gateway)"
    participant Existing as "Existing TLS Connections"
    participant NewConn as "New TLS Handshakes"

    Op->>K8s: Update ConfigMap (blockedKeyAlgorithms: ["P-256"])
    K8s-->>Ctrl: ConfigMap watch -> reconcile_gateway_class -> store.notify_change()
    Ctrl->>Ctrl: compile_config() -> GatewayTlsCryptoPolicy -> fingerprint
    Ctrl-->>DP: StreamConfig (CompiledConfig vN)
    DP->>DP: apply_config() -> build CompiledTlsPolicy + filtered CryptoProvider
    DP->>DP: ArcSwap::store() on FrontendTls / PortServerConfigs / L4Config / ProxySnapshot
    Note over Existing,DP: Existing TLS sessions retain their negotiated state and finish normally
    NewConn->>DP: New P-256 ClientHello / P-256 cert handshake
    DP-->>NewConn: Enforce: handshake rejected + metric + rate-limited log<br/>Audit: handshake allowed + audited metric + warning log
```

### 3.3 Three-Layer Cryptographic Enforcement (`CompiledTlsPolicy`)

In [`crates/minkgw-dataplane-core/src/tls.rs`](../crates/minkgw-dataplane-core/src/tls.rs), compile `TlsCryptoPolicy` once per config update into an immutable `Arc<CompiledTlsPolicy>` containing:

1. **Layer 1 — Key Exchange & Cipher Suites (Dynamic `CryptoProvider`):**
   - In `rustls` `0.23`, `CryptoProvider.kx_groups: Vec<&'static dyn SupportedKxGroup>` and `CryptoProvider.cipher_suites: Vec<SupportedCipherSuite>` are owned `Vec`s.
   - Clone `rustls::crypto::aws_lc_rs::default_provider()` and retain only groups/suites permitted by `blocked_key_algorithms`, `kx_groups`, `cipher_suites`, and `min_tls_version` (for example, `blocked_key_algorithms: ["P-256"]` removes `aws_lc_rs::kx_group::SECP256R1`).
   - Protocol versions select `&[&rustls::version::TLS13]` when `min_tls_version == "TLS1_3"`, else `&[&rustls::version::TLS12, &rustls::version::TLS13]`.

2. **Layer 2 — Handshake & Chain Signature Schemes (Dynamic Verifier Wrapper):**
   - In `rustls` `0.23`, `CryptoProvider.signature_verification_algorithms` (`WebPkiSupportedAlgorithms`) holds `'static` slices, so dynamic per-policy signature-scheme restriction belongs on the certificate verifier rather than mutating static tables.
   - Wrap frontend client verifiers (`PolicyClientCertVerifier`, composing inside/around `InsecureFallbackVerifier` and `WebPkiClientVerifier`) and backend server verifiers (`PolicyServerCertVerifier`, composing around `WebPkiServerVerifier` / `SanCheckingVerifier`):
     - `supported_verify_schemes()` returns the intersection of the delegate's schemes and the policy's allowed `SignatureScheme`s — directly controlling the `signature_algorithms` extension sent in `ClientHello` / `CertificateRequest` / `ServerHello`.
     - `verify_tls12_signature()` and `verify_tls13_signature()` reject any `dss.scheme` disallowed by policy before delegating cryptographic verification.

3. **Layer 3 — X.509 Public Key (`SPKI`) Inspection (Server, Client, and Backend Certs):**
   - Add a shared `inspect_cert_spki(der: &[u8]) -> CertKeyInfo` helper using `x509-parser` (`0.18`), extracting canonical algorithm (`P-256`, `P-384`, `P-521`, `RSA`, `Ed25519`, etc.) and RSA modulus bit length from `SubjectPublicKeyInfo`.
   - **Pre-classification on config load:** [`load_certified_key_from_pem`](../crates/minkgw-dataplane-core/src/tls.rs) and `build_backend_client_cert_from_proto` ([`config_receiver.rs`](../crates/minkgw-dataplane-core/src/config_receiver.rs)) parse and cache each leaf and intermediate cert's `CertKeyInfo` once during `apply_config` / `start_tls_cert_hot_reload` — **zero ASN.1 parsing on the steady-state handshake hot path**.
   - **New handshakes vs. already-established connections:**
     - **Existing connections** already completed their TLS handshake and continue serving until natural completion/drain.
     - **New HTTPS / `TLSRoute` Terminate listener handshakes (`enforce`):** If the resolved server `CertifiedKey` (leaf or chain) violates policy, `ReloadableCertResolver::resolve()` (and `TLSRoute` Terminate's resolver) returns `None` to abort the *new* handshake (never tearing down active connections), incrementing `minkgw_tls_policy_violations_total{direction="frontend",action="rejected",reason="server_cert_key",...}`.
     - **New mTLS client & backend server handshakes (`enforce`):** `PolicyClientCertVerifier::verify_client_cert()` and `PolicyServerCertVerifier::verify_server_cert()` validate the entire presented chain (`end_entity` + `intermediates`) against `CertKeyInfo`, rejecting forbidden algorithms with `rustls::Error::InvalidCertificate(rustls::CertificateError::Other(...))`.
     - **New backend client auth (`enforce`):** If the Gateway's own `spec.tls.backend.clientCertificateRef` violates `backend` policy, upstream dials fail closed (returning HTTP `502` / connect failure) instead of transmitting a blocked key.
   - **`audit` mode (`enforcementMode: audit`):**
     - Uses the permissive default `CryptoProvider` and allows compliant and non-compliant handshakes to succeed, while inspecting post-handshake connection state (`protocol_version()`, `negotiated_key_exchange_group()`, `negotiated_cipher_suite()`, `peer_certificates()`) plus pre-classified server/client cert metadata to increment `minkgw_tls_policy_violations_total{...,action="audited",...}` and emit rate-limited compliance warnings.

### 3.4 Zero-Downtime Hot-Swap Across Every Dataplane TLS Path

1. **Frontend HTTPS (Default + Per-Port mTLS):**
   - Change `FrontendTls.server_config` in [`crates/minkgw-dataplane-core/src/bootstrap.rs`](../crates/minkgw-dataplane-core/src/bootstrap.rs) from `Arc<ServerConfig>` to `Arc<ArcSwap<ServerConfig>>`.
   - Update [`PortTlsAcceptor`](../crates/minkgw-dataplane/src/rama/tls.rs) to call `self.tls.server_config.load_full()` when no per-port mTLS config overrides the port.
   - Update [`start_tls_cert_hot_reload`](../crates/minkgw-dataplane-core/src/tls.rs):
     - Include `tls_policy` in the change-detection fingerprint alongside `entries` and `client_validation`.
     - Trigger rebuilds even if `entries.is_empty()` (e.g., bootstrap/default cert or policy-only update on an mTLS port) so policy or `client_validation` changes always rebuild and swap both `FrontendTls.server_config` and `PortServerConfigs`.
2. **Frontend `TLSRoute` Terminate (`l4_proxy.rs`):**
   - Prebuild each `Terminate` listener's `Arc<ServerConfig>` during [`build_l4_config_from_proto_with_lbs`](../crates/minkgw-dataplane-core/src/config_receiver.rs) using the Gateway's `CompiledTlsPolicy` and store it on `TlsPassthroughListener` / `MuxDecision::TlsTerminate` instead of calling `aws_lc_rs::default_provider()` per connection in [`handle_tls_terminate`](../crates/minkgw-dataplane-core/src/l4_proxy.rs).
   - Accepted streams already running `copy_bidirectional_idle` finish undisturbed; new `accept_loop` connections pick up the updated `Arc<ServerConfig>` immediately.
3. **Backend HTTP/gRPC (`rama/client.rs`, `rama/proxy.rs`, `rama/tls.rs`):**
   - Include `tls_policy` fingerprint in [`UpstreamTarget::tls_key`](../crates/minkgw-dataplane/src/rama/client.rs) so any policy change isolates new requests onto fresh connection shards while in-flight requests finish and old idle shards expire naturally (`IDLE_TIMEOUT` = 15s, swept every 5s).
   - Provide the dynamic `CryptoProvider` and `PolicyServerCertVerifier` to upstream dials:
     - Store an `ArcSwap<TlsConnector<TcpConnector<NoDelayConnector>>>` (or `Arc<ArcSwap<CompiledTlsPolicy>>` feeding `tokio_rustls::TlsConnector` built from [`build_backend_tls_client_config`](../crates/minkgw-dataplane-core/src/tls.rs)) inside [`Upstream`](../crates/minkgw-dataplane/src/rama/client.rs) so `Dialer` is rebuilt **only** when `tls_policy` changes, keeping `Pool` and `h2` maps intact.
     - Ensure `PolicyServerCertVerifier` is always installed on backend TLS connections whenever a backend crypto policy is active — even when no custom SANs are listed on `BackendTLSPolicy`, or when a route uses `upstream_tls` without a `BackendTLSPolicy` — so backend `P-256` certs cannot slip past an omitted `subjectAltNames` list.
4. **Backend `TLSRoute` Terminate, `RequestMirror`, and `ext_authz` gRPC:**
   - Pass `&CompiledTlsPolicy` into [`build_backend_tls_client_config`](../crates/minkgw-dataplane-core/src/tls.rs) (covering `TLSRoute` Terminate re-encryption, `RequestMirror` prebuilt configs, and `ext_authz` gRPC channels).
   - Include `tls_policy` fingerprint in [`ext_authz::tls_fingerprint`](../crates/minkgw-dataplane-core/src/ext_authz.rs) so cached `ext_authz` gRPC channels never skip a newly tightened policy.
5. **Explicit Scope Boundaries:**
   - **`TLSRoute` Passthrough:** `minkgw` only peeks SNI from `ClientHello` via `rustls::server::Acceptor` ([`classify_client_hello`](../crates/minkgw-dataplane-core/src/l4_proxy.rs)) and forwards encrypted TCP bytes untouched. Blocking connections solely because `ClientHello.supported_groups` *lists* `secp256r1` alongside `X25519` would break standard browsers/SDKs; therefore `Passthrough` remains out of enforcement scope.
   - **Control-plane `grpcTls` config stream:** One controller serves all `GatewayClass`es; therefore the controller ↔ dataplane gRPC mTLS stream ([`minkgw-controller/src/tls.rs`](../crates/minkgw-controller/src/tls.rs), [`config_receiver::grpc_client_endpoint`](../crates/minkgw-dataplane-core/src/config_receiver.rs)) is governed by `grpcTls.secretName` rather than per-`GatewayClass` `ConfigMap`s (see §8 Question 4 on optional controller-level env configuration).

---

## 4. Compliance Observability (Metrics, Logs & Runbook)

### 4.1 Prometheus Metrics

#### Dataplane Metrics (`crates/minkgw-dataplane-core/src/metrics.rs`, `:9090/metrics`)
All labels are strictly bounded enums (no peer IPs, hostnames, or SNIs) to prevent Prometheus cardinality explosion:

| Metric | Type | Labels | Description |
|---|---|---|---|
| `minkgw_tls_handshakes_total` | Counter | `direction`, `protocol_version`, `kx_group`, `cipher_suite`, `outcome` | All completed or failed dataplane TLS handshakes (`direction`: `frontend` \| `backend`; `outcome`: `ok` \| `rejected` \| `error`). |
| `minkgw_tls_policy_violations_total` | Counter | `direction`, `action`, `reason`, `algorithm` | Policy violations (`action`: `rejected` \| `audited`; `reason`: `kx_group` \| `signature_scheme` \| `server_cert_key` \| `client_cert_key` \| `backend_cert_key` \| `tls_version` \| `cipher_suite`; e.g., `algorithm`: `p256`). |
| `minkgw_tls_noncompliant_certs` | Gauge | `role`, `algorithm` | Currently loaded non-compliant certs held in the dataplane (`role`: `listener` \| `backend_client`). |

#### Controller Metrics (`crates/minkgw-controller/src/health.rs`, `:8082/metrics`)

| Metric | Type | Labels | Description |
|---|---|---|---|
| `minkgw_controller_tls_policy_invalid` | Gauge | `gateway_class` | `1` when `GatewayClass.spec.parametersRef` cannot be resolved or fails validation (while last-known-good may still hold), `0` otherwise. |
| `minkgw_controller_tls_policy_errors_total` | Counter | `gateway_class`, `reason` | Total policy resolution/validation errors (`invalid_kind`, `not_found`, `parse_error`, `empty_algorithms`). |
| `minkgw_controller_noncompliant_secrets` | Gauge | `gateway_class`, `role` | Count of referenced Kubernetes `Secret`s (`listener` \| `backend_client`) violating the class's active policy. |

### 4.2 Structured Compliance Logs & Cold-Path Handshake Failure Attribution

- **Log target:** `minkgw_dataplane::tls_compliance` at `WARN` level (enabled under default `RUST_LOG=info`, paralleling `minkgw_dataplane::access`).
- **Fields logged:** `direction`, `action` (`rejected` | `audited`), `reason`, `algorithm`, `listener_port` / `backend_service` + `backend_port`, `sni`, `peer_ip`, `tls_version`, `kx_group`, `cert_serial`, `cert_subject_cn` (never private keys, PEM material, or request payloads).
- **Cold-path ClientHello classification for `kx_group` rejections:** When `rustls` rejects a handshake with `Error::InappropriateHandshakeMessage` / `NoApplicationProtocol` / `General` / `PeerIncompatible(NoKxGroupsInCommon)` (e.g., a legacy client offering *only* `secp256r1`), the happy path pays zero extra work. Only when `accept` returns a `rustls::Error` on a socket whose initial `ClientHello` was peeked or recorded, a cold-path helper inspects the client's offered `NamedGroup`s / versions / ciphers to attribute the exact `reason="kx_group", algorithm="p256"` metric and log entry instead of a generic TLS alert.
- **Rate-limited logging (DoS protection):** Prometheus counters increment on every event without throttling, while `minkgw_dataplane::tls_compliance` log lines pass through a lock-free or sharded per-`(direction, reason, algorithm)` token bucket (e.g., burst 10, refill 1/s, emitting periodic `suppressed=N` summaries) so a legacy-client storm cannot saturate pod stderr.

### 4.3 Zero-Downtime Cutover Runbook

1. **Audit phase (`enforcementMode: audit`):** Attach the `ConfigMap` to `GatewayClass.spec.parametersRef` with `blockedKeyAlgorithms: ["P-256"]` and `enforcementMode: audit`.
   - Monitor controller gauge `minkgw_controller_noncompliant_secrets > 0` to locate every Gateway `Secret` still holding a `P-256` key.
   - Monitor dataplane traffic via `sum by (direction, reason, algorithm) (rate(minkgw_tls_policy_violations_total{action="audited"}[5m]))` and inspect `minkgw_dataplane::tls_compliance` warnings for remaining `P-256` clients or backend Services.
2. **Rotate credentials with zero downtime:** Replace non-compliant listener `Secret`s, `clientCertificateRef` `Secret`s, and backend TLS certs with `P-384` / `Ed25519` / `RSA-3072`. [`ReloadableCertResolver::swap_map`](../crates/minkgw-dataplane-core/src/tls.rs) and [`UpstreamTarget::tls_key`](../crates/minkgw-dataplane/src/rama/client.rs) rotate certs live without dropping connections.
3. **Verify zero audited violations:** Confirm `sum(rate(minkgw_tls_policy_violations_total{action="audited"}[15m])) == 0` and `sum(minkgw_controller_noncompliant_secrets) == 0`.
4. **Cut over (`enforcementMode: enforce`):** Patch `enforcementMode: enforce` in the `ConfigMap`. Existing connections complete uninterrupted; any newly attempted `P-256` handshake or certificate is rejected immediately and tracked under `action="rejected"`.

---

## 5. Failure-Mode & Lifecycle Matrix

| Scenario | Proposed Behavior (MIP-0002) |
|---|---|
| **`audit` → `enforce` live flip with active `P-256` connections** | Existing TLS sessions finish serving their streams normally; **new** handshakes attempting `P-256` kx, signatures, or certs are rejected immediately, with zero dataplane pod restarts. |
| **Listener `Secret` still holds a `P-256` cert when `enforce` activates** | Controller flags `minkgw_controller_noncompliant_secrets` and logs a warning; existing HTTPS/TLS connections stay alive; `ReloadableCertResolver::resolve()` returns `None` for **new** handshakes on that hostname until the `Secret` is rotated (self-heals automatically on `Secret` update). |
| **Malformed `ConfigMap` edit while running** | Controller retains the **last-known-good** `TlsCryptoPolicyState` on `GatewayClass` (`Accepted=True`, `ParametersValid=False`), increments `minkgw_controller_tls_policy_errors_total`, sets `minkgw_controller_tls_policy_invalid=1`, and emits a Warning Event; dataplanes never loosen or drop traffic. |
| **Referenced `ConfigMap` deleted while running** | Same fail-safe retention of last-known-good policy (`ParametersValid=False`, `Reason=ParametersNotFound`) until restored or `GatewayClass.spec.parametersRef` is cleared. |
| **3.x dataplane connects to 4.0.0 controller** | `StreamConfig` rejects `ConfigRequest` with `Code::FailedPrecondition`; `3.x` pod keeps serving its last-known-good snapshot until replaced by the Deployment rolling update, preventing silent bypass of active algorithm blocks. |
| **Legacy client retry storm against blocked `P-256`** | `minkgw_tls_policy_violations_total` records exact counts; `minkgw_dataplane::tls_compliance` logs are token-bucket rate-limited with `suppressed` summaries to protect pod CPU and logging pipelines. |
| **Frontend mTLS `AllowInsecureFallback` with blocked `P-256` client cert** | Crypto policy floor enforces before fallback tolerance: a client presenting a `P-256` cert is rejected (never downgraded into "accept as anonymous" — see §8 Question 3). |
| **`TLSRoute` Passthrough traffic** | Unaffected: `Passthrough` never terminates TLS and continues forwarding ClientHellos untouched by `Scope`/`CryptoProvider`. |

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

Optionally allow rendering a starter `ConfigMap` from `tlsPolicy.*` values (similar to `grpcTls`), decoupled from Deployment pod specs so `helm upgrade` or `kubectl patch configmap` updates cryptographic policy with **zero controller or dataplane pod restarts**.

---

## 7. Phased Implementation & Verification Plan

Deliver across independently verifiable PRs behind the `SCHEMA_VERSION` `4.0.0` bump:

| Phase | Scope | Key Verification |
|---|---|---|
| **Phase 1: Schema, Control Surface & Controller Wiring** | Bump `SCHEMA_VERSION` to `"4.0.0"` and add `TlsCryptoPolicy` / `GatewayTlsCryptoPolicy` in [`config.proto`](../proto/minkgw/v1/config.proto); store `gateway_class_name` on `GatewayState`; reconcile `GatewayClass.spec.parametersRef` → `ConfigMap` with strict YAML validation, `cache_then` watch, last-known-good retention, `ParametersValid` condition, `scope_config` + `config_fingerprint`, and controller Secret compliance metrics. | Unit tests in `minkgw-types`, `gateway_class.rs`, `triggers.rs`, `compiler.rs`, and `grpc_server.rs` verifying: `3.x` rejection; cold-start invalid `ConfigMap` → `Accepted=False`; runtime invalid edit/delete retaining last-known-good policy (`ParametersValid=False`); per-Gateway scoping isolation; and non-compliant Secret detection. |
| **Phase 2: Dataplane 3-Layer Enforcement & `ArcSwap` Hot-Swap** | Build `CompiledTlsPolicy` and `inspect_cert_spki` in `minkgw-dataplane-core/src/tls.rs`; convert `FrontendTls.server_config` to `ArcSwap<ServerConfig>`; prebuild `TLSRoute` Terminate `ServerConfig` on `L4Config`; wire `PolicyClientCertVerifier` / `PolicyServerCertVerifier` and `CompiledTlsPolicy` into `PortServerConfigs`, `build_backend_tls_client_config`, `ext_authz`, and Rama `Upstream` (`UpstreamTarget.tls_key` + `ArcSwap<Dialer>`). | In-process TLS handshake tests covering: `P-256` rejection across kx group (`secp256r1`), `SignatureScheme`, frontend mTLS client cert, backend `BackendTLSPolicy` cert (including empty `subjectAltNames`), listener server cert, and Gateway backend client cert; **and** a live policy-flip test proving an already-established `P-256` connection finishes serving while a new `P-256` handshake is rejected with zero listener downtime. |
| **Phase 3: `audit` Mode & Compliance Telemetry** | Add `minkgw_tls_handshakes_total`, `minkgw_tls_policy_violations_total`, and `minkgw_tls_noncompliant_certs`; implement post-handshake `audit` inspection; add cold-path ClientHello failure attribution and token-bucket rate-limited `minkgw_dataplane::tls_compliance` logging. | Unit & handshake integration tests verifying `audit` allows `P-256` while incrementing `action="audited"` counters, ClientHello `kx_group` error attribution, and log rate-limit suppression counters. |
| **Phase 4: Helm Integration, Live E2E & Docs** | Add optional `controller.parametersRef` (and optional chart `ConfigMap`) in `deploy/helm` + `test_helm_chart.py`; add live k3s e2e test verifying zero-downtime `audit` → cert rotation → `enforce` cutover while streaming long-lived connections; update [`architecture.md`](./architecture.md), [`deployment.md`](./deployment.md), and [`SECURITY.md`](../SECURITY.md); mark MIP-0002 `Implemented`. | `helm lint`, `test_helm_chart.py`, `test_docs_and_release_drift.py`, full `cargo test --workspace`, and live k3s crypto-agility e2e. |

---

## 8. Open Design Questions

1. **Runtime invalid `ConfigMap` on `GatewayClass` (`Accepted=True` + `ParametersValid=False` vs. `Accepted=False`):** Retaining last-known-good keeps `Accepted=True` so Gateways keep serving and new Gateways referencing the class don't flip `Accepted=False` due to a ConfigMap typo, while `ParametersValid=False` + metrics/Events alert operators. Should `GatewayClass` keep `Accepted=True` on runtime ConfigMap errors, or flip `Accepted=False` per strict Gateway API `InvalidParameters` conventions?
2. **Multi-certificate listeners (`certificateRefs[0..N]`) for dual-algorithm migration:** Currently [`compiler.rs`](../crates/minkgw-controller/src/compiler.rs) compiles only `certificateRefs[0]`. During RSA + `P-384` / `Ed25519` transitions, serving both a legacy and modern cert on one listener allows clients to negotiate the modern key before blocking the legacy one. Should multi-`certificateRefs` selection in [`ReloadableCertResolver`](../crates/minkgw-dataplane-core/src/tls.rs) be included in Phase 2 or tracked as a follow-up MIP?
3. **`AllowInsecureFallback` vs. blocked client certificate key algorithms:** When `Gateway.spec.tls.frontend.*.validation.mode` is `AllowInsecureFallback`, an unchained or expired client cert normally falls back to unauthenticated acceptance. Under an active cryptographic policy blocking `P-256`, should a client presenting a `P-256` cert be **rejected** (crypto policy floor wins, as proposed in §5) or treated as absent/unauthenticated?
4. **Control-plane `grpcTls` config stream scope:** Should `grpcTls` stay strictly governed by `grpcTls.secretName` (outside `GatewayClass` policy since one controller serves all classes), or also accept an optional controller/dataplane env setting (e.g., `GRPC_TLS_MIN_VERSION` / `GRPC_TLS_BLOCKED_KEY_ALGORITHMS`)?
5. **`minkgw_tls_handshakes_total` label cardinality:** Including `cipher_suite` adds ~6 bounded TLS 1.2/1.3 cipher enum values alongside `direction`, `protocol_version`, `kx_group`, and `outcome`. Confirm whether `cipher_suite` should be included on `minkgw_tls_handshakes_total` or kept off the handshake counter (leaving cipher enforcement on `minkgw_tls_policy_violations_total`).
