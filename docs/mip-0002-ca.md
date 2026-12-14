# MIP-0002: Cryptographic Agility for Gateway TLS

- **MIP:** 0002
- **Title:** Cryptographic Agility for Gateway TLS
- **Status:** Draft
- **Created:** 2026-12-14
- **Affected Components:** `minkgw-types`, `minkgw-controller`, `minkgw-dataplane-core`, `minkgw-dataplane`, `deploy/helm`
- **Schema Impact:** Major bump `3.0.0` → `4.0.0` activated only once both `enforce` and `audit` modes are supported (`GatewayTlsCryptoPolicy` on `CompiledConfig` is fail-closed; prevents `3.x` and incapable `4.x` dataplanes from silently ignoring active algorithm blocks)

---

## 1. Context & Current Cryptographic Agility Gaps

`minkgw` already provides a strong baseline for modern TLS and zero-downtime credential rotation:

- All TLS terminates and originates in pure Rust via `rustls` (`0.23`) backed by `aws-lc-rs` (`1.18`), with no OpenSSL dependency, TLS 1.2+ only, and private key material zeroized on drop ([`SECURITY.md`](../SECURITY.md)).
- Listener certificates (`Secret`s referenced by `certificateRefs`), frontend mTLS client CAs (`Gateway.spec.tls.frontend`), `BackendTLSPolicy` CA bundles, and Gateway backend client certificates (`Gateway.spec.tls.backend.clientCertificateRef`) stream over `StreamConfig` and hot-swap atomically via `ArcSwap` ([`ReloadableCertResolver::swap_map`](../crates/minkgw-dataplane-core/src/tls.rs), [`PortServerConfigs::store`](../crates/minkgw-dataplane-core/src/tls.rs), [`apply_config`](../crates/minkgw-dataplane-core/src/config_receiver.rs)).
- Upstream HTTP/1 connection pools shard by TLS policy fingerprint ([`UpstreamTarget::tls_key`](../crates/minkgw-dataplane/src/rama/client.rs), [`ext_authz::tls_fingerprint`](../crates/minkgw-dataplane-core/src/ext_authz.rs)), so a backend TLS change isolates new requests onto fresh TLS connections while in-flight requests drain cleanly.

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

### Gap 2: Asynchronous Cert Reload & Immutable Default Frontend `ServerConfig`
- In [`crates/minkgw-dataplane-core/src/bootstrap.rs`](../crates/minkgw-dataplane-core/src/bootstrap.rs), [`FrontendTls`](../crates/minkgw-dataplane-core/src/bootstrap.rs) holds `server_config: Arc<ServerConfig>` constructed once during startup rather than an `ArcSwap<ServerConfig>`.
- Even worse for enforcement synchronization, [`apply_config`](../crates/minkgw-dataplane-core/src/config_receiver.rs) notifies a separate [`start_tls_cert_hot_reload`](../crates/minkgw-dataplane-core/src/tls.rs) worker thread asynchronously and then immediately advances the applied fingerprint and sends `ReportApplied` without waiting for HTTPS configs to rebuild (and skips rebuilding when `entries.is_empty()`). Also, `Upstream::h2` in [`crates/minkgw-dataplane/src/rama/client.rs`](../crates/minkgw-dataplane/src/rama/client.rs) retains retired target keys indefinitely until broken.

### Gap 3: No X.509 Key-Algorithm or Local-Signing Enforcement — and Why Blocking a CA Does Not Suffice
- Controller Secret checks in [`crates/minkgw-controller/src/reconcilers/gateway.rs`](../crates/minkgw-controller/src/reconcilers/gateway.rs) only confirm that `tls.crt` and `tls.key` parse as PEM; [`load_certified_key_from_pem`](../crates/minkgw-dataplane-core/src/tls.rs) accepts any key supported by `aws-lc-rs`; [`SanCheckingVerifier`](../crates/minkgw-dataplane-core/src/tls.rs) checks only `SubjectAltName` values.
- **Why simply removing a CA from `caCertificateRefs` is insufficient:**
  1. **Key exchange is independent of the CA:** Even when all leaf and CA certs are RSA-4096 or `P-384`, clients and upstreams still negotiate `ECDHE` over `secp256r1` (`P-256`) unless the `CryptoProvider` excludes it.
  2. **Mixed-algorithm leaves under one CA:** Public and enterprise CAs (including cert-manager/Vault setups) routinely issue `P-256`, `P-384`, and `RSA` leaf certificates under the same root CA. Removing the root CA breaks compliant peers; keeping it allows `P-256` leaves.
  3. **No intermediate or trust-anchor key/signature enforcement:** `RootCertStore` + `webpki` verify issuer chains against `WebPkiSupportedAlgorithms::all`, so a `P-384` leaf signed directly by an omitted `P-256` root still validates unless trust anchors and path issuer signatures are also filtered.
  4. **Local signing & server/backend-client certs are unchecked:** `caCertificateRefs` does not prevent a Gateway listener `Secret` or `spec.tls.backend.clientCertificateRef` from holding a `P-256` key, nor does a client-cert verifier govern `SigningKey::choose_scheme` for RSA/ECDSA signatures produced by `minkgw` itself.

### Gap 4: No Policy Control Surface, Startup/Failover Ordering, or Unresolved-Policy Isolation
- [`GatewayClassSpec`](../crates/minkgw-controller/src/gateway_types.rs) already defines `parameters_ref: Option<ParametersReference>`, but [`crates/minkgw-controller/src/reconcilers/gateway_class.rs`](../crates/minkgw-controller/src/reconcilers/gateway_class.rs) ignores it and [`GatewayClassState`](../crates/minkgw-controller/src/store.rs) does not store policy state.
- [`GatewayState`](../crates/minkgw-controller/src/store.rs) does not record `gateway_class_name`, [`promotion.rs`](../crates/minkgw-controller/src/promotion.rs) settles `GatewayClass` in parallel with `ConfigMap` in Stage 0, and [`reconcilers/gateway.rs`](../crates/minkgw-controller/src/reconcilers/gateway.rs) has no distinction between an explicit default policy and an unresolved/deleted class.
- [`proto/minkgw/v1/config.proto`](../proto/minkgw/v1/config.proto) carries no TLS cryptographic policy message, and [`crates/minkgw-controller/src/compiler.rs`](../crates/minkgw-controller/src/compiler.rs) reads only `listener.tls_cert_refs[0]` (multi-cert support is deferred per §8.2).

### Gap 5: No Cryptographic Compliance Telemetry or Per-Endpoint Cutover Proof
- Neither dataplane metrics ([`crates/minkgw-dataplane-core/src/metrics.rs`](../crates/minkgw-dataplane-core/src/metrics.rs)) nor controller metrics ([`crates/minkgw-controller/src/health.rs`](../crates/minkgw-controller/src/health.rs)) report negotiated TLS parameters, non-compliant loaded Secrets, or rejected/audited connections.
- Nor does `Programmed=True` ([`ConfigStore::is_programmed_for`](../crates/minkgw-controller/src/store.rs)) prove every serving replica has installed the target policy, because `is_programmed_for` checks only a single replica and permits a `PROGRAMMED_GRACE` window.

---

### Goals & Non-Goals

#### Goals
1. **Standard, CRD-free control surface:** Configure deployment-wide (and per-class) cryptographic policy via `GatewayClass.spec.parametersRef` pointing to a core `ConfigMap`, using RBAC permissions `minkgw-controller` already holds.
2. **Zero dataplane downtime & graceful connection preservation:** Policy changes propagate over `StreamConfig`, build synchronously before `ArcSwap` publication and `ReportApplied` ACK, and swap atomically with no pod restarts. **Existing TLS connections finish serving cleanly**; only **new handshakes** (including session resumptions) enforce the updated policy.
3. **End-to-end semantic enforcement:** A single rule such as `blockedKeyAlgorithms: ["P-256"]` enforces consistently across TLS key exchange (`NamedGroup`, including hybrid PQ groups containing a blocked component), local and peer TLS handshake `SignatureScheme`s, and the full verified X.509 chain (leaf, intermediates, and omitted root trust anchors) on both frontend and backend TLS paths.
4. **Compliance observability & verifiable cutover:** Provide an `audit` dry-run mode, bounded-cardinality Prometheus metrics, rate-limited structured logs, and per-endpoint policy digest reporting before and after enforcement cutover.
5. **Fail-closed upgrade & capability safety:** Gate wire capability checks in Phase 1 and reserve the `SCHEMA_VERSION` `3.0.0` → `4.0.0` bump until both `enforce` and `audit` modes work end-to-end, ensuring older or incapable dataplanes never advertise enforcement prematurely.

#### Non-Goals
- Introducing custom `minkgw.dev` CRDs.
- Per-listener `listeners[].tls.options` or per-service `BackendTLSPolicy.spec.options` in this MIP (composes cleanly as an additive Tier 2 in a future MIP via monotonic intersection).
- Multi-certificate dual-algorithm selection on a single listener (`certificateRefs[0..N]`; deferred per §8.2).
- Forcibly resetting already-established HTTP/2, gRPC, WebSocket, or L4 TLS connections on policy updates.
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
    # Semantic key-algorithm denylist applied across kxGroups (including hybrid groups
    # containing a blocked component), local/peer signatureSchemes, and X.509 SPKI keys/anchors.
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

#### Semantic Mapping of `blockedKeyAlgorithms` (Including Hybrid Groups)

Blocking a single canonical algorithm name ensures no layer silently bypasses the policy. For key exchange, **`blockedKeyAlgorithms` excludes every group that uses a blocked component — including hybrid post-quantum groups — in both `enforce` and `audit` modes**:
- Blocking `X25519` blocks **both** standalone `X25519` and hybrid `X25519MLKEM768` (since `aws_lc_rs::kx_group::X25519MLKEM768` performs an X25519 share internally).
- Blocking `MLKEM768` (or `X25519MLKEM768`) blocks `X25519MLKEM768` while leaving standalone `X25519` allowed.
- Operators who want to **require** hybrid PQ key exchange (dropping classical-only `X25519`) use the allowlist `kxGroups: ["X25519MLKEM768"]` rather than `blockedKeyAlgorithms: ["X25519"]`.

| Canonical Name | Blocked TLS Key Exchange (`NamedGroup`) | Blocked TLS `SignatureScheme`s | Blocked X.509 SPKI Key Types & Anchors |
|---|---|---|---|
| `P-256` (`secp256r1`, `prime256v1`) | `secp256r1` | `ECDSA_NISTP256_SHA256` | EC (`1.2.840.10045.2.1`) with named curve `secp256r1` (`1.2.840.10045.3.1.7`) |
| `P-384` (`secp384r1`) | `secp384r1` | `ECDSA_NISTP384_SHA384` | EC (`1.2.840.10045.2.1`) with named curve `secp384r1` (`1.3.132.0.34`) |
| `P-521` (`secp521r1`) | — *(not in `aws_lc_rs` default `kx_groups`)* | `ECDSA_NISTP521_SHA512` | EC (`1.2.840.10045.2.1`) with named curve `secp521r1` (`1.3.132.0.35`) |
| `X25519` | `X25519`, `X25519MLKEM768` *(hybrid contains X25519)* | — | — |
| `MLKEM768` / `X25519MLKEM768` | `X25519MLKEM768` | — | — |
| `RSA` | — | All `RSA_PKCS1_*` and `RSA_PSS_*` | RSA (`1.2.840.113549.1.1.1` / `1.2.840.113549.1.1.10`) |
| `RSA-SHA1` / `SHA1` | — | `RSA_PKCS1_SHA1`, `ECDSA_SHA1_Legacy` | — *(or explicit `signatureAlgorithms`)* |
| `Ed25519` | — | `ED25519` | Ed25519 (`1.3.101.112`) |

> **X.509 Signature Algorithm vs. SPKI Key Curve Note:** In X.509 certificates, `ecdsa-with-SHA256` (`1.2.840.10045.4.3.2`) does not uniquely identify a `P-256` key (a `P-384` issuer may also sign with SHA-256). Therefore, certificate enforcement inspects both (a) **SPKI public key algorithm/curve/RSA bit length** across the entire verified path (leaf, intermediates, and omitted root trust anchor) and (b) **issuer signatures** in `webpki` path validation (see §3.3), while `SignatureScheme` filtering enforces local `SigningKey::choose_scheme` and peer `verify_tls12_signature` / `verify_tls13_signature`.

### 2.3 Validation, `GatewayClass` Policy State Machine & Fail-Closed Failover

Parsing `tlsPolicy.yaml` in [`reconcilers/gateway_class.rs`](../crates/minkgw-controller/src/reconcilers/gateway_class.rs) enforces strict validation while distinguishing **explicit defaults** from **unresolved policy**:

1. **Strict schema validation (`#[serde(deny_unknown_fields)]`):**
   - Reject unknown YAML keys, missing `tlsPolicy.yaml` key, unrecognized `enforcementMode`, `minTlsVersion`, `blockedKeyAlgorithms`, `kxGroups`, `signatureAlgorithms`, or `cipherSuites`.
   - Reject policies whose intersection leaves zero valid `kxGroups`, zero valid `signatureAlgorithms`, or zero valid `cipherSuites` for the enabled TLS versions (for example, `minTlsVersion: "1.3"` combined with a TLS 1.2-only `cipherSuites` list).
   - Reject `parametersRef` targeting any `group`/`kind` other than `("", "ConfigMap")` or omitting `namespace` / `name` (`GatewayClass` is cluster-scoped, so `namespace` is mandatory).

2. **Four-state `GatewayClassPolicyState` in [`store.rs`](../crates/minkgw-controller/src/store.rs) (per §8.1):**

   | State | Trigger | `GatewayClass.status` (`Accepted`) | Existing Gateways | New Gateways |
   |---|---|---|---|---|
   | `Default` | Class exists; `parametersRef` omitted or explicit valid empty/default `tlsPolicy.yaml` | `Accepted=True` (`Accepted`) | Served with provider defaults | Accepted & provisioned |
   | `Active { policy, cm_rv, digest }` | Class exists; `ConfigMap` resolved and valid | `Accepted=True` (`Accepted`) | Served with `GatewayTlsCryptoPolicy` | Accepted & provisioned |
   | `Retained { policy, cm_rv, digest, reason, msg }` | Runtime invalid `ConfigMap` edit or deletion after `Active` on this leader | `Accepted=False` (`InvalidParameters`; message cites retained `cm_rv` and `digest`) | **Keep serving under retained `policy`** (zero listener drop) | **Paused** (`Accepted=False`, `InvalidGatewayClass`) until repaired |
   | `Unresolved { reason, msg }` | Cold start / leader failover with empty store + invalid/missing `ConfigMap`, **or** `GatewayClass` deleted while Gateways remain cached | `Accepted=False` (`InvalidParameters`), or class absent | **Withhold `StreamConfig` updates** (§2.4): reconnecting pods retain last-known-good local snapshot | **Paused**; fresh pods stay unready (`/readyz = 503`) |

3. **Why `Unresolved` withholds updates instead of falling back to defaults:**
   - On leader failover after a malformed `ConfigMap` edit, the new leader builds a fresh empty `ConfigStore` ([`crates/minkgw-controller/src/main.rs`](../crates/minkgw-controller/src/main.rs)) and has **no in-memory last-known-good policy**. Meanwhile [`StreamConfig`](../crates/minkgw-controller/src/grpc_server.rs) immediately streams a scoped snapshot to reconnecting dataplanes. Without withholding, an empty or default-policy snapshot would silently overwrite a reconnecting pod's `P-256` block!
   - Similarly, deleting a `GatewayClass` currently causes [`reconcile_gateway`](../crates/minkgw-controller/src/reconcilers/gateway.rs) to return early without updating `store.gateways`, leaving cached listeners that could recompile under provider defaults if `GatewayClass` absence were treated as `Default`.
   - **Rule:** Provider defaults are compiled **only** when the Gateway's class exists in `store.gateway_classes` in `Default` state. When a class is `Unresolved` or missing (`deleted`), `compile_config()` records that Gateway in `withheld_gateways`: `WatchStream` withholds initial and subsequent snapshots for withheld Gateways (keeping running pods on their local `ArcSwap` snapshot and keeping fresh pods unready), while **unrelated healthy `GatewayClass`es continue compiling and streaming normally**. Once the `ConfigMap` or `GatewayClass` is repaired, normal `StreamConfig` delivery resumes automatically.

### 2.4 Controller Reconciliation, Ordered Promotion & Compilation Changes

- **Store ([`crates/minkgw-controller/src/store.rs`](../crates/minkgw-controller/src/store.rs)):**
  - Replace `GatewayClassState`'s boolean acceptance with `GatewayClassPolicyState` (`Default`, `Active`, `Retained`, `Unresolved`) and `accepted: bool` (used for Gateway API status and new-Gateway admission).
  - Add `gateway_class_name: String` to `GatewayState` ([`crates/minkgw-controller/src/reconcilers/gateway.rs`](../crates/minkgw-controller/src/reconcilers/gateway.rs)).
  - In [`reconcilers/gateway.rs`](../crates/minkgw-controller/src/reconcilers/gateway.rs), decouple **new Gateway provisioning** from **continued service for existing already-programmed Gateways** when a class transitions from `Active` → `Retained` (`Accepted=False`, `InvalidParameters`): existing Gateways keep their compiled listeners under the retained policy, while new Gateways (not yet programmed) stop at `Accepted=False` (`InvalidGatewayClass`).
- **Informer Watches & Event Triggers ([`crates/minkgw-controller/src/main.rs`](../crates/minkgw-controller/src/main.rs), [`crates/minkgw-controller/src/triggers.rs`](../crates/minkgw-controller/src/triggers.rs)):**
  - Wire `.watches(Api::<ConfigMap>::all(client.clone()), Default::default(), cache_then(ctx.store.clone(), reconcile_configmap_inner, ...))` and `.reconcile_on(on_events_tracked(..., gateway_classes_for))` onto `gc_ctrl` (matching `gw_ctrl` and `btls_ctrl`), mapping `Event::ConfigMap` to any `GatewayClass` whose `parametersRef` targets `(namespace, name)`.
  - Notice that `Gateway`s only need to re-reconcile via `Event::GatewayClass` when `GatewayClass.accepted` or existence flips; edits to `Active` policy fields update `store.gateway_classes` and call `store.notify_change()`, waking `compilation_loop` within `COMPILE_DEBOUNCE` (100 ms).
- **Ordered Startup Promotion ([`crates/minkgw-controller/src/promotion.rs`](../crates/minkgw-controller/src/promotion.rs)):**
  - Today Stage 0 settles `GatewayClass` and `ConfigMap` **in parallel** at sequence `0`. If `GatewayClass` reconciles before its `ConfigMap` is cached, `ConfigMap` can settle while the `Event::ConfigMap`-triggered `GatewayClass` requeue is still pending, causing Stage 1 (`Gateway`) and initial compilation to observe an empty/missing policy slice!
  - Fix by splitting Stage 0 into:
    - **Stage 0 (leaf caches):** Settle `Namespace`, `Service`, `EndpointSlice`, `Secret`, `ConfigMap`, and `ReferenceGrant` at sequence `0`, then capture `seq_0 = store.event_seq()`.
    - **Stage 0.5 (`GatewayClass`):** Settle `syncs.gateway_class.wait_initial_settled(gc_keys, seq_0)` so `GatewayClass` has processed all `ConfigMap` events before Gateways run, then capture `seq_gc = store.event_seq()`.
    - **Stage 1 (`Gateway`):** Run `syncs.gateway.wait_initial_settled(gw_keys, seq_gc)` (followed by existing Stages 2+ for `ListenerSet`, routes, and policies).
- **Compiler & Scoping ([`crates/minkgw-controller/src/compiler.rs`](../crates/minkgw-controller/src/compiler.rs)):**
  - Emit `GatewayTlsCryptoPolicy` per Gateway (paralleling `compile_gateway_backend_tls`), preserving per-Gateway slice isolation inside `scope_config()` and including it in `config_fingerprint()` via commutative `wrapping_add`.
  - Compute and populate `withheld_gateways: HashSet<NamespacedName>` for any Gateway whose class is `Unresolved` or deleted, enforced by [`grpc_server.rs`](../crates/minkgw-controller/src/grpc_server.rs) before pushing over `StreamConfig`.
- **Controller-Side Secret Audit:**
  - Add `x509-parser` (already a workspace dependency) to `minkgw-controller` to inspect Gateway/ListenerSet TLS `Secret`s and `spec.tls.backend.clientCertificateRef` against the class policy, populating `minkgw_controller_noncompliant_secrets` and emitting proactive `WARN` diagnostics (including warning on ignored `certificateRefs[1..]`, per §8.2).

---

## 3. Wire Protocol & Data Plane Enforcement (`minkgw-types`, `minkgw-dataplane-core`, `minkgw-dataplane`)

### 3.1 Protobuf Schema, Capability Gate & `SCHEMA_VERSION` Bump (`3.0.0` → `4.0.0`)

Extend [`proto/minkgw/v1/config.proto`](../proto/minkgw/v1/config.proto):

```protobuf
message CompiledConfig {
  // ... existing fields 1..12, reserved 13, 14 ...

  // Per-Gateway cryptographic policy derived from GatewayClass.spec.parametersRef.
  // Absent entry = default rustls/aws-lc-rs policy.
  repeated GatewayTlsCryptoPolicy gateway_tls_crypto_policies = 15;
}

message ConfigRequest {
  // ... existing fields 1..8 ...
  // Digest of the TlsCryptoPolicy currently enforced by this pod ("default" when none).
  string last_applied_policy_digest = 9;
}

message AppliedReport {
  // ... existing fields 1..5 ...
  // Digest of the TlsCryptoPolicy installed on every dataplane TLS path.
  string applied_policy_digest = 6;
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
  // Canonical 16-hex truncated SHA-256 digest (used for AppliedReport + metrics).
  string policy_digest = 10;
}
```

#### Phased Schema Versioning & Capability Gate (Preventing Premature Enforcement Claims)

Because [`grpc_server.rs`](../crates/minkgw-controller/src/grpc_server.rs) and [`config_receiver::is_schema_compatible`](../crates/minkgw-dataplane-core/src/config_receiver.rs) validate **major** schema version equality (`SCHEMA_MAJOR`), bumping to `"4.0.0"` prematurely in Phase 1 would allow a Phase 1 dataplane lacking Phase 2 `enforce` or Phase 3 `audit` support to pass handshake compatibility and `ReportApplied` ACK a policy it cannot enforce.

To keep every intermediate PR safe by construction:
1. **Reserve the `SCHEMA_VERSION` `"3.0.0"` → `"4.0.0"` bump until both `enforce` (Phase 2) and `audit` (Phase 3) are implemented** (keep `"3.0.0"` until Phase 3 lands, or land Phases 1–3 behind the same `"4.0.0"` release boundary).
2. **Add `has_unsupported_tls_crypto_policy(config)` in Phase 1** (mirroring `has_unsupported_external_auth` in [`config_receiver.rs`](../crates/minkgw-dataplane-core/src/config_receiver.rs)):
   - If a dataplane receives any `gateway_tls_crypto_policies` entry specifying a mode, rule, or field version it does not support (e.g., an older Phase 1 receiver receiving `ENFORCE` or `AUDIT`), it **fails closed** (installing fail-closed TLS rejection rather than provider defaults), increments `proxy_watcher_errors_total{watcher="unsupported_tls_crypto_policy"}`, and **withholds `ReportApplied` ACK and reconnect `last_applied_fingerprint` (`fingerprint = 0`, `applied_policy_digest = ""`)** while preserving `live_fingerprint` so rolling back a policy still updates cleanly.
3. Once `"4.0.0"` ships, `3.x` dataplanes fail `StreamConfig` with `FailedPrecondition` rather than silently failing open, keeping their last-known-good snapshot until replaced. On rollback to `3.x`, clear or remove active policies before downgrading.

### 3.2 Zero-Downtime Synchronous Reload Pipeline

```mermaid
sequenceDiagram
    participant Op as "Operator (kubectl apply)"
    participant K8s as "Kubernetes API (ConfigMap)"
    participant Ctrl as "minkgw-controller (Leader)"
    participant DP as "minkgw-dataplane (config_receiver)"
    participant Existing as "Existing TLS Connections"
    participant NewConn as "New TLS Handshakes & Resumptions"

    Op->>K8s: Update ConfigMap (blockedKeyAlgorithms: ["P-256"])
    K8s-->>Ctrl: ConfigMap watch -> GatewayClass -> store.notify_change()
    Ctrl->>Ctrl: compile_config() -> GatewayTlsCryptoPolicy + policy_digest
    Ctrl-->>DP: StreamConfig (CompiledConfig vN)
    DP->>DP: apply_config() builds ALL TLS state synchronously<br/>(CompiledTlsPolicy, Frontend ServerConfig w/ fresh ticketer,<br/>PortServerConfigs, L4Config, ProxySnapshot + Upstream Dialer)
    DP->>DP: ArcSwap::store() atomically swaps every slot
    DP-->>Ctrl: ReportApplied(fingerprint, applied_policy_digest) AFTER swap completes
    Note over Existing,DP: Existing TLS streams finish serving with zero drops
    NewConn->>DP: New P-256 handshake OR pre-flip session ticket
    DP-->>NewConn: Enforce: rejected + metric + rate-limited log<br/>Audit: allowed + audited metric + warning log
```

### 3.3 End-to-End Cryptographic Enforcement (`CompiledTlsPolicy`)

In [`crates/minkgw-dataplane-core/src/tls.rs`](../crates/minkgw-dataplane-core/src/tls.rs), compile `TlsCryptoPolicy` synchronously inside `apply_config()` into an immutable `Arc<CompiledTlsPolicy>` enforcing across **four boundaries** (covering both peer verification and local signing):

1. **Key Exchange & Cipher Suites (Dynamic `CryptoProvider`):**
   - In `rustls` `0.23`, `CryptoProvider.kx_groups` and `CryptoProvider.cipher_suites` are owned `Vec`s. Clone `rustls::crypto::aws_lc_rs::default_provider()` and retain only groups/suites allowed by `min_tls_version`, `blocked_key_algorithms` (including excluding `X25519MLKEM768` whenever `X25519` or `MLKEM768` is blocked), `kx_groups`, and `cipher_suites`.
   - Select protocol versions `&[&rustls::version::TLS13]` when `min_tls_version == "TLS1_3"`, else `&[&rustls::version::TLS12, &rustls::version::TLS13]`.

2. **Local Signing Enforcement (`PolicySigningKey` on Server & Backend-Client Keys):**
   - A non-mTLS HTTPS server never invokes a `ClientCertVerifier` to constrain its own RSA/ECDSA signature scheme; instead, `rustls` calls `SigningKey::choose_scheme` directly on both server certificates and backend client auth identities. For example, with an RSA listener and `signatureAlgorithms: ["rsa_pss_rsae_sha384"]`, a client offering only `rsa_pss_rsae_sha256` would otherwise receive a SHA-256 server signature.
   - Wrap every loaded frontend server `CertifiedKey` and Gateway backend `ClientIdentity` signing key in `PolicySigningKey(Arc<dyn SigningKey>, Arc<CompiledTlsPolicy>, TlsDirection)`:
     - **`enforce` mode:** `choose_scheme(offered)` filters `offered` to schemes allowed by `CompiledTlsPolicy` before calling the inner `choose_scheme`. If no allowed scheme matches, return `None` and record `minkgw_tls_policy_violations_total{..., reason="signature_scheme", action="rejected"}`.
     - **`audit` mode:** Delegate normally and inspect the returned `Signer::scheme()` directly inside `choose_scheme` to record `reason="signature_scheme", action="audited"` + rate-limited warning if disallowed (since post-handshake `ServerConnection` / `ClientConnection` getters do not expose which RSA/ECDSA signature scheme was signed).

3. **Handshake & Chain-Wide Validation (`PolicyClientCertVerifier`, `PolicyServerCertVerifier`, and `rustls-webpki`):**
   - A `P-384` leaf signed directly by a `P-256` root CA (with the root omitted from the wire, `X25519` key exchange, and a `P-384` handshake signature) would still pass standard `WebPkiClientVerifier` / `WebPkiServerVerifier` because `rustls`'s `WebPkiSupportedAlgorithms::all` field requires `'static` slices and includes `ECDSA_NISTP256_SHA256`.
   - Solve this cleanly for **both frontend mTLS and backend TLS**:
     1. **Trust-anchor SPKI filtering (`enforce` mode):** When constructing `RootCertStore` (frontend `caCertificateRefs` and backend `BackendTLSPolicy` CA bundles), inspect every anchor with `inspect_cert_spki` (`x509-parser`) and exclude anchors whose SPKI violates policy (incrementing a diagnostic gauge and warning; failing closed if zero compliant anchors remain).
     2. **Policy-filtered `webpki` path validation (`rustls-webpki` `0.103`):** Inside `PolicyClientCertVerifier` and `PolicyServerCertVerifier`:
        - Filter `supported_verify_schemes()` dynamically to advertise only policy-allowed `SignatureScheme`s in `CertificateRequest` / `ClientHello`.
        - Reject disallowed `dss.scheme` in `verify_tls12_signature()` and `verify_tls13_signature()` in `enforce` mode; capture and classify peer `dss.scheme` directly in `audit` mode.
        - Inside `verify_client_cert()` / `verify_server_cert()`, construct a policy-filtered borrowed slice `&[&'static dyn SignatureVerificationAlgorithm]` from `aws_lc_rs::default_provider().signature_verification_algorithms.all` and run `webpki::EndEntityCert::verify_for_usage` against the compliant trust anchors, then inspect every certificate on the returned `VerifiedPath` (leaf, selected intermediates, and chosen trust anchor) via `inspect_cert_spki` (plus SAN/hostname validation on backends).
        - In `audit` mode, run validation against the full anchor and algorithm lists and inspect the returned `VerifiedPath` (including omitted root anchor SPKI and issuer signature algorithms) to emit accurate `action="audited"` metrics and logs without breaking traffic.
   - **Placement relative to `InsecureFallbackVerifier` (per §8.3):** For `AllowInsecureFallback`, wrap `PolicyClientCertVerifier` **outside** `InsecureFallbackVerifier` (`crates/minkgw-dataplane-core/src/tls.rs`). In `enforce` mode, a client presenting a certificate whose key or signature violates policy is **rejected before fallback**, while missing certificates or ordinary trust/expiry failures on permitted keys preserve `AllowInsecureFallback` semantics. In `audit` mode, policy violations are logged/counted while preserving existing fallback behavior.

4. **Pre-Classified `CertifiedKey` SPKI & `audit` Inspection:**
   - Pre-classify leaf and intermediate cert SPKIs (`P-256`, `P-384`, `P-521`, `RSA` + bits, `Ed25519`) during [`load_certified_key_from_pem`](../crates/minkgw-dataplane-core/src/tls.rs) and `build_backend_client_cert_from_proto` — zero ASN.1 parsing on the steady-state hot path.
   - In `enforce` mode: if a listener's own `CertifiedKey` violates policy, `ReloadableCertResolver::resolve()` (and `TLSRoute` Terminate's resolver) returns `None` for **new** handshakes (`reason="server_cert_key", action="rejected"`); if the Gateway's `clientCertificateRef` violates `backend` policy, upstream dials fail closed (`502`).
   - In `audit` mode: use permissive defaults and inspect connection parameters post-handshake (`protocol_version()`, `negotiated_key_exchange_group()`, `negotiated_cipher_suite()`, pre-classified cert keys) plus the callback-captured local/peer `SignatureScheme` and `VerifiedPath` anchor checks.

### 3.4 Synchronous Hot-Swap, Pool Isolation, Resumption & Scope Boundaries

1. **Synchronous Build Before `ArcSwap::store()` and `ReportApplied` ACK:**
   - Move `ServerConfig` / `PortServerConfigs` / `ReloadableCertResolver` construction **directly into `apply_config()`** (replacing the decoupled wake-and-forget `start_tls_cert_hot_reload` race), OR have `apply_config()` invoke and await the TLS rebuild completion barrier synchronously before advancing `applied.fingerprint`, `applied.applied_policy_digest`, or calling `ReportApplied`.
   - Every `ServerConfig` rebuilt for a new `tls_policy_digest` allocates **fresh TLS 1.3 `ticketer` and TLS 1.2 `session_storage`** (never sharing resumption storage across policy digests), guaranteeing a session ticket issued under `audit` cannot resume past `enforce` without passing the new policy.
   - Update [`FrontendTls`](../crates/minkgw-dataplane-core/src/bootstrap.rs) `server_config` from `Arc<ServerConfig>` to `Arc<ArcSwap<ServerConfig>>` (loaded per connection in [`PortTlsAcceptor`](../crates/minkgw-dataplane/src/rama/tls.rs)) and rebuild even when `entries.is_empty()`.
2. **Frontend `TLSRoute` Terminate ([`l4_proxy.rs`](../crates/minkgw-dataplane-core/src/l4_proxy.rs)):**
   - Prebuild each `Terminate` listener's `Arc<ServerConfig>` inside [`build_l4_config_from_proto_with_lbs`](../crates/minkgw-dataplane-core/src/config_receiver.rs) with `CompiledTlsPolicy` and fresh resumption state instead of constructing `aws_lc_rs::default_provider()` per connection in `handle_tls_terminate`. Active `copy_bidirectional_idle` sessions finish undisturbed.
3. **Backend HTTP/gRPC Snapshot Atomicity & H2 Pool Retirement ([`rama/client.rs`](../crates/minkgw-dataplane/src/rama/client.rs), [`rama/proxy.rs`](../crates/minkgw-dataplane/src/rama/proxy.rs)):**
   - Store the upstream TLS dialer (`Arc<Dialer>` or `tokio_rustls::TlsConnector` config built with the snapshot's `CompiledTlsPolicy` and `PolicyServerCertVerifier`) and `tls_policy_digest` **on the same immutable `Arc<ProxySnapshot>`** used to compute `UpstreamTarget.tls_key`. A request reads `ProxySnapshot` once, guaranteeing its dialer and pool shard key can never skew.
   - Ensure `PolicyServerCertVerifier` is always active on backend TLS dials whenever a backend policy applies — even if `BackendTLSPolicy.subjectAltNames` is empty or a route uses `upstream_tls` without a `BackendTLSPolicy`.
   - **Retire superseded HTTP/2 pool entries:** Today `Upstream`'s 5s sweeper cleans only the HTTP/1 `Pool`, while `Upstream::h2` (`h2_pick` / `h2_add`) retains entries indefinitely until broken connections are looked up under the same key. On `ProxySnapshot` swap (and in the periodic sweep), remove `Upstream::h2` map entries whose `tls_policy` fingerprint is no longer present in the active snapshot (or whose targets are idle/superseded). Active gRPC/HTTP/2 streams hold `Arc<Conn>` via `Lease`/`GuardedBody` and drain cleanly, while the obsolete shard keys and idle senders are freed immediately.
4. **Backend `TLSRoute` Terminate, `RequestMirror`, and `ext_authz` gRPC:**
   - Thread `&CompiledTlsPolicy` into [`build_backend_tls_client_config`](../crates/minkgw-dataplane-core/src/tls.rs) and include `policy_digest` in [`ext_authz::tls_fingerprint`](../crates/minkgw-dataplane-core/src/ext_authz.rs) (evicting superseded `ext_authz` cached channels on TTL/sweep).
5. **Explicit Scope Boundaries:**
   - **`TLSRoute` Passthrough:** `Passthrough` only peeks SNI (`classify_client_hello`) and forwards encrypted TCP untouched; it remains out of enforcement scope.
   - **Control-plane `grpcTls` config stream (per §8.4):** Kept separate from `GatewayClass` policy so the shared controller ↔ dataplane stream can always deliver corrective policies; `grpcTls` crypto settings remain governed by `grpcTls.secretName` (with any deployment-wide `GRPC_TLS_*` policy left to a separate design).

---

## 4. Compliance Observability (Metrics, Logs & Verifiable Cutover)

### 4.1 Prometheus Metrics

#### Dataplane Metrics (`crates/minkgw-dataplane-core/src/metrics.rs`, `:9090/metrics`)
All labels are strictly bounded enums (no peer IPs, hostnames, or SNIs) to prevent cardinality explosion:

| Metric | Type | Labels | Description |
|---|---|---|---|
| `minkgw_tls_policy_applied_info` | Gauge | `enforcement_mode`, `digest` | Set to `1` for the pod's currently installed `(enforcement_mode, policy_digest)` after synchronous swap completes (`0` for previous digests). |
| `minkgw_tls_handshakes_total` | Counter | `direction`, `protocol_version`, `kx_group`, `outcome` | All completed or failed dataplane TLS handshakes (`direction`: `frontend` \| `backend`; `outcome`: `ok` \| `rejected` \| `error`; bounded `"unknown"` for unnegotiated fields — `cipher_suite` omitted per §8.5). |
| `minkgw_tls_negotiated_cipher_suites_total` | Counter | `direction`, `cipher_suite` | Optional low-cardinality inventory of successful TLS negotiations by cipher suite (`direction`: `frontend` \| `backend`). |
| `minkgw_tls_policy_violations_total` | Counter | `direction`, `action`, `reason`, `algorithm` | Policy violations (`action`: `rejected` \| `audited`; `reason`: `kx_group` \| `signature_scheme` \| `server_cert_key` \| `client_cert_key` \| `backend_cert_key` \| `trust_anchor_key` \| `tls_version` \| `cipher_suite`; e.g., `algorithm`: `p256`). |
| `minkgw_tls_noncompliant_certs` | Gauge | `role`, `algorithm` | Currently loaded non-compliant certs held in the dataplane (`role`: `listener` \| `backend_client`). |

#### Controller Metrics (`crates/minkgw-controller/src/health.rs`, `:8082/metrics`)

| Metric | Type | Labels | Description |
|---|---|---|---|
| `minkgw_controller_tls_policy_invalid` | Gauge | `gateway_class` | `1` when `GatewayClass.spec.parametersRef` cannot be resolved or fails validation, `0` otherwise. |
| `minkgw_controller_tls_policy_errors_total` | Counter | `gateway_class`, `reason` | Total policy resolution/validation errors (`invalid_kind`, `not_found`, `parse_error`, `empty_algorithms`). |
| `minkgw_controller_noncompliant_secrets` | Gauge | `gateway_class`, `role` | Count of referenced Kubernetes `Secret`s (`listener` \| `backend_client`) violating the class's active policy. |
| `minkgw_controller_dataplane_policy_pending_pods` | Gauge | `gateway_namespace`, `gateway_name` | Count of active `EndpointSlice` pods for a Gateway that have not yet ACKed the Gateway's current `policy_digest` (disconnected/missing report = pending). |

### 4.2 Structured Compliance Logs & Cold-Path Handshake Failure Attribution

- **Log target:** `minkgw_dataplane::tls_compliance` at `WARN` level (visible under default `RUST_LOG=info`).
- **Fields logged:** `direction`, `action` (`rejected` | `audited`), `reason`, `algorithm`, `listener_port` / `backend_service` + `backend_port`, `sni`, `peer_ip`, `tls_version`, `kx_group`, `signature_scheme`, `cert_serial`, `cert_subject_cn` (never private keys, PEM material, or request payloads).
- **Cold-path ClientHello failure classification:** On the happy path there is zero extra parsing. When a frontend `rustls` handshake fails due to incompatible groups, ciphers, or versions, a cold-path helper inspects the peeked/buffered `ClientHello` extensions (`supported_groups`, `supported_versions`, `signature_algorithms`, `cipher_suites`) to attribute exact `reason="kx_group", algorithm="p256"` metrics and logs instead of generic TLS errors.
- **Rate-limited logging (DoS protection):** Prometheus counters increment on every event without throttling, while `minkgw_dataplane::tls_compliance` log lines pass through a per-`(direction, reason, algorithm)` token bucket (e.g., burst 10, refill 1/s, emitting periodic `suppressed=N` summaries).

### 4.3 Zero-Downtime Cutover Runbook & Per-Endpoint Verification

1. **Audit phase (`enforcementMode: audit`):** Attach the `ConfigMap` to `GatewayClass.spec.parametersRef` with `blockedKeyAlgorithms: ["P-256"]` and `enforcementMode: audit`.
   - Monitor `minkgw_controller_noncompliant_secrets > 0` to locate every Gateway `Secret` still holding a `P-256` key.
   - Monitor `sum by (direction, reason, algorithm) (rate(minkgw_tls_policy_violations_total{action="audited"}[5m]))` and `minkgw_dataplane::tls_compliance` logs for remaining `P-256` peers/backends.
2. **Rotate credentials with zero downtime:** Replace non-compliant listener `Secret`s, `clientCertificateRef` `Secret`s, and backend TLS certs with `P-384` / `Ed25519` / `RSA-3072`.
3. **Verify zero audited violations:** Confirm `sum(rate(minkgw_tls_policy_violations_total{action="audited"}[15m])) == 0` and `sum(minkgw_controller_noncompliant_secrets) == 0`.
4. **Cut over (`enforcementMode: enforce`) and verify every active endpoint:**
   - **Important:** `Gateway` `Programmed=True` ([`is_programmed_for`](../crates/minkgw-controller/src/store.rs)), container image version checks alone, and a zero violation rate are **not** sufficient proof of cutover — a disconnected `4.x` replica could still be serving `audit` mode indefinitely while peers hit another pod!
   - Before declaring cutover complete, verify **both**:
     1. `sum(minkgw_controller_dataplane_policy_pending_pods) == 0` (every active `EndpointSlice` target for every Gateway has reported `applied_policy_digest` matching the compiled policy), **and**
     2. Every active dataplane pod's `:9090/metrics` exposes `minkgw_tls_policy_applied_info{enforcement_mode="enforce",digest="<expected>"} == 1` (treating any missing/disconnected pod as pending).
   - Existing connections complete uninterrupted; any newly attempted `P-256` handshake, session resumption, or certificate is rejected immediately and tracked under `action="rejected"`.

---

## 5. Failure-Mode & Lifecycle Matrix

| Scenario | Proposed Behavior (MIP-0002) |
|---|---|
| **`audit` → `enforce` live flip with active `P-256` connections + session tickets** | Existing TLS sessions finish serving cleanly; `ReportApplied` ACK waits until every HTTPS/L4/upstream path swaps synchronously; **new** handshakes and **pre-flip session tickets** are rejected against the new `enforce` policy. |
| **One of two dataplane replicas disconnected during `audit` → `enforce`** | Disconnected replica keeps serving its last-known-good `audit` snapshot without readiness blackout; controller keeps `minkgw_controller_dataplane_policy_pending_pods >= 1` until it reconnects, swaps synchronously, and ACKs `applied_policy_digest`. |
| **Listener `Secret` still holds a `P-256` cert when `enforce` activates** | Controller flags `minkgw_controller_noncompliant_secrets` and warns; existing connections stay alive; `ReloadableCertResolver::resolve()` returns `None` for **new** handshakes on that hostname until rotated. |
| **Malformed `ConfigMap` edit while running (same leader)** | Class moves to `Retained` (`Accepted=False`, `InvalidParameters`, message cites retained `cm_rv`/`digest`); existing Gateways keep serving under the retained policy; new Gateways pause provisioning; `minkgw_controller_tls_policy_invalid=1`. |
| **Leader failover after malformed `ConfigMap` edit, or deleted `GatewayClass`** | New leader classifies class as `Unresolved` (no in-memory last-known-good) and withholds `StreamConfig` pushes for affected Gateways: reconnecting pods retain their last local `ArcSwap` snapshot, fresh pods stay unready (`/readyz=503`), and unrelated classes keep running normally. |
| **3.x or Phase-1-incapable dataplane receives policy snapshot** | `4.x` controller rejects `3.x` on `StreamConfig` (`FailedPrecondition`); incapable receiver fails `has_unsupported_tls_crypto_policy` closed and withholds `ReportApplied` + reconnect `last_applied_fingerprint`. |
| **Legacy client retry storm against blocked `P-256`** | `minkgw_tls_policy_violations_total` records exact counts; `minkgw_dataplane::tls_compliance` logs are token-bucket rate-limited with `suppressed` summaries. |
| **Frontend mTLS `AllowInsecureFallback` with blocked `P-256` client cert** | `PolicyClientCertVerifier` wraps **outside** `InsecureFallbackVerifier`: blocked `P-256` certs are **rejected** in `enforce` mode, while missing certs or ordinary trust errors on permitted keys keep fallback behavior (§8.3). |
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

Optionally allow rendering a starter `ConfigMap` from `tlsPolicy.*` values (similar to `grpcTls`), decoupled from Deployment pod specs so `helm upgrade` or `kubectl patch configmap` updates cryptographic policy with **zero controller or dataplane pod restarts**.

---

## 7. Phased Implementation & Verification Plan

Deliver across independently verifiable PRs while **holding the `SCHEMA_VERSION` `"3.0.0"` → `"4.0.0"` bump until Phase 3 completes both `enforce` and `audit`**:

| Phase | Scope | Key Verification |
|---|---|---|
| **Phase 1: Schema Fields, Capability Gate & Controller Wiring** | Add `TlsCryptoPolicy` / `GatewayTlsCryptoPolicy` / `applied_policy_digest` in [`config.proto`](../proto/minkgw/v1/config.proto) (keeping `SCHEMA_VERSION = "3.0.0"` until Phase 3 lands); implement `has_unsupported_tls_crypto_policy` fail-closed gate (withholding `ReportApplied` + reconnect `last_applied_fingerprint`); add `GatewayClassPolicyState` (`Default`/`Active`/`Retained`/`Unresolved`), `cache_then` ConfigMap watch, Stage 0.5 `promotion.rs` ordering, withheld-Gateway `StreamConfig` gating, `scope_config` + `config_fingerprint`, and controller metrics (`x509-parser` Secret audit + `dataplane_policy_pending_pods`). | Unit & mock tests verifying: (a) mixed-build receiver fails closed and withholds `ReportApplied` + reconnect fingerprint on policy snapshot; (b) `promotion.rs` Stage 0.5 waits when `GatewayClass` requeue is delayed after `ConfigMap` settle so first slice carries policy; (c) runtime invalid edit keeps existing Gateways serving (`Accepted=False`/`Retained`) while pausing new Gateways; (d) leader failover to empty store + malformed ConfigMap & deleted `GatewayClass` withhold updates without overwriting reconnecting pods or stalling unrelated classes. |
| **Phase 2: Dataplane Enforcement, Signing Keys, Chain Validation & Synchronous `ArcSwap`** | Implement `CompiledTlsPolicy`, `inspect_cert_spki`, `PolicySigningKey` (server & backend client), `PolicyClientCertVerifier` (wrapping outside `InsecureFallbackVerifier`) & `PolicyServerCertVerifier` with `webpki` filtered path + anchor SPKI checks; synchronous TLS rebuild inside `apply_config()` before `ArcSwap` + `ReportApplied`; fresh ticketer/session storage per digest; `FrontendTls.server_config` `ArcSwap`; prebuilt `TLSRoute` Terminate `ServerConfig`; unified `ProxySnapshot` upstream dialer + `UpstreamTarget.tls_key` + `Upstream::h2` obsolete key eviction. | Handshake & integration tests verifying: (a) `P-256` blocked across kx, handshake sig, mTLS client cert, `BackendTLSPolicy` cert (with empty `subjectAltNames`), listener cert, backend client cert, `AllowInsecureFallback`, and **omitted `P-256` root CA signing a `P-384` leaf** (plus compliant cross-signed path); (b) local RSA `SigningKey::choose_scheme` rejection when only `rsa_pss_rsae_sha384` allowed; (c) `blockedKeyAlgorithms: ["X25519"]` vs. `kxGroups: ["X25519MLKEM768"]` against hybrid peers; (d) paused TLS worker stalls `ReportApplied` ACK + reconnect fingerprint until installed; (e) **existing `P-256` connection finishes while new `P-256` handshake and pre-flip resumption ticket fail** across `audit` → `enforce`; (f) `Upstream::h2` key retirement across policy rotations with active gRPC streams. |
| **Phase 3: `audit` Mode, Telemetry & `SCHEMA_VERSION` `4.0.0` Bump** | Implement callback-level + post-handshake `audit` capture (`PolicySigningKey`, verifiers, `VerifiedPath` anchor inspection, negotiated kx/version); add `minkgw_tls_policy_applied_info`, `minkgw_tls_handshakes_total` (no `cipher_suite`), `minkgw_tls_negotiated_cipher_suites_total`, `minkgw_tls_policy_violations_total`, `minkgw_tls_noncompliant_certs`, cold-path ClientHello failure classifier, and rate-limited `minkgw_dataplane::tls_compliance` logs; flip `SCHEMA_VERSION` to `"4.0.0"`. | Tests verifying `3.x` rejection by `4.0.0` controller, `audit` attribution for local signing (`rsa_pss_rsae_sha256` vs `384`), peer `dss.scheme`, omitted `P-256` root CA, hybrid `X25519MLKEM768`, ClientHello `kx_group` errors, `minkgw_tls_policy_applied_info` digest updates, and log rate-limit `suppressed` summaries. |
| **Phase 4: Helm Integration, Live E2E & Docs** | Add optional `controller.parametersRef` (and optional chart `ConfigMap`) in `deploy/helm` + `test_helm_chart.py`; add live k3s e2e verifying zero-downtime `audit` → cert rotation → `enforce` cutover with one of two dataplane replicas temporarily disconnected (checking `dataplane_policy_pending_pods` until recovery and fresh enforcement on both pods); update [`architecture.md`](./architecture.md), [`deployment.md`](./deployment.md), and [`SECURITY.md`](../SECURITY.md); mark MIP-0002 `Implemented`. | `helm lint`, `test_helm_chart.py`, `test_docs_and_release_drift.py`, full `cargo test --workspace`, and live k3s crypto-agility e2e. |

---

## 8. Resolved Design Decisions

All five open design questions from initial review were resolved for MIP-0002:

1. **`GatewayClass` status & failover handling on invalid `ConfigMap`:** On missing or malformed `parametersRef`, set `GatewayClass` `Accepted=False` with `Reason=InvalidParameters` (matching Gateway API v1.7 guidance) and pause new Gateway provisioning. Separate that from continued service: when a previously valid class enters `Retained`, existing Gateways keep serving under the retained last-known-good policy (reporting the retained `ConfigMap` `resourceVersion` and `digest` in the condition message); when a cold-start/failover leader or deleted class enters `Unresolved`, withhold `StreamConfig` pushes for affected Gateways so reconnecting pods retain their local snapshot and fresh pods stay unready without affecting other classes.
2. **Multi-certificate listeners (`certificateRefs[0..N]`):** Defer to a follow-up MIP. Phase 2 enforces on `certificateRefs[0]` and surfaces clear warnings/status diagnostics when unused `certificateRefs[1..]` entries are present, rather than bundling multi-cert selection order and partial-rotation semantics into MIP-0002.
3. **`AllowInsecureFallback` vs. blocked client certificate key algorithms:** Reject a presented blocked key/signature in `enforce` mode by wrapping `PolicyClientCertVerifier` **outside** `InsecureFallbackVerifier` ([`crates/minkgw-dataplane-core/src/tls.rs`](../crates/minkgw-dataplane-core/src/tls.rs)), while keeping fallback for missing certificates and ordinary trust/expiry failures on permitted keys. In `audit` mode, log/count the violation and preserve existing behavior.
4. **Control-plane `grpcTls` config stream scope:** Keep `grpcTls` strictly separate from `GatewayClass` policy so the shared config stream can always deliver a corrective policy even during a broken edit or rollback. Deployment-wide `grpcTls` algorithm controls (covering controller, dataplanes, upgrade order, and recovery) are deferred to a dedicated design.
5. **`minkgw_tls_handshakes_total` label cardinality:** Omit `cipher_suite` from `minkgw_tls_handshakes_total` (keep `{direction, protocol_version, kx_group, outcome}` with bounded `"unknown"` for unnegotiated fields). Keep `cipher_suite` on `minkgw_tls_policy_violations_total` and track successful cipher negotiations in a separate low-cardinality `minkgw_tls_negotiated_cipher_suites_total{direction, cipher_suite}` counter.
