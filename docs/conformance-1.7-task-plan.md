# Gateway API v1.7.0 Conformance Upgrade Task Plan

## Goal

Upgrade `minkgw` from Gateway API **v1.6.2 (130/130 tests)** to **v1.7.0** across all five conformance profiles (`GATEWAY-HTTP`, `GATEWAY-GRPC`, `GATEWAY-TLS`, `GATEWAY-TCP`, `GATEWAY-UDP`) with **0 failures and 0 skips**.

- **Tier 1 (Required for v1.7.0 conformance badge & upstream `Conformant` status): 140/140 tests (+10 new)** — **Complete** (PRs #4–#10 merged + Task 7 docs refresh; verified **140/140 passed, 0 failed, 0 skipped** across all 5 profiles on Gateway API v1.7.0 experimental in CI run [#46791587774](https://github.com/minkgw/minkgw/actions/runs/46791587774): `GATEWAY-HTTP` 40+60, `GATEWAY-GRPC` 17+11, `GATEWAY-TLS` 21+16, `GATEWAY-TCP` 20+10, `GATEWAY-UDP` 21+10).
- **Tier 2 (Optional follow-ups — new/graduated Standard extended features): up to 146/146 tests (+6 more)** — opt-in extended features that can be tackled independently after Tier 1. Estimated effort: **+2–4 engineering days**.

> **Channel note:** With `HTTPRouteRetryCodes`, `TLSRouteModeMixed`, and `BackendTLSPolicySANValidation` graduating in v1.7.0, every feature `minkgw` currently claims is now in the **Standard** channel. We keep installing `experimental-install.yaml` in CI/dev because the planned auth work (`docs/auth-design.md`) uses Experimental GEP-5224/GEP-1494 fields, while an upstream conformance report for v1.7.0 can be generated against either channel.

---

## Tier 1 Tasks (v1.7.0 Conformance Parity — 140 Tests)

### Task 1: Bump Toolchain, CRD Bundle, and Conformance Harness

Gateway API v1.7.0 raises the Go directive to `go 1.27.0`, updates Kubernetes dependencies to `v0.37.1`, and renames/replaces two feature constants that `minkgw` claims.

**Files to update:**
- `tests/conformance/go.mod` & `tests/conformance/go.sum`: bump `go 1.26.1` -> `go 1.27.0`, `sigs.k8s.io/gateway-api` and `sigs.k8s.io/gateway-api/conformance` `v1.6.2` -> `v1.7.0` (`go mod tidy`).
- `deploy/conformance/Dockerfile.runner`: bump `FROM golang:1.26-alpine AS builder` -> `FROM golang:1.27-alpine AS builder`.
- `mise.toml`: bump `go = "1.26"` -> `go = "1.27"`.
- `tests/conformance/conformance_test.go`:
  - Replace `features.SupportGatewayInfrastructurePropagation` with `features.SupportGatewayInfrastructure`.
  - Replace `features.SupportHTTPRouteRetry` with `features.SupportHTTPRouteRetryCodes`.
  - Update comments referencing `v1.6`.
- `deploy/helm/crds/listenerset.yaml`: refresh from `v1.7.0` `experimental-install.yaml` (includes GEP-5224 `filters` schema on `ListenerSet`).
- `Makefile`: bump `GATEWAY_API_VERSION ?= v1.7.0`; verify `K3S_IMAGE` (`v1.36.4-k3s1`) applies v1.7.0 experimental CRDs cleanly (especially `+k8s:immutable` / new CEL rules and `safe-upgrades` VAP), bumping to `v1.37.x` if required.
- `.github/workflows/conformance.yml` & `.github/workflows/release.yml`: bump `GATEWAY_API_VERSION` (and `K3S_VERSION` if bumped in `Makefile`).

**Acceptance criteria:**
- `make conformance-image` builds cleanly with Go 1.27 and `v1.7.0` modules.
- `make gateway-api-crds` applies `v1.7.0` `experimental-install.yaml` cleanly on k3s with 0 validation errors.

---

### Task 2: `BackendTLSPolicy` Ancestor Discovery for `GRPCRoute` and `TLSRoute`

**Tests unlocked:** `BackendTLSPolicyGRPCRoute` (new), `BackendTLSPolicyTLSRouteTerminate` (new, with Task 3).

**Current gap:**
- `crates/minkgw-controller/src/reconcilers/backend_tls_policy.rs` (`collect_ancestor_gateways`) only scans `store.http_routes`. It does not inspect `store.grpc_routes` or `store.tls_routes` (it only falls back to all same-namespace Gateways when `ancestors` is completely empty, which breaks whenever any `HTTPRoute` also targets the Service or across namespaces).
- `crates/minkgw-controller/src/triggers.rs` (`backend_tls_policies_for`) already subscribes to `Event::Route { backends, .. }`, so verify `grpc_route.rs` and `tls_route.rs` publish `Event::Route` with their backend Service keys on insert/update/delete.

**Work items:**
1. Extend `collect_ancestor_gateways` in `crates/minkgw-controller/src/reconcilers/backend_tls_policy.rs` to also scan `store.grpc_routes` (checking accepted `parent_refs` for rules referencing any target Service) and `store.tls_routes` (checking accepted `parent_refs` for `backend_refs` referencing any target Service).
2. Verify `grpc_route.rs` and `tls_route.rs` emit `Event::Route` with backend Service keys so `BackendTLSPolicy` status re-reconciles immediately when a `GRPCRoute` or `TLSRoute` attaches/detaches.
3. Verify dataplane gRPC + TLS origination in `crates/minkgw-dataplane/src/rama/client.rs` and `proxy.rs` (`TargetHttpVersion(Version::HTTP_2)` + `Protocol::HTTPS` ALPN `h2` + `BackendTlsInfo` CA/SNI/SAN verification) against `BackendTLSPolicyGRPCRoute` (valid policy, mismatched hostname, mismatched CA cert).
4. Add controller unit tests in `reconcilers/backend_tls_policy.rs` for `GRPCRoute` and `TLSRoute` ancestor discovery.

**Acceptance criteria:**
- `TestConformance/BackendTLSPolicyGRPCRoute` passes with 0 skips.

---

### Task 3: `BackendTLSPolicy` Re-encryption on `TLSRoute` Terminate Mode

**Test unlocked:** `BackendTLSPolicyTLSRouteTerminate` (new; `GatewayTLSConformanceProfile` now includes `BackendTLSPolicy` extended features).

**Current gaps:**
- `crates/minkgw-dataplane-core/src/l4_proxy.rs` (`handle_tls_terminate`) decrypts client TLS with `tokio_rustls::TlsAcceptor` and opens a plain TCP stream (`connect_upstream`), ignoring `BackendTLSPolicy`.
- `crates/minkgw-controller/src/compiler.rs` (line 956) currently skips any `BackendTLSPolicy` with `!policy.accepted`, and `crates/minkgw-dataplane-core/src/config_receiver.rs` (`build_backend_tls_map_from_proto`, lines 623–638) drops entries whose `ca_cert_pem` is empty or unparseable. Treating a missing map entry as "use plaintext" therefore conflates an **absent policy** with an **invalid policy** (such as a missing or corrupted CA ConfigMap), violating Gateway API's requirement that connections with an invalid `CACertificateRef` must fail rather than downgrade to plaintext.

**Work items:**
1. **Distinguish absent, valid, and invalid `BackendTLSPolicy` end-to-end and carry backend namespace:**
   - In `proto/minkgw/v1/config.proto`:
     - Add `string service_namespace = 6;` to `BackendGroup`.
     - Add `bool invalid = 4;` to `BackendTlsConfig`.
     - Add `string backend_namespace = 12;` to `TlsPassthroughRoute` (populated from `backend.namespace` in `compiler.rs`).
   - Bump `SCHEMA_VERSION` from `"1.0.0"` to `"2.0.0"` for this milestone in controller and dataplane (`is_schema_compatible` requires major version `"2"`, and `grpc_server.rs` rejects `1.x` dataplanes with `Code::FailedPrecondition`) so older `1.x` dataplanes cannot silently accept a snapshot and drop `BackendTlsConfig.invalid` as an unknown proto3 field. (The subsequent auth milestone allocates `"3.0.0"` so the two milestones can ship independently.) Do **not** use `Gateway` `Programmed=True` alone to judge rollout completion (`store::is_programmed_for` returns `true` as soon as *any* replica matches or is within `PROGRAMMED_GRACE`, while an older replica keeps serving its last good config). Wait for every per-Gateway dataplane `Deployment` rollout to complete and verify every Ready `EndpointSlice` endpoint belongs to a `2.0.0` pod before relying on `BackendTlsConfig.invalid` enforcement; do not roll back to `1.x` while an invalid `BackendTLSPolicy` is active (see [`docs/auth-design.md`](./auth-design.md#57-schema-compatibility-rollout--rollback-rules)).
   - In `crates/minkgw-controller/src/compiler.rs`, when resolving the winning `BackendTLSPolicy` for a target `(namespace, service, sectionName)`: if a policy targets that scope (and was not superseded by an older valid policy) but failed CA/reference resolution (`!accepted` due to `NoValidCACertificate` / unresolved CA refs), still emit `BackendTlsConfig { invalid: true, .. }` instead of omitting `backend_tls`. Update `scope_config` so `tls_passthrough_routes` wanted backends match by `(backend_namespace, backend_service, backend_port)`.
   - In `crates/minkgw-dataplane-core/src/router.rs` and `config_receiver.rs`, represent backend TLS policy entries with an explicit enum (`BackendTlsEntry::Valid(Arc<BackendTlsInfo>)` | `BackendTlsEntry::Invalid(Arc<str>)`) keyed by `(Arc<str> /* namespace */, Arc<str> /* name */, u16 /* port */)`, where absence from the map strictly means *no policy targets this backend*. Any `BackendTlsConfig` with `invalid == true`, empty `ca_cert_pem`, or unparseable PEM/DER certs maps to `BackendTlsEntry::Invalid`, never omitted.
2. **Share SAN verification & client TLS config in `minkgw-dataplane-core`:**
   - Move `SanCheckingVerifier` and `san_matches` from `crates/minkgw-dataplane/src/rama/tls.rs` into `crates/minkgw-dataplane-core/src/tls.rs` (both crates already depend on `rustls` and `x509-parser`).
   - Add a helper `build_backend_tls_client_config(info: &BackendTlsInfo, client_identity: Option<&ClientIdentity>) -> Result<Arc<rustls::ClientConfig>, ...>` in `minkgw-dataplane-core/src/tls.rs` (custom root store from `ca_cert_pem`, optional `SanCheckingVerifier` when `subject_alt_names` is non-empty, optional client cert from `Gateway.spec.tls.backend`).
3. **Plumb namespaced `BackendTlsEntry` and backend identity into `L4Config`:**
   - Key `L4Config.backend_tls` by `(Arc<str> /* namespace */, Arc<str> /* name */, u16 /* port */)` (reusing the exact same namespaced map built by `build_backend_tls_map_from_proto(&config.backends)`) and store optional `client_identity: Option<Arc<ClientIdentity>>` on `L4Config` in `crates/minkgw-dataplane-core/src/l4_proxy.rs`.
   - Carry the resolved `(backend_namespace, backend_service, backend_port)` identity on L4 TLS route entries and `MuxDecision::TlsTerminate` (and resolve `L4Config` endpoints + `BackendTlsEntry` by `(namespace, service, port)` so identically named Services in different namespaces stay isolated).
4. **Originate TLS or fail closed in `handle_tls_terminate` (and HTTP/gRPC proxy path):**
   - In `crates/minkgw-dataplane-core/src/l4_proxy.rs`:
     - `None` (no policy targets this `(namespace, service, port)`): keep existing plain TCP forwarding.
     - `Some(BackendTlsEntry::Valid(info))`: build/cache `tokio_rustls::TlsConnector`, run `connector.connect(ServerName::try_from(info.hostname)?, upstream_tcp).await?`, and proxy bidirectionally (`proxy_streams(tls_stream, upstream_tls)`).
     - `Some(BackendTlsEntry::Invalid(reason))`: log and fail/close the connection immediately without dialing plaintext.
   - Ensure the HTTP/gRPC path (`plan.rs` / `rama/proxy.rs`) also returns `502`/`500` on `BackendTlsEntry::Invalid` instead of downgrading to plaintext.
5. **Tests (covering policy states, multi-namespace disambiguation, and schema rollout):**
   - Unit tests in `compiler.rs`, `config_receiver.rs`, `grpc_server.rs`, and `l4_proxy.rs` covering:
     1. **Absent policy:** terminated TLS listener proxies plaintext TCP to backend.
     2. **Valid policy:** terminated TLS listener re-encrypts to backend TLS server with matching CA/hostname/SAN; mismatched hostname, untrusted CA, or SAN mismatch fails handshake.
     3. **Invalid / disappearing CA:** referenced CA ConfigMap missing, deleted after initial acceptance, or containing unparseable PEM -> emits `BackendTlsEntry::Invalid` and fails the connection closed without plaintext fallback.
     4. **Same-named Services in two namespaces:** two `TLSRoute` Terminate routes on the same Gateway targeting `ns-a/backend:8443` and `ns-b/backend:8443` with distinct `BackendTLSPolicy` configs (different CA/hostname) -> assert each route resolves and verifies against its own namespace's TLS policy and endpoints.
     5. **Old/new schema version compatibility (`1.0.0` vs. `2.0.0`):** a `1.0.0` dataplane rejects a `2.0.0` snapshot carrying `BackendTlsConfig.invalid` via `is_schema_compatible`; the `2.0.0` controller rejects `StreamConfig` from a `1.0.0` dataplane (`FailedPrecondition`) and accepts `2.0.0`.
     6. **Two-replica mixed rollout verification:** with 2 replicas where 1 pod runs `2.0.0` (Ready) and 1 old `1.0.0` pod is still Ready in the Service `EndpointSlice`, verify the rollout check stays **pending** (even though `Gateway` `is_programmed_for` already reports `true`) until every Ready endpoint belongs to a `2.0.0` pod.

**Acceptance criteria:**
- `TestConformance/BackendTLSPolicyTLSRouteTerminate` passes with 0 skips, and invalid `BackendTLSPolicy` states never silently downgrade to plaintext.

---

### Task 4: Support 253-Character Gateway Names (`GatewayNameMaximumLength`)

**Test unlocked:** `GatewayNameMaximumLength` (new Core test).

**Current gap:**
- `crates/minkgw-controller/src/reconcilers/provisioner.rs`:
  - `object_name(&gw.name, &gw.uid)` already truncates to <= 63 chars, **but** `common_labels` and `pod_selector` write `gw.name.clone()` verbatim into `gateway.minkgw.dev/name` (`LABEL_GATEWAY_NAME`) and `gateway.networking.k8s.io/gateway-name` (`LABEL_GATEWAY_API_NAME`).
  - Kubernetes rejects any label value > 63 chars (`422 Invalid`), causing provisioning to fail.
- `crates/minkgw-controller/src/reconcilers/gateway.rs` (lines 1191–1194): provisioning runs *before* `api.patch_status` and returns `Err(e.into())`, so `Gateway.status.conditions` never updates `observedGeneration`.
- `crates/minkgw-controller/src/main.rs` (lines 154–163): the `EndpointSlice` watcher extracts `LABEL_GATEWAY_NAME` verbatim to construct `ObjectRef::new(name).within(ns)`.

**Work items:**
1. Add a deterministic label-value helper `label_gateway_name(name: &str) -> String` in `provisioner.rs`:
   - If `name.len() <= 63`, return `name.to_string()` unchanged (preserves compatibility with existing label lookups and `GatewayInfrastructureMetadata` tests).
   - If `name.len() > 63`, truncate and append a deterministic short hash (e.g., `<first 54 chars trimmed of trailing '-'>-<8-char hex hash>`, ensuring <= 63 chars and valid DNS label/alphanumeric end).
   - *As implemented:* names > 63 chars encode label values as `<first <=46 chars>_<16-hex FNV-1a-64>` (prefixed with `gw_` if the sanitized prefix is empty), while provisioned object names use `minkgw-<name>-<first 8 alnum chars of uid>` truncated to 63 chars (with RFC 1035 DNS-label sanitization for Services).
2. Use `label_gateway_name(&gw.name)` for `LABEL_GATEWAY_NAME` and `LABEL_GATEWAY_API_NAME` in `common_labels` and `pod_selector`.
3. Update the `EndpointSlice` watch mapper in `crates/minkgw-controller/src/main.rs`: match `(label_name, ns)` against `gw_reader.state()` by checking `gw.name == label_name || label_gateway_name(&gw.name) == label_name` (or fallback directly when `<= 63` chars) so >63-char Gateways still re-reconcile on EndpointSlice changes.
4. Keep `GATEWAY_NAME` env var on the dataplane Deployment as the full untruncated `gw.name` so `scope_config` and gRPC `ConfigRequest` continue to match the exact `Gateway` name.
5. Add unit tests in `provisioner.rs` covering 63-char and 253-char Gateway names (validating every generated `Deployment`, `Service`, `PDB`, and `Secret` metadata label is <= 63 chars and matches Kubernetes label regex).

**Acceptance criteria:**
- `TestConformance/GatewayNameMaximumLength` passes (status conditions reach latest `observedGeneration`, and per-Gateway resources provision cleanly without 422 errors).

---

### Task 5: Preserve Foreign Status Conditions on `Gateway` & `Listener`

**Tests unlocked:** `GatewayPreserveForeignConditions` (new Core provisional), `HTTPRoutePreserveForeignStatus` (new Core provisional), `BackendTLSPolicyPreserveForeignStatus` (new Extended provisional).

**Current gap:**
- `crates/minkgw-controller/src/reconcilers/gateway.rs` (lines 1243–1270): `all_current_conditions` collects *every* condition on `gw.status.conditions` and `gw.status.listeners[].conditions` (including foreign condition types like `conformance.gateway.networking.k8s.io/StaleCondition`) and diffs against `all_desired_conditions` (which only contains `minkgw`'s own condition types).
- Result: `conditions_equal` returns `false` on every reconcile, causing an infinite status-patch loop whenever a foreign condition exists.
- Also verify whether Server-Side Apply (`Patch::Apply("minkgw").force()`) on `Gateway`, `HTTPRoute` (`merge_route_parents`), and `BackendTLSPolicy` preserves foreign entries' exact `lastTransitionTime` without modification.

**Work items:**
1. In `crates/minkgw-controller/src/reconcilers/gateway.rs`, define the exact sets of condition types owned by `minkgw`:
   - Gateway level: `Accepted`, `Programmed`, `ResolvedRefs`, `InsecureFrontendValidationMode`.
   - Listener level: `Accepted`, `Programmed`, `Conflicted`, `ResolvedRefs`.
2. Filter `all_current_conditions` to only owned condition types before comparing with `all_desired_conditions`.
3. Confirm SSA behavior on `Gateway` (`status.conditions` and `status.listeners[].conditions` both have `x-kubernetes-list-type: map` keyed by `type`), and verify `merge_route_parents` (`status.rs`) and `build_status_payload` (`reconcilers/backend_tls_policy.rs`) preserve foreign `lastTransitionTime` verbatim (RFC3339 second-precision round-trip).
4. Add unit tests in `reconcilers/gateway.rs` asserting foreign conditions on Gateway and Listener status do not trigger spurious status diffs.

**Acceptance criteria:**
- `GatewayPreserveForeignConditions`, `HTTPRoutePreserveForeignStatus`, and `BackendTLSPolicyPreserveForeignStatus` all pass with 0 skips and no reconcile loop.

---

### Task 6: Verify Existing-Behavior v1.7.0 Tests

Verify the remaining new/modified tests that are expected to pass with `minkgw`'s current implementation:
- `GatewaySecretMissingReferenceGrant` (cross-ns nonexistent Secret without grant -> `RefNotPermitted`; already ordered before Secret lookup in `reconcilers/gateway.rs`).
- `HTTPRouteRetry` (new `attempts: 0` test cases; `http_route.rs` preserves `Some(0)` and defaults `None` -> `1`, `rama/proxy.rs` skips retries when `max_retries == 0`).
- `HTTPRouteRetryWithRequestTimeout` & `HTTPRouteRetryWithBackendTimeout` (provisional; `rama/proxy.rs` already shares `overall_deadline` across retries and applies `backend_request_timeout` per attempt).
- `HTTPRouteRuleOrder` (identical matches -> first rule wins; invalid backend in first rule -> `500`, must not fall through to second rule).
- `GRPCRouteMultipleGateways` (shared and dedicated gRPC routes across multiple Gateways).
- `UDPRoute` (migrated upstream from CoreDNS port 53 to `udp-echo` port 8080) and `TCPRoute` (`v1alpha2` -> `v1` manifests).
- `RouteMustHaveParents` stricter `observedGeneration` assertion across all route kinds.

Fix any edge case uncovered during live k3s execution (watch `HTTPRouteRuleOrder`'s invalid-first-rule case closely).

---

### Task 7: Full In-Cluster Run, Report Guardrails, and Docs Refresh

**Work items:**
1. Run full in-cluster conformance suite (`make conformance-image && make conformance-run`) on k3s and verify **140/140 passed, 0 failed, 0 skipped**.
2. Update `deploy/conformance/extract-report.py`:
   - `EXPECTED_GATEWAY_API_VERSION = "v1.7.0"`
   - Update `EXPECTED_PROFILES` core/extended pass counts from the verified v1.7.0 report.
   - Update `EXPECTED_CASES` (130 -> 140 cases):
     - **Rename** `GatewayInfrastructure` -> `GatewayInfrastructureMetadata`.
     - **Add** the 10 new test names:
       - `BackendTLSPolicyGRPCRoute`
       - `BackendTLSPolicyPreserveForeignStatus`
       - `BackendTLSPolicyTLSRouteTerminate`
       - `GRPCRouteMultipleGateways`
       - `GatewayNameMaximumLength`
       - `GatewayPreserveForeignConditions`
       - `HTTPRoutePreserveForeignStatus`
       - `HTTPRouteRetryWithBackendTimeout`
       - `HTTPRouteRetryWithRequestTimeout`
       - `HTTPRouteRuleOrder`
     - Verify the live run's passed-name set matches `EXPECTED_CASES` exactly (no missing or unexpected case names).
3. Run `python3 .github/scripts/test_conformance_scripts.py -v` and verify CI `conformance.yml` passes end-to-end.
4. Update `README.md` (badge & conformance table), `docs/compliance-matrix.md` (flip planned Tier 1 rows to Supported with updated v1.7.0 date/counts), and `docs/deployment.md`.

---

## Tier 2 Optional Follow-Ups (New Standard Extended Features — +6 Tests)

These are **not required** for a v1.7.0 conformance badge or upstream `Conformant` status, and can be delivered as separate follow-up PRs:

| Feature | Tests | Effort | Implementation Notes |
|---|---|---|---|
| `GRPCRouteRequestHeaderModifier` | +1 | ~0.5 day | Wire `GRPCRouteRule.filters` (`RequestHeaderModifier`) in `gateway_types.rs`, `reconcilers/grpc_route.rs` (currently `filters: vec![]`), `store.rs`, and `compiler.rs`. Dataplane already applies `plan.request_headers` to gRPC requests. |
| `HTTPRouteRetryConnectionError` | +1 | ~0.5–1 day | Graduated to Standard in v1.7.0. `rama/proxy.rs` already retries `AttemptError::Connect`; extend to safely retry TCP connection resets (`AttemptError::Exchange` on reset before response bytes) for retry-configured routes. |
| `HTTPRouteBackendURLRewrite` | +1 (provisional) | ~0.5–1 day | Add `optional URLRewriteFilter url_rewrite = 5` to `WeightedBackend` in `proto/minkgw/v1/config.proto`, parse `URLRewrite` in `http_route.rs` backendRef filters, and apply per-backend rewrite in `plan.rs` / `rama/proxy.rs`. |
| `GatewayRouteHostnameIntersectionPrecedence` | +3 (HTTP, gRPC, TLS) | ~1–1.5 days | **High priority for future releases:** upstream notes this is expected to move to Core conformance soon. Track original route hostname specificity alongside intersected hostname in `compiler.rs`, `router.rs`, and `l4_proxy.rs`. |

---

## Optional: Upstream Conformance Report Submission (`kubernetes-sigs/gateway-api`)

Once Tier 1 passes on a tagged `minkgw` release (e.g., `v0.4.2`), open a PR to `kubernetes-sigs/gateway-api` adding:
1. `conformance/list/implementations/minkgw-minkgw/details.yaml` (`ImplementationListDetails` matching `organization: minkgw`, `project: minkgw`).
2. `conformance/reports/v1.7/minkgw-minkgw/README.md` (table of contents + reproduction steps) and `<channel>-<release-tag>-default-report.yaml` generated unmodified by the conformance suite.
