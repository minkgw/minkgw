# Authentication Implementation Task Plan (GEP-5224 + GEP-1494)

This plan implements the architecture specified in [`docs/auth-design.md`](./auth-design.md): Gateway/Listener-level pre-routing `ExternalAuth` (**GEP-5224**) and `HTTPRoute`-level post-routing `ExternalAuth` (**GEP-1494**) using the **Envoy `ext_authz` v3 gRPC protocol**.

**Prerequisites:** Tasks 1 and 3 of [`docs/conformance-1.7-task-plan.md`](./conformance-1.7-task-plan.md) — Task 1 for Gateway API `v1.7.0` experimental CRDs (and `deploy/helm/crds/listenerset.yaml` updated with `Listener.filters`), and Task 3 for `BackendGroup.service_namespace`, `BackendTlsConfig.invalid`, the shared three-state `BackendTlsEntry` / TLS client builder in `minkgw-dataplane-core`, and schema `"2.0.0"` (which Task 1.2 builds upon for `"3.0.0"`).

**Estimated total effort:** ~4–5 engineering days (Phases 1–4 + Phase 6), plus ~1–2 days if optional Phase 5 (HTTP forward-auth protocol) is included.

---

## Phase 1: Vendored Envoy `ext_authz` v3 Protos & Internal Config Proto (~0.5–1 day)

### Task 1.1: Vendor minimal Envoy `ext_authz` v3 protos in `proto/`
- Add the self-contained Envoy v3 proto subset under `proto/envoy/` and `proto/google/rpc/`:
  - `proto/envoy/service/auth/v3/external_auth.proto`
  - `proto/envoy/service/auth/v3/attribute_context.proto`
  - `proto/envoy/config/core/v3/base.proto` (minimal `HeaderValue`, `HeaderValueOption`, `HeaderAppendAction`)
  - `proto/envoy/config/core/v3/address.proto` (minimal `Address`, `SocketAddress`)
  - `proto/envoy/type/v3/http_status.proto`
  - `proto/google/rpc/status.proto`
- Update `crates/minkgw-types/build.rs` to compile the `external_auth.proto` graph with `tonic_prost_build` (both client and server stubs, mirroring OTLP) and emit `cargo:rerun-if-changed` directives.
- Export generated modules from `crates/minkgw-types/src/lib.rs` (e.g., `pub mod envoy { ... }`).

### Task 1.2: Extend `proto/minkgw/v1/config.proto` & Bump `SCHEMA_VERSION` to `"3.0.0"`
- Add `message ExternalAuthConfig` (protocol, `service_namespace`, `service_name`, `port`, `allowed_request_headers`, `allowed_response_headers`, `http_path_prefix`, `forward_body_max_size`, `fail_closed_invalid`).
- Reuse `BackendGroup.service_namespace = 6` and `BackendTlsConfig.invalid = 4` (introduced in [`docs/conformance-1.7-task-plan.md`](./conformance-1.7-task-plan.md) Task 3 under schema `"2.0.0"`).
- Add `repeated ExternalAuthConfig external_auth_filters = 9;` to `message Listener`.
- Add `repeated ExternalAuthConfig external_auth_filters = 45;` to `message RouteConfig` (after reserved `36..44`).
- Bump `SCHEMA_VERSION` from `"2.0.0"` to `"3.0.0"` across controller and dataplane (`is_schema_compatible` requires major `"3"`, and `crates/minkgw-controller/src/grpc_server.rs` rejects `StreamConfig` from both `1.x` and TLS-only `2.0.0` dataplanes with `Code::FailedPrecondition`) so older dataplanes — including a `2.0.0` TLS-conformance-only dataplane — can never silently ignore `external_auth_filters` during a rolling upgrade.
- Verify `cargo test -p minkgw-types` compiles cleanly.

---

## Phase 2: Controller CRD Types, Reconciliation, and Compilation (~1–1.5 days)

### Task 2.1: Add Gateway API v1.7.0 `ExternalAuth` & `ListenerFilters` CRD structs
- In `crates/minkgw-controller/src/gateway_types.rs`:
  - Define `ListenerFilters { #[serde(default)] pub requests: Vec<ListenerFilter> }` once and attach `filters: Option<ListenerFilters>` to `Listener` (shared by both `Gateway` and `ListenerSet`, matching the v1.7.0 `filters.requests` schema).
  - Define `ListenerFilter` (`type`, `external_auth`, `extension_ref`).
  - Define `HTTPExternalAuthFilter`, `GRPCAuthConfig`, `HTTPAuthConfig`, `ForwardBodyConfig` (`max_size: Option<i32>`).
  - Add `HTTPRouteFilterCRD::ExternalAuth { external_auth: HTTPExternalAuthFilter }` (leaving `HTTPRouteRule.filters` as a flat `Vec<HTTPRouteFilterCRD>`).
  - Validate sample `Gateway` and `ListenerSet` YAML manifests using `filters.requests` against the released Gateway API `v1.7.0` experimental CRD schemas (both serde deserialization unit tests and `kubectl apply --dry-run=server`).
- In `crates/minkgw-controller/src/store.rs`:
  - Add `ExternalAuthFilterState` (carrying `service_namespace`, `service_name`, `port`, and filter options) and attach `Vec<ExternalAuthFilterState>` to `ListenerState` and `HTTPFilterState::ExternalAuth(...)`.

### Task 2.2: Validate filters in `Gateway`, `ListenerSet`, and `HTTPRoute` reconcilers
- In `crates/minkgw-controller/src/reconcilers/gateway.rs` and `listener_set.rs`:
  - Read `listener.filters.as_ref().map(|f| f.requests.as_slice()).unwrap_or(&[])`.
  - Reject `filters` on non-HTTP/HTTPS listeners (`Accepted=False/InvalidListenerFilter`).
  - Reject `ExtensionRef` listener filters until supported (`ResolvedRefs=False/InvalidListenerFilterRef`) and record a fail-closed filter entry.
  - Validate `ExternalAuth.backendRef` (core `Service`, valid port, cross-namespace `ReferenceGrant` with `from.kind = "Gateway"` or `"ListenerSet"`). On failure set `ResolvedRefs=False` (`RefNotPermitted`, `BackendNotFound`, or `InvalidKind`) and record `fail_closed_invalid = true` so an invalid filter is never silently bypassed.
  - Reject unsupported `ExternalAuth.protocol` (e.g., `HTTP` if Phase 5 is not yet enabled) with `Accepted=False/UnsupportedValue` and `fail_closed_invalid = true`.
- In `crates/minkgw-controller/src/reconcilers/http_route.rs`:
  - Parse `HTTPRouteFilterCRD::ExternalAuth` with the same `backendRef` + `ReferenceGrant` (`from.kind = "HTTPRoute"`) validation and fail-closed sentinel behavior.
- In `crates/minkgw-controller/src/triggers.rs`:
  - Ensure `ReferenceGrant` and `Service` events referencing an `ExternalAuth` backend trigger re-reconciliation of the owning `Gateway`, `ListenerSet`, or `HTTPRoute`.

### Task 2.3: Compile `ExternalAuth` backends and filters in `compiler.rs`
- In `crates/minkgw-controller/src/compiler.rs`:
  - Populate `Listener.external_auth_filters` (preserving `filters.requests` order for GEP-5224) and `RouteConfig.external_auth_filters` (for GEP-1494), including `service_namespace`.
  - Insert every valid `ExternalAuth` `backendRef` as a `ServiceKey { namespace, name, port }` into `backend_keys` and emit `BackendGroup.service_namespace = key.namespace`.
  - Ensure `BackendTLSPolicy` compilation emits `BackendTlsConfig { invalid: true, .. }` when a policy targeting that `(namespace, service, sectionName)` failed CA/ref validation rather than silently omitting it.
  - Update `scope_config` so `wanted` backend keys match by `(service_namespace, service_name, port)` for `ExternalAuth` backends, keeping identically named Services in different namespaces isolated.
  - Re-verify cross-namespace `ReferenceGrant` at compile time (matching existing `HTTPRoute` backend revocation semantics: a revoked grant flips the compiled filter to `fail_closed_invalid = true`).
- Add unit tests in `gateway.rs`, `listener_set.rs`, `http_route.rs`, `triggers.rs`, and `compiler.rs`, including:
  - Identically named auth Services in two namespaces (`ns-a/identity-bridge:9001` and `ns-b/identity-bridge:9001`) with distinct endpoints and `BackendTLSPolicy` configs — asserting `compile_config` and `scope_config` pair the authorized Service's namespace, endpoints, and TLS policy without cross-namespace bleed.
  - Absent vs. valid vs. invalid `BackendTLSPolicy` targeting an auth Service.

---

## Phase 3: Dataplane `ext_authz` Client & Pre-Routing Listener Execution (~1.5–2 days)

### Task 3.1: Build `ext_authz` v3 gRPC client in `minkgw-dataplane-core`
- Create `crates/minkgw-dataplane-core/src/ext_authz.rs`:
  - Define `ExternalAuthFilter` runtime struct (keyed by `(Arc<str> /* namespace */, Arc<str> /* name */, u16 /* port */)`) and `AuthDecision` enum (`Allow { request_mutations, response_headers_to_add }`, `Deny(Reply)`).
  - Implement `ExtAuthzClient` managing a `DashMap<(SocketAddr, u64), tonic::transport::Channel>` pool with bounded timeout (`MINKGW_EXT_AUTHZ_TIMEOUT_MS`, default `5000` ms).
  - Resolve backend TLS via the shared three-state `BackendTlsEntry` (`Absent` -> plaintext HTTP/2; `Valid(info)` -> TLS using `minkgw-dataplane-core/src/tls.rs` + optional `ClientIdentity`; `Invalid(reason)` -> **fail closed** immediately with `502`/`500`, never dialing plaintext).
  - Implement `CheckRequest` construction (`AttributeContext`: `request.time`, `request.http.*`, `source.address`, `destination.address`, `tls_session.sni`, header allow-list filtering, optional `raw_body`).
  - Implement `CheckResponse` handling:
    - `status.code == 0` (`Ok`): translate `OkHttpResponse.headers` (respecting `append_action` and blocking `Host`/`:authority` mutations in pre-routing mode), `headers_to_remove`, and `response_headers_to_add` (preserving multi-value `Set-Cookie`).
    - `status.code != 0` (`Denied`): build `Reply` from `DeniedHttpResponse` (`status`, all headers including repeated `Set-Cookie`/`Location`/`WWW-Authenticate`/`grpc-status`, and `body`; default `403` if status omitted).
    - Fail-closed mapping on `fail_closed_invalid`, `BackendTlsEntry::Invalid`, empty endpoint pool (`500`), timeout (`504`), or RPC/transport error (`502`/`403`).
- Add Prometheus metrics (`minkgw_ext_authz_requests_total`, `minkgw_ext_authz_duration_seconds`) in `crates/minkgw-dataplane-core/src/metrics.rs` and propagate OTel `traceparent` in outgoing gRPC metadata.

### Task 3.2: Plumb namespaced auth backends and `Listener.external_auth_filters` into `ProxySnapshot`
- In `crates/minkgw-dataplane-core/src/router.rs` and `config_receiver.rs`:
  - Index namespaced backend pools and `BackendTlsEntry` values by `(Arc<str> /* namespace */, Arc<str> /* name */, u16 /* port */)` in `ProxySnapshot` for `ExtAuthzClient` lookups.
  - Store `external_auth_filters: Arc<Vec<ExternalAuthFilter>>` on `ListenerBucket` (from `Listener.external_auth_filters`) and on `PathRoute` (from `RouteConfig.external_auth_filters`).
  - Ensure `ListenerBucket` is created even for listeners that currently have zero attached routes if they carry `external_auth_filters` (so unauthenticated requests never bypass to a 404 without auth when required, or follow GEP-5224 listener selection rules consistently).

### Task 3.3: Split Listener Resolution + 421 Check and Wire Pre-Routing Hook
- In `crates/minkgw-dataplane-core/src/plan.rs`:
  - Extract `resolve_listener(snap, local_port, socket_is_tls, sni, host)` performing the `421 Misdirected Request` check and returning the selected `&ListenerBucket` (or `Reply::empty(421)`).
  - Allow `plan_request` to accept the already-resolved listener bucket and mutated request headers so listener matching is never re-run after pre-routing filters (enforcing GEP-5224 Listener Match Invariance).
- In `crates/minkgw-dataplane/src/rama/proxy.rs`:
  - Hold an `Arc<ExtAuthzClient>` on `ProxyService`.
  - In `ProxyService::handle`:
    1. Call `resolve_listener` (return `421` immediately on SNI/Host mismatch).
    2. If the selected listener has `external_auth_filters`:
       - Handle optional `forwardBody` buffering (reject `> max_size` with `413` before calling auth).
       - Run filters in strict list order; short-circuit immediately on `AuthDecision::Deny(reply)`.
       - Apply allowed request header mutations (`headers`, `headers_to_remove`, forbidding `Host`/`:authority` changes) to the request before calling `plan_request`.
       - Accumulate `response_headers_to_add` to append onto the final downstream response.
    3. Call `plan_request` and `forward` (passing any already-buffered body bytes so upstream forwarding/retries don't double-read).
    4. Attach accumulated `response_headers_to_add` onto the downstream response (preserving repeated `Set-Cookie` headers).

---

## Phase 4: Post-Routing `HTTPRoute` `ExternalAuth` Execution (~0.5 day)

- Extend `Forward` in `crates/minkgw-dataplane-core/src/plan.rs` with `external_auth_filters: Arc<Vec<ExternalAuthFilter>>`.
- In `ProxyService::forward` (`crates/minkgw-dataplane/src/rama/proxy.rs`), run route-level `external_auth_filters` via the shared `ExtAuthzClient` before upstream dispatch, applying `OkHttpResponse` mutations and `response_headers_to_add` identically to Phase 3.
- Ensure body buffering coordinates cleanly when both `forwardBody` and route retries are configured (buffer once up to `max(forwardBody.maxSize, RETRY_BUFFER_MAX)` when applicable, enforcing `forwardBody.maxSize` strictly).

---

## Phase 5 (Optional): HTTP `ExternalAuth` Protocol Variant (`protocol: HTTP`) (~1–2 days)

Implement only if HTTP forward-auth backends (e.g., `oauth2-proxy`/`Authelia` HTTP mode) are needed alongside Envoy gRPC `ext_authz`:
- Enable `protocol: HTTP` in controller validation (`gateway.rs`, `listener_set.rs`, `http_route.rs`).
- Implement HTTP callout path in `ProxyService` using existing `client::Upstream` (mandatory headers `Host`, `Method`, `Path` with `http.path` prefix, `Content-Length`, `Authorization`, plus `http.allowedHeaders`; copy `http.allowedResponseHeaders` onto upstream request on `200`, pass through non-`200` verbatim).

---

## Phase 6: Testing, Identity Bridge Verification & Docs (~0.5–1 day)

### Task 6.1: In-process Mock `Authorization` gRPC Server Test Suite
Add comprehensive integration tests in `minkgw-dataplane` / `minkgw-dataplane-core` using the generated `AuthorizationServer` trait:
1. **OIDC browser redirect flow:** unauthenticated request -> mock bridge returns `302` + `Location` + multiple `Set-Cookie` headers -> client receives all headers verbatim; backend is never called.
2. **OIDC silent refresh on `200 OK`:** authenticated request -> bridge returns `OkHttpResponse` with `headers` (`X-Auth-User`, `X-Auth-Groups`) + `headers_to_remove` (`Cookie` or spoofed header) + `response_headers_to_add` (`Set-Cookie`) -> backend sees injected headers, client receives refreshed `Set-Cookie`.
3. **WIF API flow (HTTP & gRPC):** missing/invalid Bearer token -> `401` + `WWW-Authenticate` (and gRPC `UNAUTHENTICATED` / `grpc-status`); valid token -> allowed with identity headers.
4. **Pre-routing identity-based routing:** `ExternalAuth` injects `X-Tenant: beta` -> `HTTPRoute` header match routes to `beta` backend.
5. **SNI / `421` bypass prevention:** TLS SNI selects unprotected listener (`auth.example.com`), HTTP `Host` targets protected listener (`api.example.com`) -> `421` returned before auth or routing.
6. **Listener Match Invariance:** pre-routing `OkHttpResponse` attempts to overwrite `Host` -> ignored; original listener remains bound.
7. **Fail-closed guarantees:** unreachable bridge (`502`), slow bridge exceeding timeout (`504`), missing endpoints (`500`), invalid `ReferenceGrant` sentinel (`403`/`500`) — backend never receives traffic.
8. **`forwardBody` cap:** body <= `maxSize` forwarded in `raw_body` and replayed to upstream; body > `maxSize` rejected with `413`.
9. **Namespaced backend disambiguation:** identically named Services in two namespaces (`ns-a/identity-bridge:9001` and `ns-b/identity-bridge:9001`) with distinct endpoints and `BackendTLSPolicy` configs -> assert the authorized namespace's endpoints and TLS policy are selected.
10. **`BackendTLSPolicy` three-state matrix to bridge:**
    - **Absent policy:** plaintext gRPC callout succeeds.
    - **Valid policy:** TLS gRPC callout validates bridge cert against configured CA/hostname/SANs and succeeds; hostname/CA mismatch fails closed.
    - **Invalid / disappearing CA:** referenced CA ConfigMap deleted or unparseable -> `BackendTlsEntry::Invalid` fails the request closed without dialing plaintext.
11. **Multi-version dataplane schema compatibility (`1.0.0` & TLS-only `2.0.0` -> Auth `3.0.0`):**
    - Both a `1.0.0` dataplane and a TLS-only `2.0.0` dataplane reject a `3.0.0` `CompiledConfig` carrying `external_auth_filters` via `is_schema_compatible` (never serving without auth).
    - The `3.0.0` auth controller rejects `StreamConfig` from both `1.0.0` and `2.0.0` dataplanes (`Code::FailedPrecondition`) and accepts a `3.0.0` dataplane.
12. **Two-replica mixed rollout verification:**
    - With a 2-replica per-Gateway Deployment where 1 pod runs `3.0.0` (Ready) and 1 old `2.0.0` (or `1.0.0`) pod is still Ready in the Service `EndpointSlice`, verify the rollout check stays **pending** (even though `Gateway` `is_programmed_for` already reports `true`) until every Ready endpoint belongs to a `3.0.0` pod.

### Task 6.2: Live k3s Verification with Identity Bridge & Docs Update
- Validate `Gateway` and `ListenerSet` manifests using `filters.requests` against the live v1.7.0 experimental CRDs.
- Deploy `minkgw` + identity bridge on k3s with `auth.example.com` (unprotected) and `*.example.com` (protected via `listeners[].filters.requests`), verifying real browser OIDC login, cookie refresh, and WIF API calls over both `HTTPRoute` and `GRPCRoute`.
- Update `docs/compliance-matrix.md` and `docs/architecture.md` once implemented and verified.
