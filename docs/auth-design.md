# minkgw Authentication & Authorization Design (GEP-5224 + GEP-1494)

## 1. Context & Goals

`minkgw` needs authentication and authorization support for clusters where:
- **OIDC browser login flows** (session cookies, 302 redirects to IdP, callback token exchange, silent cookie refresh) and **Workload Identity Federation (WIF)** for APIs are already implemented in a separate **identity bridge** speaking the **Envoy `ext_authz` v3 gRPC protocol** (`envoy.service.auth.v3.Authorization/Check`).
- Platform administrators need **cluster-wide / SNI-scoped auth enforcement** that application teams cannot bypass when creating `HTTPRoute` or `GRPCRoute` resources.
- `minkgw` preserves its core design principle: **standard Gateway API resources, no custom CRDs**.

### Goals
1. Enforce authentication/authorization at the **Gateway / ListenerSet listener level** before routing via **GEP-5224** (`listeners[].filters.requests` with `type: ExternalAuth`, introduced in Gateway API v1.7.0 Experimental), covering both **`HTTPRoute`** and **`GRPCRoute`**.
2. Support per-route `ExternalAuth` on **`HTTPRoute`** via **GEP-1494** (`HTTPRouteRule.filters` with `type: ExternalAuth`) using the exact same dataplane evaluator.
3. Speak **Envoy `ext_authz` v3 gRPC** (`protocol: GRPC`) natively, with full support for OIDC browser flows (`302` + `Location` + `Set-Cookie`, `OkHttpResponse.response_headers_to_add` for silent cookie refresh) and WIF API flows (`Authorization` bearer validation, `401` + `WWW-Authenticate`, upstream identity header injection).
4. Enforce **fail-closed** security semantics and preserve **SNI/Host `421` misdirected-request isolation** so auth listeners cannot be bypassed via HTTP/2 connection coalescing.

### Non-Goals (for Initial Implementation)
- Custom auth CRDs (e.g., `AuthPolicy`, `JWTAuthPolicy`).
- In-proxy JWT/JWKS verification, OIDC client state management, or Basic/API-key auth inside `minkgw-dataplane`.
- L4 `TLSRoute` passthrough, `TCPRoute`, or `UDPRoute` auth (GEP-5224 restricts `Listener.filters` to `HTTP` and `HTTPS` listeners via CRD CEL validation).
- `dynamic_metadata` propagation from `CheckResponse` (Envoy-specific internal filter metadata).

---

## 2. Architectural Decision: GEP-5224 + GEP-1494 vs. Custom Policy CRD

| Criterion | GEP-5224 + GEP-1494 (`ExternalAuth`) | Custom Policy CRD (GEP-713) |
|---|---|---|
| Custom CRDs to install/maintain | **None** (uses Gateway API v1.7.0 Experimental CRDs) | New CRD + schema versioning + RBAC + upgrade lifecycle |
| Cluster-wide / SNI enforcement | **Yes** (`Gateway.spec.listeners[].filters.requests`, admin-owned) | Yes (targets `Gateway` / `Listener`) |
| Covers both `HTTPRoute` and `GRPCRoute` | **Yes** at listener level (`GRPCRoute` has no route-level `ExternalAuth` in v1.7.0; per-method rules can live in the identity bridge via `:path`) | Yes (both listener and route level) |
| Matches existing Envoy `ext_authz` bridge | **Exact protocol match** (`protocol: GRPC` specifies `envoy.service.auth.v3`) | Would duplicate the same config fields in a vendor CRD |
| Reuses `BackendTLSPolicy` & `ReferenceGrant` | **Yes**, natively on `backendRef` | Must be wired explicitly |
| Latency / operational footprint | One in-cluster gRPC callout to the identity bridge | Same for `ext_authz`; only faster if doing in-proxy JWT/JWKS |

**Decision:** Implement **GEP-5224 (`listeners[].filters.requests` `ExternalAuth`) + GEP-1494 (`HTTPRouteRule.filters` `ExternalAuth`)** with **Envoy gRPC `ext_authz` v3** first.

**Triggers to revisit a custom CRD later:**
1. A hard requirement for **zero-hop, in-proxy JWT/JWKS validation** without an external auth service.
2. Deployment targets that forbid Gateway API Experimental CRDs (`standard-install.yaml` only) before GEP-1494/GEP-5224 graduate to Standard.
3. A requirement for declarative per-`GRPCRouteRule` auth toggles in Kubernetes YAML (in which case a small `ExtensionRef` target or GEP-713 policy can plug into the same dataplane auth stage).

---

## 3. Request Pipeline & SNI Enforcement

### 3.1 Listener-Scoped SNI Enforcement Model

On port `443` (`HTTPS`), Gateway API selects listeners by SNI and hostname. Platform admins separate protected traffic from public/callback endpoints at the listener boundary. Note that on both `Gateway` and `ListenerSet`, `filters` is a container object (`ListenerFilters`) whose ordered list lives under `filters.requests` (whereas `HTTPRouteRule.filters` remains a flat list):

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: prod-gateway
  namespace: gateway-system
spec:
  gatewayClassName: minkgw
  listeners:
    # Unprotected listener for OIDC login/callback (breaks redirect loops cleanly)
    - name: auth
      protocol: HTTPS
      port: 443
      hostname: auth.example.com
      tls:
        mode: Terminate
        certificateRefs: [{ name: wildcard-example-tls }]
    # Protected listener: every HTTPRoute and GRPCRoute attached here is gated pre-routing
    - name: apps
      protocol: HTTPS
      port: 443
      hostname: "*.example.com"
      tls:
        mode: Terminate
        certificateRefs: [{ name: wildcard-example-tls }]
      filters:
        requests:
          - type: ExternalAuth
            externalAuth:
              protocol: GRPC
              backendRef:
                name: identity-bridge
                namespace: auth-system
                port: 9001
              grpc:
                allowedHeaders: [] # empty => forward all request headers (Cookie, Authorization, etc.)
```

Because `auth.example.com` is an exact hostname match, it wins over `*.example.com` per `GatewayHTTPListenerIsolation` without requiring bypass rules inside the protected listener.

### 3.2 Request Lifecycle & Ordering Guarantee

```mermaid
sequenceDiagram
    participant C as Client (Browser / API)
    participant P as ProxyService (Rama)
    participant B as Identity Bridge (ext_authz v3)
    participant U as Upstream Backend

    C->>P: HTTPS/HTTP2 request (SNI + Host + Headers)
    Note over P: 1. Resolve listener by (port, SNI, Host)<br/>2. Enforce 421 Misdirected Request FIRST
    alt SNI listener != Host listener
        P-->>C: 421 Misdirected Request
    end
    Note over P: 3. Pre-Routing Phase (GEP-5224 listeners[].filters.requests, strict order)
    P->>B: gRPC Authorization/Check (CheckRequest)
    alt Denied (code != OK) or Error/Timeout
        B-->>P: DeniedHttpResponse (302+Location+Set-Cookie / 401 / 403)
        P-->>C: Pass through DeniedHttpResponse (or 500/403 fail-closed)
    else Allowed (code == OK)
        B-->>P: OkHttpResponse (headers, headers_to_remove, response_headers_to_add)
        Note over P: Apply request header mutations (forbid Host/:authority change)<br/>Stash response_headers_to_add for client response
        Note over P: 4. Route Match (plan_request) — sees auth-injected headers
        Note over P: 5. Post-Routing Phase (GEP-1494 HTTPRouteRule.filters, if configured)
        P->>U: Forward request with identity headers
        U-->>P: Backend response
        Note over P: 6. Apply route response headers + stashed ext_authz response_headers_to_add
        P-->>C: Final response (including refreshed Set-Cookie, if any)
    end
```

### 3.3 Critical Security Invariants

1. **421 Misdirected Request runs *before* pre-routing filters:**
   - Currently `detect_misdirected_request` runs inside `plan::plan_request` (`crates/minkgw-dataplane-core/src/plan.rs`).
   - We must split listener resolution + 421 detection into a helper (`resolve_listener_and_check_misdirected`) called at the top of `ProxyService::handle` *before* running `listeners[].filters.requests`.
   - This prevents an attacker from opening a TLS connection with SNI `auth.example.com` (unprotected listener) and sending `Host: api.example.com` over HTTP/2 connection coalescing to bypass the protected listener's auth filter.
2. **GEP-5224 Listener Match Invariance:**
   - Pre-routing `ExternalAuth` responses **must not** mutate `Host` or `:authority` (which would invalidate the selected listener). If `OkHttpResponse.headers` attempts to set/append `host` or `:authority`, `minkgw` strips/ignores that header mutation and logs a warning (never re-selecting the listener).
3. **Strict Fail-Closed Semantics:**
   - If an `ExternalAuth` filter cannot be resolved at config time (missing `ReferenceGrant`, invalid `backendRef` kind, unsupported protocol, unknown `ExtensionRef`), the controller marks the Listener or Route `ResolvedRefs=False` / `Accepted=False` and compiles a **fail-closed sentinel** (never silently skipping an auth filter and allowing unauthenticated traffic through).
   - If a `BackendTLSPolicy` targets the auth Service but its CA reference is unresolved, missing, or unparseable (`BackendTlsEntry::Invalid`), the dataplane **must fail closed** (never downgrading the auth callout to plaintext).
   - At runtime, if the auth backend has no ready endpoints, returns a transport error, exceeds the auth timeout, or returns a malformed response, the dataplane rejects the request (`500` on missing endpoints/internal error, `504` on auth timeout, `502` on upstream auth connect/reset failure — never forwarding to the backend).
   - Before it does that, a check that got no answer is sent again, up to three times in all and within the same timeout: to a ready endpoint that this check has not asked yet if the connection failed or the server answered `UNAVAILABLE`, or on a new connection to the same one if an open connection broke and there is no other. The answers of a server stand: a denial, or any other error, is never asked again. An endpoint that cannot be connected to leaves the rotation at once, and one that times out or answers with an error of its own (`UNKNOWN`, `UNIMPLEMENTED`, `INTERNAL`, `UNAVAILABLE` or `DATA_LOSS`) five times in a row leaves it too, like a backend (`outlier.rs`). Other errors do not count, because a client can cause them with its request. The last ready endpoint always stays.
4. **Preventing Client Header Spoofing:**
   - The identity bridge should either overwrite (`append_action: OVERWRITE_IF_EXISTS_OR_ADD`, the Envoy v3 default when `append == false`) trusted identity headers (`X-Auth-User`, `X-Auth-Groups`, etc.) or strip them via `OkHttpResponse.headers_to_remove` on every allowed request. `minkgw` honors both `append_action` (`APPEND_IF_EXISTS_OR_ADD`, `ADD_IF_ABSENT`, `OVERWRITE_IF_EXISTS_OR_ADD`, `OVERWRITE_IF_EXISTS`) and `headers_to_remove` faithfully. `APPEND_IF_EXISTS_OR_ADD` is the default of `append_action`, so it appends only if `append` is `true` too, and overwrites otherwise. An overwrite with an empty value (without `keep_empty_value`) or with one that is not a valid header value removes the header, so that the client's value cannot stand in for it.

---

## 4. OIDC Browser Login & WIF API Behavior

### 4.1 OIDC Browser Login Flow
- **Recommended topology (dedicated auth SNI):**
  - `auth.example.com` (no `ExternalAuth`) routes `/oauth2/*` (login, callback, logout) directly to the identity bridge.
  - `*.example.com` (with `ExternalAuth`) protects all application hostnames; the bridge sets a parent-domain session cookie (`Domain=.example.com; Secure; HttpOnly; SameSite=Lax`).
- **Same-origin callback topology (also supported):**
  - If the callback lives on `app.example.com/_auth/callback`, the listener filter intercepts it too. The identity bridge either returns `OkResponse` for `/_auth/callback` (so the `HTTPRoute` forwards it to the bridge) or processes the callback directly inside `Check` and returns a `DeniedHttpResponse` with `302 Found`, `Location: <original-url>`, and `Set-Cookie`.
- **Denied response pass-through:**
  - Every header in `DeniedHttpResponse.headers` is forwarded verbatim to the client (preserving multiple `Set-Cookie` headers — never comma-joining `Set-Cookie`), along with `status.code` and `body`.
- **Silent token/cookie refresh on `200 OK`:**
  - `OkHttpResponse.response_headers_to_add` is stashed on the request execution context and applied to the final downstream response (preserving multiple `Set-Cookie` headers), allowing the bridge to rotate/refresh session cookies transparently without forcing a browser redirect.

### 4.2 WIF API & gRPC Flow
- API clients present `Authorization: Bearer <token>` (or mTLS client cert if configured on the listener).
- For rejected **HTTP API** requests: the bridge returns `401 Unauthorized` (with `WWW-Authenticate`) or `403 Forbidden` via `DeniedHttpResponse`.
- For rejected **gRPC** requests (`content-type: application/grpc*`):
  - If `DeniedHttpResponse.headers` includes `grpc-status`, `minkgw` passes it through verbatim.
  - Otherwise, returning the HTTP status (`401`/`403`) from `DeniedHttpResponse` maps automatically to `UNAUTHENTICATED` / `PERMISSION_DENIED` in standard gRPC clients per the gRPC-over-HTTP/2 spec.
- For allowed requests: the bridge injects normalized identity headers (or exchanges the WIF token into an upstream `Authorization` header) via `OkHttpResponse.headers`.

---

## 5. Wire Protocol & Data Model Design

### 5.1 Envoy `ext_authz` v3 Protobuf Subset

Following the same vendoring pattern used for OTLP in `crates/minkgw-types/build.rs`, vendor the minimal self-contained proto subset under `proto/envoy/`:
- `envoy/service/auth/v3/external_auth.proto` (`Authorization` service, `CheckRequest`, `CheckResponse`, `OkHttpResponse`, `DeniedHttpResponse`)
- `envoy/service/auth/v3/attribute_context.proto` (`AttributeContext`, `Peer`, `Request`, `HttpRequest`, `TLSSession`)
- `envoy/config/core/v3/base.proto` (minimal `HeaderValue`, `HeaderValueOption`, `HeaderAppendAction`)
- `envoy/config/core/v3/address.proto` (minimal `Address`, `SocketAddress`)
- `envoy/type/v3/http_status.proto` (`HttpStatus`)
- `google/rpc/status.proto` (`Status`)

Build both client and server stubs in `minkgw-types` (server stub is used by in-process mock bridge tests).

### 5.2 `CheckRequest` Attribute Mapping

| Envoy `AttributeContext` Field | Source in `minkgw-dataplane` |
|---|---|
| `attributes.request.time` | `SystemTime::now()` |
| `attributes.request.http.method` | `req.method().as_str()` |
| `attributes.request.http.path` | Full path + query (`path_and_query`) |
| `attributes.request.http.host` | Original `Host` / `:authority` (with port if present) |
| `attributes.request.http.scheme` | `"https"` if `socket_is_tls`, else `"http"` |
| `attributes.request.http.protocol` | `"HTTP/1.1"` or `"HTTP/2"` |
| `attributes.request.http.headers` | Filtered by `grpc.allowedHeaders` (empty = forward all headers; multi-value headers joined with `,` or `; ` for `cookie` per RFC 9113) |
| `attributes.request.http.body` / `raw_body` | Buffered request body bytes when `forwardBody.maxSize > 0` (body > `maxSize` rejected immediately with `413 Payload Too Large` before calling auth server) |
| `attributes.source.address.socket_address` | Client `peer_ip` and peer port |
| `attributes.destination.address.socket_address` | Listener `local_port` |
| `attributes.source.certificate` / `tls_session.sni` | `sni` from `SecureTransport` (and peer cert info if frontend mTLS is active) |

### 5.3 Controller -> Dataplane Config Proto (`proto/minkgw/v1/config.proto`)

Add `ExternalAuthConfig` and carry the **Service namespace** (`service_namespace`) on both `ExternalAuthConfig` and `BackendGroup` so identically named Services in different namespaces never collide during scoping or dataplane lookup (reusing the controller's `ServiceKey` `(namespace, name, port)` semantics end-to-end). Also add `invalid` on `BackendTlsConfig` so an invalid `BackendTLSPolicy` never downgrades to plaintext:

```protobuf
message ExternalAuthConfig {
  string protocol = 1;                  // "GRPC" or "HTTP"
  string service_name = 2;              // Resolved backend Service name (empty => fail-closed sentinel)
  uint32 port = 3;                      // Backend Service port
  repeated string allowed_request_headers = 4;   // Empty => all headers (GRPC) or mandatory set (HTTP)
  repeated string allowed_response_headers = 5;  // HTTP mode only
  string http_path_prefix = 6;          // HTTP mode only
  uint32 forward_body_max_size = 7;     // 0 => do not buffer/forward body
  bool fail_closed_invalid = 8;         // True when filter failed controller validation (always reject)
  string service_namespace = 9;         // Namespace of backendRef Service (always populated when valid)
}
```

- On `message BackendGroup`: add `string service_namespace = 6;` (populated from `ServiceKey.namespace` in `compiler.rs`).
- On `message BackendTlsConfig`: add `bool invalid = 4;` (true when a matching `BackendTLSPolicy` targets this Service/port but failed CA/reference resolution).
- On `message Listener`: `repeated ExternalAuthConfig external_auth_filters = 9;` (ordered; from `listeners[].filters.requests` per GEP-5224).
- On `message RouteConfig`: `repeated ExternalAuthConfig external_auth_filters = 45;` (after reserved `36..44`; from `HTTPRouteRule.filters` per GEP-1494).

### 5.4 Controller Reconciliation & Status Rules

- **CRD Types (`crates/minkgw-controller/src/gateway_types.rs`):**
  - Model `ListenerFilters` once (`pub struct ListenerFilters { #[serde(default)] pub requests: Vec<ListenerFilter> }`) and attach `filters: Option<ListenerFilters>` to the shared `Listener` struct used by both `Gateway` and `ListenerSet`.
  - Model `ListenerFilter` (`type`: `ExternalAuth` | `ExtensionRef`, `external_auth: Option<HTTPExternalAuthFilter>`, `extension_ref: Option<LocalObjectReference>`).
  - Add `HTTPRouteFilterCRD::ExternalAuth { external_auth: HTTPExternalAuthFilter }` (preserving `HTTPRouteRule.filters` as a flat `Vec<HTTPRouteFilterCRD>`).
  - Define `HTTPExternalAuthFilter`, `GRPCAuthConfig`, `HTTPAuthConfig`, `ForwardBodyConfig` matching Gateway API v1.7.0 JSON schema (`maxSize: i32`).
- **Validation & `ReferenceGrant`:**
  - `Listener.filters` is only valid on `HTTP` and `HTTPS` listeners (reject others with `Accepted=False/InvalidListenerFilter`).
  - `ExtensionRef` in `listeners[].filters.requests` is unsupported initially -> `ResolvedRefs=False/InvalidListenerFilterRef` (and fail-closed sentinel).
  - Cross-namespace `backendRef` requires a `ReferenceGrant` from `Gateway` (or `ListenerSet` / `HTTPRoute`) to core `Service`; missing grant -> `ResolvedRefs=False/RefNotPermitted` + fail-closed sentinel.
  - Non-existent Service or unsupported `group`/`kind` -> `ResolvedRefs=False/BackendNotFound` or `InvalidKind` + fail-closed sentinel.
  - Unknown/unsupported `ExternalAuth` protocol (e.g., if `HTTP` is deferred in Phase 1) -> `Accepted=False/UnsupportedValue` + fail-closed sentinel.
- **Compiler & Scoping (`crates/minkgw-controller/src/compiler.rs`):**
  - Register every valid `ExternalAuth` `backendRef` as a full `ServiceKey { namespace, name, port }` in `backend_keys` and emit `BackendGroup.service_namespace = key.namespace`.
  - Update `scope_config` to scope `ExternalAuth` backends using `(service_namespace, service_name, port)` so two identically named Services in different namespaces cannot leak into or overwrite each other's endpoints or `BackendTLSPolicy`.
  - Update `triggers.rs` so `Gateway`, `ListenerSet`, and `HTTPRoute` re-reconcile when a `ReferenceGrant` or `Service` referenced by an `ExternalAuth` filter changes.

### 5.5 Dataplane `ext_authz` Client & Connection Management

- **Client location:** `crates/minkgw-dataplane-core/src/ext_authz.rs` (keeps gRPC/auth logic stack-independent, matching `plan.rs` and `otel.rs`).
- **Namespaced endpoint & TLS lookup:**
  - Index auth backend endpoint pools and `BackendTlsEntry` values in `ProxySnapshot` by full `ServiceKey`-equivalent `(Arc<str> /* namespace */, Arc<str> /* name */, u16 /* port */)` so the authorized Service, its `EndpointSlice` endpoints, and its `BackendTLSPolicy` stay paired even when another namespace defines a Service with the same name and port.
  - Handle all three `BackendTlsEntry` outcomes explicitly:
    - `Absent` (`None`): dial plaintext HTTP/2 to the identity bridge.
    - `Valid(info)`: dial TLS with `BackendTlsInfo` (custom CA bundle, SNI hostname, SAN verifier via the shared `minkgw-dataplane-core/src/tls.rs` builder) + optional `Gateway.spec.tls.backend` mTLS `ClientIdentity`.
    - `Invalid(reason)`: **fail closed immediately** (`502`/`500`) without dialing plaintext.
  - Cache `tonic::transport::Channel` per `(SocketAddr, tls_fingerprint)` in a `DashMap` with idle eviction / broken-channel replacement so HTTP/2 streams are multiplexed across a persistent connection pool rather than re-dialing per request.
- **Timeout:** Configurable via env `MINKGW_EXT_AUTHZ_TIMEOUT_MS` (default `5000` ms). Exceeding the deadline cancels the RPC and returns `504 Gateway Timeout`.
- **Body buffering (`forwardBody.maxSize > 0`):**
  - Check `Content-Length` / `size_hint` first (fast-reject `> maxSize` with `413`).
  - Buffer up to `maxSize` bytes; if stream exceeds `maxSize`, abort with `413`.
  - Pass the buffered `Bytes` into `CheckRequest.attributes.request.http.raw_body` and replay the same `Bytes` to the upstream backend (reusing the existing buffered-body path in `rama/proxy.rs`).

### 5.6 Observability
- **Prometheus metrics** (on `:9090`):
  - `minkgw_ext_authz_requests_total{phase,protocol,decision}` (`phase`: `pre_routing` | `post_routing`; `decision`: `allow` | `deny` | `timeout` | `error` | `body_too_large`).
  - `minkgw_ext_authz_duration_seconds{phase,protocol}` histogram.
- **OpenTelemetry tracing:**
  - Inject W3C `traceparent` into the outgoing `ext_authz` gRPC metadata so traces correlate end-to-end across `minkgw` -> identity bridge -> upstream backend.

### 5.7 Schema Compatibility, Rollout & Rollback Rules

Because `BackendGroup.service_namespace`, `TlsPassthroughRoute.backend_namespace`, `BackendTlsConfig.invalid`, and `ExternalAuthConfig` (`Listener.external_auth_filters`, `RouteConfig.external_auth_filters`) are security-critical protobuf additions, an older dataplane whose `is_schema_compatible` accepts the same major version would silently ignore unknown proto3 fields and continue serving without auth enforcement or downgrade an invalid `BackendTLSPolicy` to plaintext.

To enforce hard boundaries even when the v1.7.0 conformance milestone and the auth milestone ship independently:
- **Distinct schema major versions per milestone:**
  - **`"2.0.0"` (v1.7.0 Conformance milestone):** adds `BackendGroup.service_namespace`, `TlsPassthroughRoute.backend_namespace`, and `BackendTlsConfig.invalid`. `1.x` dataplanes reject `"2.0.0"` snapshots; a `2.0.0` controller rejects `1.x` dataplanes (`Code::FailedPrecondition`).
  - **`"3.0.0"` (Auth milestone):** adds `ExternalAuthConfig` on `Listener` and `RouteConfig`. Both `1.x` and TLS-only `2.0.0` dataplanes reject `"3.0.0"` snapshots in `config_receiver::is_schema_compatible`; a `3.0.0` controller rejects any dataplane with major version `< 3` (`Code::FailedPrecondition`).
  - *(If both milestones are shipped together in a single release before any `2.0.0` dataplane is released, a single jump to `"2.0.0"` suffices; allocating `"2.0.0"` and `"3.0.0"` keeps independent releases safe by construction.)*
- **Controller-side stream gate (`crates/minkgw-controller/src/grpc_server.rs`):** `StreamConfig` inspects `ConfigRequest.schema_version` and rejects any dataplane presenting a major version below the controller's `SCHEMA_VERSION` with `tonic::Code::FailedPrecondition`, preventing older pods from receiving configs they cannot enforce or ACKing `ReportApplied`.
- **Concrete rollout verification (do *not* rely on `Gateway` `Programmed=True`):**
  - `store::is_programmed_for` reports `Programmed=True` as soon as **any** single replica matches the current fingerprint (or the previous fingerprint within `PROGRAMMED_GRACE`), and a rejected older pod keeps serving its last good config until terminated. In a multi-replica Gateway, `Programmed=True` can flip while an older pod is still serving live traffic.
  - Before enabling `ExternalAuth` filters (or relying on `BackendTlsConfig.invalid`), operators **must** confirm every serving replica has upgraded:
    1. Upgrade controller and `MINKGW_DATAPLANE_IMAGE` together via Helm and wait for every per-Gateway dataplane `Deployment` rollout to complete (`kubectl rollout status deploy/<gw-dataplane> -n <ns>` with `updatedReplicas == replicas == availableReplicas` and `observedGeneration == generation`).
    2. Verify every active endpoint in each Gateway's `EndpointSlice` — every endpoint except those where `conditions.ready` is explicitly `false` and `conditions.serving` is not `true` (so endpoints with unset `ready` or absent `conditions` also count as active) — belongs to a pod running the required dataplane image (`>= 2.0.0` for TLS-invalid enforcement; `>= 3.0.0` for `ExternalAuth`), with zero older-revision pods still active.
- **Rollback rules:**
  - Do **not** roll back from `3.0.0` to `2.0.0` or `1.x` while any `Gateway`, `ListenerSet`, or `HTTPRoute` has active `ExternalAuth` filters — remove/disable those filters (or drain affected listeners) first, since `2.0.0` and `1.x` controllers/dataplanes do not enforce `ExternalAuth`.
  - Do **not** roll back to `1.x` while an invalid `BackendTLSPolicy` is active — resolve or remove it first.

---

## 6. Future Extension: HTTP `ExternalAuth` (`protocol: HTTP`)

Once gRPC `ext_authz` is in place, adding `protocol: HTTP` (for `oauth2-proxy`/`Authelia` HTTP forward-auth users) reuses the exact same controller/proto/pipeline hooks and swaps only the dataplane transport call to `client::Upstream`:
- Always forward `Host`, `Method`, `Path` (prefixed by `http.path`), `Content-Length` (`0` unless `forwardBody` is active), `Authorization`, plus `http.allowedHeaders`.
- On `200 OK`: copy headers matching `http.allowedResponseHeaders` onto the upstream request.
- On non-`200`: pass status, headers, and body back to the client.
