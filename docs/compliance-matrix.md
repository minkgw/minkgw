# minkgw Compliance and Feature Matrix

**Living document.** Last verified against conformance suite: 2026-12-18 (Gateway API v1.7.1 experimental channel; 147/147 tests with `GatewayStaticAddresses` implemented, 0 failures, 0 skips, in-cluster run, one dataplane per Gateway).

This document captures what minkgw supports today, what we plan to build, and what we've decided not to build. If something is marked "Supported" here, it means we have both an implementation and passing conformance tests (where applicable). If it's marked "Planned," there's a realistic path to implementation but no code yet.

---

## 1. Gateway API Conformance

minkgw passes **147 of 147** Gateway API **v1.7.1** conformance tests across the HTTP, GRPC, TLS, TCP and UDP profiles with **0 failures and 0 skips** among claimed profile tests (with 23 optional/Mesh Go harness tests skipped outside our claimed feature set), covering mTLS (features `GatewayFrontendClientCertificateValidation`, `...InsecureFallback`, and `GatewayBackendClientCertificate`, tested by `GatewayTLSBackendClientCertificate`), `ListenerSet`, `GatewayStaticAddresses`, `GatewayHTTPListenerIsolation`, `GatewayHTTPSListenerDetectMisdirectedRequests` (test `HTTPRouteHTTPSListenerDetectMisdirectedRequests`), `BackendTLSPolicy` across `HTTPRoute` (including `RequestMirror`), `GRPCRoute` (test `BackendTLSPolicyGRPCRoute`), and `TLSRoute` Terminate (test `BackendTLSPolicyTLSRouteTerminate`), `BackendTLSPolicySANValidation`, `HTTPRouteBackendURLRewrite`, `HTTPRouteRetryConnectionError`, `GRPCRouteRequestHeaderModifier`, `GatewayRouteHostnameIntersectionPrecedence`, `TCPRoute`, `UDPRoute`, plus tests `GatewayNameMaximumLength`, foreign condition/status preservation (`GatewayPreserveForeignConditions`, `HTTPRoutePreserveForeignStatus`, `BackendTLSPolicyPreserveForeignStatus`), `HTTPRouteMultipleGateways`, and `GRPCRouteMultipleGateways` (each Gateway gets its own dataplane and address). The conformance report lives at `tests/conformance/conformance-report.yaml`; it is produced by the in-cluster runner (`make conformance-run`).

> **Roadmap:** Tier 1 and Tier 2 **Gateway API v1.7.0** conformance targets (**147/147**) are complete. Envoy `ext_authz` v3 authentication via **GEP-5224** + **GEP-1494** (`protocol: GRPC`; optional `protocol: HTTP` deferred) is implemented per [`auth-design.md`](./auth-design.md).

### Core HTTP Features (40/40 core, 64/64 extended)

These are the request routing and traffic management features defined in the Gateway API HTTPRoute spec. Every core feature is required for conformance; extended features are opt-in declarations.

| Feature | Status | Notes |
|---------|--------|-------|
| Path matching (Exact) | Supported | Core. Case-sensitive exact string match. |
| Path matching (PathPrefix) | Supported | Core. Longest-prefix-wins with proper `/` boundary handling. |
| Path matching (RegularExpression) | Supported | Regex compiled once at config time, not per-request. |
| Header matching (Exact) | Supported | Core. Case-insensitive header name, exact value. |
| Header matching (RegularExpression) | Supported | Extended. Compiled regex, same as path regex. |
| Method matching | Supported | Extended (`HTTPRouteMethodMatching`). Matches HTTP method (GET, POST, etc.). |
| Query parameter matching (Exact) | Supported | Extended (`HTTPRouteQueryParamMatching`). |
| Query parameter matching (RegularExpression) | Supported | Extended. |
| HTTP redirects (301, 302) | Supported | Core. Scheme, hostname, port, path, status code all configurable. |
| HTTP redirects (303, 307, 308) | Supported | Extended (`HTTPRoute303RedirectStatusCode`, `HTTPRoute307RedirectStatusCode`, `HTTPRoute308RedirectStatusCode`). |
| Path redirect (ReplaceFullPath) | Supported | Extended (`HTTPRoutePathRedirect`). |
| Path redirect (ReplacePrefixMatch) | Supported | Extended (`HTTPRoutePathRedirect`). Handles double-slash and trailing-slash edge cases. |
| Scheme redirect | Supported | Extended (`HTTPRouteSchemeRedirect`). |
| Port redirect | Supported | Extended (`HTTPRoutePortRedirect`). |
| URL rewrite (path) | Supported | Extended (`HTTPRoutePathRewrite`). Both ReplaceFullPath and ReplacePrefixMatch. |
| URL rewrite (hostname) | Supported | Extended (`HTTPRouteHostRewrite`). Rewrites Host header before proxying. |
| Backend-level URL rewrite | Supported | Extended (`HTTPRouteBackendURLRewrite`, provisional in v1.7.0). Per-`backendRef` `URLRewrite` filter. |
| Request header modification (add/set/remove) | Supported | Core. Applied before proxying to backend. |
| Response header modification (add/set/remove) | Supported | Extended (`HTTPRouteResponseHeaderModification`). Applied on the response path. |
| Backend request header modification | Supported | Extended (`HTTPRouteBackendRequestHeaderModification`). Per-backend header mutations in weighted splits. |
| Request mirroring (single) | Supported | Extended (`HTTPRouteRequestMirror`). Fire-and-forget async mirror with bounded timeout and `BackendTLSPolicy` enforcement. |
| Request mirroring (multiple) | Supported | Extended (`HTTPRouteRequestMultipleMirrors`). Multiple mirror backends per rule. |
| Request mirroring (percentage) | Supported | Extended (`HTTPRouteRequestPercentageMirror`). Percentage-based sampling. |
| Weighted backend traffic splitting | Supported | Core. Weighted round-robin across multiple backendRefs. Per-backend header mutations supported. A rule whose weights are all zero returns 500. |
| Request timeout | Supported | Extended (`HTTPRouteRequestTimeout`). Per-rule timeout on the full request lifecycle. |
| Backend request timeout | Supported | Extended (`HTTPRouteBackendTimeout`). Timeout on the backend connection specifically. |
| Backend protocol H2C | Supported | Extended (`HTTPRouteBackendProtocolH2C`). Forces HTTP/2 cleartext to backend via `appProtocol: kubernetes.io/h2c`. |
| Backend protocol WebSocket | Supported | Extended (`HTTPRouteBackendProtocolWebSocket`). Native WebSocket upgrade via `appProtocol: kubernetes.io/ws`. |
| CORS | Supported | Extended (`HTTPRouteCORS`). Preflight and simple request handling. Configurable origins, methods, headers, credentials, max-age. |
| Retry (`rules[].retry`, status codes) | Supported | Extended (feature `HTTPRouteRetryCodes`, graduated to Standard in v1.7.0; also tested by `HTTPRouteRetryWithRequestTimeout` and `HTTPRouteRetryWithBackendTimeout`). Upstream responses with a listed status are retried up to `attempts` more times before the last response is passed through. Each retry waits for `backoff`, but not beyond `timeouts.request` (feature `HTTPRouteRetryBackoff` not claimed). |
| Retry (`rules[].retry`, connection errors) | Supported | Extended (`HTTPRouteRetryConnectionError`, graduated to Standard in v1.7.0). Safe retry for idempotent methods on TCP connection reset. |
| ExternalAuth filter (GEP-1494) | Supported | Experimental (`HTTPRouteRule.filters[].externalAuth`). Envoy `ext_authz` v3 gRPC callout (`protocol: GRPC`); optional HTTP mode deferred. See [`auth-design.md`](./auth-design.md). |
| Named route rules | Supported | Extended (`HTTPRouteNamedRouteRule`). |
| Destination port matching | Supported | Extended (`HTTPRouteDestinationPortMatching`). Routes keyed by `host:listener_port` for port-specific routing. |
| ParentRef port binding | Supported | Extended (`HTTPRouteParentRefPort`). Routes bound to specific listener ports via parentRef. |
| Gateway on port 8080 | Supported | Extended (`GatewayPort8080`). Non-standard listener ports. |
| Cross-namespace references (ReferenceGrant) | Supported | Core. Full ReferenceGrant validation for cross-namespace Service and Secret refs. |
| Route precedence | Supported | Core. Exact > Prefix (longest first) > catch-all, with header/method/query as tiebreakers and rule-order precedence (`HTTPRouteRuleOrder`). |

### Core Gateway Features

| Feature | Status | Notes |
|---------|--------|-------|
| GatewayClass | Supported | Controller watches GatewayClass, sets Accepted condition. |
| Gateway (create, update, delete) | Supported | Full reconciliation with status conditions. |
| Listener protocol HTTP | Supported | |
| Listener protocol HTTPS | Supported | TLS termination with cert from Secret. |
| Listener protocol TLS | Supported | Both Passthrough and Terminate modes. |
| Listener protocol TCP | Supported | Raw bidirectional byte proxy. |
| Listener hostname restriction | Supported | Hostname intersection between listener and route hostnames. |
| Gateway status Accepted | Supported | |
| Gateway status Programmed | Supported | Requires that a dataplane has applied the config (`Pending` before) and that `status.addresses` is set. If only the address is missing, the reason is `AddressNotAssigned`, unless provisioning failed. |
| Listener status attachedRoutes | Supported | Accurate count per listener. |
| Multiple listeners per Gateway | Supported | Including mixed protocols on different ports. |
| ReferenceGrant | Supported | Dedicated reconciler, enforced on cross-namespace backend and Secret refs. |
| Secret (TLS certificates) | Supported | Reconciler watches Secrets, feeds cert PEM to dataplane. |
| EndpointSlice resolution | Supported | Watches EndpointSlices for backend IP resolution. |
| Gateway address assignment (`GatewayAddressEmpty`) | Supported | Extended. A `spec.addresses` entry with type `IPAddress`/`Hostname` and no value is assigned by the per-Gateway Service. Unsupported types → `Accepted=False/UnsupportedAddress`. |
| Gateway static addresses (`GatewayStaticAddresses`) | Supported | Extended (`GatewayStaticAddresses`). Static `IPAddress` entries in `spec.addresses` bind via `Service.spec.loadBalancerIP` (or `dataplane.service.loadBalancerIpAnnotation` for bare-metal multi/dual-stack annotations) on `LoadBalancer` Services, or `Service.spec.clusterIP` on `ClusterIP`/`NodePort` Services. Unusable, conflicting, or unassigned static addresses report `Accepted=True` and `Programmed=False` (`Reason=AddressNotUsable`) without falling back to `ClusterIP`. |
| Gateway infrastructure propagation | Supported | Extended (`GatewayInfrastructure`, tested by `GatewayInfrastructureMetadata`). `spec.infrastructure.labels/annotations` land on the generated Deployment, Service, PDB and pods, which also carry `gateway.networking.k8s.io/gateway-name` (verbatim up to 63 chars; encoded for longer names — see below). |
| Gateway 253-character name (`GatewayNameMaximumLength`) | Supported | Core in v1.7.0 (test `GatewayNameMaximumLength`). Provisioned object names are `minkgw-<name>-<first 8 alnum chars of uid>` truncated to 63 characters (with RFC 1035 DNS-label sanitization for Services). Both `gateway.minkgw.dev/name` (used in the pod selector) and `gateway.networking.k8s.io/gateway-name` keep Gateway names verbatim up to 63 characters and encode longer names up to 253 characters as `<first <=46 chars>_<16-hex FNV-1a-64>` (`gw_` fallback prefix if the truncated prefix has no alphanumeric characters), so `-l gateway.networking.k8s.io/gateway-name=<name>` and `-l gateway.minkgw.dev/name=<name>` will not match objects of Gateways with names over 63 characters. |
| Gateway preserve foreign conditions | Supported | Core provisional (`GatewayPreserveForeignConditions`, `HTTPRoutePreserveForeignStatus`) and Extended provisional (`BackendTLSPolicyPreserveForeignStatus`, requiring `BackendTLSPolicy`) in v1.7.0. Atomic status patches merge owned condition types/entries while preserving foreign controller conditions without reconcile loops. |
| ListenerSet | Supported | Extended (`ListenerSet`). Listeners contributed by ListenerSet resources, with allowedListeners namespace policy, sibling precedence and ReferenceGrant for cross-namespace cert refs. `HTTPRoute`, `GRPCRoute` and `TLSRoute` can name one in `parentRefs`; `TCPRoute` and `UDPRoute` cannot yet. |
| Pre-routing listener filters (`GatewayListenerFilters`, GEP-5224) | Supported | Experimental in v1.7.0 (`Gateway.spec.listeners[].filters.requests` / `ListenerSet`). Pre-routing `ExternalAuth` via Envoy `ext_authz` v3 gRPC covering both `HTTPRoute` and `GRPCRoute`. See [`auth-design.md`](./auth-design.md). |
| Route hostname intersection precedence | Supported | Extended in v1.7.0 (`GatewayRouteHostnameIntersectionPrecedence`, expected to move to Core). Resolve route precedence by original route hostname specificity. |
| Listener isolation | Supported | Extended (`GatewayHTTPListenerIsolation`). Per-listener route tables; the most-specific listener claims a request with no cross-listener fallback. |
| HTTPS misdirected request detection | Supported | Extended (`GatewayHTTPSListenerDetectMisdirectedRequests`). 421 when the SNI-selected listener differs from the Host-selected listener. |
| Frontend client cert validation | Supported | Extended (`GatewayFrontendClientCertificateValidation`, `...InsecureFallback`). `spec.tls.frontend.default` / `perPort` CA ConfigMaps; per-port rustls client verifier, strict or insecure-fallback mode. |
| Backend client certificate | Supported | Extended (`GatewayBackendClientCertificate`). `spec.tls.backend.clientCertificateRef` TLS Secret presented to TLS backends. |

### GRPC Features (17/17 core, 13/13 extended)

| Feature | Status | Notes |
|---------|--------|-------|
| GRPCRoute (service + method matching) | Supported | Core. Exact match on the gRPC service, the method or both, including multi-Gateway scoping (`GRPCRouteMultipleGateways`). `type: RegularExpression` (implementation-specific) must match whole names. |
| GRPCRoute header matching | Supported | Core. Same header match semantics as HTTPRoute. |
| GRPCRoute request header modification | Supported | Extended in v1.7.0 (`GRPCRouteRequestHeaderModifier`). Controller wiring (`reconcilers/grpc_route.rs`, `compiler.rs`) and dataplane execution. |
| GRPCRoute response header modification | Supported | Implemented and unit-tested in controller (`reconcilers/grpc_route.rs`, `compiler.rs`) and dataplane; no separate Gateway API v1.7.0 conformance feature. |
| GRPCRoute BackendTLSPolicy | Supported | Extended in v1.7.0 (feature `BackendTLSPolicy`; test `BackendTLSPolicyGRPCRoute`). Controller discovers `GRPCRoute` ancestors for `BackendTLSPolicy`; dataplane originates HTTP/2 over TLS with CA/hostname/SAN verification and fails closed on invalid policies. |
| GRPCRoute named rules | Supported | Extended (`GRPCRouteNamedRouteRule`), passing. |
| GRPCRoute backend protocol | Supported | Forces HTTP/2 for gRPC backends automatically. |

### TLS Features (21/21 core, 18/18 extended)

| Feature | Status | Notes |
|---------|--------|-------|
| TLSRoute Passthrough | Supported | Core. SNI-based routing, raw TLS forwarded to backend. |
| TLSRoute Terminate | Supported | Extended (`TLSRouteModeTerminate`). TLS decrypted at proxy, TCP proxied to backend. |
| TLSRoute Terminate + BackendTLSPolicy re-encryption | Supported | Extended in v1.7.0 (feature `BackendTLSPolicy`; test `BackendTLSPolicyTLSRouteTerminate`). Controller discovers `TLSRoute` ancestors and emits namespaced `BackendTlsConfig` (failing closed on invalid policies); dataplane re-encrypts upstream TLS streams with CA/hostname/SAN verification and optional Gateway backend client cert. |
| TLSRoute weighted backends | Supported | Each new connection goes to one of the `backendRefs` by weight. The share of an invalid backend, or of one without endpoints, is refused. |
| TLSRoute mixed mode | Supported | Extended (`TLSRouteModeMixed`, graduated to Standard in v1.7.0). Passthrough and Terminate listeners on same Gateway. |
| SNI extraction (ClientHello peek) | Supported | Uses rustls Acceptor to parse SNI from ClientHello. |
| SNI multiplexer | Supported | Routes to Passthrough backend, Terminate (the HTTPS service), or TlsTerminate (decrypt + TCP/TLS proxy). |
| Wildcard hostname matching | Supported | Both listener hostname and route hostname wildcards. |
| Per-listener scoped routing | Supported | Most-specific listener match first, then route lookup within that listener's scope. |
| Certificate from Secret | Supported | TLS certs loaded from Kubernetes Secrets, updated on reconciliation. |

### TCP Features (20/20 core, 11/11 extended)

| Feature | Status | Notes |
|---------|--------|-------|
| TCPRoute | Supported | Raw bidirectional byte copying; weighted backendRefs; oldest route wins per listener. |
| TCP proxy (L4) | Supported | Runs as a separate async task alongside the HTTP proxy. |

### UDP Features (21/21 core, 11/11 extended)

| Feature | Status | Notes |
|---------|--------|-------|
| Listener protocol UDP | Supported | One socket per UDP listener port on the per-Gateway Service (`protocol: UDP`). |
| UDPRoute | Supported | GATEWAY-UDP profile. Per-client sessions (source address) to weighted backendRefs, replies returned from the Gateway address, idle timeout `UDP_IDLE_TIMEOUT_SECS` (60 s). |

### Mesh Features

| Feature | Status | Notes |
|---------|--------|-------|
| Service mesh (GAMMA) | Not supported | minkgw is a north-south gateway, not a service mesh. No sidecar injection, no mesh routing. |

---

## 2. Policy Support Matrix

minkgw implements standard Gateway API policies only (no custom CRDs).

| Policy | Targets | Notes |
|--------|---------|-------|
| BackendTLSPolicy | Service | Gateway API v1 across `HTTPRoute` (including `RequestMirror`), `GRPCRoute`, and `TLSRoute` Terminate: CA bundle, hostname and SAN validation, fail-closed on invalid policy state, and client certificate from `Gateway.spec.tls.backend`. A policy may have several `targetRefs`; conflicts are resolved for each target on its own. |

---

## 3. Dataplane Capabilities

These are proxy-level features in the dataplane, independent of Gateway API spec compliance.

### Protocol Support

| Capability | Status | Notes |
|------------|--------|-------|
| HTTP/1.1 proxying | Supported | Default upstream protocol. |
| HTTP/2 cleartext (h2c) | Supported | Via `appProtocol: kubernetes.io/h2c` on the backend Service. |
| gRPC proxying | Supported | Forces HTTP/2 with appropriate stream concurrency and keepalive. |
| WebSocket | Supported | Native upgrade handling via `appProtocol: kubernetes.io/ws`. |
| TLS termination | Supported | Certificates from Kubernetes Secrets, loaded via SNI multiplexer. |
| TLS re-encryption (`TLSRoute` Terminate) | Supported | Re-encrypts terminated TLS streams to upstream backends governed by `BackendTLSPolicy`, failing closed when a policy is invalid. |
| TLS passthrough (SNI routing) | Supported | SNI extracted from ClientHello via rustls Acceptor. |
| mTLS to backends | Supported | `Gateway.spec.tls.backend.clientCertificateRef` (TLS Secret) is presented on every TLS connection the Gateway's routes make. |

### Traffic Management

| Capability | Status | Notes |
|------------|--------|-------|
| Weighted traffic splitting | Supported | Weighted round-robin across multiple backendRefs. |
| Request mirroring | Supported | Single, multiple, and percentage-based. Fire-and-forget async with bounded timeout and `BackendTLSPolicy` enforcement. |
| URL rewrite (path + hostname) | Supported | ReplaceFullPath, ReplacePrefixMatch, and hostname rewrite. |
| Request/response header modification | Supported | Add, set, remove operations on both request and response headers. |
| HTTP redirects | Supported | Full control over scheme, host, port, path, status code (301/302/303/307/308). |
| Request timeout | Supported | Per-rule request lifecycle timeout. |
| Backend request timeout | Supported | Per-rule backend connection timeout. |
| Retries | Supported | HTTPRoute `rules[].retry` (status codes, idempotent connection-reset retries, and attempts). |
| CORS | Supported | HTTPRoute `CORS` filter: preflight and simple requests. |
| External authorization (Envoy `ext_authz` v3 gRPC) | Supported | Pre-routing (GEP-5224) and post-routing (GEP-1494) `ExternalAuth` (`protocol: GRPC`): fail-closed gRPC client, `BackendTLSPolicy` enforcement, verified frontend mTLS leaf cert forwarding, `forwardBody`, and multi-`Set-Cookie` pass-through. |

### Resilience & Observability

| Capability | Status | Notes |
|------------|--------|-------|
| Passive outlier ejection | Supported | Ejects endpoints on connect failures or consecutive 5xx, with exponential backoff readmission. |
| Default request body size limit | Supported | 10 MiB limit on `Content-Length` and streamed request bodies; `dataplane.maxRequestBodyBytes` changes it. |
| OpenTelemetry tracing | Supported | W3C `traceparent` / `tracestate` propagation and batched OTLP/gRPC span export. |
| Prometheus metrics | Supported | Exposed on port 9090. |
| Health/readiness probes | Supported | Dedicated health port 8081 (`/healthz`, `/readyz`). |

### Infrastructure

| Capability | Status | Notes |
|------------|--------|-------|
| Zero-downtime config reload | Supported | `ArcSwap` for lock-free atomic config swap. In-flight requests always see a consistent snapshot. |
| Connection pooling (upstream keepalive) | Supported | Per-target sharded upstream connection pool. |
| Load balancing (round-robin) | Supported | Default across ready Service endpoints. |
| Graceful shutdown | Supported | Stops accepting on SIGTERM, marks `/readyz` unready, drains in-flight requests and TCP, TLS, UDP and WebSocket sessions. |
| PodDisruptionBudget | Supported | Controller provisions a PDB per Gateway. |

