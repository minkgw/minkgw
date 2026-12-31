# minkgw Architecture

minkgw is a Kubernetes Gateway API implementation in Rust; its data plane serves traffic on the [Rama](https://github.com/plabayo/rama) network stack. It ships as two binaries — a controller that watches Gateway API CRDs and compiles them into a protobuf config, and a dataplane that receives that config over gRPC and routes live traffic.

## System Overview

```mermaid
flowchart TD
    K8s["Kubernetes API Server"]

    subgraph Controller["minkgw-controller"]
        direction TB
        subgraph MainRT["Main Tokio Runtime — kube-rs controllers"]
            GWReconcilers["GatewayClass · Gateway · ListenerSet · ReferenceGrant · BackendTLSPolicy"]
            RouteReconcilers["HTTPRoute · GRPCRoute · TLSRoute · TCPRoute · UDPRoute"]
            CoreReconcilers["EndpointSlice · Service · Secret · ConfigMap · Namespace"]
        end

        Store["ConfigStore (DashMap)"]

        subgraph CompileRT["Compilation Thread — single-thread tokio RT"]
            Compile["change_notify → 100ms debounce → compile_config() → fingerprint → watch::Sender"]
        end

        subgraph GrpcRT["gRPC Server Thread — 2-worker tokio RT"]
            GrpcServer["WatchStream → StreamConfig RPC"]
        end

        MainRT --> Store
        Store --> Compile
        Compile --> GrpcServer
    end

    subgraph Dataplane["minkgw-dataplane — core + Rama adapter"]
        direction TB
        subgraph ReceiverRT["Config Receiver Thread — single-thread tokio RT"]
            Receiver["connect_and_stream() → build_listener_buckets · build_lb_map_from_proto → ArcSwap::store()"]
        end

        Slots["ArcSwap Slots: ProxySnapshot · ServiceLbMap · L4Config · TlsCertSlot"]

        RamaHTTP["Rama HTTP :80 (h2c)"]
        RamaHTTPS["Rama HTTPS (hand-off)"]
        SniMux["SNI Mux :443 TCP (peek)"]
        L4Proxy["L4 / UDP Proxy :NNN"]

        Receiver --> Slots
        Slots --> RamaHTTP
        Slots --> RamaHTTPS
        Slots --> SniMux
        Slots --> L4Proxy
        SniMux -- "hand-off" --> RamaHTTPS
    end

    K8s -- "watches" --> MainRT
    GrpcServer -- "CompiledConfig gRPC stream (TLS, pod token)" --> Receiver
```

The system has three distinct runtime boundaries in each binary, all isolated by OS threads with their own single-threaded tokio runtimes. This isolation is deliberate — it guarantees that reconciler storms can't starve the compilation loop, and that neither can starve the gRPC server.

## Data Pipeline

Here's what happens from the moment a user `kubectl apply`s an HTTPRoute to the moment that route handles its first request.

### 1. Reconciler writes to ConfigStore

The kube-rs controller framework detects the new HTTPRoute and calls `reconcile_http_route`. The reconciler validates the resource — checks that parentRefs point to an existing Gateway with an accepted GatewayClass, that backendRefs resolve to valid Services (with ReferenceGrant checks for cross-namespace refs), and so on. It then writes an `HTTPRouteState` into `store.http_routes` (a `DashMap<NamespacedName, HTTPRouteState>`); if that differs from what the store held, the compiler is woken (`notify_change`) and an `Event::Route` is published naming the route's parents and backend Services. A route none of whose parents is a Gateway or ListenerSet we manage is not stored at all: it is another implementation's (or not yet created), and the parent's own event re-runs the route when it appears.

The reconciler also updates the HTTPRoute's status conditions via the Kubernetes API (Accepted, ResolvedRefs) using server-side apply with the `minkgw` field manager.

### 2. Compilation loop wakes

The compilation loop (`compiler::compilation_loop`) runs on its own OS thread. It blocks on `store.change_notify.notified()`; `Notify::notify_one` stores a permit when nobody is waiting, so a notification sent between two iterations is never lost and there is no timer. When woken it compiles at once if the last compile is more than `COMPILE_DEBOUNCE` (100 ms) old, otherwise it waits out the remainder of that window first, so a single change propagates in milliseconds while a burst of writes coalesces into one compilation per window; it compiles only if the store is still marked dirty.

### 3. compile_config reads ConfigStore

`compile_config()` iterates every DashMap in the ConfigStore and produces a `CompiledConfig` protobuf message. For routes, this involves:

- Resolving effective hostnames by intersecting route hostnames with listener hostnames (the `compute_effective_hostnames` function). A route with hostnames `[foo.example.com]` bound to a listener with hostname `*.example.com` produces an effective hostname of `foo.example.com`. A route with no hostnames on a listener with no hostname produces `*`.
- Resolving listener ports from parentRef sectionName/port fields.
- Compiling each listener and rule's matches (path, headers, method, query params), filters (redirect, rewrite, header modification, CORS, mirrors, GEP-5224 / GEP-1494 `ExternalAuth` filters), timeouts, retries, and backend references into schema `5.0.0` `CompiledConfig` (`Listener` and `RouteConfig`) proto messages.
- Re-checking ReferenceGrants at compile time for cross-namespace backends, secrets, and `ExternalAuth.backendRef` targets, not just at reconcile time. This ensures that a deleted grant takes effect on the next compilation cycle.
- Resolving the endpoints of each backend Service port (`ConfigStore::backend_endpoints`): as for kube-proxy, those of the EndpointSlice ports with the Service port's name, each at the port number of its slice. This is what resolves a `targetPort` given by name. If no ready endpoint has that name, a numeric `targetPort` selects them by number. The backend also gets any matching `BackendTLSPolicy` (including valid, absent, and invalid states).

### 4. Fingerprint-based change detection

After compilation, `config_fingerprint()` computes a `u64` hash of the entire config. It proto-encodes each element (route, backend, listener, etc.) and hashes the bytes, then combines them using `wrapping_add`. The wrapping-add is the key property: it's commutative, so DashMap iteration order doesn't affect the result. Two configs with the same set of routes/backends/listeners in any order produce the same fingerprint.

If the fingerprint matches the previous compilation's fingerprint, the config is silently dropped — no version bump, no broadcast. This matters because reconcilers fire frequently (endpoint churn, status updates) and many of those firings produce identical compiled output.

The previous approach cloned the entire config, sorted all fields, and compared. Fingerprinting replaced that with zero clones and O(n) hashing during the compilation pass.

### 5. Watch channel broadcast

When the fingerprint differs, the compilation loop increments a generation counter (`store.compiled_version`, informational: it restarts with the controller), publishes the fingerprint itself in `store.compiled_fingerprint`, sets both `config.version` and `config.fingerprint`, and sends the config through a `tokio::sync::watch::Sender<CompiledConfig>`. The fingerprint is the config's identity everywhere else: identical content produced by any controller instance has the same fingerprint.

We chose `watch` over `broadcast` for a specific reason: `watch` always delivers the latest value. If the dataplane falls behind by multiple config versions (say it was slow applying a previous config), it skips straight to the current one. `broadcast` would queue every intermediate version, wasting bandwidth and causing lag. The tradeoff is that `watch` can only hold one value — there's no history — but that's exactly what we want for config distribution. The dataplane only ever needs the latest config.

### 6. gRPC streaming to the dataplane

The gRPC server (`ConfigServer`) runs on its own dedicated OS thread. When a dataplane connects via `StreamConfig`, the server subscribes to the watch channel and wraps it in a `WatchStream`, which yields the current value immediately (so the dataplane always gets a config on connect) and then yields on each subsequent change.

The dataplane's config receiver (`config_stream_loop`) runs in its own OS thread too, with a reconnecting loop. On connect, it sends a `ConfigRequest` with its node ID, schema version, Gateway identity, and the fingerprint of the config it is currently running. For every message it decides with `apply_decision`: a fingerprint different from what it runs is applied; the same fingerprint is a heartbeat (redundant push, or a restarted controller recompiling identical content); only a controller that predates fingerprints falls back to the old generation-order rule. After `apply_config` the dataplane calls the `ReportApplied` RPC with the fingerprint it applied. `ConfigStore::is_programmed_for(gateway)` is true when a dataplane serving that Gateway runs the current fingerprint of its slice, or the previous one within `PROGRAMMED_GRACE` (10 s) of it being superseded — a dataplane still picking up a new slice is not a Gateway that stopped working, so a route change does not flip `Programmed` to False and back. The store publishes `Event::Programmed(gateway)` only when that answer moves (an ack, a disconnect, a slice change with no current dataplane, or the grace window lapsing, which the compile loop schedules), so status is written only when it changes and no user object is touched to requeue.

### 7. Route map building and ArcSwap

When the dataplane receives a new `CompiledConfig`, `apply_config()` builds new internal data structures from the proto:

- `build_listener_buckets_from_proto` groups routes by `(listener_port, listener_hostname, route_host)` to enforce `GatewayHTTPListenerIsolation`, building `HostRoutes` with sorted `PathRoute` entries (exact matches first, then prefix longest-first).
- `build_lb_map_from_proto` creates per-(service, port) `Pool` instances from backend endpoints, reusing existing pools whose endpoint set is unchanged so round-robin position and passive outlier state survive unrelated config updates.
- `build_l4_config_from_proto` constructs the `L4Config` with TLS listener routing tables and TCP/UDP proxy mappings (UDPRoute datagrams are served by `udp_proxy.rs`: one socket per UDP listener port, per-client sessions to weighted backends).

All of this happens in the config receiver thread (with `has_unsupported_external_auth` withholding `ReportApplied` ACKs if an unsupported auth protocol appears). Once the new snapshot is built, it is swapped into the shared `ArcSwap` slots atomically:

```rust
state.lbs.store(Arc::new(new_lbs.clone()));
state.snapshot.store(Arc::new(ProxySnapshot {
    listeners_by_port: new_listeners_by_port,
    any_port_listeners: new_any_port_listeners,
    lbs: new_lbs,
    namespaced_lbs: new_namespaced_lbs,
    backend_tls: new_backend_tls,
    backend_client_cert: new_backend_client_cert,
    lb_signatures: new_lb_signatures,
    ..
}));
state.l4_config.store(Arc::new(new_l4));
```

Worker threads calling `snapshot.load()` get a single consistent snapshot — either entirely the old config or entirely the new one. There's no lock, no mutex, no blocking. Readers on the old config drain naturally as the `Arc` refcount drops to zero.

### 8. Request routing

A request arrives at the Rama HTTP service on the original client socket (the listener manager hands it over in-process, so the local port is the real listener port). `plan::plan_request` in the core selects the single most-specific `ListenerBucket` claiming the request host on that port, then looks up the route within that listener:

1. Exact route host match
2. Domain wildcard match (e.g., `foo.example.com` -> `*.example.com`)
3. Catch-all `*` route host

Once a `HostRoutes` is found, `match_request` does multi-dimensional matching: path (exact > prefix longest-first > regex), then method, headers, and query parameters — all with AND logic per the Gateway API spec. The first matching `PathRoute` wins.

## Controller Architecture

### Three Isolated Runtimes

The controller runs three OS threads, each with its own tokio runtime:

**Main runtime** (`#[tokio::main]`): Runs all kube-rs controllers (one per CRD type) as spawned tasks. Each controller watches its CRD via the Kubernetes API and runs a reconcile function that validates the resource and writes state to the ConfigStore.

**Compilation thread** (`std::thread::spawn` with `tokio::runtime::Builder::new_current_thread`): Runs the compilation loop exclusively. The isolation guarantees that even if the main runtime is saturated with reconciler tasks (common during initial cluster sync or mass resource updates), compilation still runs promptly. The debounce is trailing-edge only: an idle loop compiles immediately, and 100 ms is deliberately short — we'd rather compile a few extra times than delay config propagation.

**gRPC server thread** (`std::thread::spawn` with `tokio::runtime::Builder::new_multi_thread` and 2 worker threads): Runs the tonic gRPC server. Isolated so that a slow dataplane or network issue can't block reconcilers or compilation.

### ConfigStore and DashMap

The `ConfigStore` (`crates/minkgw-controller/src/store.rs`) is the central shared state between reconcilers and the compiler. Every resource type gets its own `DashMap` — `gateway_classes`, `gateways`, `listener_sets`, `http_routes`, `grpc_routes`, `tls_routes`, `tcp_routes`, `udp_routes`, `reference_grants`, `backend_tls_policies`, `endpoints`, and `secrets`.

DashMap was chosen over `RwLock<HashMap>` because reconcilers run concurrently (they're independent tokio tasks on the main runtime) and frequently write to different maps simultaneously. DashMap uses sharded internal locks, so a write to `http_routes` doesn't block a write to `endpoints`. The compiler reads all maps during `compile_config()` — it iterates each DashMap, which acquires per-shard read locks that are released immediately per iteration step.

There's also auxiliary state: `service_port_map` (maps service ports to target ports, populated by the Service reconciler), `service_app_protocols` (appProtocol annotations for H2C/WebSocket/HTTPS detection), and `compiled_version` / `data_plane_versions` (for the Programmed status condition flow).

### Change Signaling

Two signals leave the store, both only when something actually changed (`insert_and_notify` compares before writing; every publisher compares first):

- `notify_change()` wakes the compilation loop (`change_notify: Notify`, one waiter, `notify_one`).
- `publish(Event)` puts a dependency event on a `tokio::sync::broadcast` bus (`store.events`). Every controller whose objects derive status from someone else's state subscribes through `triggers::on_events`, mapping each event to the objects to re-reconcile from its own reflector: routes follow their parents (`Event::Gateway`, `Event::ListenerSet`), backend Services, ReferenceGrants in namespaces they reach into and their Namespace's labels; Gateways follow their class, attached routes and ListenerSets, data plane acks (`Event::Programmed(gateway)`), and grants/labels their TLS refs and selectors depend on; ListenerSets follow their parent, siblings and routes; policies follow acks and same-kind siblings on the same target (`Event::Policy`). A subscriber that lagged behind the bus re-reconciles everything it owns.

Because the event is published after the store write, the dependent reconcile always sees the new state, which is what the old `watches` on other Kubernetes kinds could not guarantee (the watched object's reconciler runs on its own schedule). And because unchanged reconciles publish nothing, two controllers cannot re-trigger each other indefinitely. Together these replace every timed requeue: reconcilers return `Action::await_change()`, with one exception, a Gateway whose dataplane Service is not yet reachable re-probes every second (`ADDRESS_PROBE_INTERVAL`) because kube-proxy programming a ClusterIP produces no event.

Deletions come from the watch itself: `registry::controller` builds every controller from a `touched_objects` reflector stream (`Controller::for_stream`), so a delete triggers a reconcile request that the runtime reports as `ObjectNotFound` and the kind's `Gone` hook evicts the object and publishes its event. (`Controller::new` only reconciles applied objects; with timed requeues gone, a deleted route would otherwise have stayed compiled until the prune task ran.)

`watches` on other kinds remain only where the dependency is a Kubernetes object we do not reconcile in dependency order (ConfigMap, Secret, the dataplane's own EndpointSlice), and they go through `registry::cache_then`, which writes the cache before naming the dependents.

### Store Pruning

There's a subtle problem with kube-rs: when an object is deleted and no requeue was pending for it, the controller may never learn it's gone. Deletions normally arrive through the `touched_objects` watch (see Change Signaling); as a safety net a pruning task runs every 120 seconds on the main runtime, compares every ConfigStore map against the controllers' own reflector caches (no API LISTs) and removes entries that no longer exist. If it prunes anything, it calls `notify_change()` to trigger recompilation.

The pruning covers HTTPRoutes, Gateways, ReferenceGrants, GRPCRoutes, TLSRoutes, TCPRoutes and UDPRoutes. ObjectNotFound errors from reconciler callbacks also trigger cleanup.

## Dataplane Architecture

### Startup Sequence

The dataplane `main()` starts by spawning the config receiver thread, then blocks the main thread waiting for the first config with a 60-second deadline. This ensures the proxy doesn't start accepting connections until routes are loaded. If the controller is unreachable for 60 seconds, the process exits (the pod restarts via Kubernetes).

Once the first config arrives:

1. The listener manager (`l4_proxy::run_l4_proxy`) spawns on its own OS thread. It binds every listener port in the compiled config (HTTP, HTTPS, TLS, TCP as TCP sockets; UDP as UDP sockets) and follows config changes: a new listener port is bound within a second, a removed one released. When the pod drains, it closes the TCP listeners, binds nothing more, and returns once the last TCP, TLSRoute and UDP session has ended (`drain::Drain`).
2. The Rama HTTP and HTTPS services have no sockets of their own: they accept connections the listener manager hands over in-process (`serve::handoff_loop` reads an mpsc channel of accepted `std::net::TcpStream`s and serves each with `SocketInfo` carrying the real peer and listener port). HTTP ports go straight to the HTTP service (h2c enabled for gRPC); HTTPS/TLS ports go through the SNI decision first.
3. UDP ports are served by `udp_proxy.rs` (per-client sessions to UDPRoute backends).
4. Health check endpoint binds port `8081` on every interface
5. Prometheus metrics endpoint binds port `9090` on every interface

The dataplane uses mimalloc as the global allocator for better multi-threaded allocation performance.

### Worker Threads

The Rama stack runs on one multi-thread tokio runtime with `runtime::worker_threads()` workers: `DATAPLANE_THREADS` if set, else the cgroup CPU quota, else the host's cores. HTTP/1.1 and HTTP/2 (prior knowledge or ALPN) share one `HttpServer::auto` with bounded h2 settings (100 concurrent streams, 64 KiB header lists, 64 KiB frames) and a 64 KiB HTTP/1 read buffer. Health (`:8081`) and metrics (`:9090`) run outside the graceful-shutdown guard so they answer during a drain.

### Request Flow

The network stack is a thin adapter; every decision is the core's.

**Pre-Routing Auth & Listener Binding** — `ProxyService::handle` drops the headers that the client's `Connection` names, and takes HTTP itself (`h2c`, `TLS`) out of its `Upgrade`, because requests in such a tunnel would skip everything below. It also decodes unreserved characters in the path and resolves its dot segments (`request_path::forwarded_path`), so that authorization servers and the backend get the same path. It then calls `plan::resolve_listener` on the port, SNI, and HTTP `Host`/`:authority`, short-circuiting mismatched coalesced HTTP/2 connections with `421 Misdirected Request` before any auth filter runs. If the bound listener carries GEP-5224 `ExternalAuth` filters, `ExtAuthzClient` evaluates them in list order over Envoy `ext_authz` v3 gRPC (`protocol: GRPC`, using `namespaced_lbs` and the three-state `BackendTLSPolicy` map — valid TLS, absent plaintext, or fail-closed `502` on invalid policy), passing verified frontend mTLS leaf certs as URL-escaped PEM in `attributes.source.certificate`, buffering `forwardBody` (with HTTP/2 trailers) up to `maxSize` (`413` on overflow), forbidding `Host`/`:authority` mutations, and accumulating `response_headers_to_add`.

**Plan & Post-Routing Auth** — `plan::plan_request_with_listener` routes within the already-bound listener (preserving Listener Match Invariance), for all spellings of a path alike (`request_path::matching_path`), and answers one of three ways: `Respond` (404, CORS preflight, 413, unresolved filter 500, 400 if an encoded slash in the path makes the route unclear), `PostAuthRespond` (redirects, invalid-backend 500/gRPC UNAVAILABLE, or invalid-TLS 502 gated behind route auth), or `Forward` (carrying the backend pool, `BackendTLSPolicy`, timeouts, retries, mutations, URL rewrites, CORS headers, post-routing GEP-1494 `ExternalAuth` filters, `deferred_mirrors`, and the OpenTelemetry span). Post-routing `ExternalAuth` runs before upstream dispatch under the shared `timeouts.request` deadline, permits `Host`/`:authority` mutations, triggers `deferred_mirrors` only on allow, and applies `reply.headers` / upstream headers before accumulated `response_headers_to_add` (preserving repeated `Set-Cookie` headers and `ADD_IF_ABSENT`/`OVERWRITE_IF_EXISTS` semantics).

**Forward** — `proxy.rs` sets `X-Forwarded-For` and `X-Real-IP` (`X-Forwarded-Proto: https`, for a request that came over TLS, and `X-Forwarded-Host` were added before any filter ran, unless the request had them, so that `ExternalAuth` servers, route matches, mirrors and the backend are told the same), applies the request header mutations and `traceparent`, rewrites path and host, and sends through `client::Upstream`: minkgw's own connector over Rama's TCP and TLS connectors, with idle connections sharded per target (address, HTTP version, and TLS fingerprint, so a connection verified under one `BackendTLSPolicy` never serves another). Retries replay buffered bodies (and trailers) on the configured status codes and connection errors. Upstream errors map to Gateway API statuses: 502 for a backend that is refused, reset or not connected within `dataplane.backendConnectTimeoutSeconds`, 504 for a configured timeout, 503 for a Service without a ready endpoint, 500 for a backend that does not exist or that the route may not use.

**Finish** — The hop-by-hop headers of the backend's response are dropped, with those that its `Connection` names (a `101 Switching Protocols` keeps `Upgrade`, and `Connection: upgrade`). Then response header mutations, CORS headers, and accumulated `ExternalAuth` `response_headers_to_add` are applied, also to a `101` (except to its `Sec-WebSocket-*` headers), and the request is counted (`Forward::finish`, which also ends the span).

### ArcSwap for Zero-Lock Config Reads

Every shared config structure in the dataplane is wrapped in `Arc<ArcSwap<T>>`:

```rust
type SnapshotSlot = Arc<ArcSwap<ProxySnapshot>>;
type ServiceLbMap = Arc<ArcSwap<HashMap<(Arc<str>, u16), Arc<Pool>>>>;
type L4ConfigSlot = Arc<ArcSwap<L4Config>>;
```

The frontend TLS table (`PortServerConfigs`) keeps its `ArcSwap` private and is shared as `Arc<PortServerConfigs>`.

`ArcSwap::load()` returns a guard that holds an `Arc` pointing to the current value. This is wait-free on the read path (no CAS loop, no spinlock). The writer calls `store(Arc::new(new_value))`, which atomically swaps the pointer. Old values are deallocated when all readers drop their guards.

We considered `RwLock` and rejected it because worker threads would contend on the read lock during high-throughput traffic. With ArcSwap, every request loads a snapshot independently — there's zero contention between workers.

### Mirror Requests

Mirror responses are ignored. `mirror::select_mirrors` samples and resolves the targets in the planner, or after post-routing `ExternalAuth` allows, and `proxy.rs` hands each one the request body before the first primary attempt. Retries of the primary do not repeat it. A tokio task per mirror sends an HTTP/1.1 request with the body and trailers of the primary: buffered bodies are shared, streaming ones are copied through a queue of 1 MiB per mirror.

Mirrors are best-effort and never delay the primary. A mirror is cancelled when its queue is full, when connecting, writing one part or waiting for the client's next part takes over 5 s (less for connecting if `dataplane.backendConnectTimeoutSeconds` is shorter), or when the target closes or the request body ends before the whole body is sent; the target then sees a truncated request, not a short one that looks complete. At most 128 mirrors run per pod, 64 of them with a streaming body, and more are skipped. Each skipped or incomplete mirror counts in `proxy_mirror_failures_total`.

## TLS Architecture

### HTTPS/TLS ports: The SNI Multiplexer

An HTTPS or TLS listener port is shared between three modes of traffic, and the SNI decision (`l4_proxy::handle_l4_connection`, `sni_mux_decision_for_port`) sorts them out per port. The listener manager accepts the raw TCP connection and peeks the ClientHello to extract the SNI extension without consuming bytes from the socket. `:443` below stands for any such port.

```mermaid
flowchart TD
    Client["Client"] -- "TLS ClientHello (SNI: foo.example.com)" --> Peek

    subgraph Mux["SNI Multiplexer (:443)"]
        Peek["Peek 4KB → extract SNI via rustls"]
        Match["1. Find best matching TLS listener (exact > *.subdomain > *.tld > any)"]
        Lookup["2. Look up route within that listener"]
        Decide{"sni_mux_decision()"}
        Peek --> Match --> Lookup --> Decide
    end

    Decide -- "Passthrough" --> Passthrough["copy_bidirectional to backend (TLS untouched)"]
    Decide -- "TlsTerminate" --> TlsTerminate["Accept TLS handshake → re-encrypt with BackendTLSPolicy or copy_bidirectional plaintext (TLSRoute Terminate)"]
    Decide -- "Terminate" --> Terminate["Hand socket to Rama HTTPS (in-process channel)"]
    Decide -- "Reject" --> Reject["Drop connection (SNI matches listener, no route)"]
```

The decision logic in `sni_mux_decision()`:

1. If no SNI is present, hand the connection to the HTTPS service (Terminate).
2. Find the most specific TLS listener whose hostname matches the SNI. Specificity scoring: exact hostname = 1000, wildcard = (number of dots + 2), empty (match-all) = 1. If an HTTPS listener of the port matches with a higher score, it gets the connection (Terminate).
3. If a listener matches, look up a route within that listener's scope (exact hostname first, then wildcard).
4. If route found on a Passthrough listener: proxy bidirectionally to the backend. The TLS is never decrypted.
5. If route found on a Terminate listener: perform TLS termination using the listener's certificate (from the Gateway's Secret reference), then forward to the backend — originating upstream TLS with CA, hostname, and SAN verification (plus any Gateway backend client certificate) when a valid `BackendTLSPolicy` targets the backend, failing closed without plaintext fallback when the policy is invalid, or proxying plaintext TCP when no policy applies. This is for TLSRoute with mode=Terminate.
6. If a listener matches but no route exists: reject (drop the connection). This prevents TLS passthrough listeners from leaking traffic to the HTTPS handler.
7. If no TLS listener matches at all: hand the connection to the HTTPS service. This handles HTTPS traffic for HTTPRoutes and GRPCRoutes.

### HTTPS hand-off (no loopback hop)

The SNI mux owns the `:443` socket. When a connection is to be terminated as HTTPS, the mux converts the accepted `tokio::net::TcpStream` to a `std::net::TcpStream` and sends it over an in-process channel; the Rama HTTPS service (`PortTlsAcceptor`, which picks the rustls config of the port when it processes the ClientHello and refuses ports without one) accepts from that channel. The peeked ClientHello is still in the kernel buffer, so the TLS handshake proceeds normally, and the socket carries the real client address and the real local port (443). Consequences: no second TCP connection or extra copy per HTTPS byte, `X-Forwarded-For` sees the real client address rather than `127.0.0.1`, and the router needs no internal-port remapping (`listener_scheme_and_port()` only picks the scheme). A handshake that takes longer than 10 s ends the connection, here and for `TLSRoute` termination.

### TLS Certificate Hot-Reload

HTTPS certificates come from Kubernetes Secrets referenced by Gateway listeners. The controller resolves Secret data at compile time and inlines the PEM-encoded cert/key into the `CompiledConfig` proto. On the dataplane side:

1. Before the config receiver starts, `bootstrap()` generates a self-signed `P-384` bootstrap certificate and an empty frontend TLS table (`PortServerConfigs`), shared by the receiver and `PortTlsAcceptor`.
2. `apply_config` groups the HTTPS listeners by port and builds one rustls `ServerConfig` for every active HTTPS port: an `SniCertResolver` over that port's certificates (storing multi-cert-ready `Vec<(CertKeyInfo, Arc<CertifiedKey>)>` entries, or the bootstrap certificate if it has none) and the port's client-validation and crypto policies. The most specific listener that matches the SNI decides: exact hostname, then single-label wildcard, then the listener without a hostname. If its certificate is malformed or blocked by active `enforce` policy (`Listener.tls_cert_blocked` from the controller, or a pair that fails `load_server_pair` / policy checks on the dataplane), the resolver records a tombstone (`PolicyBlocked` or `Malformed`) and denies the handshake (`access_denied`) without falling through to wildcard or default certificates. Only a name that no listener with a certificate or denial matches gets the port's fallback certificate. It replaces the whole table in one atomic store before it publishes routes and listener ports, and before the config is reported to the controller. If the table cannot be built, nothing of the config is applied or reported.
3. When no TLS input or policy digest changed, the installed table stays, including its session caches. Otherwise every port starts with fresh `ticketer`/session caches, so a session never resumes under a changed policy. A port that requires a valid client certificate (`AllowValidOnly`) has no resumption at all, because a resumed session would keep a certificate that has expired since.

The result is zero-downtime certificate rotation and crypto-policy enforcement with no restarts and no disk I/O on the hot path.

### mTLS

**Frontend (client certificates).** `Gateway.spec.tls.frontend` gives every HTTPS listener a client-validation policy: `default.validation` unless a `perPort[]` entry matches the listener port. The Gateway reconciler resolves each `caCertificateRefs` entry (core ConfigMap, key `ca.crt`, same namespace or granted by a ReferenceGrant) into `GatewayState.tls`, stored together with the listeners; the compiler inlines the PEM bundles as `Listener.client_validation` (`ca_cert_pems`, `mode`). On the dataplane `client_validation_from_listeners` collapses that to one policy per port and `PortServerConfigs::install` adds it to the port's `ServerConfig` (a `WebPkiClientVerifier`, wrapped in `InsecureFallbackVerifier` for `AllowInsecureFallback`, or a fail-closed verifier when the policy has no usable CA). Every HTTPS port shares one hand-off channel, so the choice is made per connection: `PortTlsAcceptor` asks `PortServerConfigs` for the config matching the socket's local port, once Rama has read the ClientHello. A port that is not in the table is refused before HTTP, even if the connection was accepted while its listener was still active; only a listed port without a policy skips client authentication. Status: unresolvable CA → listener `ResolvedRefs=False` (`InvalidCACertificateRef`, `InvalidCACertificateKind`, `RefNotPermitted`); no usable CA at all → `Accepted=False/NoValidCACertificate`. The compiler rechecks each CA ConfigMap and its ReferenceGrant. Until the listener's owner has reconciled and withdrawn it, the listener is still sent with its policy, but with an empty CA list, and under `AllowValidOnly` the dataplane rejects every client. An absent `client_validation` always means that the port has no policy. Any insecure-fallback block → Gateway `InsecureFrontendValidationMode=True`.

**Backend (client certificate).** `spec.tls.backend.clientCertificateRef` names a TLS Secret; the compiler emits one `CompiledConfig.gateway_backend_tls` entry per Gateway (scoped per Gateway by `scope_config`, part of the fingerprint). The dataplane parses it once into a `ClientIdentity` and caches it on the snapshot; the plan carries it in `Forward.client_identity`, and the upstream client presents it on TLS connections (`minkgw_dataplane_core::tls::build_backend_tls_client_config`, built with policy-aware signing keys and cached per policy/identity). The Gateway reports `ResolvedRefs` for the reference (`InvalidClientCertificateRef` / `RefNotPermitted`).

### Cryptographic Agility (MIP-0002)

`minkgw` enforces and dry-runs cryptographic policy per `GatewayClass` with zero dataplane restarts (see [MIP-0002](./mip-0002-ca.md)).

**Controller (`minkgw-controller`):**

- **Control surface & durable LKG:** `GatewayClass.spec.parametersRef` points to a core `ConfigMap` containing `tlsPolicy.yaml` (strict YAML 1.2 Core via `serde-saphyr`) with independent optional `enforce` and `audit` rule sets. Resolved `Active` class policies persist atomically per class in controller-namespace `Secret` `minkgw-tls-policy-lkg` (keyed by raw `<class>` name) before `store.notify_change()`, so controller restarts, failovers, or malformed edits retain serving policy for existing Gateways without flapping (`Retained` / `Unresolved` states).
- **Stage 0.5 startup ordering:** `promotion.rs` holds promotion until Stage 0 `ConfigMap`/`Secret`/LKG reflectors sync and `GatewayClass` policy states settle (including synthesizing deleted `Active` classes from `minkgw-tls-policy-lkg` when unclaimed by another `controllerName`), preventing cold-start policy drops or status flaps.
- **SPKI auditing & wire emission:** `x509-parser`-based SPKI classification (shared in `minkgw-types` alongside `load_server_pair` to preserve X.509 v1 and critical `certificatePolicies` leaves) audits listener `Secret`s, `clientCertificateRef` `Secret`s, and CA `ConfigMap`s against active `enforce` and `audit` rules, exporting controller metrics on `:8082/metrics` (`minkgw_controller_tls_policy_invalid`, `minkgw_controller_tls_policy_errors_total`, `minkgw_controller_noncompliant_certs`, and `minkgw_controller_dataplane_policy_pending_pods`). The compiler emits `GatewayTlsCryptoPolicy` (schema `5.x`, with `CONTROLLER_SUPPORTS_ENFORCE = true` and `tls_cert_blocked` / `cert_blocked` markers).

**Dataplane (`minkgw-dataplane-core`, `minkgw-dataplane`):**

- **`CompiledTlsPolicy`:** Compiles independent `enforce` and effective `enforce ∩ audit` (`CompiledRuleSet`) policy rules, including `kxGroups` preference ordering (such as `X25519MLKEM768` ahead of classical groups), hybrid component blocking, `minTlsVersion`, `cipherSuites`, `blockedKeyAlgorithms`, and `minRsaBits`. Policy-free fast paths stay zero-allocation.
- **Signing & peer verification:**
  - `PolicySigningKey` filters local signing schemes for both servers and backend client identities; under backend `enforce` with a configured client identity, `ClientConfig` sets `Resumption::disabled()` (and `Tls12Resumption::Disabled`) and inspects a per-dial `client_identity_withheld` flag so empty `choose_scheme` results fail closed (`502`) without sending request bytes.
  - `PolicyClientCertVerifier` wraps **outside** `InsecureFallbackVerifier` (so clients presenting a blocked cert are rejected before fallback, while conforming clients that omit it remain anonymous under `AllowInsecureFallback`).
  - `PolicyServerCertVerifier` checks peer chains via `rustls-webpki` `public_key_alg_id()` filtering and `VerifiedPath` SPKIs (plus SPKI-filtered `RootCertStore`), delegating to `NoChainCheckVerifier` when chain verification is disabled.
- **Certificates & bootstrap:** `SniCertResolver` stores multi-cert-ready `Vec<(CertKeyInfo, Arc<CertifiedKey>)>` entries alongside `PolicyBlocked` and policy-free `Malformed` tombstones (`resolve() -> None` / `access_denied`, never falling through to wildcard/default certs). `bootstrap()` generates a self-signed `P-384` placeholder certificate (excluded from `minkgw_tls_noncompliant_certs`).
- **Unified backend TLS & prompt pool retirement:** A unified `tokio_rustls::TlsConnector` path serves HTTP/1, HTTP/2, gRPC, `TLSRoute` `Terminate`, `RequestMirror`, and `ext_authz`. `UpstreamTarget::tls_key` separates `enforce` policy keys from `audit` keys (`audit_backend_key`), so audit-only updates dial fresh audited connections without marking existing connections stale. Superseded HTTP/2 and HTTP/1 idle connections are retired promptly (`retire_superseded_h2` / `evict_superseded_policy`) rather than waiting for the 300 s idle sweep.
- **Synchronous reload & dual-digest ACKs:** `apply_config_for_gateway_with_recorder` / `publish_config_for_gateway_with_recorder` build and install `PortServerConfigs::install` synchronously before publishing `ArcSwap` slots in strict order (`FrontendTls` → `Lbs` → `ProxySnapshot` → `L4Config`), then invoke compliance recorder updates (`on_enforce_policy_swap`, `set_applied_policy`, `set_noncompliant_certs`) and report both `applied_enforce_digest` and `applied_audit_digest` from the installed snapshot via `ReportApplied`.
- **Compliance telemetry & stale-policy tracking:** Frontend HTTPS classifies `ClientHello` upfront via `OnceLock<ClientHelloCapture>` (and `TLSRoute` `Terminate` reuses its existing peek buffer with no extra reads) for accurate `audit` reporting and error attribution (`PortTlsEntry` preserves `enforce`/`audit`/`resolver`). `TlsComplianceRecorder` (scoped to `ProxyMetrics`, with `ProxyMetrics::isolated()` for tests) exports all seven `:9090/metrics` series and rate-limited `WARN` logs on `minkgw_dataplane::tls_compliance`. `StalePolicyTracker` uses a packed `STALE_BIT | live_count` atomic epoch (guarded by `stale_mu` after retirement so gauges never dip negative) across frontend HTTPS (including WebSocket `copy_upgraded` tasks), `TLSRoute` `Terminate` (`copy_bidirectional_idle`), and backend TLS streams (`UpstreamTlsIo` / `TrackedTlsStream`) through `Drain` teardown.

## Config Change Detection

The fingerprinting approach (`config_fingerprint` in `compiler.rs`) deserves its own section because it solves a real problem with DashMap-based stores.

DashMap doesn't guarantee iteration order. If you iterate `store.http_routes` twice, you might get the entries in a different order. The previous change detection approach cloned the entire `CompiledConfig`, sorted all fields, and compared with the previous clone. This worked but was expensive — it allocated a full copy of every route, backend, and listener on every compilation cycle.

The fingerprint replaces this with a `u64` computed during compilation:

```rust
fn config_fingerprint(config: &CompiledConfig) -> u64 {
    let mut fp: u64 = 0;
    for r in &config.routes { fp = fp.wrapping_add(hash_msg(r)); }
    for b in &config.backends { fp = fp.wrapping_add(hash_msg(b)); }
    for l in &config.listeners { fp = fp.wrapping_add(hash_msg(l)); }
    // ... same for tls_passthrough_routes, tcp_proxy_routes, etc.
    fp
}
```

Each element is proto-encoded to bytes and hashed with `DefaultHasher`. The per-element hashes are combined with `wrapping_add`, which is commutative — `a + b + c == c + a + b` regardless of iteration order. Zero allocations beyond the per-element encode buffer (which is stack-allocated for small messages).

The tradeoff is that wrapping-add has a theoretical collision risk: two different configs could produce the same fingerprint. In practice, with 64-bit hashes and proto-encoded messages, the probability is negligible; the next real change produces a new fingerprint and is pushed.

## Key Design Decisions

### Watch over Broadcast for Config Distribution

`tokio::sync::watch` holds exactly one value — the latest. When the sender writes a new config, any receiver that hasn't read the previous one skips directly to the new value. `tokio::sync::broadcast` would queue every intermediate config, and a slow receiver could either lag (wasting bandwidth replaying outdated configs) or overflow (losing messages and requiring reconnection logic).

For config distribution, the latest-wins semantic of watch is correct by definition. There's no value in a dataplane applying config v5 if v6 is already available. The `WatchStream` adapter makes this work with tonic's streaming response type.

### Dedicated OS Threads (not tokio::spawn)

Each isolated component (compilation loop, gRPC server, config receiver, SNI mux, L4 proxy) gets its own `std::thread::spawn` with a `new_current_thread` tokio runtime. We could have used `tokio::spawn` on a shared multi-threaded runtime, but:

- **No starvation**: During initial cluster sync, the main runtime may have hundreds of reconciler tasks queued. A compilation loop running as just another task on that runtime could be delayed by seconds. On its own thread, it runs immediately.
- **Panic isolation**: `catch_unwind` in the compilation loop catches panics without affecting reconcilers. On a shared runtime, a panic in one task can poison the runtime.
- **Predictable scheduling**: The compilation thread does one thing — wake, compile (after the rest of the debounce window if one is running), fingerprint, maybe send. No competing work.

The cost is a few extra OS threads, which is negligible.

### ArcSwap over RwLock

Covered above, but the core reason: RwLock introduces contention on the read path. Even "uncontended" RwLock has a CAS loop that cache-bounces across cores. With the proxy handling tens of thousands of requests per second across multiple worker threads, each doing a route lookup, even brief contention adds up. ArcSwap's `load()` is a single atomic load — it reads the pointer, increments a refcount, done. The writer path (`store()`) is slightly more expensive, but config updates happen at most a few times per second.

### DashMap over RwLock<HashMap>

Same principle as ArcSwap but for the controller side. Reconcilers for different resource types run concurrently. With `RwLock<HashMap>`, a write to any resource type would block reads to all resource types (since they'd share one lock). DashMap provides per-shard locking, so concurrent writes to different resource types (the common case) don't contend at all.

### Prost (proto) over Serde for Config Wire Format

The config wire format between controller and dataplane is protobuf, compiled with prost. We could have used JSON (serde_json) or bincode, but:

- **Schema evolution**: Protobuf handles field additions gracefully — old dataplanes ignore unknown fields, new dataplanes use defaults for missing fields. The `schema_version` field enables hard breaks when needed: both sides refuse a peer with another major version, and a dataplane that is refused keeps its last config. A new meaning for existing fields that an older dataplane would read less strictly needs a new major, as the empty client CA list did in `5.0.0`.
- **Size**: TLS certificates are inlined in the config. A config with multiple HTTPS listeners can be several MB. Protobuf's binary encoding is significantly smaller than JSON for this data.
- **Streaming**: tonic natively supports protobuf streaming. Using a different format would mean either reimplementing streaming or adding a serialization layer on top of tonic.
- **Type safety**: Prost generates Rust structs with correct types from the `.proto` file. Changes to the wire format are caught at compile time in both controller and dataplane.
