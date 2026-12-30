# Changelog

All notable changes to minkgw are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Security

- **A less specific listener served the hostname of a rejected listener without its `ExternalAuth` filter:** if a listener with such a filter was rejected, for example because the filter names a protocol that is not supported, and another listener of the port covered its hostname with a wildcard or without a hostname, requests for the hostname went to the routes of that listener, without authorization. The rejected listener now keeps its hostname, and answers with an error. This also applies to a `ListenerSet` listener whose filter is valid and that was rejected for another reason, such as a certificate that it may not use.
- **A client could supply an identity header that the authorization server left empty:** if a gRPC `ExternalAuth` server answered with an empty value for a header that it overwrites, such as `x-auth-groups` for a user without groups, the dataplane ignored the change, and the backend got the value that the client had sent. An overwrite with an empty value now removes the header, unless the server asks to keep it with `keep_empty_value`. So does one with a value that is not valid in HTTP.

### Fixed

- Listeners of a Gateway that share a port no longer report `Conflicted=True` if one has a more specific hostname than the other, such as `admin.example.com` next to `*.example.com` or next to no hostname. Only listeners with the same port, protocol and hostname conflict.

## [0.9.0] - 2026-12-30

> **Upgrade notes:** the config stream schema is unchanged from `0.8.0`, and no chart value was removed or has a new default. Upgrade in place with `helm upgrade`. Fixes are in both images: if your values pin `controller.image.tag` or `dataplane.image.tag`, including values carried over by `--reuse-values`, update or remove both. From `0.8.2` or earlier, also follow the upgrade notes of the releases in between.
>
> - **Permissions:** the upgrade replaces the controller's ClusterRole and ClusterRoleBinding by ones whose names end with the namespace, and the ClusterRole has new permissions, listed below. Whoever runs `helm upgrade` must be allowed to grant them.
> - **Alerts:** a Gateway without a ready dataplane pod now reports `Programmed=False`, so alerts on that condition can fire where they did not before. Clients that send a malformed or cut-off body now show up as `400` and no longer as `502`.
> - **Two installs in one cluster:** if both have the same `controllerName`, only one of them is active after the upgrade. See [Several installs in one cluster](docs/deployment.md#several-installs-in-one-cluster) first.

> **Upgrade notes (TLS policy):** When upgrading from `0.8.x`, upgrade the controller and all dataplane images first, wait for both rollouts to finish, and only then set `enforce:` in `tlsPolicy.yaml`. Before rolling back to `0.8.x`, remove `enforce:` first and confirm `GatewayClass` reports `Accepted=True` / `minkgw.dev/ParametersValid=True`, the class key in `minkgw-tls-policy-lkg` no longer carries `enforce:`, `minkgw_controller_dataplane_policy_pending_pods == 0`, and every active dataplane pod reports `enforce_digest="default"` before changing images; rolling back images while `enforce:` is still stored leaves the `0.8.x` rollout stuck. See [`docs/deployment.md`](docs/deployment.md#cryptographic-agility-gatewayclass-tls-policy).

### Added

- `GatewayClass` TLS cryptographic policy enforcement (`enforce:`, which `0.8.3` and earlier rejected) and dry-run auditing (`audit:`) via `GatewayClass.spec.parametersRef` (`tlsPolicy.yaml`) with zero pod restarts, covering minimum TLS version, ordered key-exchange groups (including `X25519MLKEM768`), cipher suites, signature algorithms, blocked key algorithms across key exchange/signatures/X.509 paths, and `minRsaBits`. Also adds seven dataplane compliance metrics on `:9090/metrics` (including `minkgw_tls_policy_applied_info`, `minkgw_tls_policy_violations_total`, and `minkgw_tls_connections_stale_policy`), rate-limited `WARN` logs on target `minkgw_dataplane::tls_compliance`, and Helm chart values `controller.parametersRef.*` and `tlsPolicy.*` (`enabled`, `configMapName`, `yaml`). See [`docs/deployment.md`](docs/deployment.md#cryptographic-agility-gatewayclass-tls-policy) and [`docs/mip-0002-ca.md`](docs/mip-0002-ca.md).
- Chart values for dataplane settings that had none: `dataplane.maxRequestBodyBytes` (the limit was fixed at 10 MiB), `dataplane.l4IdleTimeoutSeconds`, `dataplane.udpIdleTimeoutSeconds`, `dataplane.externalAuthTimeoutMilliseconds`, and `dataplane.tracing.headersSecret` for trace collectors that need an API key ([#133](https://github.com/minkgw/minkgw/issues/133)).
- The chart value `controller.controllerName` is back, and now the controller uses it. Two installs in one cluster work side by side if each has a name and a namespace of its own. `0.8.2` had removed the value because the controller ignored it ([#133](https://github.com/minkgw/minkgw/issues/133)).
- The controller detects another install in the cluster with the same `controllerName`. The two used to overwrite each other's dataplanes endlessly. Now one waits until the other is gone, logs an error, and sets the new metric `minkgw_controller_install_conflict`. The ClusterRole gets two new read permissions for this: list ClusterRoleBindings, and get the Leases named `minkgw-controller` ([#133](https://github.com/minkgw/minkgw/issues/133)).
- The images and the Helm chart of a release are signed with cosign and have a build provenance attestation. The GitHub release has an SBOM for each binary, which vulnerability scanners can read. [`SECURITY.md`](SECURITY.md#verifying-a-release) says how to verify a release ([#133](https://github.com/minkgw/minkgw/issues/133)).
- The images have the standard OCI labels, and the license texts of minkgw, all crates, Rust's standard library and musl in `/licenses` ([#133](https://github.com/minkgw/minkgw/issues/133)).

### Fixed

- Moving minkgw to another namespace no longer breaks it when the new release is installed before the old one is removed, for example by one commit with Flux. Uninstalling the old release could delete the GatewayClass, ClusterRole and ClusterRoleBinding of the new one. The names of the ClusterRole and its binding now end with the namespace, and the controller creates the chart's GatewayClass again if it is missing. For this it may now create GatewayClasses, and patch the one of the chart.
- Changing `targetNamespace` of a Flux HelmRelease no longer leaves the old controller, its Service and its Secret behind. The chart did not name the namespace of these objects, and Flux looked for them in the new one. This works once `0.9.0` or later is installed; [how to move from an older one](docs/deployment.md#moving-to-another-namespace).
- The controller no longer writes the status of a `ListenerSet` whose parent Gateway belongs to another controller. It reported `parent Gateway not found`, and overwrote the status from the Gateway's own controller. It also no longer adds a status entry to the routes of such a `ListenerSet`.
- The dataplane accepts IPv6 clients. Its listeners and its health and metrics ports listened on `0.0.0.0` only, so it could not work in IPv6-only clusters ([#133](https://github.com/minkgw/minkgw/issues/133)).
- A malformed or cut-off request body is answered with `400` instead of `502`, so it no longer counts as a backend error. A streamed body over the size limit is answered with `413` also if the backend speaks HTTP/2, where it was `502` ([#133](https://github.com/minkgw/minkgw/issues/133)).
- A deleted Service stays deleted for a controller that starts later, also if an EndpointSlice without an owner outlives it. The new controller took such a slice for the Service: routes went from `BackendNotFound` back to `ResolvedRefs=True`, and requests could go to the slice's endpoints. Endpoints are now used only once their Service has been seen ([#130](https://github.com/minkgw/minkgw/issues/130)).
- A `GRPCRoute` whose backend Service does not exist reports `ResolvedRefs=False` with reason `BackendNotFound`, like the other route kinds. It reported `ResolvedRefs=True`.
- A `Gateway` no longer reports `Programmed=True` while `status.addresses` is empty, so its address can be read as soon as `Programmed` is `True`. Until the address is published, `Programmed` is `False`, with reason `AddressNotAssigned` once a dataplane has applied the config. This also applies to a running Gateway that loses its last ready dataplane pod: it already lost its address, and now `Programmed` goes back to `False` until a pod is ready again. A Gateway that is not accepted now reports `Programmed=False` with reason `Invalid` and says why ([#137](https://github.com/minkgw/minkgw/issues/137)).

## [0.8.3] - 2026-12-29

> **Security release:** upgrade every installation of `0.8.2` or earlier. Most urgent are Gateways that use `ExternalAuth`, or whose routes keep clients away from some paths, in front of a backend that accepts HTTP/2 upgrades (`Upgrade: h2c`). Until you upgrade, turn off HTTP/2 upgrades in those backends. See the Security section below and [GHSA-5m6c-2pxf-rjw7](https://github.com/minkgw/minkgw/security/advisories/GHSA-5m6c-2pxf-rjw7).

> **Upgrade notes:** the config stream schema is unchanged from `0.8.0`, and the chart and its values are unchanged from `0.8.2`. All fixes are in the dataplane: if your values pin `dataplane.image.tag`, including values carried over by `--reuse-values`, update or remove it together with `controller.image.tag`. An upgrade restarts the dataplane pods, which also closes tunnels that clients opened before. After the upgrade, check that every Gateway's dataplane pods run `0.8.3`:
>
> ```bash
> kubectl get pods -A -l 'app.kubernetes.io/component in (controller,dataplane)' -o 'custom-columns=NAMESPACE:.metadata.namespace,POD:.metadata.name,IMAGE:.spec.containers[*].image'
> ```
>
> From `0.8.1` or earlier, also follow the upgrade notes of the releases in between.

> **Check before the upgrade,** because these now behave differently:
> - **Response header filters on WebSocket routes:** `ResponseHeaderModifier`, CORS and an authorization server's `response_headers_to_add` now also change the response that opens a WebSocket.
> - **`add` in a header modifier:** if a message has the header on several lines, all values are now kept, joined by commas on one line. Each `Set-Cookie` keeps a line of its own.
> - **`Upgrade: h2c`, `HTTP/x` or `TLS/x` from clients:** the gateway no longer passes it on, and answers over HTTP/1.1. HTTP/2 to the gateway itself and `appProtocol: kubernetes.io/h2c` backends are not affected.

### Security

- **A client could send requests past routing and `ExternalAuth` with `Upgrade: h2c`:** the dataplane passed any `Upgrade` of an HTTP/1.1 client on to the backend. If the backend switched to HTTP/2, the client could send it requests for any path directly, without route matching, authorization, header changes or limits, and with its own values for headers that the Gateway sets. The dataplane now takes `h2c`, other versions of HTTP and `TLS` out of a client's `Upgrade`, and drops `HTTP2-Settings`; the request is then answered over HTTP/1.1. WebSocket and other protocols still work. Only backends that accept such an upgrade over HTTP/1.1 are affected. All releases from `0.4.1` to `0.8.2` are affected.
- **Response header changes were skipped on an accepted upgrade (WebSocket):** when a backend answered `101 Switching Protocols`, the client got its headers unchanged. A `ResponseHeaderModifier` (rule and `backendRef`), the CORS filter and an `ExternalAuth` server's `response_headers_to_add` had no effect there. A header that a route removes, such as `Set-Cookie` or an internal one, reached the client, and browsers store a cookie from such a response. A session cookie that an authorization server refreshes was lost. They now apply as to any other response, except to the headers that perform the upgrade: `Connection`, `Upgrade` and, on a `101`, `Sec-WebSocket-*` stay as the backend sent them.

### Fixed

- A header modifier's `add` no longer loses values when a message has the header on several lines. It kept only the first line and joined the new value to it with a comma. So a route that adds a `Set-Cookie` lost all but the first of the backend's cookies, and the browser did not get the new one either. `add` now joins the values of all lines, and gives each `Set-Cookie` a line of its own.

## [0.8.2] - 2026-12-27

> **Upgrade notes:** a bug-fix release without security fixes. The config stream schema is unchanged from `0.8.0`. Update both images, because one fix is in the dataplane and the others are in the controller and the chart. If your values set `controller.controllerName` to something other than `github.com/minkgw/minkgw`, remove it: the upgrade now fails, where before no Gateway worked. From `0.8.0` or earlier, also follow the upgrade notes of `0.8.1` and of the releases before it.

### Removed
- The chart value `controller.controllerName`. The controller's name is fixed, so with any other value the install succeeded, the GatewayClass stayed `Accepted=Unknown`, and no Gateway got a dataplane. Such a value now fails the install or upgrade; `github.com/minkgw/minkgw` is still accepted. The chart also no longer sets `GATEWAY_CLASS_NAME` and `CONTROLLER_NAME` on the controller, which nothing read.

### Fixed

- **A named `targetPort` did not work:** a Service port whose `targetPort` is a name now works when the container port has another number, for example `port: 80, targetPort: http` with container port `9292`. The controller took the Service port for the container port and found no endpoints, so every request got an empty `500`, although the route was reported as `ResolvedRefs`. If another port of the pods had that number, requests went there instead. Endpoints are now selected by the port name in each EndpointSlice, as kube-proxy does, also while a rollout changes the container port behind the name. This applies to all route kinds.
- The controller starts on nodes whose kernel has no IPv6 (for example with `ipv6.disable=1`): its health and config stream ports then listen on `0.0.0.0`. Until now it stopped with "Address family not supported by protocol". On every other node it still listens on `[::]`, which accepts IPv6 and, unless its network namespace sets `net.ipv6.bindv6only=1`, IPv4. The dataplane is not affected.
- Backends now receive `X-Forwarded-Proto: https` on an `HTTPS` listener, and `X-Forwarded-Host` with the host that the client asked for, before any rewrite, next to `X-Forwarded-For` and `X-Real-IP`. Without them, an application behind an `HTTPS` listener that builds absolute URLs linked to `http://`. Each is added only if the request does not have the header, so values that a load balancer in front of the Gateway sets are kept, as before. On an `HTTP` listener `X-Forwarded-Proto` is not added. `ExternalAuth` servers, route matches and mirrors see the same values. A client can still send its own values, as before. See [`docs/deployment.md`](docs/deployment.md#client-scheme-and-host-x-forwarded-).
- `controller.grpcPort` now works with values other than `50051`. The chart also changed the container port, which the controller does not follow, so new dataplanes never became ready. The value now changes only the port of the controller Service.

### Documentation
- One install per cluster: the controllers of two releases overwrite each other's dataplanes, also with different `controller.gatewayClassName` values.
- `SECURITY.md` now says that the controller can read and write every Secret of the cluster, that `GRPC_TLS_INSECURE=true` turns TLS off rather than only the certificate check, and that `proxy_tls_cert_expiry_seconds` is a timestamp and not a remaining time.
- `docs/deployment.md` lists the metrics of ExternalAuth and of the upstream connection pool, and the dataplane variables that have no chart value.
- `docs/deployment.md` explains how to uninstall minkgw. After `helm uninstall`, dataplanes keep serving their last config until their Gateway is deleted.
- `SECURITY.md` no longer calls the TLS library "FIPS-capable": the released images are not FIPS builds.

## [0.8.1] - 2026-12-27

> **Security release:** upgrade every installation of `0.8.0` or earlier. Most urgent are `BackendTLSPolicy` resources with several `targetRefs`, Gateways that use `ExternalAuth`, and Gateways shared between namespaces. See the Security section below and [GHSA-857j-x8cc-cvwp](https://github.com/minkgw/minkgw/security/advisories/GHSA-857j-x8cc-cvwp).

> **Upgrade notes:** the config stream schema and the chart's values are unchanged from `0.8.0`. Both images must be updated, because some fixes are in the controller and some in the dataplane. The chart sets their tags independently: update or remove **both** `controller.image.tag` and `dataplane.image.tag` if your values pin them, including values carried over by `--reuse-values`. A `0.8.0` controller works with `0.8.1` dataplanes, and the other way round, without an error and without the other half of the fixes. After the upgrade, check that the controller pods and every Gateway's dataplane pods run `0.8.1`:
>
> ```bash
> kubectl get pods -A -l 'app.kubernetes.io/component in (controller,dataplane)' -o 'custom-columns=NAMESPACE:.metadata.namespace,POD:.metadata.name,IMAGE:.spec.containers[*].image'
> ```
>
> From `0.7.1` or earlier, also follow the upgrade notes of `0.8.0`.

> **Check before the upgrade,** because these are now enforced:
> - **`BackendTLSPolicy` with several `targetRefs`:** every Service it names is now reached over TLS, not only the last one. Each must serve TLS with a certificate that the policy accepts.
> - **`allowedListeners` with `matchExpressions`:** a `ListenerSet` in a namespace that the selector excludes loses its listeners.
> - **`TCPRoute` and `UDPRoute` without `sectionName` or `port`:** they are no longer served on listeners whose `allowedRoutes` exclude their namespace.
> - **Header modifier filters:** entries for headers such as `Connection` or `Content-Length` are now ignored.

### Security
- **A `TCPRoute` or `UDPRoute` could be served on a listener that does not admit its namespace:** a route whose `parentRef` has neither `sectionName` nor `port` is accepted when one listener of the Gateway admits it. The controller then programmed it on every TCP or UDP listener of that Gateway, also on listeners whose `allowedRoutes.namespaces` shut its namespace out. Where it was the oldest route, connections or datagrams to that listener's port went to its backends, and a younger route of an admitted namespace was not served. Listener status did not show it: `attachedRoutes` did not count the route. The controller now checks `allowedRoutes.namespaces` for each listener, as it does for the other route kinds. `HTTPRoute`, `GRPCRoute` and `TLSRoute` are not affected, nor is a `parentRef` with a `sectionName`. All releases from `0.4.1` to `0.8.0` are affected.
- **A revoked `ReferenceGrant` now stops `TCPRoute`, `UDPRoute` and `TLSRoute` traffic on the next compile:** the compiler checks the grant again for a `backendRef` in another namespace, as it already did for `HTTPRoute` and `GRPCRoute`. Previously the other namespace's Service still received the traffic, and its endpoints were still sent to the Gateway's dataplane, until the route was reconciled. A `TCPRoute` or `UDPRoute` backend without a grant keeps its share, which is closed or dropped. A `TLSRoute` uses its next permitted backend, and refuses the connection if it has none.
- An open config stream's periodic review no longer waits behind new calls from the same address. The review waited in the limit of its address, so a caller that kept sending refused requests from there made it time out, and a review without an answer keeps a stream open for up to 60 minutes. Whoever held a stream could that way keep receiving the Gateway's config, with its certificates and keys, for that long after the pod was deleted or the token had expired, instead of 5 minutes. A refused review ends the stream; the grace period for a review that gets no answer is unchanged. Affects `0.8.0`.
- The config stream's port now limits what a caller can do before it is authenticated. Since `0.8.0` a dataplane authenticates with a token inside its call, not with a client certificate in the handshake, so every pod that can reach the controller's gRPC port gets as far as sending a request. A request could be up to 4 MiB, on any number of streams of a connection, and was read into memory before the token was looked at; and a connection that never started its TLS handshake was kept for ever. A request is now limited to 16 KiB, a connection to 16 open calls, and the handshake to 10 seconds. The number of connections is not limited: where pods you do not trust can reach the controller, also restrict the port with a NetworkPolicy. Affects `0.8.0`.
- With `AllowInsecureFallback`, a client certificate that does not validate is no longer passed to ExternalAuth. In that mode the handshake completes with any client certificate, and the dataplane passed it on as the client's (`source.certificate` in the `CheckRequest`) whether or not it chained to the configured CAs. An authorization server that takes the client's identity from it accepted a self-signed certificate with a name of the client's choosing. Now only a certificate that validates is passed on, and a client with any other is handled like a client without one. `AllowValidOnly` is not affected. Affects `0.8.0` and earlier.
- An HTTP or HTTPS listener now keeps its hostname while it has no route. Before, a request for the hostname of such a listener was served by the routes of a less specific listener on the same port, such as `*.example.com` for `app.example.com`. So a route that only the less specific listener admits could answer for a hostname that the other listener reserves with `allowedRoutes`, for as long as no route was attached there. Such a request now gets `404`, as it already did when the listener had routes and none matched, or `421` when its TLS handshake was for another listener. Affects `0.8.0` and earlier.
- `RequestHeaderModifier` and `ResponseHeaderModifier` filters, on a rule or on a `backendRef`, can no longer add, set or remove the headers that frame a message or control its connection: `Content-Length`, `Transfer-Encoding`, `TE`, `Connection`, `Keep-Alive`, `Upgrade`, `Proxy-Connection`, `Trailer`, `HTTP2-Settings` and `Expect`. These are the headers that an ExternalAuth server may not set since `0.7.1` ([GHSA-fgpq-gq54-wm7w](https://github.com/minkgw/minkgw/security/advisories/GHSA-fgpq-gq54-wm7w)), and a route's filters reached the same messages. A response `Content-Length` from a filter was sent as it was, in front of a body of another length: on an HTTP/1.1 connection that a client, or a proxy in front of the Gateway, uses for further requests, the rest of the body is then read as the next response. A request `Content-Length` on a request without a body left the backend waiting for one, and the next request on that pooled backend connection, of any route, was read as that body. Such entries are now ignored, with a warning in the dataplane log. Affects `0.8.0` and earlier.
- A client can no longer have headers removed that an ExternalAuth server set. The headers that a request's `Connection` header names were removed after the ExternalAuth filters had run. So with `Connection: x-auth-user`, or `Connection: authorization`, an allowed request reached the backend without the identity header or the credential that the authorization server had set on it. They are now removed before any filter runs, and what a filter sets afterwards stays. Affects `0.7.0` to `0.8.0`.
- **A connection that never sent a request was never closed:** a connection to an `HTTP` listener, and one to an `HTTPS` listener once its TLS handshake is done, now has 10 s to send its first request, after which the dataplane closes it. Before, a client that connected and sent nothing kept its connection for as long as it liked, and so did an HTTP/2 client that sent its preface and no request. These connections do not count against the 10,000 places for L4 connections, so only the pod's memory and file descriptors limited their number. The limit of 10 s on TLS handshakes, new in `0.8.0`, ends with the handshake. An HTTP/1 connection that had sent part of a request was already closed after 30 s, as it still is between requests. An HTTP/2 connection that has made a request stays open for as long as its client keeps it. Affects `0.8.0`.
- **In some configurations, a client could get around a route's ExternalAuth with another spelling of the host:** routes were looked up by the `Host` header as it was sent, while listeners are matched without regard to case. So a request for `APP.example.com`, or on some listeners for `app.example.com.`, missed the route for `app.example.com` and got a less specific one, such as `*.example.com` or one without hostnames, if the listener had one. Its filters and backends applied instead: where only the exact route has an ExternalAuth filter, the request was not checked. That exposes a protected host if the backend of the less specific route serves it too, and chooses by the `Host` header, like a second proxy or an application with several virtual hosts. Where no other route matched, the request got `404`. Every spelling of a host now gets the same route. Affects `0.8.0` and earlier.
- A request with more than one `Host` header, or with one that is not a DNS name or IP address with an optional port, now gets `400`, as RFC 9112 requires for an invalid `Host`. Before, routing and ExternalAuth used the first header and the backend received all of them, and a `Host` such as `app.example.com:x@other.example.com` was routed as `other.example.com`. A backend that reads such a request differently could answer for a host that was not checked. These requests are counted and logged as `bad_host`. Affects `0.8.0` and earlier.
- **A Gateway's `allowedListeners` ignored the `matchExpressions` of its namespace selector:** only `matchLabels` was read. A selector with both admitted `ListenerSet`s from namespaces that `matchExpressions` excludes, so a tenant there could add listeners, with hostnames and certificates of its choice, to a Gateway that should refuse them. A selector with `matchExpressions` alone admitted no namespace. Both parts must now match, as for `allowedRoutes`. A namespace whose labels the controller has not read yet is not admitted, and an empty selector still admits none. After the upgrade, a `ListenerSet` that the selector excludes loses its listeners: check the selectors of your Gateways first. Affects `0.8.0` and earlier.
- **A `BackendTLSPolicy` with several `targetRefs` applied to the last one only:** the other Services were still reached in plain text, or as another policy said, while the policy's status said `Accepted`. The policy now applies to every target. Where an older policy has one of them, that one wins there alone: the newer policy is reported as `Conflicted`, with the targets it lost in the message, and still applies to its other targets. A policy without a valid CA certificate keeps the targets it is the oldest for, and connections to them fail until it has one. Before, that depended on the order in which the policies were read: the newer policy applied, or the older one counted as valid, even with a CA that the GatewayClass's TLS policy blocks. A target of another kind, or in another API group, that has the name of a Service no longer counts as that Service. After the upgrade, Services that such a policy names are reached over TLS, so check that they serve it. Affects `0.8.0` and earlier.

## [0.8.0] - 2026-12-25

> **Security release:** upgrade every installation of `0.7.1` or earlier. Most urgent are clusters where users you do not fully trust have access to a Gateway's namespace, Gateways shared between namespaces that use `TCPRoute` or `UDPRoute`, listeners that require client certificates, and `TLSRoute` listeners in `Terminate` mode. See the Security section below and [GHSA-8269-2f3j-c7wg](https://github.com/minkgw/minkgw/security/advisories/GHSA-8269-2f3j-c7wg). Read the config stream notes first: this upgrade replaces controller and dataplanes together.

> **Formal verification of the controller loop and dataplane core:** both are checked by exhaustive model checking of small, bounded scenarios, running the project's own Rust code. For the controller, once outside changes stop, every modelled order of events in each reconciliation scenario must settle on the stable configuration that a freshly started controller would reach ([MIP-0003](https://github.com/minkgw/minkgw/blob/main/docs/mip-0003-verification.md)). For the dataplane, the scenarios check what is installed and acknowledged, what each request observes, and recovery from failures ([MIP-0004](https://github.com/minkgw/minkgw/blob/main/docs/mip-0004-dp-verification.md)). This is not a proof for unbounded inputs: a passing run speaks only for its scenarios and their assumptions, and dependencies such as the Kubernetes API server, Tokio, Rama and TLS are modelled or trusted.

> **Upgrade notes (config stream):** `SCHEMA_VERSION` is bumped from `3.0.0` to `5.0.0`, so controller and dataplane must run the same release. During the upgrade the new controller rejects older dataplanes with `FailedPrecondition`. They keep serving their last config, without any updates, until their Deployment is rolled to the new image, which the controller does by default. If `dataplane.image.tag` is pinned, update or remove the pin in the same upgrade: a pinned older dataplane gets no more config, and its new pods never become ready. The same applies in reverse to a rollback. A dataplane that is still on the old release also keeps the client CAs and certificates it had, so after removing a client CA during an upgrade or rollback, check that every old pod has stopped serving. See [Upgrading](https://github.com/minkgw/minkgw/blob/v0.8.0/docs/deployment.md#upgrading).

> **Upgrade notes (config stream key):** treat the config stream's private key of `0.7.1` and earlier as known to everyone who could read Secrets or create pods in the namespace of any Gateway. The chart generates a new CA and certificate during the upgrade. If you bring your own (`grpcTls.secretName`), issue it from a **new CA** in the same upgrade. If you do not trust all of those users, also replace the keys of your listener certificates and backend client certificates. The controller now needs `create` on `tokenreviews`, which the chart grants. See [Upgrading](https://github.com/minkgw/minkgw/blob/v0.8.0/docs/deployment.md#upgrading).

> **Upgrade notes (`allowedRoutes.kinds`):** listeners now enforce `allowedRoutes.kinds`. Before the upgrade, check each listener that sets it: a route of a kind that it does not list was served until now, and is no longer served there.

> **Upgrade notes (TLS policy file):** `tlsPolicy.yaml` is now parsed with `serde-saphyr`. A scalar tagged with the non-specific YAML tag `!` is now a string, as YAML 1.2 specifies, where `serde_yaml_ng` ignored the tag. So `minRsaBits: ! 3072` and `scope: {frontend: ! false}` are now rejected, and the GatewayClass handles the policy like any other invalid one: it is not accepted and keeps its last known good policy. Remove the `!`, or use `!!int 3072` / `!!bool false`; both forms work before and after the upgrade. Likewise, a negative zero such as `minRsaBits: -0` (or `-0x0`, `-0o0`) is no longer read as `0` and is rejected; write `0` or leave the field out.

### Added
- A `GRPCRoute` can now attach to a `ListenerSet` through `parentRefs`, like an `HTTPRoute`. `allowedRoutes` applies relative to the `ListenerSet`'s namespace, the route's status has an entry for the `ListenerSet`, and `attachedRoutes` of its HTTP and HTTPS listeners counts the route. Before, such a `parentRef` was ignored and got no status.
- A `TLSRoute` can now attach to a `ListenerSet` through `parentRefs`, for passthrough and termination. `allowedRoutes` applies relative to the `ListenerSet`'s namespace, the route's status has an entry for the `ListenerSet`, and `attachedRoutes` of its TLS listeners counts the route. Before, such a `parentRef` was ignored and got no status.
- `dataplane.backendConnectTimeoutSeconds` (default `10`, `0` = no limit) limits the TCP connect and TLS handshake with a backend, together. Before, an `HTTPRoute` or `GRPCRoute` request to an endpoint that did not answer waited for the timeouts of its route or, without any, for the kernel, and for ever if only the TLS handshake got no answer. Now this is a connect failure like a refused connection: the endpoint is taken out of rotation when another endpoint is ready, the request is retried if the rule has `retry`, and otherwise gets `502`. A shorter `timeouts.request` or `timeouts.backendRequest` still applies and answers `504`.

### Changed
- **Config stream `SCHEMA_VERSION` bumped from `3.0.0` to `5.0.0`:** besides the TLS policy fields of schema 4, which no release shipped, a client validation policy without any CA now means "reject every client" under `AllowValidOnly`, and `Listener.tls_cert_blocked` on an HTTPS listener denies its hostname. Controller and dataplane refuse a peer with another major version.
- Target Gateway API v1.7.1, which [GHSA-mgfg-vvp2-32xf](https://github.com/kubernetes-sigs/gateway-api/security/advisories/GHSA-mgfg-vvp2-32xf) recommends: the documented install commands, the chart's `ListenerSet` CRD, the conformance suite and CI now use the v1.7.1 experimental bundle. The CRD schemas are unchanged from v1.7.0, so v1.7.0 CRDs keep working. The bundle adds a `ValidatingAdmissionPolicy` that rejects control headers in `externalAuth.http.allowedResponseHeaders`; minkgw supports only the `GRPC` protocol and already rejects `http` configuration. v1.7.1 also requires a forwarded body over `forwardBody.maxSize` to be rejected with `413`, which minkgw already does.
- Parse `tlsPolicy.yaml` with `serde-saphyr`, a pure-Rust YAML parser with size and alias-expansion limits, replacing `serde_yaml_ng` and its unmaintained `unsafe-libyaml` backend ([RUSTSEC-2024-0449](https://rustsec.org/advisories/RUSTSEC-2024-0449)). Besides the `!` tag and negative zero above, a lone `...` and `!!null` now read as null, and parse errors now carry a line and column. Every other input in a 152-case comparison of the two parsers is accepted or rejected as before.
- The test suite now runs the dataplane binary through `SIGTERM` with TCP, WebSocket and UDP sessions open, and checks the drain and the exit status. These tests need ports 8081 and 9090 to be free.
- `controller.networkPolicy.enabled` (off by default) adds a NetworkPolicy that admits only dataplane pods to the controller's config stream port.
- `TCPRoute` and `TLSRoute` connections to a backend now use `dataplane.backendConnectTimeoutSeconds` too: 10 s by default for the TCP connect and the TLS handshake together. Before, the TCP connect had a fixed limit of 5 s, and the TLS handshake with a `TLSRoute` backend had none. Set it to `5` to give up on an unreachable backend as early as before.
- **WebSocket connections now have an idle timeout of 1 hour:** the dataplane closes a WebSocket, or another upgraded HTTP/1 connection, once it has carried no bytes in either direction for that long. Before, one whose client had vanished could stay open without a limit and hold up the drain of its pod. Ping and pong frames count as traffic. If clients rely on WebSockets that stay silent for longer, raise the new chart value `dataplane.websocketIdleTimeoutSeconds` (`MINKGW_WEBSOCKET_IDLE_TIMEOUT_SECONDS` on the dataplane), or set it to `0` for no timeout as before.

### Security
- **Access to one Gateway's namespace gave access to the config of every Gateway:** the controller copied its own TLS certificate and private key into the namespace of every Gateway, and all dataplanes used it as their client certificate. Anyone who could read Secrets or create pods in one of these namespaces could ask for the config of any other Gateway, including its TLS private keys, or pose as the controller. Now only the CA certificate is copied. Each dataplane pod authenticates with a short-lived ServiceAccount token for its own Gateway, which the controller checks with a `TokenReview`, and the controller deletes the old copies once a Gateway's dataplane has been rolled out. All releases from `0.4.1` to `0.7.1` are affected, also with one Gateway per tenant.
- **`TCPRoute` and `UDPRoute` traffic could reach a Service in another namespace:** it now goes only to the Service in the namespace that the `backendRef` names. When two Services with the same name and port in different namespaces were backends of one Gateway, the dataplane could send connections and datagrams to the wrong one, also when the right one had no endpoints. Now such a connection is closed and such a datagram dropped.
- **Clients could bypass frontend client certificate validation while an HTTPS listener was withdrawn ([#76](https://github.com/minkgw/minkgw/issues/76)):** a connection opened before the withdrawal that sent its ClientHello afterwards completed the TLS handshake without a certificate, and its requests reached the backend once the listener was restored. The dataplane now keeps a TLS configuration for each active HTTPS port, looks it up when it processes the ClientHello, and refuses the handshake if the port has none.
- **A missing client CA could turn frontend client certificate validation off:** while the CA ConfigMap of an `AllowValidOnly` policy was missing, the controller could send its HTTPS listeners without the policy, and the dataplane served them to clients without a certificate. The controller now always sends the configured policy, with an empty CA list while no CA is usable, and the dataplane then rejects every client on that port. The listener is withdrawn once its owner reconciles, also when its server certificate is missing too. The controller also checks, each time it compiles, that a ReferenceGrant still permits a CA ConfigMap in another namespace. `AllowInsecureFallback` listeners keep serving until the Gateway reconciles, because that mode admits clients without a certificate.
- **Cross-namespace listener certificates need a current `ReferenceGrant` ([#77](https://github.com/minkgw/minkgw/issues/77)):** a `ListenerSet` listener that referenced another namespace's certificate Secret without a grant, and also had an invalid `ExternalAuth` filter, was compiled with that Secret's certificate and private key and sent to the Gateway's dataplane. The `ListenerSet` reconciler now keeps only permitted certificate references. The compiler checks the grant again for `Gateway` and `ListenerSet` listeners and for `TLSRoute` termination, so a revoked grant takes effect on the next compile. Such a listener still denies requests, and a later entry in `certificateRefs` never replaces a forbidden first one.
- **A revoked `ReferenceGrant` now stops use of a cross-namespace backend client certificate on the next compile:** the compiler checks the grant again before it reads the Secret named by a Gateway's `spec.tls.backend.clientCertificateRef`. Previously, the certificate and private key were still sent to the Gateway's dataplane until the Gateway was reconciled.
- **Plaintext connections could bypass a new HTTPS listener's client certificate validation:** after a port changes from an HTTP to an HTTPS listener, requests on plaintext connections that were accepted before the change now get `421 Misdirected Request`. Before, they were served by the HTTPS listener's routes, without TLS and without the client certificate that the listener may require, for as long as the client kept the connection open.
- **Stalled TLS handshakes were never closed:** TLS handshakes on `HTTPS` listeners and on `TLSRoute` listeners in `Terminate` mode now have a limit of 10 s, after which the dataplane closes the connection. Before, a client that stopped in the middle of a handshake kept its connection open for as long as it liked; on a `TLSRoute` listener each one also took one of the 10,000 places for L4 connections, and on an `HTTPS` listener it held up the drain at shutdown. The TLS handshake with a `TLSRoute` backend that has a `BackendTLSPolicy` is now limited too, by `dataplane.backendConnectTimeoutSeconds`.
- **Dependencies with RustSec advisories updated:** among them `rustls`, `rustls-webpki`, `webpki-roots`, `serde_json`, `tokio`, `zstd`, `libz-sys` and the `kube` crates. `cargo audit` reports no known vulnerabilities in the lockfile, only that `pin-utils` is unmaintained.

### Fixed
- A `Gateway` no longer stays without `Programmed` when a dataplane fails to report that it applied a config. The dataplane now repeats the report until the controller takes it. It also repeats it after each reconnect. Before, the controller only learned of it from the next change or reconnect, and not even then while it had no room for another dataplane.
- A deleted dataplane pod no longer keeps its `Gateway` `Programmed`. If its last report reached the controller after its config stream had closed, the controller remembered the pod for ever, and such pods also took up the places for up to 1,000 dataplanes. The controller now accepts reports only from pods with an open stream.
- A `ListenerSet` that its `Gateway` does not admit no longer takes ports and hostnames from younger `ListenerSet`s of the same `Gateway`. Before, their listeners were rejected with `HostnameConflict` or `ProtocolConflict`, although nothing else served them.
- A `ListenerSet` listener that loses its hostname, or its port to another protocol, to a new listener of the `Gateway` or of an older `ListenerSet` is now left out of the next config sent to the dataplane, together with its routes. Before, both listeners were sent until the `ListenerSet` was reconciled.
- `allowedRoutes.kinds` is now enforced on `Gateway` and `ListenerSet` listeners. Before, it only affected `supportedKinds` and `ResolvedRefs`, so a listener that allowed only `HTTPRoute`s also accepted, counted and served `GRPCRoute`s, and the other way round. A route on a listener that does not allow its kind now gets `Accepted=False` with reason `NotAllowedByListeners`, and is neither counted in `attachedRoutes` nor served there. Check listeners that set `kinds` before the upgrade.
- An `HTTPRoute` whose only matching listener is not accepted, for example because it conflicts with another listener, now gets `Accepted=False` with reason `NotAllowedByListeners`. Before, it was reported as accepted, although the listener did not serve it.
- `attachedRoutes` now also counts an accepted `TLSRoute` on a matching listener that is not accepted, as Gateway API requires and as it already did for the other route kinds.
- A `Gateway` listener's `attachedRoutes` no longer counts `HTTPRoute`s that are attached to a `ListenerSet` with the same namespace and name as the `Gateway`.
- An endpoint that fails is now taken out of rotation in every Service that uses it, after a failure there. While it was ejected for one Service, failures for another did not eject it. The same happened within one Service when its endpoints changed during an ejection: the failing endpoint came back at once and stayed in rotation until the first ejection would have ended.
- Endpoints that fail at the same moment can no longer all be taken out of rotation. The dataplane keeps the last ready endpoint of a Service, but two concurrent failures could remove the last two, and requests then failed until an ejection ended. A failure right at the end of an ejection now also starts a new one of full length.
- The limit of 1,024 idle HTTP/1 backend connections per dataplane pod now holds when several requests finish at the same time.
- A client that is slow to finish its upload can no longer hold up other clients. When an HTTP/1 backend answered before it had received the whole request body, the dataplane put the connection back into its pool, and the next request to that backend waited there until the upload ended. Now a connection is reused only after both the request and the response are complete. The pool also skips a connection that cannot take a request at once, which `proxy_upstream_pool_events_total{event="idle_not_ready"}` counts.
- With 1,024 idle HTTP/1 backend connections in a dataplane pod, a connection returned to a backend that already had its maximum of 256 was dropped, but another backend lost an idle connection as well. Now only the returned connection is dropped.
- HTTP/2 connections to a `GRPCRoute` or h2c backend now close after the dataplane has had no request for that backend for five minutes and their streams have ended. Before, they stayed open until the backend closed them, also when no route used the backend any more or the Gateway's backend client certificate had changed. `proxy_upstream_pool_events_total{event="h2_idle_expired"}` counts them.
- When a gRPC or h2c backend resets one stream, or a client's upload fails, the dataplane keeps using the HTTP/2 connection for other requests. Before, it opened a new one.
- A `UDPRoute` client now always moves to a current endpoint when its backend is reported unreachable. Depending on timing, its next datagram was lost and it stayed with the dead backend.
- `HTTPRoute`, `TCPRoute` and `UDPRoute` backends that are invalid now keep their share of the traffic, as Gateway API requires. A `backendRef` without a matching `ReferenceGrant`, or on an `HTTPRoute` with an unsupported `group` or `kind`, was dropped with its weight, so the remaining backends received its requests. An `HTTPRoute` now answers that share with `500`, a `TCPRoute` closes those connections, and a `UDPRoute` drops all datagrams of that share of the clients. For `UDPRoute` this now also holds for a Service that does not exist or has no endpoints; before, such a client was moved to another backend by its next datagrams. `GRPCRoute` already kept the share. `TCPRoute` and `UDPRoute` still ignore the `group` and `kind` of a `backendRef` and treat it as a Service.
- Removing a `ReferenceGrant` now stops traffic to every backend of a weighted `HTTPRoute` rule that needed it as soon as the config is compiled, not only to the first one.
- The dataplane no longer logs and counts a config validation error for a weighted rule with an invalid backend.
- `HTTPRoute` and `GRPCRoute` rules whose `backendRefs` all have `weight: 0` no longer send their traffic to the first of them. Gateway API assigns no traffic to such a backend, so the dataplane now answers HTTP requests with 500 and gRPC requests with `UNAVAILABLE`, after `ExternalAuth` allows them. These requests are not mirrored.
- `TCPRoute` and `UDPRoute` weights now hold while the configuration changes. Every config update, even of an unrelated route or endpoint, restarted the rotation over the backends, so with frequent updates the first backend got more than its share. The rotation now restarts only when the listener or its list of backends changes.
- `RequestMirror` now sends the request body and its trailers to the mirror. Before, a mirrored `POST` had the client's `Content-Length` but no body, and a chunked one had no body at all. Mirrors still never delay the primary: a mirror that falls more than 1 MiB behind a streamed body, or stalls for 5 s, is cancelled, and so is one whose client pauses the upload for 5 s. The new metric `proxy_mirror_failures_total{service,reason}` counts mirrors that were skipped or not sent completely.
- After a change of a Gateway's backend client certificate (`spec.tls.backend.clientCertificateRef`), a request could in rare cases go over a pooled backend connection that was still authenticated with an earlier certificate. The pool told certificates apart by their address in memory, which a later config can reuse; now it compares their content. Config updates that leave the certificate unchanged also no longer make the dataplane open new connections to every TLS backend.
- A retry on a `retry.codes` status no longer fails with 502 when the discarded response's body is still arriving. The dataplane put that backend connection back into its pool and used it for the retry; now it reuses a connection only after receiving the whole response. This also covers downloads that a client abandons.
- TCP and TLS proxy sessions (`TCPRoute` and `TLSRoute`) now close once no bytes have moved in either direction for `L4_IDLE_TIMEOUT_SECS`, also while the dataplane waits for a peer that stopped reading or for the final shutdown. Before, such a session stayed open without a limit and counted against the pod's 10,000 connections. A half-closed session could also stay open for up to about twice the timeout. On `TLSRoute` termination, bytes count when the TLS stream accepts them, not while it sends them, so a client that takes longer than the timeout to receive one buffered chunk (up to 16 KiB) is disconnected even though it is still reading.
- `TLSRoute` termination no longer holds back the end of a response when the client stops reading for a while and the backend then sends nothing more. The rest now follows as soon as the client reads again; before, it was sent only with the backend's next bytes.
- Request trailers now reach an HTTP/1 backend when the dataplane buffers the body, for `ExternalAuth` `forwardBody` or for retries. Before, they were dropped.
- A trailing dot in the TLS server name (`app.example.com.`) no longer changes how the dataplane handles a connection. `TLSRoute` listeners now match it like the name without the dot, for both passthrough and termination. Before, such a connection was not matched to an exact or wildcard hostname.
- The controller now checks each listener certificate Secret when it arrives: every certificate in `tls.crt` must be valid X.509 and `tls.key` must belong to the first one. A listener whose Secret fails reports `ResolvedRefs=False` with reason `InvalidCertificateRef` and `Programmed=False`, and the unusable certificate and key are no longer sent to the dataplane; before, a mismatched key or a broken intermediate was reported as resolved. The listener and its routes stay in place, and the certificate is served again once the Secret is repaired.
- While an HTTPS listener's certificate Secret is malformed, the dataplane now denies TLS handshakes for that listener's hostname (`access_denied`) instead of presenting a less specific listener's certificate or the bootstrap certificate. Other hostnames on the port are not affected. The dataplane applies the same certificate checks as the controller. A listener whose Secret does not exist, or that may not reference it, still gets a wildcard, fallback or bootstrap certificate.
- `ListenerSet` listeners now report a missing or malformed certificate Secret, and HTTPS or `Terminate` listeners without `certificateRefs`, as `ResolvedRefs=False` with reason `InvalidCertificateRef`, like Gateway listeners. Their status follows the Secret when it is created, changed or deleted.
- `ListenerSet` listeners now reject `certificateRefs` whose `group` or `kind` is not a core `Secret`. Previously both fields were ignored and the Secret with that name was served.
- Certificate and client validation changes now take effect before the dataplane reports a config as applied, including when the last HTTPS certificate is removed. An HTTPS port without a usable certificate now presents the self-signed bootstrap certificate; before, it could present another port's certificate or keep a removed one.
- When the first bind of a listener port fails, the dataplane now retries it every second until it is bound or no longer wanted. Previously a TCP or UDP port that was briefly in use when its listener was published stayed unbound until the next config change.
- Listeners on ports 8081 and 9090, which the dataplane uses for its health and metrics endpoints, are now rejected with `Accepted=False`, reason `PortUnavailable`, on both `Gateway` and `ListenerSet`, for every supported protocol. Previously they were reported as accepted, and could be reported as programmed, although the Service never exposed them. They are no longer sent to the dataplane, not even to deny requests for an invalid `ExternalAuth` filter, and the dataplane no longer binds a UDP listener on them. Other listeners of the same `Gateway` or `ListenerSet` are unaffected, except that a `Gateway` whose own listeners are all on reserved ports is not accepted or provisioned, including listeners added by its `ListenerSet`s.
- `make disk-check` now enforces `DISK_MIN_FREE_GB` on Linux; it used the BSD-only `df -g` and passed however full the disk was. It also refuses when free space cannot be read, and `make disk-report` no longer fails on hosts without Docker Desktop's `Docker.raw`.
- On k3d, `make deploy` now targets the `K3D_CLUSTER` cluster whatever the current kube context is, and stops if it cannot get that cluster's kubeconfig. Before, it installed the CRDs and the chart into the current context.
- `TCPRoute`, `TLSRoute`, `UDPRoute` and WebSocket sessions now get the drain window (`dataplane.drainSeconds`, 25 s by default) when a dataplane pod stops. Before, the pod exited as soon as its HTTP requests were done and cut them. New TCP connections are now refused, and datagrams of new UDP clients dropped, from the start of the drain. So a pod with sessions that stay open now takes the whole window to stop and then exits with status 1. This includes most pods with `UDPRoute` clients, because a UDP session only ends after `UDP_IDLE_TIMEOUT_SECS` (60 s by default) without traffic.
- A dataplane pod that is deleted before it has received its first config now stops at once, with status 0. Before, it ignored `SIGTERM` until its first config, and stayed until it gave up waiting for one or the grace period ended.

## [0.7.1] - 2026-12-18

> **Upgrade notes (`0.7.0` → `0.7.1`):** Every installation that uses `ExternalAuth` should apply this security release. Config stream `SCHEMA_VERSION` stays `3.0.0` and there are no Helm values changes. Each image defaults to the chart's `appVersion`. The `controller.image.tag` override pins only the controller. If `dataplane.image.tag` is pinned to `0.7.0`, every Gateway keeps running that dataplane after the chart upgrade. Check values files, `--set` overrides, and values retained by `--reuse-values`. Update any old pins to `0.7.1` or remove them. After rollout, use the following command to verify that every dataplane pod runs the `0.7.1` image.
>
> ```bash
> kubectl get pods -A -l app.kubernetes.io/managed-by=minkgw,app.kubernetes.io/component=dataplane -o 'custom-columns=NAMESPACE:.metadata.namespace,POD:.metadata.name,IMAGE:.spec.containers[*].image'
> ```

### Security

- **`ExternalAuth` authorization-server replies could set framing and connection headers ([GHSA-fgpq-gq54-wm7w](https://github.com/minkgw/minkgw/security/advisories/GHSA-fgpq-gq54-wm7w)):** an authorization server's reply could set or remove message-framing and connection headers (`Content-Length`, `Transfer-Encoding`, `Connection`, `Upgrade`, ...) on the request forwarded to the backend and on denied replies. This is minkgw's instance of the `ExternalAuth` request-smuggling issue in the Gateway API specification ([GHSA-mgfg-vvp2-32xf](https://github.com/kubernetes-sigs/gateway-api/security/advisories/GHSA-mgfg-vvp2-32xf)). Testing of minkgw `0.7.0` did not demonstrate request smuggling or an authorization bypass; the dataplane frames each message it sends from its own headers. The headers could still truncate a forwarded or denied body, stall a request, or switch a backend connection to a protocol the client never asked for. The dataplane now ignores `content-length`, `transfer-encoding`, `te`, `connection`, `keep-alive`, `upgrade`, `proxy-connection`, `trailer`, `http2-settings` and `expect` in every header set an authorization server controls (allow-reply request headers and removals, `response_headers_to_add`, and denied replies), in both pre-routing and post-routing filters, and always frames a denied reply from its own body. A denial with status `426` or `1xx`, which would need the refused `Upgrade` header or is not a final response, is sent as the filter's default status instead (`403` for a denial, `500` for an error response). Affects `0.5.0` through `0.7.0`.

## [0.7.0] - 2026-12-13

> **Upgrade notes (`0.6.0` → `0.7.0`):** Config stream `SCHEMA_VERSION` stays `3.0.0`. No Helm schema breaking changes; existing `Gateway` resources without `spec.addresses` keep dynamic address assignment unchanged.

### Added
- Support Gateway API `v1.7.0` `GatewayStaticAddresses` (Standard extended feature), bringing full Gateway API `v1.7.0` conformance to **147/147** tests across all five profiles (core + extended: `HTTP` `40 + 64`, `GRPC` `17 + 13`, `TLS` `21 + 18`, `TCP` `20 + 11`, and `UDP` `21 + 11`).
- Add `dataplane.service.loadBalancerIpAnnotation` (`MINKGW_DATAPLANE_SERVICE_LB_IP_ANNOTATION`) Helm value and controller option for bare-metal `LoadBalancer` Services: set it to send static IPs as a comma-separated list in the provider's Service annotation (leaving `Service.spec.loadBalancerIP` unset), or leave it empty to request a single IP through `Service.spec.loadBalancerIP`.
- Validate requested static IP addresses for `ClusterIP`/`NodePort` dataplane Services via pre-check and two-phase create/Server-Side Apply replacement that preserves `nodePort`s when possible and refuses to overwrite unowned Services (`Programmed=False` / `AddressNotUsable`).

### Changed
- Extract dataplane `Service` lifecycle management and `PendingDeletion`/`RestoredBackoff` tracking into `provisioner/service_lifecycle` with dedicated watch-loop regression coverage.

### Fixed
- Strip RFC 9110 §7.6.1 hop-by-hop headers for the primary backend in the dataplane (`strip_hop_by_hop_headers`, preserving `Upgrade` on HTTP/1 upgrades, `TE: trailers` on HTTP/2/gRPC, and synthesized `413` `Connection: close`; mirrored requests are not filtered) so upstream HTTP/1.1 keep-alive connection pool reuse works reliably.
- Include SNI hostname in `UpstreamTls::key` and `UpstreamTarget::tls_key` so different `BackendTLSPolicy`/`upstream_sni` targets remain isolated per connection pool shard.
- Isolate HA upgrade e2e Scenario 1a and steady-state load checks into disjoint `IP_LOCAL_PORT_RANGE` windows on supported Linux IPv4 sockets to eliminate conntrack source-port reuse flakes, and fix `_dump_namespace_diagnostics` `ss` filter syntax.

## [0.6.0] - 2026-12-08

> **Upgrade notes (`0.5.0` → `0.6.0`):** Config stream `SCHEMA_VERSION` stays `3.0.0`. The default single-step upgrade (`controller.leaderSelector.enabled: true`, `RollingUpdate` with `maxSurge: 1, maxUnavailable: 0`) boots the `0.6.0` controller as a warm standby while `0.5.0` continues serving; once `0.5.0` steps down and exits, `0.5.0` dataplane pods idle for >120s experience only a brief bounded `/readyz = 503` window while reconnecting to the promoted leader (`<= 5s` backoff), and subsequent controller upgrades and failovers have zero dataplane readiness dips once dataplanes roll onto `disconnected_since` readiness (`MINKGW_STALE_CONFIG_GRACE_SECS=0` default). Operators preferring to defer selector switchover until all dataplanes converge can run `--set controller.leaderSelector.enabled=false` (automatic `Recreate`), verify the MIP-0001 §2.3 completion gate, and re-enable `controller.leaderSelector.enabled: true`. Set `controller.replicas: 2` for production HA.

### Added

- **Data plane control-plane isolation & zero-drop termination (MIP-0001 Phases 1–2):**
  - Decoupled dataplane `/readyz` from config edit recency via `disconnected_since` and `MINKGW_STALE_CONFIG_GRACE_SECS` (`0` unbounded default via `dataplane.staleConfigGraceSeconds`), plus `proxy_grpc_disconnected_seconds` Prometheus gauge.
  - Default soft zone/hostname `topologySpreadConstraints`, `FROM scratch` `lifecycle.preStop.sleep` (`dataplane.preStopSeconds: 5`; omitted when `0`), configurable drain window (`dataplane.drainSeconds: 25`), `PDB maxUnavailable: 1` when `replicas >= 2`, and `dataplane.nodeSelector` / `tolerations` / `priorityClassName`.
- **Control plane active-standby HA (MIP-0001 Phases 3–4a):**
  - HTTP `:8082` `/healthz`, `/readyz`, and `/metrics` started before Lease acquisition so warm standbys (`controller.replicas >= 2`) never crash-loop; `minkgw_controller_is_leader` (`0`/`1`), lease transition/error, and label sync error metrics; `prometheus.io/scrape: "true"` and `prometheus.io/port: "8082"` Pod annotations.
  - Atomic CAS `leases.replace()` with monotonic `10s` attempt deadline, local-observation Lease expiry, ordered shutdown/loss draining gRPC streams before `release_lease()`, startup self-label preflight clearing stale `minkgw.dev/leader` before standby readiness, `controller.leaderSelector.enabled: true` default, automatic `RollingUpdate`/`Recreate` strategy alignment, and `controller-pdb.yaml`.
- **Dataplane replica delegation, `autoscaling/v2` HPA, and live upgrade/failover e2e (MIP-0001 Phase 4b):**
  - `dataplane.manageReplicas` (`false` delegates `Deployment.spec.replicas` via safe non-forced `minkgw-provisioner-replicas-handoff` SSA ownership transfer preserving live replicas for `kubectl scale` and external HPAs) and optional controller-managed `autoscaling/v2` `HorizontalPodAutoscaler` (`dataplane.autoscaling.*`).
  - Live k3s Phase 2 rolling/eviction load suite (`tests/e2e/ha_dataplane_smoke.py`) and live `v0.5.0 -> target` upgrade, `controller.replicas=2` graceful/hard failover, and `manageReplicas`/HPA e2e suite (`tests/e2e/ha_upgrade_and_failover_e2e.py`).

## [0.5.0] - 2026-12-06

> **Upgrade notes (`0.4.2` → `0.5.0`):** Config stream `SCHEMA_VERSION` bumped from `2.0.0` to `3.0.0`. During an upgrade from `0.4.2`, the `0.5.0` controller rejects `1.x` and `2.x` dataplanes with `FailedPrecondition`; existing dataplanes keep serving their last known configuration until each per-Gateway dataplane `Deployment` rolls over to `0.5.0`. A pod can remain active while draining (`ready: false, serving: true`) or when endpoint readiness is unset (`ready` omitted or `conditions` absent) even after the `Deployment` converges, so before enabling `ExternalAuth` filters, confirm every per-Gateway dataplane `Deployment` rollout has finished and verify every `EndpointSlice` endpoint — except those where `ready` is explicitly `false` and `serving` is not `true` — belongs to a pod running `0.5.0`. Do not roll back to `0.4.2` or earlier while any `ExternalAuth` filter is active.

### Added

- **Pre-routing (GEP-5224) and post-routing (GEP-1494) `ExternalAuth` (`protocol: GRPC` via Envoy `ext_authz` v3):**
  - Pre-routing listener `filters.requests` (`Gateway` and `ListenerSet`) executed before route matching with Listener Match Invariance (`Host`/`:authority` mutations ignored) and HTTP/2 `SNI`/`Host` `421 Misdirected Request` enforcement before auth.
  - Post-routing `HTTPRouteRule.filters` `ExternalAuth` executed under the shared `timeouts.request` deadline, supporting `Host`/`:authority` rewrite, deferred `RequestMirror` execution strictly on allow, and `RequestRedirect` / invalid-TLS / CORS integration.
  - Cross-namespace `ReferenceGrant` validation (`Gateway`, `ListenerSet`, and `HTTPRoute` to core `Service`), namespace-scoped `BackendTLSPolicy` three-state enforcement (valid TLS, plaintext fallback when absent, fail-closed `502` on invalid policy), verified frontend mTLS leaf certificate forwarding (`url_encode_cert_der_as_pem` into `attributes.source.certificate`), `forwardBody.maxSize` buffering and streaming `413` enforcement, `grpc.allowedHeaders` filtering, repeated `Set-Cookie` pass-through, `ADD_IF_ABSENT` / `OVERWRITE_IF_EXISTS` header actions, Prometheus metrics, and OpenTelemetry spans.
  - Live k3s `ext-authz e2e smoke` suite (`tests/e2e/ext_authz_smoke.py`) against digest-pinned `registry.istio.io/testing/ext-authz` exercised in `conformance.yml` (gated to releases `>= 0.4.3`).
- **Additional Gateway API v1.7.0 extended features (`146/146` distinct conformance cases passed with 0 failures and 0 skips across claimed profiles: HTTP 40/63, GRPC 17/12, TLS 21/17, TCP 20/10, UDP 21/10):** `GRPCRouteRequestHeaderModifier`, `HTTPRouteRetryConnectionError`, `HTTPRouteBackendURLRewrite`, and `GatewayRouteHostnameIntersectionPrecedence`.
- **CI and observability improvements:** Tests and coverage badges on the `badges` branch, Rust `1.100.1` toolchain/MSRV, pinned Node 24 GitHub Actions, and pinned Helm `v3.22.1`.

### Changed

- **Config stream `SCHEMA_VERSION` bumped from `2.0.0` to `3.0.0`:** adds `ExternalAuthConfig` on `Listener` and `RouteConfig` alongside vendored Envoy `ext_authz` v3 protobufs.

## [0.4.2] - 2026-12-02

> **Upgrade notes (`0.4.1` → `0.4.2`):** Config stream `SCHEMA_VERSION` bumped from `1.0.0` to `2.0.0`. During an upgrade from `0.4.1`, the `0.4.2` controller rejects `1.x` dataplanes with `FailedPrecondition`; existing `0.4.1` dataplanes keep serving their last known config until their per-Gateway dataplane `Deployment` rolls over to `0.4.2`. `Gateway` `Programmed=True` alone does not prove every dataplane replica has rolled — wait for every Gateway dataplane `Deployment` rollout to finish and verify all Ready `EndpointSlice` pods run `0.4.2` before relying on invalid-`BackendTLSPolicy` fail-closed enforcement. Do not roll back to `0.4.1` while an invalid `BackendTLSPolicy` is active.

### Added

- **Gateway API v1.7.0 conformance (140/140 tests, 0 failures, 0 skips across HTTP, GRPC, TLS, TCP, and UDP profiles):**
  - **`BackendTLSPolicy` ancestor discovery across `GRPCRoute`, `TLSRoute`, and `HTTPRoute` `RequestMirror` targets** (`BackendTLSPolicyGRPCRoute`, `BackendTLSPolicyTLSRouteTerminate`), including `sectionName` port scoping and stale ancestor cleanup when routes or mirror filters are removed.
  - **`TLSRoute` Terminate upstream TLS re-encryption** with `BackendTLSPolicy` CA, hostname, SAN verification, optional Gateway backend client certificate, and fail-closed enforcement on invalid `BackendTLSPolicy` state (never downgrading to plaintext) across HTTP, gRPC, L4 TLS, and bounded/cached `RequestMirror` transport.
  - **253-character Gateway name support (`GatewayNameMaximumLength`):** deterministic `<prefix>_<16-hex FNV-1a-64>` label encoding for Gateway names > 63 characters, RFC 1035 DNS-label sanitization for Services, and encoded-label `EndpointSlice` watch matching.
  - **Foreign status/condition preservation** (`GatewayPreserveForeignConditions`, `HTTPRoutePreserveForeignStatus`, `BackendTLSPolicyPreserveForeignStatus`): atomic status patches merge owned conditions and parent/ancestor entries while preserving foreign controller state and guarding against concurrent object replacement or spec edits on `409 Conflict`.
- **Gateway API CRD bundle validator** (`deploy/conformance/check-gateway-crds.py`) integrated into `make gateway-api-crds` and CI, rejecting active k3s bundled `kube-system/gateway-api-crd` charts and verifying all 14 v1.7.0 experimental CRDs.

### Changed

- **Config stream `SCHEMA_VERSION` bumped from `1.0.0` to `2.0.0`:** carries explicit backend namespaces across HTTP/gRPC/weighted/mirror/L4 routes and `BackendTlsConfig.invalid` fail-closed sentinels; the `0.4.2` controller rejects `1.x` dataplanes with `FailedPrecondition` (see upgrade notes above).
- **Conformance toolchain and CRDs bumped to Gateway API `v1.7.0`, Go `1.27`, and `k3s v1.37.2+k3s1`** (passing `--disable=gateway-api-crd` in CI, `Makefile`, and machine k3s config); refreshed bundled `ListenerSet` CRD (`deploy/helm/crds/listenerset.yaml`).

### Fixed

- **IPv6 `EndpointSlice` addresses:** bare IPv6 `EndpointSlice` addresses are now parsed as `IpAddr` + port instead of being dropped (and port `0` is rejected).
- **`BackendTLSPolicy` ancestor scoping:** removed the blind same-namespace Gateway fallback when a `BackendTLSPolicy` targets a Service with no matching routes.

### Security

- **Namespace-scoped backend pools and TLS config:** backend endpoint pools and `BackendTLSPolicy` entries are now keyed by `(namespace, service, port)`, preventing identically named Services in different namespaces from sharing an endpoint pool or TLS policy.
- **Cross-namespace `HTTPRoute` `RequestMirror` ReferenceGrant enforcement:** cross-namespace mirror targets without a matching `ReferenceGrant` are now rejected (`ResolvedRefs=False/RefNotPermitted`) and excluded from compiled mirror configuration instead of being silently mirrored.

## [0.4.1] - 2026-11-30

### Changed

- **Renamed project from Portus to `minkgw`** across crates (`minkgw-controller`, `minkgw-dataplane-core`, `minkgw-dataplane`, `minkgw-types`), protobuf package (`minkgw.config.v1`), controller name (`github.com/minkgw/minkgw`), default GatewayClass (`minkgw`), Helm chart, container images (`ghcr.io/minkgw/{controller,dataplane}`), environment variables (`MINKGW_*`), and documentation.

### Added

- **GitHub Actions conformance workflow** (`.github/workflows/conformance.yml`): runs the full in-cluster Gateway API v1.6.2 conformance suite on k3d via manual `workflow_dispatch` and nightly on `main` when new commits have landed since the last passing run.

### Removed

- **AI and MCP gateway:** `minkgw-ledger` crate, `AIProvider`, `AIRoute`, `AIUsagePolicy` CRDs, request-body JSON scanning, token/call metering and budgets, key/OAuth handling, MCP session pinning and federation, and ledger gRPC schema (`ledger.proto`).
- **Custom policy CRDs (`minkgw.dev`):** `TimeoutPolicy`, `RetryPolicy`, `RateLimitPolicy`, `CircuitBreakerPolicy`, `ConnectionPolicy`, `HealthCheckPolicy`, `CORSPolicy`, `IPAllowlistPolicy`, `RequestBodySizeLimitPolicy`, `BasicAuthPolicy`, `APIKeyAuthPolicy`, `JWTAuthPolicy`, and `ExtAuthPolicy`. Standard Gateway API features (`BackendTLSPolicy`, `HTTPRoute` CORS filter, timeouts, retries, mirrors, and built-in passive outlier ejection) and OpenTelemetry tracing remain.
- **Standalone file-config and ACME mode** (`MINKGW_CONFIG_FILE`, HTTP-01 / TLS-ALPN-01 ACME challenges).
- **Benchmarks, static site, and example manifests** (`benchmarks/`, `site/`, `deploy/bench/`, `examples/`, `deploy/examples/`).

## [0.4.0] - 2026-10-07

### Removed

- **The Pingora network stack.** Rama, the default since 0.2.4, is the only stack: it measured 3–31 % more throughput on every payload rung with 2–2.6× less memory. `dataplane.networkStack` and `MINKGW_NETWORK_STACK` are gone (a leftover value is ignored), as are the `pingora` cargo feature and the vendored `pingora-core` patch. The full test suite runs in about 30 s instead of 2.5 min.

## [0.3.0] - 2026-10-07

New auth policies, request tracing, and CRDs at `v1beta1` that the chart now upgrades. Installs from 0.2.12 or earlier hand the CRDs to Helm once before upgrading: [`docs/deployment.md`](docs/deployment.md#upgrading).

### Added

- **JWTAuthPolicy.** Bearer JWTs on HTTPRoutes, GRPCRoutes and Gateways, verified against one or more issuers (`jwt.providers[]`: `issuer`, `audiences`, optional `jwksUri`, `claimToHeaders`). The controller fetches each issuer's JWKS (OpenID discovery, refreshed every 5 minutes) and ships it in the config; data planes never call the issuer. Unfetchable keys refuse every token and report `ResolvedRefs: False` (`JWKSUnavailable`). Claim headers replace any client-sent copies. See `docs/policies.md`.
- **ExtAuthPolicy.** Forward-auth on HTTPRoutes, GRPCRoutes and Gateways: a `GET` to an authorization Service with the client's headers and `X-Forwarded-*`; a 2xx forwards (copying `responseHeaders` into the backend request), anything else is returned to the client as it is. Works with oauth2-proxy, Authelia and Authentik. `timeoutMs`, `failOpen`, `requestHeaders`. See `docs/policies.md`.

- **OpenTelemetry tracing.** One `SERVER` span per forwarded request, exported over OTLP/gRPC, continuing the client's W3C `traceparent` and passing the backend a `traceparent` with the gateway's span as parent. Standard `OTEL_*` configuration (samplers, service name, resource attributes, headers, timeout); in the chart, `dataplane.tracing.endpoint`, `.sampler` and `.samplerArg`. Off by default. See [`docs/deployment.md`](docs/deployment.md#tracing).

### Changed

- **CRDs promoted to `minkgw.dev/v1beta1`.** `v1alpha1` is still served with the same schema and a deprecation warning; update manifests before a later release drops it.
- **The chart upgrades minkgw's CRDs.** They moved from `crds/` into the templates with `helm.sh/resource-policy: keep` (`crds.install`, default true). Installs from 0.2.12 or earlier run `deploy/helm/adopt-crds.sh <release> <namespace>` once before upgrading. See [`docs/deployment.md`](docs/deployment.md#upgrading).
- Data plane: request metrics are resolved once per endpoint pool, request headers use typed names, and the HTTP/2 upstream connection set is lock-free (about 3 % less CPU per request at a fixed rate).

### Fixed

- BasicAuthPolicy and APIKeyAuthPolicy accepted a cross-namespace Secret only through a ReferenceGrant whose `from.group` was `gateway.networking.k8s.io`, a group those kinds are not in. They now require `minkgw.dev`, like ExtAuthPolicy; a grant written for the old group must change its `from.group`.

## [0.2.12] - 2026-10-01

Standalone mode (`MINKGW_CONFIG_FILE`) as a plain reverse proxy: `docs/standalone.md`.

### Added

- **ACME certificates in standalone mode.** `tls: { acme: { domains } }` on an HTTPS listener plus a top-level `acme: { email, directory, cache_dir, challenge, ca_file }` (Let's Encrypt by default). One certificate per domain, selected by SNI, proven over `http-01` (answered on every plain HTTP listener before routing) or `tls-alpn-01` (answered in the HTTPS handshake). A self-signed placeholder serves until the first issuance; renewal at two thirds of the lifetime; failed orders back off from 5 minutes to 4 hours. Account and certificates are cached on disk, so restarts order nothing. Kubernetes mode is unchanged: cert-manager's HTTP-01 solver still routes as an HTTPRoute, and HTTPS listeners do not offer `acme-tls/1`.
- **Backends by DNS name** (`address: "app:8080"`). Every resolved address joins the pool, re-resolved every `dns_refresh_secs` (default 30). A failed lookup keeps the last addresses.
- `tests/standalone/acme-pebble-e2e.sh`: the ACME flow against Pebble on both network stacks.
- Crate versions follow the chart (0.2.12).

### Fixed

- A backend named by hostname was dropped without a warning: it produced no pool and its route returned 502. Unparseable endpoint addresses are now also logged in Kubernetes mode.
- Backend `weight` was ignored, so `weight: 3` and `weight: 1` split traffic 50/50. Unequal weights now split traffic in that ratio.
- Hot reload lost an edit made within 500 ms of the previous reload, and missed in-place writes on macOS (kqueue). The YAML is now watched by file and directory, with a trailing-edge debounce.
- A renewed certificate in its own directory (certbot's `live/<domain>/`) was not served until the YAML changed. Every `cert_file` and `key_file` is now watched.

## [0.2.11] - 2026-09-25

The first fleet's second list.

### Fixed

- **A key's budget override applied to every unit.** 0.2.9's `budget_limit` was one number read as tokens on token policies and as calls on call policies, so a token budget for an expert quietly lifted its MCP call cap. Keys now carry `token_limit` and `call_limit`, each applied only to policies of its unit. `budget_limit` is gone: a ledger that has one set logs the key's name at startup and stops applying it; set `token_limit` or `call_limit` instead.
- `/v1/limits` listed a policy only after its first budgeted request. Data planes now declare the policies in their config (`Budget.Declare`) within seconds of a config change and every minute, so a cap is listed as soon as it is configured, and one no data plane holds for ten minutes drops out.
- **Budgets let requests past a spent cap on pods that had been idle for that subject.** A pod decided from the global total it last heard, and refreshed it only after its own next spend; with traffic spread across pods (a few calls a minute, as agents make them) a pod could admit calls long after another pod had spent the budget. A counter not heard from within a sync interval now asks the ledger before deciding (bounded wait, 250 ms). Busy counters sync every second anyway and do not wait.
- The chart's webhook refusal default in the ledger template was `none` while `values.yaml` listed three kinds, so an upgrade that did not see the new values sent no refusal events; both now default to `model_not_allowed, tool_not_allowed, budget_exhausted`.
- Federated MCP requests copied the gateway's whole pool map each time; they borrow the snapshot now.

### Added

- **Budget and refusal events.** `aiGateway.ledger.webhook {url, secretName, thresholds, refusals}`: the ledger POSTs `budget.threshold` events when a subject crosses a threshold (default 80 % and 100 %, once per subject and window) and `refusal` events for the configured refusal kinds. At least once, from an outbox written in the same transaction as the row that caused the event; deduplicate on `id`; retried with backoff; signed with HMAC-SHA256 (`x-minkgw-signature`).
- **Trusted keys by tenant or label.** `auth.onBehalfOf.trustedKeys` takes `tenant/*` and `label:key=value` next to names, so a key a hub issues later is trusted without a route change. `*` alone is refused.
- **Key labels.** `labels` on `POST`/`PATCH /v1/keys` (replaced whole on PATCH), returned on keys, export rows (`key_labels`), by-key summary rows and events.
- **Export cursor.** `/export.jsonl?after_id=` pages by row id, never repeating or skipping a row when timestamps tie; `x-minkgw-next-after-id` names the next cursor.
- **Fallback model.** `AIUsagePolicy.onExhausted {fallbackModel, overflowTokens}` (token budgets): a spent budget sends the request to the fallback model instead of a 429, spending from a separate overflow allowance (default a tenth of the budget, `<policy>#overflow` in `/v1/limits`). Responses carry `x-minkgw-fallback-model`; rows record `rule: <policy>#fallback`.
- Crate versions follow the chart (0.2.11).

## [0.2.10] - 2026-09-24

### Added

- **MCP federation.** `AIProvider kind: mcp-federation` with `members: [{name, provider, path}]` puts several MCP servers behind one route with namespaced tool names. The gateway answers `initialize` (tools capability, merged instructions) and `tools/list` (every member's tools as `<member>.<tool>`) itself, routes `tools/call` by the prefix and strips it for the member, fans `notifications/*` and `DELETE` out, answers `ping` and the prompt/resource list methods locally, and refuses `GET` streams with 405. Every member's session travels inside the client's `Mcp-Session-Id` (`fed.<member>=<tag>.<id>;…`), pinned to the member endpoint that created it, so any gateway pod serves any request and no state is kept. Allow lists, budgets and usage rows use the namespaced name. A member that fails `initialize` fails the session start with JSON-RPC `-32004`; one that fails `tools/list` is left out and logged.
- Crate versions follow the chart (0.2.10).

## [0.2.9] - 2026-09-24

The rest of the first fleet's list: one budget per key, the effective limits without
reading Kubernetes, and tool restrictions for OAuth users.

### Added

- **Per-key budgets.** `POST`/`PATCH /v1/keys` take `budget_limit`, the key's own budget per window in the route policy's unit; it replaces `budget.tokens`/`budget.calls` for that key's counters (`per: Key`, and each user under it with `per: Subject`). Tenant and route counters stay shared. Ships in the key snapshot, so it applies within a second.
- **`GET /v1/limits`.** Every AIUsagePolicy the data planes have synced, with the current window's spent, limit and remaining per subject, and the keys with a budget of their own. Data planes now send the policy's shape (limit, unit, per, fail-open, the subject's effective limit) with each budget sync; a policy appears after its first budgeted request.
- **Tools by group for OAuth users.** `AIRoute.auth.jwt.toolsByGroup {group: [tools]}` (and `groupsClaim`, default `groups`): a subject may call the union of the tools its groups grant and the tools its `toolsClaim` lists. With a map in force, a subject granted nothing may call no tool, so dex users are restricted per tool without a minkgw key.
- Crate versions follow the chart (0.2.9).

## [0.2.8] - 2026-09-24

What the first fleet asked for after a week on 0.2.5–0.2.7: who is behind a call, richer
usage data, and key changes without restarts.

### Added

- **Who is behind a call.** `AIRoute.auth.onBehalfOf {header, trustedKeys}`: a caller holding one key for many users (a hub, an orchestrator) names the user it acts for in `x-minkgw-on-behalf-of` (or the configured header). The gateway records that user as the row's `subject` (the key stays on the row as the one that vouched, `on_behalf_of` repeats the name) and strips the header before forwarding. Only keys listed in `trustedKeys` (`name` or `tenant/name`) are believed; from any other key the header is ignored, so an agent cannot claim to be someone else.
- **Per-user limits.** `AIUsagePolicy.budget.per: Subject` keeps one counter per user under the key that vouched for it (else per key or OAuth subject).
- **Keys change in place and expire.** `PATCH /v1/keys/{id}` edits tenant, name, `allowed_models`, `allowed_tools` or `expires_in_secs` (0 clears); the plaintext keeps working and the data planes get the change within a second, so a policy change needs no new key and no pod restart. `POST /v1/keys` takes `expires_in_secs`; the ledger revokes expired keys within a minute and the data planes refuse them at the second. Rotation grace: issue the new key, give the old one an expiry.
- **Usage data with shape.** `GET /v1/summary?by=key|subject|model|tool|tenant|route` groups totals; every row breaks refusals down by reason (`refused_unauthenticated`, `refused_model_not_allowed`, `refused_tool_not_allowed`, `refused_budget_exhausted`), counts `upstream_errors` (5xx from the provider) and sums wall time and time to first byte (`duration_micros_total`, `first_byte_micros_total`, `first_byte_samples`). `GET /v1/series?bucket_secs=&by=` gives the same per epoch-aligned time bucket for charts and spike detection.
- **Correlation.** Every AI response carries `x-minkgw-request-id` (the ledger row's id, 16 hex); a client may send its own id in that header and finds it on the row as `client_request_id`.
- **Refusal rules.** Rows carry `rule`: the AIUsagePolicy that refused (`namespace/name`) or `key`/`jwt` for an allow list.
- **Rows carry** `first_byte_micros`, `on_behalf_of`, `rule`, `client_request_id` next to the existing fields; the ledger migrates existing files.
- **`AIRoute` rules take `urlRewrite`** with the shape of HTTPRoute's URLRewrite filter (`ReplaceFullPath`, `ReplacePrefixMatch`), for servers that live at `/mcp` or `/` behind a route matched elsewhere.

### Fixed

- **Tool allow lists were not enforced on path-only MCP rules.** The request body was scanned only when a rule on the host matched on a body field (`model`, `method`, `tool`); an MCP route with plain path rules never read the body, so `allowed_tools` was never applied, `tools/call` rows carried no tool name and call budgets reserved without a JSON-RPC id. Every route backed by an AIProvider now reads the body. Found by the first fleet: a key with an allow list could call every tool on a production server.
- Crate versions follow the chart (0.2.8).

## [0.2.7] - 2026-09-23

### Fixed

- **The ledger's usage reads need the admin token.** `/export.jsonl` (every request row with key id, tenant and subject) and `/v1/summary` answered without authentication; only `/v1/keys` was protected. Both now require the bearer token like the key API, `/metrics`, `/healthz` and `/readyz` stay open, and `aiGateway.ledger.openReads: true` (`LEDGER_OPEN_READS`) restores the old behaviour on purpose. Reported by the first fleet on 0.2.5.
- Crate versions follow the chart (0.2.7).

## [0.2.6] - 2026-09-23

### Fixed

- **The config-stream certificate always names the ledger.** It was only added when `aiGateway.enabled` was set at first install; enabling the AI gateway later on a Secret regenerated without it left the data planes unable to reach the ledger over TLS, so no key snapshot arrived and every key was refused with a 401 that looked like a bad key. The data plane now says so in its log (once), and the ledger watcher's warning names the likely cause.
- Docs: upgrade with values in a file, not `--reuse-values`/`--reset-then-reuse-values`; the reuse flags ignore new chart defaults and, after a failed revision, dropped `aiGateway.enabled` on a real install.
- Crate versions follow the chart (0.2.6).
- **Streamed provider responses were not metered when the client asked for compression.** SDKs send `Accept-Encoding: gzip`, Anthropic compresses SSE streams (small JSON replies stay plain), and the usage tracker read the raw bytes, so streamed calls were recorded with no tokens and no budget spend. AI routes now forward `Accept-Encoding: identity` to the provider; a provider that compresses anyway is recorded without tokens and logged once. Found by the first fleet on 0.2.5 (18 requests, zero tokens).

## [0.2.5] - 2026-09-23

### Added

- **MCP gateway.** `AIProvider` accepts `kind: mcp` (a Model Context Protocol server over Streamable HTTP). `AIRoute` matches gain `method` (the JSON-RPC method) and `tool` (`params.name` of a `tools/call`), read from the body like `model` and `stream`. Keys carry `allowed_tools` (exact or `prefix.*`) next to `allowed_models`; `AIUsagePolicy.budget.calls` counts requests instead of tokens (`x-minkgw-calls-remaining`). Sessions stay on the server pod that created them: the `Mcp-Session-Id` a client receives carries the gateway's tag for that endpoint in front of the server's id, and the tag picks the endpoint on every later request (`AIProvider.sessionAffinity`, default `header` for `mcp`; nothing shared between gateway pods, the server sees only its own id); `proxy_mcp_session_rehomed_total{provider}` counts sessions a server no longer knew. MCP refusals are JSON-RPC errors: 401 for a missing or unknown key, 200 with `-32002` (tool not allowed) or `-32003` (budget spent, with `Retry-After`) echoing the request's `id`, so clients keep their session. Usage rows for MCP carry the method and tool where LLM rows carry the model.
- **OAuth on AI routes.** `AIRoute.auth.jwt {issuer, audience, tenantClaim, toolsClaim}` accepts bearer JWTs from one issuer in place of a minkgw key. The ledger fetches each issuer's JWKS (`aiGateway.jwt.issuers`; OpenID discovery, `/keys` fallback) every five minutes and ships it in the key snapshot; the data plane verifies tokens locally and caches them by hash until they expire. Tenant and MCP tool list come from claims; the subject id is derived from `(issuer, sub)`. A request without a valid token on such a route gets a 401 with `WWW-Authenticate: Bearer resource_metadata="…"`, and the host publishes the RFC 9728 metadata (host-level and per path) with `scopes_supported` (`auth.jwt.scopes`), so claude.ai connectors and Claude Code can start the login from the gateway.
- Usage rows and the summary carry the subject's tenant and name, so OAuth subjects (no key row) are named too.
- An `AIProvider` whose `url` names a Service in the cluster (`name`, `name.ns.svc`, `name.ns.svc.cluster.local`) takes the Service's ready pod endpoints from the EndpointSlice watcher instead of resolving the ClusterIP, so session affinity, health checks and outlier ejection see pods.
- Crate versions follow the chart (0.2.5).
- `docs/ai-gateway.md`: field reference for the three AI CRDs, the key API, refusal shapes and the MCP transport handling. `deploy/examples/ai-gateway/mcp.yaml`.

### Changed

- The ledger's `api_keys` table gains `allowed_tools` (migrated in place on start); `AiBudget` on the wire carries `limit` and `unit` instead of `tokens`.

## [0.2.4] - 2026-09-23

### Added

- **AI gateway** (opt-in, `aiGateway.enabled: true`). Three CRDs turn a Gateway into a front for LLM providers while clients keep speaking the provider's native API: `AIProvider` (an upstream such as the Anthropic Messages or OpenAI chat API, its credential in a Secret), `AIRoute` (matches on request body fields such as `model` and `stream` as well as path and headers, rewrites `Host`, swaps the client's key for the provider's) and `AIUsagePolicy` (a token budget per key, tenant or route over an hourly, daily or monthly window). The data plane scans the JSON body with a streaming top-level scanner (8 MiB cap, 413 above it), meters input, output and cache tokens from JSON and SSE responses of both dialects, and enforces `requireApiKey` locally from a key snapshot. Refusals are shaped like the provider's own errors (401 `authentication_error`, 403 `permission_error`, 429 with `Retry-After` and `x-minkgw-tokens-remaining`). Needs the Rama network stack.
- **`minkgw-ledger`**, the AI gateway's companion service (image `ghcr.io/minkgw/ledger`, deployed by the chart when `aiGateway.enabled`). It issues and imports API keys (hashes only, streamed to the data planes as versioned snapshots), keeps budgets as a shared counter the data planes sync every second, and stores usage records in SQLite (`/export.jsonl`, `/v1/summary`, `/v1/keys` behind a chart-generated admin token, Prometheus `/metrics`). The data plane never calls it on the request path. Example manifests under `deploy/examples/ai-gateway/`.
- Ordinary policies (rate limits, timeouts, retries, CORS, IP allow lists, body size limits, …) accept `targetRef.kind: AIRoute`.

### Changed

- **Rama is the release network stack.** `dataplane.networkStack` defaults to `rama`; the release image carries both stacks and `networkStack: pingora` still selects Pingora at run time. Gateway API v1.6.2 conformance 130/130 on the release image with the stack unset. Against Pingora on the same core, machine and pods, Rama was 3–31 % ahead on every payload rung and used 2–2.6× less memory (single round, 2026-09-15); three-round medians follow in 0.2.5.
- **Rama pods drain on SIGTERM.** New connections stop being accepted, `/readyz` answers 503, idle keep-alive connections close, requests in flight finish, then the pod exits 0 (exit 1 after `MINKGW_DRAIN_SECONDS`, default 25). The provisioner sets `terminationGracePeriodSeconds: 30` (was 5).
- The Rama stack applies `RequestBodySizeLimitPolicy` to streaming request bodies too: a chunked body that crosses the limit answers 413 and closes the connection instead of being forwarded.
- Crate versions follow the chart (0.2.4).
- **The data plane is split into a network-stack-independent core and a stack adapter.** `crates/minkgw-dataplane-core` holds everything that is not speaking HTTP on a socket: the config stream and standalone loader, route matching, policies (auth, rate limits, circuit breakers, CORS, outlier ejection), the endpoint pools with active health checks, TLS material and hot reload, the SNI mux and the L4/UDP proxies, metrics and readiness. `crates/minkgw-dataplane` is the binary: the Pingora `ProxyHttp` implementation, server assembly and Pingora's view of the core's TLS material. The endpoint pools no longer come from `pingora-load-balancing`; the core's own round-robin pool reproduces its semantics (endpoints start healthy, ready = healthy and enabled, health flips after a run of `healthyThreshold` / `unhealthyThreshold` checks, a check is a `GET` that must answer `200`). Nothing changes for operators.
- **Request decisions live in the core.** `minkgw-dataplane-core::plan::plan_request` makes every pre-backend decision (listener isolation, misdirected requests, redirects, CORS, IP filters, body limits, authentication, weighted backend choice, timeouts, rewrites, mirrors, rate limits, circuit breakers, connection limits) once per request from stack-neutral request facts; a network stack only extracts the facts, writes the reply or forwards as planned. Request matching no longer depends on the `http` crate's header and method types.
- **Rama stack** (`cargo build --features rama`, image `DATAPLANE_FEATURES=rama`, the default for both): the same core on [Rama](https://github.com/plabayo/rama) 0.4, selected at run time with `dataplane.networkStack=rama`. Passes Gateway API v1.6.2 conformance 130/130 (all five profiles) as of 2026-09-15; WebSocket upgrades are spliced, and requests that arrive over HTTP/2 forward their `:authority` as `Host`.
- **`dataplane.networkStack`** (`MINKGW_NETWORK_STACK`) names the stack the pods serve on; a value the image does not carry fails the pod at start with a log line naming it.

## [0.2.3] - 2026-09-12

### Changed

- **Dataplane worker threads are no longer capped by the CPU request.** The provisioner used to set `DATAPLANE_THREADS` from `dataplane.resources.requests.cpu` (2 threads for the 2-CPU bench pods), so under load a pod could not use spare cores even though it has no CPU limit. The dataplane now sizes its worker pool from the cgroup CPU limit if one is set, else the node's CPU count; `dataplane.threads` sets it explicitly. The health and metrics services run one thread each instead of a full pool.
- **Access log off by default.** Every request was logged at `info` on the chart's default log level, one formatted line per request per pod. It is now behind `dataplane.accessLog` (`MINKGW_ACCESS_LOG`) on its own `minkgw_dataplane::access` target, default off.
- The upstream keepalive pool cap no longer grows with the thread count: Pingora multiplies the per-thread size by the threads, so the per-thread value is now `2048 / threads` (floor 64) and a pod keeps about 2,048 idle upstream connections whatever its thread count.
- **Local benchmarking moved off Docker Desktop** to an apple/container machine (`deploy/machine/`): a Kata guest kernel rebuilt with the Kubernetes networking options, an Ubuntu + systemd + k3s rootfs, images built with nerdctl straight into the cluster, a stable node identity, and pods at MTU 65485. `make … PLATFORM=machine` (also `PLATFORM=colima`; `k3d` stays the default). New fortio-driven `bench-traffic-fortio` / `bench-latency-fortio` targets. README performance tables are now the three-round interleaved run on that machine (`benchmarks/head-to-head-machine-2026-09-11.md`); the Docker Desktop 0.2.2 head-to-head stays as the previous record.
- **HTTP/2 flow-control windows: 1 MiB per stream, 4 MiB per connection**, downstream (h2c and TLS listeners) and upstream (gRPC and h2c backends), instead of the h2 crate's 64 KiB, which made large responses window-bound.

## [0.2.2] - 2026-09-10

### Changed

- **Pingora 0.9.0.** `pingora-core`, `pingora-proxy`, `pingora-http` and `pingora-load-balancing` move from 0.8.1 to 0.9.0 (reworked connection pooling with a sharded pool and a real global LRU, HTTP/1.1 downstream pipelining, configurable HTTP/2 windows, per-listener socket buffers, hop-by-hop header sanitisation on upstream requests, stricter request-target validation). The vendored `pingora-core` patch was rebased: upstream now honours per-peer CA bundles in the rustls connector and offers `Acceptor::from_server_config`, so those parts of the patch are gone; what remains is the hand-off listener, the per-connection `ServerConfig` chooser for frontend mTLS, the SNI in `SslDigest`, SAN-constrained upstream verification and the stricter HTTP/1.1 request parser (18 files, ~600 changed lines against pristine 0.9.0).
- Prometheus moved out of `pingora-core`; the dataplane's `/metrics` service comes from `pingora-prometheus`.
- **Route propagation 23 ms, was 28 ms.** The compile loop's quiet period drops from 10 ms to 2 ms (`COMPILE_QUIET`); the 100 ms cap on a continuous burst is unchanged. Measured with the gateway-api-bench probe over 200 routes, two interleaved runs each: 28.0 / 27.6 ms mean per route on 0.2.1, 23.0 / 22.2 ms with this change.
- **The controller no longer reconciles a Gateway API object because of its own status write.** Every status patch came straight back on the kind's watch as an update and cost a second reconcile that found nothing to do (about two Gateway reconciles per route event in the attached-routes bench). Watches on Gateway API kinds now pass an update through only when `metadata.generation`, labels, annotations or the deletion timestamp changed; status-only updates are dropped before the reconciler while the cached copy the reconcilers read still receives every event. Attached-routes bench, 100 routes added and removed: HTTPRoute reconciles 401 → 201, Gateway reconciles 513 → 308, on the same box minutes apart. Core kinds (Service, EndpointSlice, Secret, ConfigMap, Namespace) are unfiltered because the API server does not maintain `generation` for them. Tests: `spec_changes_drops_status_only_applies_and_keeps_spec_changes`, `spec_changes_keeps_metadata_changes_and_deletes`.
- Crate versions follow the chart (0.2.2).
- Gateway API v1.6.2 conformance on the rebased build: 130/130 across all five profiles (after the connection-reuse fix below).

### Fixed

- **A BackendTLSPolicy cannot borrow another policy's verified connection.** Pingora keys its upstream connection pool by address, scheme, SNI, client cert and the verify flags, but not by the CA bundle or the required SANs. Two routes to the same backend pods and hostname with different `BackendTLSPolicy` CAs therefore shared pooled connections, and a request under the mismatched policy could ride a connection verified by the valid one instead of failing. Found by the rebased build on `BackendTLSPolicy` (mismatched cert) and `BackendTLSPolicySANValidation` (3 mismatched-SAN cases) returning 200; the reuse hash now covers the CA certificates and the required SANs. Tests: `reuse_hash_separates_peers_with_different_ca_bundles`, `reuse_hash_separates_peers_with_different_required_sans`.
- The dataplane's Prometheus endpoint listened on `127.0.0.1:9090`, unreachable from a scraper despite the pods' `prometheus.io/*` annotations. It now listens on the pod address.

## [0.2.1] - 2026-09-10

### Changed

- **Route changes propagate in milliseconds, not 105 ms.** The compile loop's 100 ms debounce was leading-edge: every wake slept the full window before compiling, so a single HTTPRoute took ~105 ms to reach the data plane (the sub-millisecond figures in the 2026-09-06/07 reports were an artifact of a catch-all route attached during the probe). It is now trailing-edge: an idle loop compiles at once and only writes that follow a compile within the window wait for the next one, so a burst still coalesces. Test: `compilation_loop_compiles_at_once_when_idle_and_batches_a_burst`.
- **`Programmed` no longer flaps on every recompile.** A Gateway whose data planes still run the previous slice stays `Programmed=True` for `PROGRAMMED_GRACE` (10 s) after a recompile; it goes False only if no data plane applies the new slice within that window (a check the compile loop schedules) or its data planes leave. `Event::Programmed` is published only when the answer moves, so a route change no longer costs a Gateway status write and a wake of every policy reconciler (the attached-routes bench wrote status 417 times for 100 routes, 146 before the event-driven controller). Tests: `programmed_survives_a_slice_change_while_the_data_plane_catches_up`, `programmed_lapses_when_the_grace_window_passes`, `programmed_events_fire_only_when_the_answer_moves`.

### Fixed

- **A failed status write is retried.** Every route and policy reconciler swallowed a failed status patch with "will retry on next reconcile"; since reconciles are event-driven, nothing scheduled that next reconcile, so an API-server stall left the object without status until something else changed. Seen once in conformance (`TCPRouteParentRefAttachAll`: a 15 s API stall, then 60 s with no `Accepted`). The failure now returns an error and the registry requeues in 30 s, as `BackendTLSPolicy` already did.

## [0.2.0] - 2026-09-08

### Added

- **Installable from GHCR.** A `vX.Y.Z` tag runs `.github/workflows/release.yml`: native `linux/amd64` and `linux/arm64` builds of `ghcr.io/minkgw/controller` and `ghcr.io/minkgw/dataplane` (pushed by digest, joined into one manifest list under the version tag and `latest`), the Helm chart pushed to `oci://ghcr.io/minkgw/charts/minkgw`, and a GitHub release with the install commands. The chart defaults to those images with the tag defaulting to its `appVersion`, so `helm install minkgw oci://ghcr.io/minkgw/charts/minkgw --version 0.2.0` is the whole install after the Gateway API CRDs.
- **mTLS on the config stream works out of the box.** With `grpcTls.enabled` (the default) and no `grpcTls.secretName`, the chart generates a CA and a controller certificate (SANs for every form of the controller Service name, 10 years) into `<release>-grpc-tls` and reuses it on upgrade via `lookup`; the former `fail` guard is gone. Because a pod can only mount Secrets from its own namespace, the provisioner now copies the three TLS keys into a Gateway-owned Secret next to each dataplane Deployment (`desired_tls_secret`; unrelated keys are not copied) and the Deployment mounts that copy. A change to the source Secret re-provisions every Gateway. `make deploy` runs the mTLS path too; `grpcTls.enabled=false` remains the plaintext opt-out. The controller learns its namespace from `MINKGW_NAMESPACE` (downward API).
- **Event-driven controller, no timed requeues.** Every reconciler now returns `await_change`; the one poll left is a Gateway whose dataplane ClusterIP is not yet reachable (1 s, kube-proxy has no event). The store gained a dependency event bus (`ConfigStore::events`, `Event`): a reconciler publishes after writing the store, and only when the state changed, and `triggers` maps each event to the objects whose status depends on it (routes ← parents/Services/ReferenceGrants/Namespace labels; Gateways ← class/routes/ListenerSets/acks/grants/labels; ListenerSets ← parent/siblings/routes; policies ← acks/siblings). Cross-kind Kubernetes `watches` were the previous mechanism and could run the dependent before the dependency's reconciler had written the cache, which the 5 s requeues papered over. The compile loop lost its 5 s safety tick (`Notify` permits make it unnecessary), `insert_and_notify` writes and wakes only on change, EndpointSlice updates with an unchanged ready set no longer recompile, and routes bound only to other implementations' Gateways are no longer stored or compiled. Programmed acks are per Gateway (`Event::Programmed`).
- **Deletions are watched, not polled.** `Controller::new` only reconciles applied objects; a delete produced no reconcile request, so the runtime never reported `ObjectNotFound` and store eviction relied on the next timed requeue finding the object gone. Every controller is now built by `registry::controller`, which feeds `Controller::for_stream` a `touched_objects` watch (deletes included), so a deleted route, policy or Gateway leaves the store the moment the watch reports it (the 120 s prune remains a safety net, not the mechanism).
- **Deterministic compile.** Effective hostnames were collected in a `HashSet`, so a route with several hostnames produced a different `CompiledConfig` fingerprint on every compile; each "new" config flipped a Gateway's `Programmed`, and because the listener's programmed flag was stored in the Gateway's state, the flip woke the compiler again (one Gateway at ~30 reconciles/s and 4,900 config versions in one conformance run). Hostnames are now ordered and `programmed` is derived when status is written, not stored. Regression test: `compile_is_deterministic_for_multi_hostname_routes`.
- **Disk guard.** `make disk-check` (run by every image build/import target) refuses to start below `DISK_MIN_FREE_GB` (20); `make disk-report` shows host, `Docker.raw`, Docker and k3d-node usage; `make disk-prune` removes our image tags the chart is not configured to run (host and k3d node), dangling images and BuildKit records unused for three days. A full disk had corrupted Docker's store and the k3s datastore four times; the k3d node alone held 26 GB of imported images that nothing ever removed.
- **Passive outlier ejection in the data plane** (`outlier.rs`). A connect failure takes the endpoint out of its pool at once; five 5xx responses in a row do the same. Ejections last 10 s, growing with each repeat up to 5 min, and the count decays after 5 min of good behaviour; the last ready endpoint of a pool is never ejected. Implemented on the load balancer's enable flag, so it composes with `HealthCheckPolicy`. `proxy_upstream_ejections_total{service}` counts ejections. In the gateway-api-bench backend-failover test this took the error rate during a single-endpoint outage from 20 % to 0.03 % (12 of 44,120) with no policy attached.
- **HTTPRoute `rules[].retry`** (`HTTPRouteRetry`, Gateway API v1.6): an upstream response whose status is in `codes` is discarded and the request replayed, up to `attempts` more times (default 1); the last attempt's response is passed through, and statuses not listed are never retried. Implemented in the dataplane's `upstream_response_filter` as a retryable Pingora error, so no client bytes are written before the decision. A rule-level retry takes precedence over a `RetryPolicy` attached to the route. Standalone YAML gains `retries.codes`. Claims `HTTPRouteRetry` (`HTTPRouteRetryBackoff` / `...ConnectionError` are not claimed; `backoff` is accepted and stored).
- **UDPRoute / GATEWAY-UDP profile.** `UDPRoute` (`gateway.networking.k8s.io/v1`) attaches to `UDP` listeners with the TCPRoute semantics (bind by `sectionName`, `port`, both, or every UDP listener; weighted backendRefs with weight 0 receiving nothing; oldest route wins when several bind one listener while all stay `Accepted` and are counted in `attachedRoutes`; `ResolvedRefs` reasons `BackendNotFound` / `RefNotPermitted`; `NotAllowedByListeners` for TCP/TLS listeners). One reconciler (`reconcilers/l4_route.rs`, generic over the `L4Route` trait) and one compiler path (`compile_l4_routes`) serve TCPRoute and UDPRoute. The per-Gateway Service and pod expose UDP listeners as `protocol: UDP` ports. The dataplane gains a UDP path (`udp_proxy.rs`, Pingora has none): the listener manager binds one `UdpSocket` per UDP listener port and each client gets a session to a weighted-round-robin backend whose replies come back from the Gateway address; sessions end after `UDP_IDLE_TIMEOUT_SECS` (default 60 s) idle. Claims `UDPRoute`; all nine upstream UDPRoute tests pass.
- **mTLS.** Frontend: `Gateway.spec.tls.frontend` (`default.validation` and `perPort[].tls.validation`) makes HTTPS listeners request and validate client certificates against CA bundles from ConfigMaps (`ca.crt`), mode `AllowValidOnly` (default) or `AllowInsecureFallback` (certificate requested, connection accepted without a valid one; surfaced as the Gateway condition `InsecureFrontendValidationMode=True/ConfigurationChanged`). An unresolvable CA reference sets the listener `ResolvedRefs=False` (`InvalidCACertificateRef` / `InvalidCACertificateKind` / `RefNotPermitted`) and, when no CA is usable, `Accepted=False/NoValidCACertificate`; HTTP listeners are unaffected. The data plane builds one rustls `ServerConfig` per validating port and the patched Pingora picks it per connection from the accepted socket's local port (`TlsSettings::from_config_chooser`, tokio-rustls `LazyConfigAcceptor`). Backend: `spec.tls.backend.clientCertificateRef` (a `kubernetes.io/tls` Secret) is presented to TLS backends by every route of that Gateway; the Gateway reports `ResolvedRefs` (`InvalidClientCertificateRef` / `RefNotPermitted` on failure). Claims `GatewayFrontendClientCertificateValidation`, `GatewayFrontendClientCertificateValidationInsecureFallback` and `GatewayBackendClientCertificate`.
- Claimed `GatewayInfrastructurePropagation` (generated Deployment/Service/pods carry `gateway.networking.k8s.io/gateway-name` plus the Gateway's `infrastructure.labels/annotations`) and `GatewayAddressEmpty` (a `spec.addresses` entry with a supported type and no value is assigned by the provisioner). Unsupported address types are rejected with `UnsupportedAddress`, fixed values with `AddressNotUsable`. `GatewayAddress.value` is now optional in our types: a Gateway with an empty-value address used to be undeserialisable and would have broken the Gateway watch.
- `dataplane.mode` defaults to `PerGateway`; `make deploy` deploys it on k3d (ClusterIP, one replica per Gateway) and `make deploy-legacy` keeps the shared DaemonSet flow for host-side suite runs. GitHub Actions workflow runs unit tests, clippy and the in-cluster conformance suite on k3d.
- All Dockerfiles (controller/dataplane dev + release, conformance runner) use BuildKit cache mounts for the cargo registry, git checkouts and per-binary `target/` (Go module and build caches for the runner), so a code change rebuilds only the crates that changed instead of the whole dependency graph.
- **Per-Gateway dataplane provisioning** (`dataplane.mode`: `Legacy` | `Shared` | `PerGateway`). In `PerGateway` mode the controller owns a dataplane Deployment, Service and PodDisruptionBudget per Gateway (ownerReferences → garbage-collected with it, `spec.infrastructure.labels/annotations` propagated), each dataplane receives only its Gateway's config, and `status.addresses` reports the Service's LoadBalancer ingress (ClusterIP while pending). `Shared` keeps one fleet but still gives every Gateway its own Service and address. Template from `MINKGW_DATAPLANE_*` controller env (rendered by the chart).
- **In-cluster conformance runner** (`make conformance-image && make conformance-run`): the Go suite compiled into an image and run as a Job with cluster-admin, so Gateway addresses only need to be pod-reachable. Report extracted to `tests/conformance/conformance-report.yaml`. Host-side runs set `CONFORMANCE_SHARED_ADDRESS=true` and skip `HTTPRouteMultipleGateways`; the in-cluster run has no skips.
- Gateway API **v1.6.2** conformance suite and CRDs (from v1.5.1). New `GATEWAY-TCP` profile support: TCPRoute is served as `v1`, parentRefs bind by `sectionName`, `port`, both, or neither (all TCP listeners), weighted backendRefs (weight 0 = no traffic), oldest-route-wins when several TCPRoutes bind one listener (all stay `Accepted`, `attachedRoutes` counts them), and `ResolvedRefs` reasons `BackendNotFound` / `RefNotPermitted`, `Accepted` reasons `NotAllowedByListeners` / `NoMatchingParent`.
- The dataplane L4 proxy binds TCP and TLS listener ports dynamically from the compiled config (and releases them), so Gateways on new ports no longer need a pod restart; `dataplane.extraTcpPorts` opens them on the Service.
- Gateway `Accepted` condition follows the spec: `ListenersNotValid` when any listener is rejected (status False when none is accepted) and `InvalidParameters` for an unknown `infrastructure.parametersRef`.
- Controller handles SIGTERM (what Kubernetes sends) and releases its leader Lease on shutdown, so the successor acquires it immediately instead of waiting up to 15s for expiry.
- Idle-based L4 session timeout (`L4_IDLE_TIMEOUT_SECS`, default 3600s) replacing the fixed one-hour session cap that cut long-lived TLS passthrough / TCPRoute connections (MQTT on 8883, databases) regardless of activity.
- Bounded HTTP/2 server settings (100 concurrent streams, 64 KiB header list) on the h2c and HTTPS listeners.
- `proxy_routes_loaded`, `proxy_endpoints_loaded` and `proxy_watcher_errors_total` are now populated (they were registered but never updated).
- RetryPolicy status discloses that `gateway-error` retries apply to upstream connection failures only.
- SNI-based TLS certificate selection for multiple HTTPS listeners, enabling distinct certificates per hostname on the same port.
- Per-client-IP rate limiting (SEC-10) with configurable burst and sustained request thresholds.
- Trusted proxy CIDR configuration (SEC-11) for accurate client IP extraction from X-Forwarded-For headers.
- Query parameter `RegularExpression` matching support for HTTPRoute.
- Event-driven ConfigStore with `insert_and_notify` / `remove_and_notify` for immediate recompilation on resource changes.
- Controller health probes -- readiness probe returns 503 until the first config is successfully compiled.
- Six new policy CRDs: RateLimitPolicy, CircuitBreakerPolicy, ConnectionPolicy, BasicAuthPolicy, APIKeyAuthPolicy, CORSPolicy. Wired through the full pipeline (reconcilers, compiler, proto, dataplane enforcement).
- Criterion benchmarks for route matching hot paths.
- Benchmark results comparing minkgw against Envoy Gateway, Kong, kgateway, Traefik, Istio, Cilium, and Nginx Gateway Fabric.
- Local profiling tooling (flamegraphs, CPU profiles).

### Changed

- Proto `TcpProxyRoute` is `L4ProxyRoute`, used by both `CompiledConfig.tcp_proxy_routes` and the new `udp_proxy_routes`; the dataplane no longer falls back to the singular `backend_service`/`backend_port` fields when `backends` is empty. Generated Service/container port names are `tcp-<port>` / `udp-<port>` (were `port-<port>`) and `BOUND_PORTS` lists `port/PROTOCOL`. The Gateway address reachability probe targets the first TCP port and is skipped for UDP-only Gateways. `CONFORMANCE_TCP` is gone: the runner always claims every profile (HTTP, GRPC, TLS, TCP, UDP).

- Controller wiring is a registry (`crates/minkgw-controller/src/registry.rs`): every kind goes through one `spawn` that owns the error policy (404 evicts the object from the store, anything else requeues in 30 s), `ObjectNotFound` eviction, per-kind reconcile timing (`/metrics` on the controller's health port: `minkgw_controller_reconciles_total`, `_errors_total`, `_duration_seconds_{sum,max}` by kind, slow reconciles logged) and returns the reflector store the prune task reads. The 25 per-kind `error_policy_*` functions and the hand-written `for_each` loops are gone; `main.rs` went from 1648 to 810 lines. The ConfigMap reconciler no longer LISTs BackendTLSPolicies to re-trigger them: the policy controller watches ConfigMaps, and the Gateway controller watches the CA ConfigMaps and client-cert Secrets it references, through `registry::cache_then`, which caches the watched object in the store before fanning out so the dependent reconcile never sees stale data (the ConfigMap controller runs on its own schedule).

- The dataplane binds every Gateway listener port dynamically from the compiled config (HTTP, HTTPS, TLS and TCP alike) and hands HTTP/HTTPS connections to Pingora's services in-process on the original socket. Ports 80 and 443 are no longer special-cased, `EXTRA_HTTP_PORTS`/`HTTP_PORT` are gone, and a listener on a new port is serving within a second of the controller programming it. The SNI decision is scoped to the TLS listeners of the port the connection arrived on.
- Every compiled route, listener, TLS passthrough and TCP route carries its owning Gateway (`gateway_namespace`/`gateway_name`; ListenerSet listeners resolve to their parent Gateway). A data plane that names its Gateway in `ConfigRequest` receives only that Gateway's slice (`compiler::scope_config`) with the slice's own fingerprint, and `Programmed` on a Gateway is judged against the slice a dedicated data plane reports (`ConfigStore::is_programmed_for`). Groundwork for one dataplane Deployment per Gateway.
- Config identity is a content fingerprint, not a controller-lifetime counter. `CompiledConfig.fingerprint` (order-independent hash) travels with every push; the data plane applies whenever the fingerprint differs from what it runs and treats an identical fingerprint as a heartbeat, so controller restarts or a second controller instance never wedge a data plane and identical recompiles are not re-applied. `version` remains as an informational generation.
- Real Programmed ACKs: a new `ReportApplied` RPC lets each data plane report the fingerprint it applied; `Gateway`/policy `Programmed` is now true only once a data plane runs the current compiled config (previously it flipped as soon as the controller had compiled anything, and policies could only learn about applied configs on reconnect).
- Programmed changes re-trigger Gateway reconciliation through a kube-runtime trigger stream (`reconcile_all_on`) instead of patching a `minkgw/programmed-trigger` annotation onto every Gateway.
- `crates/pingora-core-patch` is a workspace member so `cargo test --workspace` and `cargo clippy` cover the patched Pingora too. Upstream lints that the patch does not touch are allowed in-source; `test_req_header_no_eos_empty_data_with_eos` is ignored (fails identically on pristine 0.8.1 with h2 ≥ 0.4.19).

- Helm: controller Deployment uses `strategy: Recreate` with a 20s termination grace period. RollingUpdate deadlocked a leader-elected singleton (new pod waits for the Lease the old pod holds; the old pod is never terminated because the new one never becomes Ready).
- `make gateway-api-crds` and the deployment guide pin the Gateway API CRD bundle to v1.5.1, matching the conformance suite in `tests/conformance/go.mod` (`latest` had moved to v1.6.x and the suite refused to start).
- L4 sessions ended by a peer hanging up (broken pipe, reset) log at debug instead of warn.
- Toolchain: MSRV 1.98, container base image `rust:1.98-alpine`; crates inherit `rust-version` from the workspace.
- Dependencies: pingora 0.8.1 (patch crate rebased), kube 4.2 / k8s-openapi 0.28, tokio 1.53, rustls 0.23.43, hashbrown 0.17, prometheus 0.14, rand 0.10, rcgen 0.14, `serde_yaml_ng` replaces the unmaintained `serde_yaml`; `x509-parser` unified on 0.18.
- Controller prune task reads each controller's reflector store instead of LISTing ~20 resource kinds from the API server every cycle; ListenerSets and ConfigMaps are now pruned too.
- Compilation loop skips its periodic recompile when nothing changed (dirty flag set by `notify_change`).
- Dataplane `LoadBalancer`s are reused across config applies when the endpoint set and health-check config are unchanged, preserving health-check state and round-robin position.
- TLS certificate hot-reload is notification-driven instead of a 500 ms poll.
- BackendTLSPolicy lookup happens once in `request_filter` (no second snapshot load or allocation in `upstream_peer`); SNI is borrowed rather than cloned per TLS request; weighted-backend counter is thread-local; per-IP rate limiter takes a shard read lock on the hot path.
- `RetryPolicy` CRD `retryOn` enum drops the never-supported `5xx` value.
- Removed dead code: legacy CRD-mirror types and route builders are test-only, unused compiler helpers and duplicate cert-expiry helper deleted; clippy is clean with `--all-targets`.
- Replaced `env_logger` with `tracing-subscriber` to eliminate global mutex contention in the logging path. Measurable throughput improvement under load.
- Switched to `hashbrown::HashMap` in the dataplane for faster route lookups.
- O(1) exact path matching via HashMap -- prefix matching still uses sorted-prefix scan, but exact matches no longer search linearly.
- Upstream idle timeout and TCP keepalive on backend connections for connection reuse across requests.
- DashMap snapshots taken at `compile_config` entry to bound lock hold time during compilation.
- Pre-indexed policies for O(1) route-target lookup in `apply_policies`.
- Eliminated redundant second `http_routes` pass during backend namespace indexing.
- Zero-clone config change detection via order-independent hashing.
- Migrated all reconcilers to `insert_and_notify` / `remove_and_notify` pattern, replacing manual compile triggers.
- Bumped MSRV to 1.93.

### Removed

- `tools/config-server` (served a `CompiledConfig` no dataplane can consume without a Gateway name; excluded from the workspace since the single-model cut) and the dead `cmd/proxy` workspace exclusion. The provisioner no longer sets `BOUND_PORTS` on dataplane pods (nothing read it; ports come from the config stream). Bench targets no longer scale a `component=proxy` Deployment or flip a shared proxy Service that no longer exist.

- The `Legacy` and `Shared` dataplane deployment modes, the dataplane DaemonSet/Service/PDB/ServiceAccount chart templates, `controller.gatewayAddress`, `dataplane.mode`, the static port lists (`httpPort`, `httpsPort`, `extraHttpPorts`, `extraTlsPorts`, `extraTcpPorts`) and the dataplane `BOUND_PORTS` / `L4_PORTS` / `GATEWAY_ADDRESS` environment. There is one deployment model: the controller provisions a dataplane Deployment, Service and PodDisruptionBudget per Gateway, every dataplane names its Gateway (the config stream rejects one that does not), and every listener port is bound from the compiled config.
- The host-side conformance targets (`tests/conformance/Makefile`, `CONFORMANCE_SHARED_ADDRESS`, `make deploy-legacy`, `deploy-tls`) and the k3d host port mappings they needed. The suite runs in-cluster only (`make conformance-image && make conformance-run`).
- Dead plumbing: `CompiledConfig.tls` (certificates live on `Listener.tls_cert_ref`), `ConfigRequest.bound_ports`, the dataplane's `tls_cert_loaded` readiness flag, and the per-backend client-certificate map (a dataplane serves one Gateway, so it has one backend client certificate).

### Known gaps

- UDPRoute (GATEWAY-UDP profile) is not implemented and not claimed. `HTTPRouteMultipleGateways` passes in `PerGateway` mode; `Legacy` deployments report one address for every Gateway and skip it explicitly (`CONFORMANCE_SHARED_ADDRESS=true`).

### Fixed

- Route status no longer fights other implementations. Every route reconciler wrote `status.parents` as only its own entries; the list is atomic under server-side apply, so on a route whose parentRefs span two implementations each controller erased the other's entry and both reconciled forever (~190 reconciles/s on one HTTPRoute, seen with agentgateway on the same cluster). `status::merge_route_parents` keeps other controllers' entries, the diff-before-write compares only ours, and parentRefs to Gateways or ListenerSets this controller does not manage (or that do not exist) get no entry from minkgw, as the spec requires.
- No implicit circuit breaker or connection limit. The dataplane gave every backend a 5-failure/30 s breaker and a 128-connection limit even without a CircuitBreakerPolicy or ConnectionPolicy, so a backend that answered 5xx a few times was replaced by a `503 circuit is open` from the Gateway itself (caught by the `HTTPRouteRetry` conformance test). Breakers and limiters now exist only where a policy attaches one.

- The dataplane no longer waits 5 s for a TLS certificate before starting Pingora when the first applied config carries none (HTTP-only and TLS-passthrough Gateways): the health port came up 5 s late, so every such per-Gateway pod was not-Ready for at least that long, and under load the readiness lag stretched to 30 s+ and starved conformance tests of their time budget.
- In `Shared`/`PerGateway` modes a Gateway's `status.addresses` is published only once its dataplane Service has a ready endpoint *and* the controller has opened a TCP connection to the ClusterIP itself (1.5 s probe, 1 s requeue while withheld; EndpointSlice watch re-reconciles the Gateway; addresses now count as a status change). A ready endpoint alone was not enough: kube-proxy programs the Service after the EndpointSlice turns ready, and a client dialing in that window still hung. Publishing the ClusterIP the instant the Service was created let a client that dials immediately send its first SYN before kube-proxy had programmed the Service, pinning a conntrack entry that is never DNAT'd, so the connect blackholed for its whole timeout. Seen as 30 s TCP/TLS connect hangs (`TCPRouteParentRefPortAndSectionName`, `TLSRouteMixedTerminationSameNamespace`) on freshly created Gateways in back-to-back conformance runs.
- BackendTLSPolicy status could never be written when the cluster had more than 16 Gateways and the policy was reconciled before the HTTPRoute that references its Service: the ancestor fallback listed every Gateway in the *store* (all namespaces), the API server rejected the patch (`status.ancestors: Too many: 27: must have at most 16 items`), the failure was only logged, and the next attempt was the 300 s requeue. The fallback is now the policy's own namespace, ancestors are sorted and capped at 16, a failed status write returns an error (30 s requeue), and the policy controller watches HTTPRoutes so the ancestor list updates when the route lands.

- The dataplane sizes its Pingora worker pool from its own CPU allocation (`DATAPLANE_THREADS`, set by the provisioner from the pod's CPU request, else the cgroup v2 quota) instead of the node's CPU count. Twelve per-Gateway dataplanes on a 10-CPU node previously asked for 120 worker threads between them.
- Per-Gateway dataplane pods use a 1 s readiness probe (was 2 s delay / 5 s period) and a 5 s termination grace period. The conformance suite gates every test on all pods in the Gateway's namespace being Ready, so a slow probe on one Gateway's pod stalled unrelated parallel tests; production rollouts are quicker for the same reason.
- L4 backend connects (TLS passthrough, TLSRoute terminate, TCPRoute) are bounded to 5 s. An endpoint that had just gone away left the client waiting on kernel SYN retries with nothing sent, which a TLS client sees as a handshake that never completes.
- In `Shared`/`PerGateway` modes a Gateway that is not Accepted reports no address (it has no dataplane) instead of the Legacy static address.
- TLS certificate rotation was silently ignored by the dataplane when the new PEM had the same length as the old one (the hot-reload compared lengths); it now compares a content hash. Found by the conformance suite recreating same-named Secrets between runs: the dataplane kept serving the previous run's certificate.
- TLS and TCP Gateway listeners bind their ports as soon as the listener is programmed, not only once a route attaches, so a TLSRoute/TCPRoute created a moment after its Gateway does not see connection refusals.
- Data planes are forgotten when their config stream ends, so pod churn (one Deployment per Gateway) can no longer exhaust the node cap and reject new pods' Programmed ACKs.
- Per-Gateway objects are named `minkgw-<gateway>-<uid prefix>`: a Gateway deleted and recreated under the same name no longer collides with the previous Service's Endpoints (`endpoints "..." already exists` left the new ClusterIP with no endpoints).
- A ConfigMap created or changed after the BackendTLSPolicy that references it now re-reconciles that policy immediately (ConfigMap watch mapped to referencing policies) instead of waiting for the 300 s requeue.
- HTTPS connections no longer lose the client address. The SNI mux used to proxy terminate-mode connections over a second TCP connection to Pingora on `127.0.0.1:18443`, so per-IP rate limiting, IP allowlists, `X-Forwarded-For` and access logs saw `127.0.0.1` for every TLS client. The mux now hands the accepted socket to Pingora's HTTPS service in-process (`ServerAddress::Handoff` / `add_tls_handoff` in the patched pingora-core); no loopback hop, no extra copy, and the router's internal-port remapping is gone.
- Every API-server write (status patches, Lease renew/acquire/release, the programmed-trigger annotation) runs under a 15 s deadline (`status::with_write_timeout`), and the kube client restores the 295 s read timeout that kube-client 4 dropped. Without either, one stalled HTTP/2 request wedged the owning reconciler forever: seen live when a Gateway status patch never returned and the Gateway stayed `Accepted=Unknown` for the rest of the run. A stalled Lease renewal would have silently lost leadership the same way.
- Request mirrors now carry the full request target (path and query); the mirror previously dropped the query string.
- `allowedRoutes.namespaces.from: Same` on a ListenerSet listener is evaluated against the ListenerSet's namespace (not its Gateway's) at compile time, matching the reconcilers.
- SNI extraction waits for the whole TLS ClientHello instead of trusting a single `peek()`. Large ClientHellos (post-quantum key shares) split across TCP segments were classified as "no SNI" and misrouted to the HTTPS handler instead of their TLS passthrough / terminate route.
- Health-check state and round-robin position no longer reset on every config apply.
- `rustls-webpki` 0.103.15 (RUSTSEC-2026-0098, -0099 name-constraint bypasses; -0104 CRL parse panic).
- Hostname intersection now allows multi-level subdomain wildcards per Gateway API spec (e.g., `*.bar.example.com` matching `foo.bar.example.com`).
- Case-insensitive hostname matching and single-level wildcard semantics aligned to spec.
- CORS preflight requests returning 403 when they should have been handled by the CORS filter.
- Vary header append logic (was overwriting instead of appending).
- Mirror request headers were missing host and content-length.
- Weighted backend counter was not resetting across recompilations.
- Health endpoint moved back to main Tokio runtime to avoid blocking the proxy event loop.
- Stale Secrets and GatewayClasses are now pruned from the ConfigStore.
- Selector namespace safety -- cross-namespace selectors no longer leak resources.
- `observedGeneration` now correctly tracks the most recent generation seen by the reconciler.
- Controller no longer reports ready before first config compilation completes.
- Conformance race condition caused by per-resource `get_opt` in the prune loop.

### Security

- Wave 1: Constant-time comparison for auth tokens, input injection guards on header values, panic safety for all request handlers.
- Wave 2: gRPC TLS enabled by default between controller and dataplane. Dataplane ServiceAccount isolated from controller permissions.
- Wave 4: Removed all `unwrap()` calls from production code paths. Added mutex poison recovery.
- Comprehensive security review covering timing attacks, input validation, resource exhaustion, and privilege boundaries.
- Dependency update to address known CVEs in transitive dependencies.

## [0.1.0] - 2026-03-21

Initial release with full Gateway API conformance.

### Added

- 425/425 Gateway API conformance tests passing (experimental channel, v1.5.1): HTTP 61/61, GRPC 13/13, TLS 22/22.
- Kubernetes controller watching Gateway, HTTPRoute, GRPCRoute, TLSRoute, TCPRoute, ReferenceGrant, and Secret resources.
- Protobuf-based config pipeline: reconcilers populate a ConfigStore, `compile_config` produces a CompiledConfig proto, streamed to dataplanes over gRPC.
- Pingora-based dataplane with atomic config swap via ArcSwap -- no dropped connections during reconfiguration.
- Full Gateway API route matching: exact/prefix/regex paths, header matching, method matching, query parameter matching, hostname matching with wildcard intersection.
- HTTPRoute filters: RequestHeaderModifier, ResponseHeaderModifier, RequestRedirect, URLRewrite, RequestMirror (including multiple mirrors and percentage-based), ExtensionRef.
- Backend request header modification and backend protocol selection (H2C, WebSocket).
- Redirect status codes: 301, 302, 303, 307, 308.
- TLS Terminate mode with dynamic certificate hot-reload from Kubernetes Secrets.
- TLS Passthrough mode with SNI-based routing.
- TCP proxy routing (TCPRoute).
- Cross-namespace backend references via ReferenceGrant.
- Weighted backend traffic splitting.
- Request and backend timeouts.
- Prometheus metrics endpoint.
- Health and readiness probes.
- Helm chart for deployment with configurable controller and dataplane parameters.
- Gateway API conformance test suite (Go, runs against live k3d cluster).
