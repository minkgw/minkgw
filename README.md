# minkgw

A minimalist Kubernetes Gateway API implementation in Rust, serving traffic on [Rama](https://github.com/plabayo/rama).

<!-- badges -->
[![Gateway API Conformance](https://img.shields.io/badge/Gateway%20API-v1.7.1%20%C2%B7%20147%2F147-blue)](https://gateway-api.sigs.k8s.io/)
[![Tests](https://github.com/minkgw/minkgw/raw/badges/main/tests.svg)](https://github.com/minkgw/minkgw/actions/workflows/ci-checks.yml?query=branch%3Amain)
[![Coverage](https://github.com/minkgw/minkgw/raw/badges/main/coverage.svg)](https://github.com/minkgw/minkgw/actions/workflows/ci-checks.yml?query=branch%3Amain)
[![Rust](https://img.shields.io/badge/rust-1.100.1%2B-orange)](https://www.rust-lang.org/)
[![License](https://img.shields.io/badge/license-Apache--2.0-green)](#license)

## What minkgw is

- **Standard Gateway API, nothing extra.** Gateway API v1.7.1: `GatewayClass`,
  `Gateway`, `ListenerSet`, `HTTPRoute`, `GRPCRoute`, `TLSRoute`, `TCPRoute`, `UDPRoute`,
  `ReferenceGrant`, and `BackendTLSPolicy`. No custom CRDs.
- **Formal verification.** The [controller loop](docs/mip-0003-verification.md) and
  [dataplane core](docs/mip-0004-dp-verification.md) are model checked exhaustively over small,
  bounded scenarios.
- **Direct compilation over authenticated gRPC.** The controller watches Gateway API resources, compiles them
  straight into a protobuf `CompiledConfig`, and streams each Gateway's slice to its dedicated
  dataplane pods over gRPC with TLS. A pod proves which Gateway it serves with a ServiceAccount
  token.
- **Crypto agility.** One [TLS policy](docs/deployment.md#cryptographic-agility-gatewayclass-tls-policy)
  per `GatewayClass` sets the TLS versions, key exchange groups, cipher suites, and key and
  signature algorithms of all its Gateways, toward clients and backends. Audit a stricter policy on
  live traffic before you enforce it, retire an algorithm, or prefer post-quantum key exchange
  (`X25519MLKEM768`), all without restarting a pod.
- **Lock-free reloads on a stack-independent core.** Everything minkgw decides lives in
  `minkgw-dataplane-core`; config updates swap atomically via `ArcSwap` so reloads never drop
  connections. `minkgw-dataplane` serves that core on [Rama](https://github.com/plabayo/rama) with
  OpenTelemetry tracing (OTLP/gRPC) and Prometheus metrics.

## Quick Start

Prerequisites: a Kubernetes 1.32+ cluster, `kubectl`, Helm 3.8+.

```bash
# Gateway API v1.7.1 CRDs (experimental-install.yaml is required for ExternalAuth filters and is CI-tested)
kubectl apply --server-side --force-conflicts \
  -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.1/experimental-install.yaml

# minkgw: controller, GatewayClass `minkgw`, TLS certificate for the config stream
helm install minkgw oci://ghcr.io/minkgw/charts/minkgw --version 0.9.0 \
  --namespace minkgw --create-namespace
```

On k3s >= v1.37, set `--disable=gateway-api-crd` before first start so its bundled chart does not
overwrite the Gateway API CRDs.

Images are published to `ghcr.io/minkgw/controller` and `ghcr.io/minkgw/dataplane` for
`linux/amd64` and `linux/arm64`; the chart pins the tag matching its version.

A Gateway and an HTTPRoute. Replace `my-service` with a Service of yours in the same namespace:

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: my-gateway
  namespace: minkgw
spec:
  gatewayClassName: minkgw
  listeners:
  - name: http
    protocol: HTTP
    port: 80
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: my-route
  namespace: minkgw
spec:
  parentRefs:
  - name: my-gateway
  hostnames:
  - "app.example.com"
  rules:
  - matches:
    - path:
        type: PathPrefix
        value: /
    backendRefs:
    - name: my-service
      port: 8080
```

Each Gateway gets its own dataplane Deployment and Service; the Service's address appears in
`status.addresses`:

```bash
ADDR=$(kubectl get gateway my-gateway -n minkgw -o jsonpath='{.status.addresses[0].value}')
curl -H "Host: app.example.com" http://$ADDR/
```

## Gateway API Conformance

Gateway API **v1.7.1** (`experimental` channel) across all five conformance profiles (**147/147** tests, 0 failures, 0 skips):

| Profile | Core | Extended |
|---------|------|----------|
| HTTP    | 40/40 | 64/64 |
| GRPC    | 17/17 | 13/13 |
| TLS     | 21/21 | 18/18 |
| TCP     | 20/20 | 11/11 |
| UDP     | 21/21 | 11/11 |

*Per-profile counts overlap (shared Gateway, ReferenceGrant, ListenerSet, and Gateway infrastructure/address tests run in multiple profiles, so the table sums to 236 across profiles vs. 147 distinct tests). "0 skips" means zero skipped tests among claimed features; optional/Mesh features minkgw does not claim (23 optional top-level Go harness cases) are skipped by the Go harness.*

Extended features covered: HTTPRoute method and query matching, request mirroring (multiple and
percentage-based, with `BackendTLSPolicy` enforcement), path, host, and per-backend URL rewrite,
route hostname intersection precedence, request and response header modification (HTTPRoute and
GRPCRoute), H2C and WebSocket backends, destination port matching, request and backend timeouts,
redirect status codes, CORS, ListenerSet, Gateway infrastructure metadata, Gateway static addresses,
HTTP listener isolation, misdirected-request detection, BackendTLSPolicy with SAN validation across
HTTPRoute, GRPCRoute, and TLSRoute Terminate, frontend and backend mTLS, TLS
terminate/passthrough/mixed mode, HTTPRoute retry codes and connection-error retries (with
request/backend timeouts), TCPRoute, and UDPRoute.

Conformance runs in-cluster on k3s via `.github/workflows/conformance.yml` against the GHCR OCI
chart and images (PRs labelled `run-conformance`, manual `workflow_dispatch` with an optional
`chart_version` to test a published release, and nightly when `main` advances) or locally via
`make conformance-run`.

## Documentation

See [`docs/`](docs/) for detailed design and operational guides:

- **Architecture:** [`docs/architecture.md`](docs/architecture.md) — controller/dataplane split, config stream, routing, TLS, and `ExternalAuth` design
- **Deployment & Operations:** [`docs/deployment.md`](docs/deployment.md) — Helm values, upgrades, observability, mTLS, and local k3d setup
- **Compliance & Feature Matrix:** [`docs/compliance-matrix.md`](docs/compliance-matrix.md) — Gateway API v1.7.1 profile coverage, extended features, and `ExternalAuth` support
- **ExternalAuth Design:** [`docs/auth-design.md`](docs/auth-design.md) — pre-routing (GEP-5224) and post-routing (GEP-1494) Envoy `ext_authz` v3 architecture

## Configuration

### Helm Values

```bash
helm upgrade --install minkgw oci://ghcr.io/minkgw/charts/minkgw --version 0.9.0 \
  --namespace minkgw --create-namespace \
  --set dataplane.replicasPerGateway=3
```

| Key | Default | Description |
|-----|---------|-------------|
| `controller.image.repository` / `.tag` | `ghcr.io/minkgw/controller` / chart `appVersion` | Controller image |
| `controller.replicas` | `1` | Leader election via a Lease; extra replicas stand by |
| `controller.grpcPort` | `50051` | Config stream port of the controller Service |
| `controller.logLevel` | `info` | `RUST_LOG` |
| `controller.gatewayClassName` | `minkgw` | GatewayClass that the chart creates |
| `controller.controllerName` | `github.com/minkgw/minkgw` | `controllerName` of the GatewayClasses that this install serves |
| `controller.resources` | 100m / 256Mi requests, 512Mi limit | No CPU limit |
| `dataplane.image.repository` / `.tag` | `ghcr.io/minkgw/dataplane` / chart `appVersion` | Dataplane image (the controller provisions the Deployments) |
| `dataplane.replicasPerGateway` | `2` | Pods per Gateway |
| `dataplane.resources` | 250m / 256Mi requests, 512Mi limit | No CPU limit |
| `dataplane.threads` | `""` | Proxy worker threads per pod; empty sizes from the cgroup CPU limit, else the node's CPU count |
| `dataplane.accessLog` | `false` | One log line per request (`minkgw_dataplane::access`) |
| `dataplane.tracing.endpoint` | `""` | OTLP/gRPC endpoint for OpenTelemetry spans; empty disables tracing |
| `dataplane.service.type` | `LoadBalancer` | Per-Gateway Service type; use `ClusterIP` on k3d |
| `dataplane.service.loadBalancerIpAnnotation` | `""` | Optional annotation key on `LoadBalancer` Services for static `Gateway.spec.addresses` IPs (e.g. `metallb.io/loadBalancerIPs`); empty uses `spec.loadBalancerIP` |
| `dataplane.logLevel` | `info` | `RUST_LOG` |
| `grpcTls.enabled` | `true` | TLS on the config stream. The chart generates a CA and controller certificate on first install and keeps them across upgrades; the controller copies only the CA certificate into each Gateway's namespace |
| `grpcTls.secretName` | `""` | Bring your own Secret (`ca.crt`, `tls.crt`, `tls.key`) instead of the generated one |
| `controller.networkPolicy.enabled` | `false` | NetworkPolicy that admits only dataplane pods to the config stream port |

## Building from Source

Requires Rust 1.100.1+ and `protoc`.

```bash
cargo build --workspace --release
cargo test --workspace -- --test-threads=1 -q
cargo coverage -- --test-threads=1   # line coverage via .cargo/config.toml (needs cargo-llvm-cov + llvm-tools-preview)
make build      # controller and dataplane images
```

Local cluster with [mise](https://mise.jdx.dev/) managing `k3d`, `helm`, `kubectl`, `go`, and `protoc`:

```bash
make k3d-up     # k3d cluster `minkgw-local`
make build      # images
make deploy     # Gateway API CRDs, image import, helm install (ClusterIP Services, one pod per Gateway)
```

The workspace contains five crates:

| Crate | Path | Description |
|-------|------|-------------|
| `minkgw-controller` | `crates/minkgw-controller` | Kubernetes controller: reconcilers, config store, compiler, gRPC server |
| `minkgw-dataplane-core` | `crates/minkgw-dataplane-core` | Network-stack-independent data plane: config receiver, route matching, endpoint pools, TLS material, SNI mux, L4/UDP proxies, OTLP tracing, metrics |
| `minkgw-dataplane` | `crates/minkgw-dataplane` | The data plane binary: the core served on Rama |
| `minkgw-types` | `crates/minkgw-types` | Protobuf-generated types shared between controller and dataplane |
| `minkgw-model-check` | `crates/minkgw-model-check` | Test-only graph checks shared by the bounded model checkers |

Release builds use `opt-level = 3`, fat LTO, single codegen unit, and `panic = abort`.

### Running Conformance Tests

Conformance runs in-cluster: every Gateway gets its own dataplane and a ClusterIP address that only
pods can reach, so the suite is built into an image and run as a Job.

```bash
make k3d-up build deploy          # cluster, images, chart
make conformance-image            # build + import the runner
make conformance-run              # all five profiles; report -> tests/conformance/conformance-report.yaml
make conformance-run CONFORMANCE_RUN='TestConformance/HTTPRouteSimpleSameNamespace$$'
```

## Acknowledgment

The project forked [Portus-gateway/Portus@0.4.0](https://github.com/Portus-Gateway/Portus/tree/v0.4.0). Check it out if you want integrated LLM/MCP stuff. It's not in the fork network due to extensive changes that are not compatible with upstream code base or direction.

## License

Apache-2.0
