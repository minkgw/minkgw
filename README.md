# minkgw

A minimalist Kubernetes Gateway API implementation in Rust, serving traffic on [Rama](https://github.com/plabayo/rama).

<!-- badges -->
[![Gateway API Conformance](https://img.shields.io/badge/Gateway%20API-v1.7.0%20%C2%B7%20140%2F140-blue)](https://gateway-api.sigs.k8s.io/)
[![Tests](https://github.com/minkgw/minkgw/raw/badges/main/tests.svg)](https://github.com/minkgw/minkgw/actions/workflows/ci-checks.yml?query=branch%3Amain)
[![Coverage](https://github.com/minkgw/minkgw/raw/badges/main/coverage.svg)](https://github.com/minkgw/minkgw/actions/workflows/ci-checks.yml?query=branch%3Amain)
[![Rust](https://img.shields.io/badge/rust-1.100.1%2B-orange)](https://www.rust-lang.org/)
[![License](https://img.shields.io/badge/license-Apache--2.0-green)](#license)

## What minkgw is

- **Standard Gateway API, nothing extra.** Gateway API v1.7.0: `GatewayClass`,
  `Gateway`, `ListenerSet`, `HTTPRoute`, `GRPCRoute`, `TLSRoute`, `TCPRoute`, `UDPRoute`,
  `ReferenceGrant`, and `BackendTLSPolicy`. No custom CRDs.
- **Direct compilation over mTLS gRPC.** The controller watches Gateway API resources, compiles them
  straight into a protobuf `CompiledConfig`, and streams each Gateway's slice to its dedicated
  dataplane pods over mTLS gRPC.
- **Lock-free reloads on a stack-independent core.** Everything minkgw decides lives in
  `minkgw-dataplane-core`; config updates swap atomically via `ArcSwap` so reloads never drop
  connections. `minkgw-dataplane` serves that core on [Rama](https://github.com/plabayo/rama) with
  OpenTelemetry tracing (OTLP/gRPC) and Prometheus metrics.

## Quick Start

Prerequisites: a Kubernetes 1.32+ cluster, `kubectl`, Helm 3.8+.

```bash
# Gateway API v1.7.0 CRDs (standard-install.yaml covers every feature minkgw
# currently implements, though only experimental-install.yaml is CI-tested)
kubectl apply --server-side --force-conflicts \
  -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/experimental-install.yaml

# minkgw: controller, GatewayClass `minkgw`, mTLS material for the config stream
helm install minkgw oci://ghcr.io/minkgw/charts/minkgw --version 0.4.2 \
  --namespace minkgw --create-namespace
```

On k3s >= v1.37, set `--disable=gateway-api-crd` before first start so its bundled chart does not
overwrite the Gateway API CRDs.

Images are published to `ghcr.io/minkgw/controller` and `ghcr.io/minkgw/dataplane` for
`linux/amd64` and `linux/arm64`; the chart pins the tag matching its version.

A Gateway and an HTTPRoute:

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

Gateway API **v1.7.0** (`experimental` channel) across all five conformance profiles (**140/140** tests, 0 failures, 0 skips):

| Profile | Core | Extended |
|---------|------|----------|
| HTTP    | 40/40 | 60/60 |
| GRPC    | 17/17 | 11/11 |
| TLS     | 21/21 | 16/16 |
| TCP     | 20/20 | 10/10 |
| UDP     | 21/21 | 10/10 |

*Per-profile counts overlap (shared Gateway, ReferenceGrant, ListenerSet, and Gateway infrastructure/address tests run in multiple profiles, so the table sums to 226 across profiles vs. 140 distinct tests). "0 skips" means zero skipped tests among claimed features; optional/Mesh features minkgw does not claim are skipped by the Go harness.*

Extended features covered: HTTPRoute method and query matching, request mirroring (multiple and
percentage-based, with `BackendTLSPolicy` enforcement), path and host rewrite, request and response
header modification, H2C and WebSocket backends, destination port matching, request and backend
timeouts, redirect status codes, CORS, ListenerSet, Gateway infrastructure metadata, HTTP listener
isolation, misdirected-request detection, BackendTLSPolicy with SAN validation across HTTPRoute,
GRPCRoute, and TLSRoute Terminate, frontend and backend mTLS, TLS terminate/passthrough/mixed mode,
HTTPRoute retry codes (with request/backend timeouts), TCPRoute, and UDPRoute.

Conformance runs in-cluster on k3s via `.github/workflows/conformance.yml` against the GHCR OCI
chart and images (PRs labelled `run-conformance`, manual `workflow_dispatch` with an optional
`chart_version` to test a published release, and nightly when `main` advances) or locally via
`make conformance-run`.

## Architecture

```mermaid
flowchart TD
    subgraph K8s["Kubernetes API"]
        L7["Gateway · ListenerSet · HTTPRoute · GRPCRoute"]
        L4["TLSRoute · TCPRoute · UDPRoute · BackendTLSPolicy"]
    end

    subgraph Controller["minkgw-controller"]
        Reconcilers["Reconcilers"] --> Store["ConfigStore"] --> Compiler["compile_config()"]
    end

    K8s -- "watch" --> Controller
    Controller -- "CompiledConfig over mTLS gRPC" --> DP1["dataplane (Rama)"]
    Controller -- "CompiledConfig over mTLS gRPC" --> DP2["dataplane (Rama)"]
    Controller -- "CompiledConfig over mTLS gRPC" --> DP3["dataplane (Rama)"]
```

The **controller** watches Gateway API CRDs via the kube-rs runtime and provisions a dataplane
Deployment, Service, and PodDisruptionBudget per Gateway. Each resource type has a dedicated
reconciler that updates a shared `ConfigStore`; reconcilers publish store events to each other
instead of polling. On any change the store is compiled into a `CompiledConfig` protobuf message;
each dataplane receives only its own Gateway's slice over gRPC and acknowledges the content
fingerprint it applied, which drives the Gateway's `Programmed` condition.

The **dataplane** builds per-listener route tables, binds every listener port, and serves traffic on
Rama. Failing endpoints are ejected from load balancing passively (a connect failure or five
consecutive 5xx) and readmitted after a growing back-off. Route matching follows Gateway API
precedence: exact paths before prefix paths, longest prefix first, method, header, and query matches
as tiebreakers. Config updates swap atomically via `ArcSwap`. On SIGTERM a pod stops accepting,
reports not ready, lets requests in flight finish, and exits.

The **proto schema** (`proto/minkgw/v1/config.proto`) is the contract between controller and
dataplane: listeners, routes, backends, filters, and TLS material.

## Configuration

### Helm Values

```bash
helm upgrade --install minkgw oci://ghcr.io/minkgw/charts/minkgw --version 0.4.2 \
  --namespace minkgw --create-namespace \
  --set dataplane.replicasPerGateway=3
```

| Key | Default | Description |
|-----|---------|-------------|
| `controller.image.repository` / `.tag` | `ghcr.io/minkgw/controller` / chart `appVersion` | Controller image |
| `controller.replicas` | `1` | Leader election via a Lease; extra replicas stand by |
| `controller.grpcPort` | `50051` | Config stream gRPC port |
| `controller.logLevel` | `info` | `RUST_LOG` |
| `controller.gatewayClassName` | `minkgw` | GatewayClass this controller accepts |
| `controller.controllerName` | `github.com/minkgw/minkgw` | `controllerName` on the GatewayClass |
| `controller.resources` | 100m / 256Mi requests, 512Mi limit | No CPU limit |
| `dataplane.image.repository` / `.tag` | `ghcr.io/minkgw/dataplane` / chart `appVersion` | Dataplane image (the controller provisions the Deployments) |
| `dataplane.replicasPerGateway` | `2` | Pods per Gateway |
| `dataplane.resources` | 250m / 256Mi requests, 512Mi limit | No CPU limit |
| `dataplane.threads` | `""` | Proxy worker threads per pod; empty sizes from the cgroup CPU limit, else the node's CPU count |
| `dataplane.accessLog` | `false` | One log line per request (`minkgw_dataplane::access`) |
| `dataplane.tracing.endpoint` | `""` | OTLP/gRPC endpoint for OpenTelemetry spans; empty disables tracing |
| `dataplane.service.type` | `LoadBalancer` | Per-Gateway Service type; use `ClusterIP` on k3d |
| `dataplane.logLevel` | `info` | `RUST_LOG` |
| `grpcTls.enabled` | `true` | mTLS on the config stream. The chart generates a CA and controller certificate on first install and keeps them across upgrades; the controller copies the Secret into each Gateway's namespace |
| `grpcTls.secretName` | `""` | Bring your own Secret (`ca.crt`, `tls.crt`, `tls.key`) instead of the generated one |

Documentation:
- Architecture: [`docs/architecture.md`](docs/architecture.md)
- Deployment & Operations: [`docs/deployment.md`](docs/deployment.md)
- Compliance & Feature Matrix: [`docs/compliance-matrix.md`](docs/compliance-matrix.md)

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

The workspace contains four crates:

| Crate | Path | Description |
|-------|------|-------------|
| `minkgw-controller` | `crates/minkgw-controller` | Kubernetes controller: reconcilers, config store, compiler, gRPC server |
| `minkgw-dataplane-core` | `crates/minkgw-dataplane-core` | Network-stack-independent data plane: config receiver, route matching, endpoint pools, TLS material, SNI mux, L4/UDP proxies, OTLP tracing, metrics |
| `minkgw-dataplane` | `crates/minkgw-dataplane` | The data plane binary: the core served on Rama |
| `minkgw-types` | `crates/minkgw-types` | Protobuf-generated types shared between controller and dataplane |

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
