# Project Instructions

## What This Project Is

minkgw is a minimalist **Kubernetes Gateway API implementation** in Rust; the data plane serves traffic on the [Rama](https://github.com/plabayo/rama) network stack. It consists of:

- **minkgw-controller** — Kubernetes controller that watches Gateway API CRDs (`GatewayClass`, `Gateway`, `ListenerSet`, `HTTPRoute`, `GRPCRoute`, `TLSRoute`, `TCPRoute`, `UDPRoute`, `ReferenceGrant`, `BackendTLSPolicy`), reconciles them into a `ConfigStore`, and compiles that state into a `CompiledConfig` proto message.
- **minkgw-dataplane-core** / **minkgw-dataplane** — the network-stack-independent core and the binary that serves it on Rama: receives `CompiledConfig` from the controller, builds route maps, and handles live traffic with full Gateway API routing semantics.
- **minkgw-types** — Shared protobuf-generated types (`CompiledConfig`, `RouteConfig`, `Listener`, etc.) used by both controller and dataplane.

The data pipeline is: **Gateway API CRDs → Reconcilers → ConfigStore → compile_config → proto → config_receiver → router → plan (Rama)**.

## Goal: Full Gateway API Conformance

We are targeting **100% conformance** with the Kubernetes Gateway API specification — both Core and Extended conformance profiles (HTTP, GRPC, TLS, TCP, UDP). Every conformance test must pass. When implementing features or fixing bugs, always consider how the change affects conformance test coverage.

## Rust Standards

Write **pure, clean, safe, and performant** Rust:

- **Safe by default** — no `unsafe` unless absolutely necessary and thoroughly justified. No `unwrap()` in production paths; use proper error handling (`?`, `Result`, `Option` combinators).
- **Clean and idiomatic** — follow standard Rust conventions. Use iterators over manual loops. Prefer `impl` over `dyn` when the type is known. Keep functions focused and small.
- **Performant** — use `Arc<str>` over `String` for shared immutable data. Minimize allocations in hot paths. Use `ArcSwap` for lock-free config updates. Profile before optimizing — don't add complexity for hypothetical performance gains.
- **No dead code** — remove unused imports, functions, and variables. Don't leave commented-out code.
- **Consistent error messages** — error messages should describe what failed and include relevant context (host, port, service name, etc.).

## Testing

**Zero regressions, test-first.** Every bug fix starts with a test that reproduces it: it must fail before the fix and pass after. Every feature gets tests for the happy path, edge cases and interaction with existing features. A security hardening change that could affect routing, compilation or config application needs a test that exercises the conformance-critical path with the change active.

### Process for Every Conformance Feature

1. **Read the upstream conformance test** (Go code and YAML): the Gateway, Routes and backends it creates and the requests/responses it expects. The conformance suite IS the spec.
2. **Trace the pipeline impact** from CRD to router. Look for shared code paths, keying logic, wildcard handling and fallback chains.
3. **Write unit tests at each stage the data flows through, before the implementation**:
   - **Compiler** (`crates/minkgw-controller/src/compiler.rs`): `compile_config` produces the right `RouteConfig` fields from `ConfigStore` state (hostname intersection, listener port resolution, filters).
   - **Config receiver** (`crates/minkgw-dataplane-core/src/config_receiver.rs`): `build_route_map_from_proto` groups, keys and sorts routes (port-specific keying, wildcards, protocols).
   - **Router** (`crates/minkgw-dataplane-core/src/router.rs`): `HostRoutes::match_request` matches paths, headers, methods and fallbacks.
   - **Conformance E2E** (`crates/minkgw-controller/src/conformance_tests.rs`): populate a `ConfigStore` as the reconcilers would from the test YAML, compile it, and verify with the `match_request` / `match_request_on_port` helpers.
4. **Let the failures pinpoint the stage**, fix it, then re-run the full suite.
5. **Ask what else depends on the changed code** and test those cases too (the wildcard+port regression taught us this).
6. **Deploy to the cluster only once all unit tests pass.** Conformance is confirmation, not discovery.

### Test Patterns

- **Use the existing helpers** (`make_listener`, `make_listener_on_port`, `make_parent_ref`, `make_parent_ref_with_port`, `make_http_route`, `empty_store`, `setup_gateway_with_listeners`, ...). Add one when a pattern repeats.
- **Test what matches AND what must not.**
- **Name tests descriptively**: `test_compile_listener_port_matching_no_cross_contamination`, not `test_port_matching_3`.
- **`..Default::default()`** is fine for fields a test doesn't care about, but it is also where bugs hide (missing field = silent default).

### Running Tests

```bash
export PATH="$HOME/.cargo/bin:$PATH"
cargo test --workspace -- --test-threads=1 -q
cargo clippy --workspace --all-targets -- -D warnings   # CI enforces this
```

A single test with output (temporary `eprintln!("DBG ...")` traces help find the stage that drops a value; remove them afterwards):
```bash
cargo test -p minkgw-controller -- test_name --nocapture
```

## Branch Names

Always name branches `<agent>/<short-description>`, for example `claude/esr-replay-default-mode`. Never use a randomly generated name, even if the session's setup assigns one.

## Build & Deploy (Conformance Testing)

**Disk first.** A full disk has repeatedly corrupted Docker's store and the k3s datastore, forcing a cluster re-create. The `make` image build/import targets run `make disk-check` (20 GiB free minimum); raw `docker build` does not, so run it yourself first. When short, run `make disk-prune` (drops our stale image tags on the host and in the k3d node, dangling images and old BuildKit records; keeps the cargo/go cache mounts and the images the chart runs) and `make disk-report` to see the rest. `rm -rf target` costs one rebuild. Never `docker builder prune` without a filter: it deletes the cache mounts and the next build is ~30 min cold.

The k3d cluster is `minkgw-local` (`make k3d-up`); the helm release is `minkgw` in namespace `minkgw`. gRPC TLS stays on (the chart generates the Secret, the controller copies only `ca.crt` into each Gateway's namespace, and dataplanes authenticate with a ServiceAccount token). The controller provisions a dataplane Deployment + Service + PDB per Gateway.

For fast iteration use the `.dev` Dockerfiles (debug profile); `make build` builds the release ones. Give each build a new tag so that the pods roll.

Your current kube context may be another cluster, and `make k3d-up` does not switch it. Run cluster commands inside the guarded subshells below: they stop at the first failure and pin `KUBECONFIG` to `minkgw-local`.

```bash
(
  set -eu
  make disk-check
  KUBECONFIG=$(mise exec -- k3d kubeconfig write minkgw-local)
  export KUBECONFIG
  test -s "$KUBECONFIG"
  make gateway-api-crds
  TAG="dev-$(date +%s)"

  # BuildKit cache mounts keep the cargo registry and target dir: warm rebuilds take
  # seconds to a few minutes. Never pass --no-cache unless the cache is suspect.
  docker build -t minkgw/controller:$TAG -f deploy/docker/Dockerfile.controller.dev .
  docker build -t minkgw/dataplane:$TAG -f deploy/docker/Dockerfile.dataplane.dev .
  mise exec -- k3d image import minkgw/controller:$TAG minkgw/dataplane:$TAG -c minkgw-local

  mise exec -- helm upgrade --install minkgw deploy/helm --namespace minkgw --create-namespace \
    --set controller.image.repository=minkgw/controller --set controller.image.tag=$TAG --set controller.image.pullPolicy=Never \
    --set dataplane.image.repository=minkgw/dataplane --set dataplane.image.tag=$TAG --set dataplane.image.pullPolicy=Never \
    --set dataplane.service.type=ClusterIP --set dataplane.replicasPerGateway=1 \
    --wait

  # Controller pod 1/1 Running with ZERO restarts (dataplanes appear per Gateway)
  mise exec -- kubectl get pods -n minkgw
)
```

For a clean slate, run this before the install:
```bash
(
  set -eu
  KUBECONFIG=$(mise exec -- k3d kubeconfig write minkgw-local)
  export KUBECONFIG
  test -s "$KUBECONFIG"
  mise exec -- helm uninstall minkgw -n minkgw --ignore-not-found
  mise exec -- kubectl delete lease minkgw-controller -n minkgw --ignore-not-found
)
```

Conformance runs in-cluster (Gateway addresses are per-Gateway ClusterIPs the host cannot reach):
```bash
(
  set -eu
  KUBECONFIG=$(mise exec -- k3d kubeconfig write minkgw-local)
  export KUBECONFIG
  test -s "$KUBECONFIG"
  make conformance-image     # build + import the runner (rebuild after editing tests/conformance/conformance_test.go)
  make conformance-run       # all five profiles (HTTP, GRPC, TLS, TCP, UDP), ~7 min (4 min of it is the suite's fixed setup); report -> tests/conformance/conformance-report.yaml
  # To run a subset, use this in place of the line above:
  # make conformance-run CONFORMANCE_RUN='TestConformance/(GatewayFrontendClientCertificateValidation|TCPRouteWeightedRouting)$$'
)
```
Iterate on a subset, run the full suite once at the end. Never pipe `make conformance-run` through `head`: it kills the log stream but not the Job.

The suite is pinned to Gateway API **v1.7.1** (experimental CRD bundle). Run host-side `go` commands through `mise exec --`: the module needs Go 1.27.

Upstream conformance test Go code and YAML manifests are at:
`~/go/pkg/mod/sigs.k8s.io/gateway-api/conformance@v1.7.1/tests/`

