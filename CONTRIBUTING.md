# Contributing to minkgw

minkgw is a Kubernetes Gateway API implementation written in Rust, with its data plane on the Rama network stack. Contributions are welcome -- bug fixes, new features, conformance improvements, documentation, and performance work.

Everyone who takes part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Getting Started

### Prerequisites

- **Rust** (edition 2024, MSRV 1.100.1) -- install via [rustup](https://rustup.rs/)
- **protoc** -- protobuf compiler, needed by the `minkgw-types` build script
- **Docker** -- for building container images
- **k3d** -- for running conformance tests against a local cluster
- **mise** -- manages k3d, helm, kubectl, go, and protoc versions (`mise install` from the repo root)

### Clone and Build

```bash
git clone https://github.com/minkgw/minkgw.git
cd minkgw
cargo build --workspace
```

The workspace contains five crates:

| Crate | Path | What it does |
|-------|------|--------------|
| `minkgw-controller` | `crates/minkgw-controller` | Kubernetes controller -- reconcilers, config store, compiler, gRPC server |
| `minkgw-dataplane-core` | `crates/minkgw-dataplane-core` | Network-stack-independent data plane -- config receiver, router, TLS, SNI mux, L4/UDP proxies, OTLP tracing |
| `minkgw-dataplane` | `crates/minkgw-dataplane` | The data plane binary -- the core served on Rama, health/metrics |
| `minkgw-types` | `crates/minkgw-types` | Protobuf-generated types shared between controller and dataplane |
| `minkgw-model-check` | `crates/minkgw-model-check` | Test-only graph checks shared by the bounded model checkers |

## Development Workflow

### Running Tests

Unit tests are the primary feedback loop. Run the full suite with:

```bash
export PATH="$HOME/.cargo/bin:$PATH"
cargo test --workspace -- --test-threads=1 -q
```

The `--test-threads=1` flag is required because some tests share state via `ConfigStore` and need sequential execution to avoid races.

To run a single test with output (useful for debugging with `eprintln!`):

```bash
cargo test -p minkgw-controller -- test_name --nocapture
```

CI also checks `Cargo.lock` against the RustSec advisory database for the Linux targets in `deny.toml`. After changing dependencies, run the same check with [cargo-deny](https://github.com/EmbarkStudios/cargo-deny):

```bash
cargo deny --locked check advisories
```

`cargo audit` reads the whole lockfile, so it also reports crates that only other targets or `cfg(loom)` builds compile. `cargo deny` leaves those out.

CI also fails when a dependency has a license that `about.toml` does not list. The images contain the license texts of all crates. With [cargo-about](https://github.com/EmbarkStudios/cargo-about) installed, `.github/scripts/third-party-licenses.sh THIRD-PARTY-LICENSES.txt` runs the same check.

Workflows pin every action to a commit, with its version in a comment. Dependabot opens the pull requests that update them.

CI also fails when a hot path executes over 5% more instructions than on the parent commit. On Linux with valgrind installed, `make perf-gate` runs the same comparison against the merge base with `origin/main`. `scripts/ci/perf-gate.toml` describes how to accept an intended regression.

### Building Container Images

The controller and dataplane each have their own Dockerfile. Tag images with a unique identifier to avoid caching issues:

```bash
TAG="dev-$(date +%s)"
docker build -t minkgw/controller:$TAG -f deploy/docker/Dockerfile.controller .
docker build -t minkgw/dataplane:$TAG -f deploy/docker/Dockerfile.dataplane .
```

### Running Conformance Tests

The suite runs inside the cluster: every Gateway gets its own dataplane and a ClusterIP address only pods can reach, so the Go suite is built into an image and run as a Job.

```bash
make k3d-up build deploy          # cluster, images, chart
make conformance-image            # build + import the runner (rebuild after editing tests/conformance)
make conformance-run              # all five profiles; report -> tests/conformance/conformance-report.yaml
make conformance-run CONFORMANCE_RUN='TestConformance/HTTPRouteSimpleSameNamespace$$'
```

Iterate on a subset, run the full suite once at the end.

All unit tests should pass before you deploy to the cluster. Conformance tests should confirm what unit tests already verified, not be the place where you discover problems.

## Code Standards

### Safe Rust

Write safe, idiomatic Rust. No `unsafe` blocks unless absolutely necessary and thoroughly justified in comments. No `unwrap()` in production code paths -- use `?`, `Result`, and `Option` combinators for error handling. If an `unwrap()` is truly unreachable, use `expect()` with an explanation of why it cannot fail.

### No Dead Code

Remove unused imports, functions, and variables. Don't leave commented-out code in the tree. `cargo clippy` should be clean.

### Error Messages

Error messages should describe what failed and include enough context to debug without a stack trace. Include the relevant identifiers -- hostnames, port numbers, service names, namespace -- not just "operation failed."

### Performance

Use `Arc<str>` over `String` for shared immutable data. Minimize allocations in hot paths. Profile before optimizing -- don't add complexity for hypothetical gains.

## Testing Approach

minkgw follows a test-driven development process, and we take it seriously because the data pipeline has multiple stages where subtle bugs can hide. If you're fixing a bug or adding a feature, we expect tests at each pipeline stage the change touches.

### Pipeline Stages

Data flows through the system as: Gateway API CRDs -> Reconcilers -> ConfigStore -> `compile_config` -> proto -> `config_receiver` -> router. A change to hostname matching logic, for example, might need tests at the compiler, config_receiver, and router levels.

The four test levels:

1. **Compiler tests** (`compiler.rs`) -- verify that `compile_config` produces correct `RouteConfig` fields from `ConfigStore` state.
2. **Config receiver tests** (`config_receiver.rs`) -- verify that `build_route_map_from_proto` correctly groups, keys, and sorts routes.
3. **Router tests** (`router.rs`) -- verify that `HostRoutes::match_request` correctly matches requests against compiled routes.
4. **Conformance E2E tests** (`conformance_tests.rs`) -- full pipeline tests that populate a `ConfigStore` with the same state the reconcilers would produce from conformance test YAML, compile it, and verify matching.

### Test Helpers

The test modules include helpers that reduce boilerplate: `make_listener`, `make_listener_on_port`, `make_parent_ref`, `make_parent_ref_with_port`, `make_http_route`, `empty_store`, `setup_gateway_with_listeners`, and others. Use them. If you find yourself repeating a setup pattern, add a new helper.

### What Good Tests Look Like

- Test both positive and negative cases. Every test should verify what matches AND what should not match.
- Use descriptive names: `test_compile_listener_port_matching_no_cross_contamination` tells the reader what's being tested. `test_port_3` does not.
- Use `..Default::default()` for fields you don't care about, but be aware this can mask bugs where a missing field silently defaults to something wrong.

## Pull Request Process

1. **Fork the repo** and create a feature branch from `main`.
2. **Write tests first** (or alongside your implementation). PRs without tests will be asked for them.
3. **Run the full test suite** and ensure it passes: `cargo test --workspace -- --test-threads=1 -q`.
4. **Write clear commit messages.** One logical change per commit. Use conventional commit prefixes (`feat:`, `fix:`, `perf:`, `refactor:`, `test:`, `docs:`, `chore:`).
5. **Keep PRs focused.** One logical change per PR. If your feature requires a refactor, consider splitting that into a separate PR that lands first.
6. **Describe what and why** in the PR description. If the change affects conformance test coverage, mention which tests are impacted.
7. **Security-sensitive changes** (auth, TLS, input validation, rate limiting) should say which controls in [SECURITY.md](SECURITY.md) are affected.

## Reporting Issues

Use GitHub Issues for bug reports and feature requests. Include:

- What you expected to happen
- What actually happened
- Steps to reproduce (Gateway/Route YAML, curl commands, etc.)
- minkgw version and Kubernetes version

For security vulnerabilities, do not open a public issue. Follow the process described in [SECURITY.md](SECURITY.md).

## License

By contributing to minkgw, you agree that your contributions will be licensed under the Apache-2.0 license.
