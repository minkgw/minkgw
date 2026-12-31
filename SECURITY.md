# Security Policy

## Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Use GitHub's private vulnerability reporting: **Security → Report a vulnerability** on the
repository. The report is visible only to the maintainers. Include:

- Description of the vulnerability
- Steps to reproduce or a proof of concept
- Affected versions (if known)
- Any suggested fix or mitigation

We will acknowledge your report within **48 hours** and provide a fix timeline within **7 business days**. We follow coordinated disclosure -- we ask that you give us a reasonable window to ship a fix before publishing details.

If you do not receive an acknowledgment within 48 hours, open a plain issue that says only that a report is waiting, without details.

## Supported Versions

Only the latest release receives security updates. We do not backport fixes to older versions.

| Version | Supported |
| ------- | --------- |
| Latest  | Yes       |
| < Latest | No       |

## Verifying a Release

Releases from `0.9.0` on are signed. The release workflow signs the two images and the Helm chart with [cosign](https://github.com/sigstore/cosign), without a long-lived key: the certificate names the workflow and the release tag. Verify an image with cosign 3:

```bash
VERSION=X.Y.Z
cosign verify "ghcr.io/minkgw/controller:$VERSION" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity "https://github.com/minkgw/minkgw/.github/workflows/release.yml@refs/tags/v$VERSION"
```

The same command verifies `ghcr.io/minkgw/dataplane` and the chart, `ghcr.io/minkgw/charts/minkgw`. Flux 2.8 or later checks the chart's signature by itself if its `OCIRepository` has the snippet below. Older versions cannot read cosign 3 signatures and would reject the chart.

```yaml
spec:
  verify:
    provider: cosign
    matchOIDCIdentity:
      - issuer: ^https://token\.actions\.githubusercontent\.com$
        subject: ^https://github\.com/minkgw/minkgw/\.github/workflows/release\.yml@refs/tags/v.*$
```

Images and chart also have a build provenance attestation, which says from which commit and by which workflow run they were built:

```bash
gh attestation verify "oci://ghcr.io/minkgw/controller:$VERSION" --repo minkgw/minkgw \
  --signer-workflow minkgw/minkgw/.github/workflows/release.yml --source-ref "refs/tags/v$VERSION"
```

**SBOM.** There is one SPDX document per image and architecture, which lists the crates that are compiled into the binary. The image itself has a single static binary, so scanning the image finds no crates. Take the SBOM from its signed attestation, which belongs to the digest of that architecture's image, and scan that:

```bash
ARCH=amd64 # or arm64
IMAGE=ghcr.io/minkgw/controller
DIGEST=$(docker buildx imagetools inspect "$IMAGE:$VERSION" --raw |
  jq -r --arg arch "$ARCH" '.manifests[] | select(.platform.architecture == $arch).digest')
gh attestation verify "oci://$IMAGE@$DIGEST" --repo minkgw/minkgw \
  --signer-workflow minkgw/minkgw/.github/workflows/release.yml --source-ref "refs/tags/v$VERSION" \
  --predicate-type https://spdx.dev/Document/v2.3 \
  --format json --jq '.[0].verificationResult.statement.predicate' > sbom.spdx.json
trivy sbom sbom.spdx.json # or: grype sbom:sbom.spdx.json
```

The same documents are attached to the GitHub release for convenience. Those files are not signed and can be replaced, so do not rely on them alone.

**Licenses.** The images contain the licenses of minkgw, all crates, Rust's standard library and musl in `/licenses`. The SBOM lists only the crates.

## Security Model

minkgw has three trust domains with different threat exposure:

**Controller (trusted).** Runs inside the Kubernetes cluster. Its ClusterRole covers the Gateway API resources and the objects it provisions, and it can read and write the Secrets of every namespace: listeners reference certificates in any namespace, and dataplanes need the config stream's CA in theirs. It keeps only what it can use of them in memory, which is `tls.crt` and `tls.key`. It watches Gateways, HTTPRoutes, GRPCRoutes, TLSRoutes, TCPRoutes and UDPRoutes, reconciles them into a compiled configuration, and pushes that config to the dataplane over a gRPC stream. The controller is trusted infrastructure -- compromise of the controller means compromise of the routing configuration and of the cluster's Secrets.

**gRPC config stream (must be secured).** The config stream between controller and dataplane carries the full compiled routing configuration, including backend addresses and TLS certificates/keys. It runs over TLS by default: the Helm chart generates a CA and a controller certificate on first install (`grpcTls.secretName` swaps in your own), and the controller copies only the CA certificate into each Gateway's namespace. Each dataplane pod authenticates with a short-lived ServiceAccount token whose audience names its Gateway. The controller has the Kubernetes API server review the token and requires that it belongs to a pod in the Gateway's namespace. `grpcTls.enabled=false` sends the stream and the tokens in plaintext, which is only acceptable for local development.

**Namespaces separate tenants, Gateways do not.** Whoever can create pods in a Gateway's namespace, or tokens for its ServiceAccounts, can read the config of every Gateway in that namespace, including private keys. Tenants that must not see each other's keys need separate namespaces.

**Dataplane (untrusted input).** The dataplane proxy handles external traffic from the internet. It is the primary attack surface. All request parsing, path matching, header inspection, and upstream routing happens here. The dataplane trusts only the compiled config it receives from the controller -- it does not access the Kubernetes API directly.

**Stricter client certificate rules apply to new connections.** A TLS connection is checked in its handshake. After you tighten a Gateway's client certificate validation, for example by removing a CA or changing `AllowInsecureFallback` to `AllowValidOnly`, clients that are already connected are served until their connection closes. To cut them off at once, restart the Gateway's dataplane pods.

**Cross-namespace isolation** relies on Gateway API ReferenceGrants. Routes in one namespace cannot reference Services or Secrets in another namespace unless a ReferenceGrant in the target namespace explicitly allows it.

**EndpointSlices are trusted as they are.** The dataplane connects to every address that the EndpointSlices of a Service name. Whoever can write EndpointSlices or Endpoints in a namespace can give a Service there the address of a pod in another namespace. A route then reaches it without a ReferenceGrant, and a NetworkPolicy for that pod sees a connection from the dataplane (CVE-2021-25740). ReferenceGrants separate tenants only if tenants cannot write these objects.


## Deployment Hardening Checklist

- **Limit how many Secrets and ConfigMaps a tenant can create.** The controller keeps the certificates and keys of all Secrets with `tls.crt` and `tls.key`, and the CA certificates of all ConfigMaps with `ca.crt`, whether a Gateway refers to them or not. A `ResourceQuota` with `count/secrets` and `count/configmaps` keeps one namespace from filling its memory (`controller.resources`).
- **Keep gRPC TLS on.** `grpcTls.enabled` defaults to `true`; leave it. To use your own CA, set `grpcTls.secretName` to a Secret with `ca.crt`, `tls.crt`, `tls.key` whose certificate names the controller Service. Use a CA that signs nothing else. Because the Helm chart's auto-generated `grpcTls` Secret uses RSA-2048 (`genSignedCert`), supply your own `grpcTls.secretName` (for example, `P-384` or `RSA-3072`) when enforcing `blockedKeyAlgorithms: ["RSA"]` or `minRsaBits: 3072`.
- **Never set `GRPC_TLS_INSECURE=true` in production.** With this flag the dataplane connects without TLS, so its token, the config and the private keys in it cross the network in plaintext. It exists for local development only.
- **Never run with `RUST_LOG=trace` in production.** The HTTP stack's trace-level logs include request headers, which can include `Authorization` headers and other credentials.
- **Restrict access to controller port 50051.** Set `controller.networkPolicy.enabled=true` if your network plugin enforces NetworkPolicies.
- **Do not let tenants write EndpointSlices or Endpoints.** The roles `admin` and `edit` of a cluster that was created before Kubernetes 1.22 allow it, also after an upgrade. Check with `kubectl auth can-i create endpointslices.discovery.k8s.io --as <user> -n <namespace>`, and the same for `endpoints`.
- **Use ReferenceGrants for cross-namespace references.** Do not rely on namespace boundaries alone -- create explicit ReferenceGrant resources to control which routes can reference which backends and secrets.
- **Enforce cryptographic policy via `GatewayClass.spec.parametersRef`.** Stage stricter TLS policies (such as deprecating `P-256`, raising `minTlsVersion: "1.3"`, or preferring `X25519MLKEM768`) under `audit:` before promoting to `enforce:`. Before declaring a policy cutover complete, confirm `minkgw_controller_dataplane_policy_pending_pods == 0` on `:8082/metrics` and matching `minkgw_tls_policy_applied_info` digests on every dataplane pod's `:9090/metrics`.
- **Monitor `proxy_tls_cert_expiry_seconds`.** It is the Unix timestamp at which the first of a dataplane's listener certificates expires, or `0` if it has none. Alert before that, for example two weeks ahead with `proxy_tls_cert_expiry_seconds > 0 and proxy_tls_cert_expiry_seconds - time() < 14 * 86400`.

## Security Features

minkgw's dataplane includes the following security controls:

**TLS.** TLS 1.2+ only, implemented with rustls backed by aws-lc-rs. The released images are not FIPS builds: they do not use the FIPS-validated module of aws-lc-rs. No OpenSSL dependency. Certificate selection is SNI-based, with per-listener TLS configuration compiled from Kubernetes Secret references, and TLS private key material zeroized on drop. Cluster administrators can enforce and dry-run (`enforce` / `audit`) cryptographic policies via `GatewayClass.spec.parametersRef` pointing to a core `ConfigMap` (`tlsPolicy.yaml`), covering minimum TLS version, ordered key-exchange groups (including post-quantum hybrid preference for `X25519MLKEM768`), blocked key algorithms (across key exchange, signatures, and verified X.509 certificate paths on both frontend and backend TLS), and minimum RSA key size (`minRsaBits`). Changes propagate live with zero pod restarts and are verified via `minkgw_controller_dataplane_policy_pending_pods` and per-pod `minkgw_tls_policy_applied_info`.

**Header injection prevention.** CRLF sequences in header values are rejected to prevent HTTP response splitting and header injection attacks.

**Request body size limits.** A default 10 MiB maximum request body size prevents resource exhaustion from oversized payloads (enforced on both `Content-Length` and streamed bodies).

**Regex safety.** All regex patterns used in route matching are pre-compiled at config load time and bounded in size to prevent ReDoS attacks.
