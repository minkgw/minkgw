#!/usr/bin/env python3
"""Live k3s MIP-0002 Phase 4 cryptographic agility e2e test suite.

Exercises MIP-0002 end-to-end against a dedicated/disposable Kubernetes cluster
with Gateway API v1.7.1 experimental CRDs and minkgw installed with
`dataplane.replicasPerGateway: 2`:

  Requires `--allow-controller-restart` because Stage 3 deletes
  `minkgw-controller` pods in namespace `minkgw` to sever Pod B's established
  gRPC stream across k3s/kube-router conntrack. Shared fixtures (namespace,
  policy ConfigMap, GatewayClass) are created atomically with `kubectl create`
  and mutated/deleted only with server-side UID preconditions (`DeleteOptions`
  on DELETE via `kubectl proxy` and RFC 6902 JSON Patch `test` on PATCH).

  1. Stage 1 (`audit` mode): Creates `audit: { blockedKeyAlgorithms: ["P-256"] }`
     via `minkgw-ca-e2e` referencing `minkgw/ca-e2e-tls-policy` and provisions a
     2-replica HTTPS Gateway (`ca-gw`) backed by a `P-256` leaf Secret (signed
     by an ephemeral `P-384` CA). Verifies GatewayClass/Gateway conditions,
     controller explicit `pending_pods == 0`, dataplane policy digests, served
     P-256 leaf SHA-256 fingerprint on every replica, noncompliant cert gauges,
     audited `kx_group` violations on `secp256r1`-only handshakes, and clean
     `X25519` handshakes.
  2. Stage 2 (Zero-downtime cert rotation): Replaces the listener Secret with a
     `P-384` leaf certificate (same CA) under continuous HTTPS traffic,
     asserting 0 failed requests, `noncompliant_certs == 0`, and served P-384
     leaf SHA-256 fingerprint on every replica while load is active.
  3. Stage 3 (Live `audit` -> `enforce` cutover with partial disconnect):
     Applies a CNI-portable egress allowlist `NetworkPolicy` (allowing only
     `echo-ca` TCP 3000/8080) to Pod B and recycles `minkgw-controller` pods
     so Pod B's existing gRPC stream is severed while Pod A reconnects. Opens
     a `secp256r1` HTTPS keep-alive connection to Pod A, flips the policy to
     `enforce` via atomic UID-guarded JSON Patch, verifies Pod A enforces with
     `stale_policy >= 1` while serving the keep-alive, asserts exact controller
     `pending_pods == 1`, and confirms isolated Pod B stays Ready in
     EndpointSlices with the LKG audit digest and serves fresh P-256 and X25519
     requests both mid-cutover and right before restoring egress. Verifies
     strict TLS-handshake P-256 rejection with correlated pod counters on Pod A,
     `stale_policy == 0` after keep-alive close, explicit `pending_pods == 0`
     after Pod B reconnects (rechecking both pods' UIDs/readiness/digests), and
     correlated P-256 rejection on both pods.
  4. Stage 4 (Invalid ConfigMap LKG retention & recovery): Patches malformed
     YAML via atomic UID-guarded JSON Patch, verifies `GatewayClass`
     `Accepted=False` (`InvalidParameters`), `minkgw.dev/ParametersValid=False`,
     and `minkgw_controller_tls_policy_invalid == 1` while `ca-gw` stays
     `Programmed=True` and both pods keep rejecting `P-256` at the TLS
     handshake; then restores the valid policy and verifies recovery.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import dataclasses
import hashlib
import http.client
import json
import os
import re
import selectors
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Iterable, TypeVar

DEFAULT_ECHO_IMAGE = "registry.k8s.io/gateway-api/conformance/echo-basic:v0.2.0"

CONTROLLER_NS = "minkgw"
CONTROLLER_GRPC_PORT = 50051
CONTROLLER_METRICS_PORT = 8082
DATAPLANE_METRICS_PORT = 9090

APP_NS = "crypto-agility-e2e"
GATEWAY_CLASS = "minkgw-ca-e2e"
CONTROLLER_NAME = "github.com/minkgw/minkgw"
POLICY_CONFIGMAP_NS = CONTROLLER_NS
POLICY_CONFIGMAP_NAME = "ca-e2e-tls-policy"
POLICY_DATA_KEY = "tlsPolicy.yaml"

GATEWAY_NAME = "ca-gw"
ROUTE_NAME = "ca-route"
BACKEND_NAME = "echo-ca"
TLS_SECRET_NAME = "ca-gw-tls"
GATEWAY_HOST = "ca.example.com"
GATEWAY_HTTPS_PORT = 443

ISOLATE_LABEL_KEY = "minkgw.dev/ca-e2e-isolate"
ISOLATE_LABEL_VALUE = "true"
NETWORK_POLICY_NAME = "isolate-pod-b-grpc"

DIGEST_DEFAULT = "default"
DIGEST_NONE = "none"

AUDIT_BLOCK_P256_YAML = "audit:\n  blockedKeyAlgorithms:\n    - P-256\n"
ENFORCE_BLOCK_P256_YAML = "enforce:\n  blockedKeyAlgorithms:\n    - P-256\n"
INVALID_POLICY_YAML = "enforce: [not-a-mapping\n"

T = TypeVar("T")

_PROM_SAMPLE_RE = re.compile(
    r'^(?P<name>[a-zA-Z_:][a-zA-Z0-9_:]*)'
    r'(?:\{(?P<labels>(?:[^"\\]|\\.|"(?:[^"\\]|\\.)*")*)\})?'
    r'\s+(?P<value>[^\s]+)(?:\s+\d+)?$'
)
_PROM_LABEL_RE = re.compile(
    r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\]|\\.)*)"'
)


@dataclasses.dataclass(frozen=True)
class LoadStats:
    total: int
    succeeded: int
    failed: int
    duration_secs: float
    rps: float
    error_samples: list[str]


@dataclasses.dataclass(frozen=True)
class EphemeralCertBundle:
    ca_cert_pem: str
    ca_cert_path: str
    p256_cert_pem: str
    p256_key_pem: str
    p384_cert_pem: str
    p384_key_pem: str


@dataclasses.dataclass
class OwnedFixtures:
    namespaces: list[tuple[str, str]] = dataclasses.field(default_factory=list)
    configmap: tuple[str, str, str] | None = None
    gateway_class: tuple[str, str] | None = None


# ---------------------------------------------------------------------------
# Canonical protobuf digest computation (matches Rust rule_set_digest)
# ---------------------------------------------------------------------------


def _canonicalize_min_tls_version(raw: str) -> str:
    upper = raw.upper()
    if upper in ("", "1.2", "TLS1_2"):
        return "TLS1_2"
    if upper in ("1.3", "TLS1_3"):
        return "TLS1_3"
    raise ValueError(
        f"unrecognized minTlsVersion {raw!r} (expected '1.2', '1.3', 'TLS1_2', or 'TLS1_3')"
    )


def _canonicalize_key_algorithm(raw: str) -> str:
    mapping = {
        "p-256": "P-256",
        "secp256r1": "P-256",
        "prime256v1": "P-256",
        "p-384": "P-384",
        "secp384r1": "P-384",
        "p-521": "P-521",
        "secp521r1": "P-521",
        "x25519": "X25519",
        "mlkem768": "MLKEM768",
        "x25519mlkem768": "MLKEM768",
        "rsa": "RSA",
        "ed25519": "Ed25519",
    }
    try:
        return mapping[raw.lower()]
    except KeyError as exc:
        raise ValueError(f"unrecognized blockedKeyAlgorithms entry {raw!r}") from exc


def _canonicalize_kx_group(raw: str) -> str:
    mapping = {
        "x25519": "X25519",
        "secp256r1": "secp256r1",
        "secp384r1": "secp384r1",
        "x25519mlkem768": "X25519MLKEM768",
    }
    try:
        return mapping[raw.lower()]
    except KeyError as exc:
        raise ValueError(f"unrecognized kxGroups entry {raw!r}") from exc


def _canonicalize_signature_algorithm(raw: str) -> str:
    allowed = {
        "ecdsa_secp256r1_sha256",
        "ecdsa_secp384r1_sha384",
        "ecdsa_secp521r1_sha512",
        "rsa_pkcs1_sha256",
        "rsa_pkcs1_sha384",
        "rsa_pkcs1_sha512",
        "rsa_pss_rsae_sha256",
        "rsa_pss_rsae_sha384",
        "rsa_pss_rsae_sha512",
        "ed25519",
    }
    low = raw.lower()
    if low not in allowed:
        raise ValueError(f"unrecognized signatureAlgorithms entry {raw!r}")
    return low


def _canonicalize_cipher_suite(raw: str) -> str:
    allowed = {
        "TLS13_AES_256_GCM_SHA384",
        "TLS13_AES_128_GCM_SHA256",
        "TLS13_CHACHA20_POLY1305_SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    }
    up = raw.upper()
    if up not in allowed:
        raise ValueError(f"unrecognized cipherSuites entry {raw!r}")
    return up


def _encode_varint(value: int) -> bytes:
    if value < 0:
        raise ValueError(f"varint value must be non-negative, got {value}")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _encode_proto_string(field_number: int, value: str) -> bytes:
    if not value:
        return b""
    encoded = value.encode("utf-8")
    tag = _encode_varint((field_number << 3) | 2)
    return tag + _encode_varint(len(encoded)) + encoded


def _encode_proto_varint_field(field_number: int, value: int) -> bytes:
    if value == 0:
        return b""
    tag = _encode_varint((field_number << 3) | 0)
    return tag + _encode_varint(value)


def encode_rule_set_proto(
    *,
    min_tls_version: str = "",
    blocked_key_algorithms: Iterable[str] = (),
    min_rsa_bits: int = 0,
    kx_groups: Iterable[str] = (),
    signature_algorithms: Iterable[str] = (),
    cipher_suites: Iterable[str] = (),
    exempt_frontend: bool = False,
    exempt_backend: bool = False,
) -> bytes:
    """Encode a canonical `minkgw.v1.TlsCryptoRuleSet` identically to `prost`."""
    canon_min_tls = _canonicalize_min_tls_version(min_tls_version)
    if min_rsa_bits != 0 and min_rsa_bits < 2048:
        raise ValueError(f"minRsaBits must be 0 (unset) or >= 2048 (got {min_rsa_bits})")

    canon_blocked = sorted({_canonicalize_key_algorithm(a) for a in blocked_key_algorithms})

    # `kx_groups` preserves exact preference order while deduplicating later entries.
    canon_kx: list[str] = []
    for raw in kx_groups:
        g = _canonicalize_kx_group(raw)
        if g not in canon_kx:
            canon_kx.append(g)

    canon_sigs = sorted({_canonicalize_signature_algorithm(s) for s in signature_algorithms})
    canon_ciphers = sorted({_canonicalize_cipher_suite(c) for c in cipher_suites})

    buf = bytearray()
    buf += _encode_proto_string(1, canon_min_tls)
    for alg in canon_blocked:
        buf += _encode_proto_string(2, alg)
    buf += _encode_proto_varint_field(3, min_rsa_bits)
    for grp in canon_kx:
        buf += _encode_proto_string(4, grp)
    for sig in canon_sigs:
        buf += _encode_proto_string(5, sig)
    for suite in canon_ciphers:
        buf += _encode_proto_string(6, suite)
    if exempt_frontend:
        buf += _encode_proto_varint_field(7, 1)
    if exempt_backend:
        buf += _encode_proto_varint_field(8, 1)
    return bytes(buf)


def canonical_rule_set_digest(
    *,
    min_tls_version: str = "",
    blocked_key_algorithms: Iterable[str] = (),
    min_rsa_bits: int = 0,
    kx_groups: Iterable[str] = (),
    signature_algorithms: Iterable[str] = (),
    cipher_suites: Iterable[str] = (),
    exempt_frontend: bool = False,
    exempt_backend: bool = False,
) -> str:
    """Return the 16-hex truncated SHA-256 digest matching `tls_policy::rule_set_digest`."""
    encoded = encode_rule_set_proto(
        min_tls_version=min_tls_version,
        blocked_key_algorithms=blocked_key_algorithms,
        min_rsa_bits=min_rsa_bits,
        kx_groups=kx_groups,
        signature_algorithms=signature_algorithms,
        cipher_suites=cipher_suites,
        exempt_frontend=exempt_frontend,
        exempt_backend=exempt_backend,
    )
    return hashlib.sha256(encoded).hexdigest()[:16]


EXPECTED_BLOCK_P256_DIGEST = canonical_rule_set_digest(blocked_key_algorithms=["P-256"])


# ---------------------------------------------------------------------------
# Subprocess, kubectl, condition, and retry helpers
# ---------------------------------------------------------------------------


def _run_cmd(
    cmd: list[str],
    *,
    input_text: str | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        cmd,
        input=input_text,
        text=True,
        capture_output=True,
        check=False,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    return proc


def _kubectl_json(args: list[str]) -> Any:
    proc = _run_cmd(["kubectl", *args, "-o", "json"])
    return json.loads(proc.stdout)


def _kubectl_apply(manifest: dict[str, Any]) -> None:
    _run_cmd(["kubectl", "apply", "-f", "-"], input_text=json.dumps(manifest))


def _kubectl_create_json(obj: dict[str, Any]) -> dict[str, Any]:
    proc = _run_cmd(["kubectl", "create", "-f", "-", "-o", "json"], input_text=json.dumps(obj))
    return json.loads(proc.stdout)


def condition_status(
    conditions: list[dict[str, Any]],
    cond_type: str,
) -> tuple[str | None, str | None, int | None]:
    """Return `(status, reason, observedGeneration)` for `cond_type` in conditions."""
    for cond in conditions:
        if cond.get("type") == cond_type:
            obs = cond.get("observedGeneration")
            return cond.get("status"), cond.get("reason"), obs if isinstance(obs, int) else None
    return None, None, None


def assert_eventually(
    description: str,
    fn: Callable[[], T],
    *,
    timeout: float = 120.0,
    interval: float = 1.0,
) -> T:
    """Retry `fn()` until it succeeds or `timeout` seconds elapse."""
    deadline = time.monotonic() + timeout
    last_exc: Exception | None = None
    while True:
        try:
            return fn()
        except (
            AssertionError,
            OSError,
            RuntimeError,
            ValueError,
            http.client.HTTPException,
            json.JSONDecodeError,
        ) as exc:
            last_exc = exc
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"timed out after {timeout:.1f}s waiting for {description}: {last_exc}"
                ) from last_exc
            time.sleep(interval)


# ---------------------------------------------------------------------------
# Prometheus text exposition parsing
# ---------------------------------------------------------------------------


def _unescape_prom_label_value(raw: str) -> str:
    out: list[str] = []
    i = 0
    while i < len(raw):
        ch = raw[i]
        if ch == "\\" and i + 1 < len(raw):
            nxt = raw[i + 1]
            if nxt == "n":
                out.append("\n")
            elif nxt == '"':
                out.append('"')
            elif nxt == "\\":
                out.append("\\")
            else:
                out.append(nxt)
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def parse_prometheus_samples(metrics_text: str) -> list[tuple[str, dict[str, str], float]]:
    """Parse Prometheus text exposition lines into `(name, labels, value)` tuples."""
    samples: list[tuple[str, dict[str, str], float]] = []
    for raw_line in metrics_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = _PROM_SAMPLE_RE.match(line)
        if not match:
            continue
        name = match.group("name")
        labels_str = match.group("labels")
        labels: dict[str, str] = {}
        if labels_str:
            for lmatch in _PROM_LABEL_RE.finditer(labels_str):
                labels[lmatch.group(1)] = _unescape_prom_label_value(lmatch.group(2))
        try:
            value = float(match.group("value"))
        except ValueError:
            continue
        samples.append((name, labels, value))
    return samples


def get_metric_value(
    metrics_text: str,
    metric_name: str,
    labels: dict[str, str] | None = None,
    *,
    default: float | None = None,
) -> float:
    """Return the exact metric sample matching `metric_name` and `labels`."""
    matches: list[tuple[dict[str, str], float]] = []
    for name, sample_labels, value in parse_prometheus_samples(metrics_text):
        if name != metric_name:
            continue
        if labels is None:
            if not sample_labels:
                return value
            matches.append((sample_labels, value))
        elif sample_labels == labels:
            return value
    if labels is None and len(matches) == 1:
        return matches[0][1]
    if default is not None:
        return default
    raise ValueError(
        f"metric {metric_name!r} with labels {labels!r} not found in Prometheus exposition output"
    )


def sum_metric_values(
    metrics_text: str,
    metric_name: str,
    labels_subset: dict[str, str] | None = None,
) -> float:
    """Sum all samples matching `metric_name` and all label pairs in `labels_subset`."""
    subset = labels_subset or {}
    total = 0.0
    for name, sample_labels, value in parse_prometheus_samples(metrics_text):
        if name != metric_name:
            continue
        if all(sample_labels.get(k) == v for k, v in subset.items()):
            total += value
    return total


def fetch_http_text(host: str, port: int, path: str, *, timeout: float = 5.0) -> str:
    url = f"http://{host}:{port}{path}"
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# Ephemeral OpenSSL certificate generation (P-384 CA + P-256 & P-384 leaves)
# ---------------------------------------------------------------------------


def _generate_leaf_cert(
    workdir: str,
    *,
    name: str,
    curve: str,
    hostname: str,
    ca_cert_path: str,
    ca_key_path: str,
    serial: str,
) -> tuple[str, str]:
    key_path = os.path.join(workdir, f"{name}.key")
    csr_path = os.path.join(workdir, f"{name}.csr")
    ext_path = os.path.join(workdir, f"{name}.ext")
    cert_path = os.path.join(workdir, f"{name}.crt")

    _run_cmd(
        [
            "openssl",
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            f"ec_paramgen_curve:{curve}",
            "-nodes",
            "-subj",
            f"/CN={hostname}",
            "-keyout",
            key_path,
            "-out",
            csr_path,
        ]
    )
    with open(ext_path, "w", encoding="utf-8") as fh:
        fh.write(
            f"basicConstraints=CA:FALSE\n"
            f"keyUsage=critical,digitalSignature\n"
            f"extendedKeyUsage=serverAuth\n"
            f"subjectAltName=DNS:{hostname}\n"
        )
    _run_cmd(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            csr_path,
            "-CA",
            ca_cert_path,
            "-CAkey",
            ca_key_path,
            "-set_serial",
            serial,
            "-days",
            "2",
            "-sha384",
            "-extfile",
            ext_path,
            "-out",
            cert_path,
        ]
    )
    with open(cert_path, "r", encoding="utf-8") as fh:
        cert_pem = fh.read()
    with open(key_path, "r", encoding="utf-8") as fh:
        key_pem = fh.read()
    return cert_pem, key_pem


def generate_ephemeral_certs(
    workdir: str,
    *,
    hostname: str = GATEWAY_HOST,
) -> EphemeralCertBundle:
    """Generate an ephemeral P-384 CA plus P-256 and P-384 leaf certificates for `hostname`."""
    ca_key_path = os.path.join(workdir, "ca.key")
    ca_cert_path = os.path.join(workdir, "ca.crt")
    _run_cmd(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:secp384r1",
            "-nodes",
            "-days",
            "2",
            "-sha384",
            "-subj",
            "/CN=minkgw-ca-e2e-root",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",
            ca_key_path,
            "-out",
            ca_cert_path,
        ]
    )
    with open(ca_cert_path, "r", encoding="utf-8") as fh:
        ca_cert_pem = fh.read()

    p256_cert_pem, p256_key_pem = _generate_leaf_cert(
        workdir,
        name="leaf-p256",
        curve="prime256v1",
        hostname=hostname,
        ca_cert_path=ca_cert_path,
        ca_key_path=ca_key_path,
        serial="0x101",
    )
    p384_cert_pem, p384_key_pem = _generate_leaf_cert(
        workdir,
        name="leaf-p384",
        curve="secp384r1",
        hostname=hostname,
        ca_cert_path=ca_cert_path,
        ca_key_path=ca_key_path,
        serial="0x102",
    )
    return EphemeralCertBundle(
        ca_cert_pem=ca_cert_pem,
        ca_cert_path=ca_cert_path,
        p256_cert_pem=p256_cert_pem,
        p256_key_pem=p256_key_pem,
        p384_cert_pem=p384_cert_pem,
        p384_key_pem=p384_key_pem,
    )


# ---------------------------------------------------------------------------
# Pure manifest renderers (offline unit-tested)
# ---------------------------------------------------------------------------


def render_policy_configmap(policy_yaml: str) -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {
            "name": POLICY_CONFIGMAP_NAME,
            "namespace": POLICY_CONFIGMAP_NS,
        },
        "data": {POLICY_DATA_KEY: policy_yaml},
    }


def render_gateway_class() -> dict[str, Any]:
    return {
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "GatewayClass",
        "metadata": {"name": GATEWAY_CLASS},
        "spec": {
            "controllerName": CONTROLLER_NAME,
            "parametersRef": {
                "group": "",
                "kind": "ConfigMap",
                "namespace": POLICY_CONFIGMAP_NS,
                "name": POLICY_CONFIGMAP_NAME,
            },
        },
    }


def render_tls_secret(cert_pem: str, key_pem: str) -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {
            "name": TLS_SECRET_NAME,
            "namespace": APP_NS,
        },
        "type": "kubernetes.io/tls",
        "data": {
            "tls.crt": base64.b64encode(cert_pem.encode("utf-8")).decode("ascii"),
            "tls.key": base64.b64encode(key_pem.encode("utf-8")).decode("ascii"),
        },
    }


def render_isolate_pod_network_policy(
    *,
    label_key: str = ISOLATE_LABEL_KEY,
    label_value: str = ISOLATE_LABEL_VALUE,
    backend_name: str = BACKEND_NAME,
    backend_port: int = 8080,
    backend_target_port: int = 3000,
) -> dict[str, Any]:
    """Build a CNI-portable `NetworkPolicy` allowing egress only to `echo-ca` pods.

    Denies all other egress (including controller gRPC port 50051 and DNS) without
    relying on `endPort` range support. Includes both `backend_target_port`
    (post-DNAT containerPort) and `backend_port` (Service port).
    """
    for name, port in (("backend_port", backend_port), ("backend_target_port", backend_target_port)):
        if not (1 <= port <= 65535):
            raise ValueError(f"{name} must be in [1, 65535], got {port}")
    ports = [{"protocol": "TCP", "port": backend_target_port}]
    if backend_port != backend_target_port:
        ports.append({"protocol": "TCP", "port": backend_port})
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": NETWORK_POLICY_NAME,
            "namespace": APP_NS,
        },
        "spec": {
            "podSelector": {
                "matchLabels": {label_key: label_value},
            },
            "policyTypes": ["Egress"],
            "egress": [
                {
                    "to": [{"podSelector": {"matchLabels": {"app": backend_name}}}],
                    "ports": ports,
                }
            ],
        },
    }


def render_manifests(
    *,
    cert_pem: str,
    key_pem: str,
    policy_yaml: str = AUDIT_BLOCK_P256_YAML,
    echo_image: str = DEFAULT_ECHO_IMAGE,
    include_shared_fixtures: bool = True,
) -> dict[str, Any]:
    """Build manifests for the MIP-0002 Phase 4 crypto agility e2e test."""
    items: list[dict[str, Any]] = []
    if include_shared_fixtures:
        items.extend(
            [
                render_policy_configmap(policy_yaml),
                render_gateway_class(),
            ]
        )
    items.extend(
        [
            render_tls_secret(cert_pem, key_pem),
            {
                "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": BACKEND_NAME, "namespace": APP_NS},
            "spec": {
                "replicas": 2,
                "selector": {"matchLabels": {"app": BACKEND_NAME}},
                "template": {
                    "metadata": {"labels": {"app": BACKEND_NAME}},
                    "spec": {
                        "containers": [
                            {
                                "name": BACKEND_NAME,
                                "image": echo_image,
                                "imagePullPolicy": "IfNotPresent",
                                "env": [
                                    {"name": "SERVICE_NAME", "value": BACKEND_NAME},
                                    {
                                        "name": "NAMESPACE",
                                        "valueFrom": {"fieldRef": {"fieldPath": "metadata.namespace"}},
                                    },
                                    {
                                        "name": "POD_NAME",
                                        "valueFrom": {"fieldRef": {"fieldPath": "metadata.name"}},
                                    },
                                ],
                                "ports": [{"containerPort": 3000, "name": "http"}],
                                "readinessProbe": {
                                    "httpGet": {"path": "/health", "port": 3000},
                                    "initialDelaySeconds": 1,
                                    "periodSeconds": 2,
                                },
                                "resources": {"requests": {"cpu": "10m", "memory": "32Mi"}},
                            }
                        ]
                    },
                },
            },
        },
        {
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": BACKEND_NAME, "namespace": APP_NS},
            "spec": {
                "selector": {"app": BACKEND_NAME},
                "ports": [{"name": "http", "port": 8080, "targetPort": 3000}],
            },
        },
        {
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": GATEWAY_NAME, "namespace": APP_NS},
            "spec": {
                "gatewayClassName": GATEWAY_CLASS,
                "listeners": [
                    {
                        "name": "https",
                        "port": GATEWAY_HTTPS_PORT,
                        "protocol": "HTTPS",
                        "hostname": GATEWAY_HOST,
                        "tls": {
                            "mode": "Terminate",
                            "certificateRefs": [
                                {"kind": "Secret", "name": TLS_SECRET_NAME},
                            ],
                        },
                    }
                ],
            },
        },
        {
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": {"name": ROUTE_NAME, "namespace": APP_NS},
            "spec": {
                "parentRefs": [
                    {
                        "group": "gateway.networking.k8s.io",
                        "kind": "Gateway",
                        "name": GATEWAY_NAME,
                        "sectionName": "https",
                    }
                ],
                "hostnames": [GATEWAY_HOST],
                "rules": [
                    {
                        "matches": [{"path": {"type": "PathPrefix", "value": "/"}}],
                        "backendRefs": [{"name": BACKEND_NAME, "port": 8080}],
                    }
                ],
            },
        },
        ]
    )
    return {"apiVersion": "v1", "kind": "List", "items": items}


# ---------------------------------------------------------------------------
# Pure state assertion helpers (offline unit-tested)
# ---------------------------------------------------------------------------


def assert_gateway_class_valid(gc: dict[str, Any]) -> None:
    conds = gc.get("status", {}).get("conditions", [])
    gen = gc.get("metadata", {}).get("generation")
    for ctype in ("Accepted", "minkgw.dev/ParametersValid"):
        st, reason, obs = condition_status(conds, ctype)
        assert st == "True", f"GatewayClass {ctype}=({st}, {reason}) in {conds}"
        if isinstance(gen, int):
            assert obs == gen, f"GatewayClass {ctype} observedGeneration={obs} != generation={gen}"


def assert_gateway_class_invalid(gc: dict[str, Any]) -> None:
    conds = gc.get("status", {}).get("conditions", [])
    st, reason, _obs = condition_status(conds, "Accepted")
    assert st == "False" and reason == "InvalidParameters", (
        f"expected GatewayClass Accepted=False/InvalidParameters, got ({st}, {reason}) in {conds}"
    )
    pv_st, pv_reason, _pv_obs = condition_status(conds, "minkgw.dev/ParametersValid")
    assert pv_st == "False" and pv_reason == "InvalidParameters", (
        f"expected minkgw.dev/ParametersValid=False/InvalidParameters, got ({pv_st}, {pv_reason}) in {conds}"
    )


def assert_policy_applied(
    metrics_text: str,
    *,
    enforce_digest: str,
    audit_digest: str,
    label: str = "dataplane",
) -> None:
    val = get_metric_value(
        metrics_text,
        "minkgw_tls_policy_applied_info",
        {"enforce_digest": enforce_digest, "audit_digest": audit_digest},
        default=0.0,
    )
    assert val == 1.0, (
        f"{label}: expected minkgw_tls_policy_applied_info"
        f"{{enforce_digest={enforce_digest!r},audit_digest={audit_digest!r}}} == 1, got {val}"
    )


def assert_controller_pending_pods(
    metrics_text: str,
    expected: int,
    *,
    gateway_namespace: str = APP_NS,
    gateway_name: str = GATEWAY_NAME,
    context: str = "",
) -> None:
    prefix = f"{context}: " if context else ""
    try:
        pending = get_metric_value(
            metrics_text,
            "minkgw_controller_dataplane_policy_pending_pods",
            {"gateway_namespace": gateway_namespace, "gateway_name": gateway_name},
        )
    except ValueError as exc:
        raise AssertionError(
            f"{prefix}missing explicit minkgw_controller_dataplane_policy_pending_pods sample "
            f"for {gateway_namespace}/{gateway_name}"
        ) from exc
    assert pending == float(expected), (
        f"{prefix}expected minkgw_controller_dataplane_policy_pending_pods == {expected}, got {pending}"
    )


# ---------------------------------------------------------------------------
# TLS client helpers (SNI override + curve pinning + continuous HTTPS load)
# ---------------------------------------------------------------------------


def build_tls_client_context(ca_cert_path: str, *, curve: str | None = None) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=ca_cert_path)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    if curve is not None:
        ctx.set_ecdh_curve(curve)
    return ctx


class _SniHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection connecting TCP to `connect_ip` while using `sni_hostname` for TLS."""

    def __init__(
        self,
        connect_ip: str,
        port: int,
        *,
        sni_hostname: str,
        context: ssl.SSLContext,
        timeout: float = 5.0,
    ) -> None:
        super().__init__(connect_ip, port, timeout=timeout, context=context)
        self._sni_hostname = sni_hostname

    def connect(self) -> None:
        sock = socket.create_connection((self.host, self.port), self.timeout)
        if self._tunnel_host:
            self.sock = sock
            self._tunnel()
        self.sock = self._context.wrap_socket(sock, server_hostname=self._sni_hostname)


def send_https_get(
    connect_ip: str,
    *,
    port: int = GATEWAY_HTTPS_PORT,
    hostname: str = GATEWAY_HOST,
    ca_cert_path: str,
    curve: str | None = None,
    timeout: float = 5.0,
    expected_service: str = BACKEND_NAME,
) -> dict[str, Any]:
    ctx = build_tls_client_context(ca_cert_path, curve=curve)
    with contextlib.closing(
        _SniHTTPSConnection(
            connect_ip,
            port,
            sni_hostname=hostname,
            context=ctx,
            timeout=timeout,
        )
    ) as conn:
        conn.request("GET", "/", headers={"Host": hostname, "Connection": "close"})
        resp = conn.getresponse()
        body = resp.read()
    if resp.status != 200:
        raise RuntimeError(f"HTTP {resp.status}: {body[:200]!r}")
    payload = json.loads(body)
    if expected_service and payload.get("service") != expected_service:
        raise RuntimeError(f"unexpected service payload: {payload!r}")
    return payload


def send_keepalive_get(
    conn: _SniHTTPSConnection,
    *,
    hostname: str = GATEWAY_HOST,
    expected_service: str = BACKEND_NAME,
) -> dict[str, Any]:
    conn.request("GET", "/", headers={"Host": hostname, "Connection": "keep-alive"})
    resp = conn.getresponse()
    body = resp.read()
    if resp.status != 200:
        raise RuntimeError(f"HTTP {resp.status}: {body[:200]!r}")
    payload = json.loads(body)
    if expected_service and payload.get("service") != expected_service:
        raise RuntimeError(f"unexpected service payload: {payload!r}")
    return payload


_POLICY_TLS_ERROR_REASONS = (
    "HANDSHAKE_FAILURE",
    "INSUFFICIENT_SECURITY",
    "PROTOCOL_VERSION",
    "ILLEGAL_PARAMETER",
    "TLSV1_ALERT_",
    "SSLV3_ALERT_HANDSHAKE_FAILURE",
    "UNEXPECTED_EOF_WHILE_READING",
)
_POLICY_TLS_ERROR_SUBSTRINGS = (
    "handshake failure",
    "insufficient security",
    "protocol version",
    "illegal parameter",
    "tlsv1 alert",
    "sslv3 alert handshake failure",
    "eof occurred in violation of protocol",
)


def _is_policy_tls_handshake_error(exc: ssl.SSLError) -> bool:
    if isinstance(exc, ssl.SSLCertVerificationError):
        return False
    reason = (getattr(exc, "reason", None) or "").upper()
    if any(token in reason for token in _POLICY_TLS_ERROR_REASONS):
        return True
    msg = str(exc).lower()
    return any(token in msg for token in _POLICY_TLS_ERROR_SUBSTRINGS)


def pem_cert_sha256(cert_pem: str) -> str:
    """Return the lowercase hex SHA-256 fingerprint of a PEM-encoded X.509 certificate's DER bytes."""
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert_pem)).hexdigest()


def fetch_served_cert_sha256(
    connect_ip: str,
    *,
    port: int = GATEWAY_HTTPS_PORT,
    hostname: str = GATEWAY_HOST,
    ca_cert_path: str,
    curve: str = "X25519",
    timeout: float = 5.0,
) -> str:
    """Connect directly via TLS and return the served leaf certificate's DER SHA-256 hex digest."""
    ctx = build_tls_client_context(ca_cert_path, curve=curve)
    with socket.create_connection((connect_ip, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=hostname) as tls_sock:
            der = tls_sock.getpeercert(binary_form=True)
    if not isinstance(der, (bytes, bytearray)) or not der:
        raise AssertionError(f"{connect_ip}:{port}: peer did not present a DER leaf certificate")
    return hashlib.sha256(der).hexdigest()


def assert_p256_rejected(
    connect_ip: str,
    *,
    ca_cert_path: str,
    label: str,
    port: int = GATEWAY_HTTPS_PORT,
    hostname: str = GATEWAY_HOST,
    timeout: float = 5.0,
    fetch_metrics: Callable[[], str] | None = None,
) -> None:
    rejected_before = 0.0
    failures_before = 0.0
    if fetch_metrics is not None:
        m_before = fetch_metrics()
        rejected_before = sum_metric_values(
            m_before,
            "minkgw_tls_policy_violations_total",
            {"direction": "frontend", "action": "rejected", "reason": "kx_group"},
        )
        failures_before = sum_metric_values(
            m_before,
            "minkgw_tls_handshake_failures_total",
            {"direction": "frontend"},
        )

    try:
        sock = socket.create_connection((connect_ip, port), timeout=timeout)
    except OSError as exc:
        raise AssertionError(f"{label}: TCP connect failed before TLS handshake: {exc}") from exc

    ctx = build_tls_client_context(ca_cert_path, curve="prime256v1")
    with sock:
        try:
            tls_sock = ctx.wrap_socket(sock, server_hostname=hostname)
        except ssl.SSLCertVerificationError as exc:
            raise AssertionError(
                f"{label}: TLS handshake failed certificate verification, not crypto policy: {exc}"
            ) from exc
        except ssl.SSLError as exc:
            if not _is_policy_tls_handshake_error(exc):
                raise AssertionError(
                    f"{label}: unexpected non-policy SSL error during handshake: {exc}"
                ) from exc
        except (ConnectionResetError, BrokenPipeError) as exc:
            if fetch_metrics is None:
                raise AssertionError(
                    f"{label}: connection reset during TLS handshake without pod metric correlation: {exc}"
                ) from exc
        except OSError as exc:
            raise AssertionError(
                f"{label}: transport error during TLS handshake (not policy rejection): {exc}"
            ) from exc
        else:
            with contextlib.suppress(OSError):
                tls_sock.close()
            raise AssertionError(
                f"{label}: expected secp256r1-only TLS handshake to be rejected, but TLS handshake succeeded"
            )

    if fetch_metrics is not None:
        def check_rejection_deltas() -> None:
            m_after = fetch_metrics()
            rejected_after = sum_metric_values(
                m_after,
                "minkgw_tls_policy_violations_total",
                {"direction": "frontend", "action": "rejected", "reason": "kx_group"},
            )
            failures_after = sum_metric_values(
                m_after,
                "minkgw_tls_handshake_failures_total",
                {"direction": "frontend"},
            )
            assert rejected_after > rejected_before, (
                f"{label}: expected rejected kx_group violations to increment "
                f"(before={rejected_before}, after={rejected_after})"
            )
            assert failures_after > failures_before, (
                f"{label}: expected frontend handshake failures to increment "
                f"(before={failures_before}, after={failures_after})"
            )

        assert_eventually(
            f"{label} rejected kx_group and handshake failure deltas",
            check_rejection_deltas,
            timeout=30.0,
            interval=0.5,
        )


class HttpsClusterIpLoadRunner:
    """Concurrent HTTPS request generator verifying continuous availability during cert rotation."""

    def __init__(
        self,
        host: str,
        port: int = GATEWAY_HTTPS_PORT,
        *,
        sni_hostname: str = GATEWAY_HOST,
        ca_cert_path: str,
        expected_service: str = BACKEND_NAME,
        curve: str = "X25519",
        workers: int = 4,
        interval_ms: float = 25.0,
        timeout: float = 5.0,
    ) -> None:
        self.host = host
        self.port = port
        self.sni_hostname = sni_hostname
        self.ca_cert_path = ca_cert_path
        self.expected_service = expected_service
        self.curve = curve
        self.workers = workers
        self.interval_secs = interval_ms / 1000.0
        self.timeout = timeout
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._threads: list[threading.Thread] = []
        self._started_at: float | None = None
        self._total = 0
        self._succeeded = 0
        self._failed = 0
        self._error_samples: list[str] = []

    def start(self) -> None:
        if self._threads:
            raise RuntimeError("HttpsClusterIpLoadRunner already started")
        self._stop_event.clear()
        self._started_at = time.monotonic()
        for idx in range(self.workers):
            t = threading.Thread(
                target=self._worker_loop,
                name=f"https-load-{idx}",
                daemon=True,
            )
            t.start()
            self._threads.append(t)

    def _worker_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                send_https_get(
                    self.host,
                    port=self.port,
                    hostname=self.sni_hostname,
                    ca_cert_path=self.ca_cert_path,
                    curve=self.curve,
                    timeout=self.timeout,
                    expected_service=self.expected_service,
                )
                with self._lock:
                    self._total += 1
                    self._succeeded += 1
            except Exception as exc:
                with self._lock:
                    self._total += 1
                    self._failed += 1
                    if len(self._error_samples) < 20:
                        self._error_samples.append(f"{type(exc).__name__}: {exc}")
            if self._stop_event.wait(self.interval_secs):
                break

    def stop(self) -> LoadStats:
        self._stop_event.set()
        for t in self._threads:
            t.join(timeout=self.timeout + 2.0)
        self._threads.clear()
        duration = max(0.001, time.monotonic() - (self._started_at or time.monotonic()))
        with self._lock:
            return LoadStats(
                total=self._total,
                succeeded=self._succeeded,
                failed=self._failed,
                duration_secs=duration,
                rps=self._total / duration,
                error_samples=list(self._error_samples),
            )


# ---------------------------------------------------------------------------
# Cluster discovery & lifecycle helpers
# ---------------------------------------------------------------------------


def _json_pointer_escape(token: str) -> str:
    return token.replace("~", "~0").replace("/", "~1")


def _k8s_api_path(kind: str, name: str, *, namespace: str | None = None) -> str:
    if kind == "gatewayclass":
        return f"/apis/gateway.networking.k8s.io/v1/gatewayclasses/{name}"
    if kind == "configmap":
        if not namespace:
            raise ValueError("configmap API path requires namespace")
        return f"/api/v1/namespaces/{namespace}/configmaps/{name}"
    if kind == "namespace":
        return f"/api/v1/namespaces/{name}"
    raise ValueError(f"unsupported resource kind {kind!r} for UID-preconditioned delete")


@contextlib.contextmanager
def _kubectl_api_proxy(timeout: float = 15.0):
    """Run a short-lived local `kubectl proxy` so raw DELETEs can carry DeleteOptions JSON."""
    proc = subprocess.Popen(
        ["kubectl", "proxy", "--address=127.0.0.1", "--port=0"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    sel = selectors.DefaultSelector()
    try:
        assert proc.stdout is not None
        sel.register(proc.stdout, selectors.EVENT_READ)
        deadline = time.monotonic() + timeout
        port: int | None = None
        output_lines: list[str] = []
        while time.monotonic() < deadline:
            remaining = max(0.05, deadline - time.monotonic())
            events = sel.select(timeout=remaining)
            if not events:
                if proc.poll() is not None:
                    break
                continue
            line = proc.stdout.readline()
            if not line:
                break
            output_lines.append(line.rstrip())
            match = re.search(r"127\.0\.0\.1:(\d+)", line)
            if match:
                port = int(match.group(1))
                break
        if port is None:
            stderr_text = ""
            if proc.poll() is not None and proc.stderr is not None:
                stderr_text = proc.stderr.read().strip()
            raise RuntimeError(
                f"failed to start kubectl proxy within {timeout:.1f}s "
                f"(rc={proc.poll()}, stdout={output_lines!r}, stderr={stderr_text!r})"
            )
        yield f"http://127.0.0.1:{port}"
    finally:
        sel.close()
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5.0)
        if proc.stdout is not None:
            proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()


def _k8s_api_request(
    base_url: str,
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
    *,
    timeout: float = 15.0,
) -> tuple[int, dict[str, Any]]:
    data: bytes | None = None
    headers: dict[str, str] = {"Accept": "application/json"}
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(f"{base_url}{path}", data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            parsed = json.loads(raw) if raw.strip() else {}
            return resp.status, parsed if isinstance(parsed, dict) else {}
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw) if raw.strip() else {}
        except json.JSONDecodeError:
            parsed = {"message": raw}
        return err.code, parsed if isinstance(parsed, dict) else {"message": raw}


def _delete_with_uid_precondition(
    kind: str,
    name: str,
    expected_uid: str,
    *,
    namespace: str | None = None,
    wait: bool = False,
    verbose: bool = False,
    base_url: str | None = None,
) -> bool:
    """Atomically delete `kind/name` using server-side `DeleteOptions.preconditions.uid`."""
    path = _k8s_api_path(kind, name, namespace=namespace)
    delete_options = {
        "apiVersion": "v1",
        "kind": "DeleteOptions",
        "preconditions": {"uid": expected_uid},
    }
    target = f"{namespace}/{name}" if namespace else name

    def _run(url: str) -> bool:
        status, payload = _k8s_api_request(url, "DELETE", path, delete_options)
        if status == 404:
            return False
        if status == 409:
            if verbose:
                msg = payload.get("message", "conflict")
                print(
                    f"==> Skipping delete of {kind} {target}: lost ownership "
                    f"(expected UID {expected_uid!r}): {msg}",
                    flush=True,
                )
            return False
        if status not in (200, 202):
            raise RuntimeError(
                f"atomic DELETE {kind} {target} (uid={expected_uid}) failed with HTTP {status}: {payload}"
            )
        if wait:
            def _gone() -> None:
                get_status, get_payload = _k8s_api_request(url, "GET", path)
                if get_status == 404:
                    return
                if get_status != 200:
                    raise AssertionError(
                        f"GET {kind} {target} while waiting for deletion returned HTTP {get_status}: {get_payload}"
                    )
                cur_uid = str(get_payload.get("metadata", {}).get("uid") or "")
                if cur_uid != expected_uid:
                    return
                raise AssertionError(f"{kind} {target} (uid={expected_uid}) still terminating")

            assert_eventually(f"{kind} {target} deleted", _gone, timeout=180.0, interval=1.0)
        return True

    if base_url is not None:
        return _run(base_url)
    with _kubectl_api_proxy() as proxy_url:
        return _run(proxy_url)


def create_exclusive_fixtures(
    policy_yaml: str = AUDIT_BLOCK_P256_YAML,
    *,
    namespaces: tuple[str, ...] = (APP_NS,),
    verbose: bool = False,
) -> OwnedFixtures:
    """Atomically create namespaces, policy ConfigMap, and GatewayClass; roll back only created UIDs on error."""
    owned = OwnedFixtures()
    try:
        for ns in namespaces:
            proc = _run_cmd(["kubectl", "create", "namespace", ns, "-o", "json"])
            uid = str(json.loads(proc.stdout).get("metadata", {}).get("uid") or "")
            if not uid:
                raise RuntimeError(f"created namespace {ns!r} returned empty metadata.uid")
            owned.namespaces.append((ns, uid))

        cm_obj = _kubectl_create_json(render_policy_configmap(policy_yaml))
        cm_uid = str(cm_obj.get("metadata", {}).get("uid") or "")
        if not cm_uid:
            raise RuntimeError(
                f"created ConfigMap {POLICY_CONFIGMAP_NS}/{POLICY_CONFIGMAP_NAME} returned empty metadata.uid"
            )
        owned.configmap = (POLICY_CONFIGMAP_NS, POLICY_CONFIGMAP_NAME, cm_uid)

        gc_obj = _kubectl_create_json(render_gateway_class())
        gc_uid = str(gc_obj.get("metadata", {}).get("uid") or "")
        if not gc_uid:
            raise RuntimeError(f"created GatewayClass {GATEWAY_CLASS} returned empty metadata.uid")
        owned.gateway_class = (GATEWAY_CLASS, gc_uid)
    except Exception:
        _cleanup_resources(owned, verbose=verbose)
        raise
    return owned


def _cleanup_resources(
    owned: OwnedFixtures,
    *,
    verbose: bool,
) -> None:
    if owned.gateway_class is None and owned.configmap is None and not owned.namespaces:
        return
    with _kubectl_api_proxy() as base_url:
        if owned.gateway_class is not None:
            gc_name, gc_uid = owned.gateway_class
            if verbose:
                print(f"==> Deleting owned GatewayClass {gc_name} (uid={gc_uid})...", flush=True)
            _delete_with_uid_precondition("gatewayclass", gc_name, gc_uid, verbose=verbose, base_url=base_url)
        if owned.configmap is not None:
            cm_ns, cm_name, cm_uid = owned.configmap
            if verbose:
                print(f"==> Deleting owned ConfigMap {cm_ns}/{cm_name} (uid={cm_uid})...", flush=True)
            _delete_with_uid_precondition(
                "configmap",
                cm_name,
                cm_uid,
                namespace=cm_ns,
                verbose=verbose,
                base_url=base_url,
            )
        for ns_name, ns_uid in reversed(owned.namespaces):
            if verbose:
                print(f"==> Deleting owned namespace {ns_name} (uid={ns_uid})...", flush=True)
            _delete_with_uid_precondition(
                "namespace",
                ns_name,
                ns_uid,
                wait=True,
                verbose=verbose,
                base_url=base_url,
            )


def _remove_network_policy_and_label(pod_name: str | None, *, verbose: bool) -> None:
    if verbose:
        print(f"==> Ensuring NetworkPolicy {APP_NS}/{NETWORK_POLICY_NAME} is removed...", flush=True)
    _run_cmd(
        ["kubectl", "-n", APP_NS, "delete", "networkpolicy", NETWORK_POLICY_NAME, "--ignore-not-found"],
        check=False,
    )
    if pod_name:
        _run_cmd(
            ["kubectl", "-n", APP_NS, "label", "pod", pod_name, f"{ISOLATE_LABEL_KEY}-"],
            check=False,
        )


def _ready_dataplane_pods() -> list[tuple[str, str, str]]:
    """Return sorted `(pod_name, pod_ip, pod_uid)` tuples for Ready non-terminating `ca-gw` pods."""
    data = _kubectl_json(
        ["-n", APP_NS, "get", "pods", "-l", f"gateway.networking.k8s.io/gateway-name={GATEWAY_NAME}"]
    )
    ready: list[tuple[str, str, str]] = []
    for item in data.get("items", []):
        meta = item.get("metadata", {})
        if meta.get("deletionTimestamp") is not None:
            continue
        status = item.get("status", {})
        conds = status.get("conditions", [])
        pod_ip = status.get("podIP")
        pod_uid = meta.get("uid")
        if (
            status.get("phase") == "Running"
            and condition_status(conds, "Ready")[0] == "True"
            and pod_ip
            and pod_uid
        ):
            ready.append((str(meta["name"]), str(pod_ip), str(pod_uid)))
    return sorted(ready)


def _gateway_dataplane_service_name() -> str:
    data = _kubectl_json(
        ["-n", APP_NS, "get", "services", "-l", f"gateway.networking.k8s.io/gateway-name={GATEWAY_NAME}"]
    )
    items = data.get("items", [])
    assert len(items) == 1, f"expected 1 dataplane Service for {GATEWAY_NAME}, got {len(items)}"
    return str(items[0]["metadata"]["name"])


def assert_pod_ready_in_endpointslice(
    pod_obj: dict[str, Any],
    slices_obj: dict[str, Any],
    *,
    pod_name: str,
    pod_ip: str,
    expected_uid: str,
) -> None:
    meta = pod_obj.get("metadata", {})
    assert meta.get("deletionTimestamp") is None, f"{pod_name}: pod is terminating"
    assert meta.get("uid") == expected_uid, (
        f"{pod_name}: pod UID changed ({meta.get('uid')!r} != {expected_uid!r})"
    )
    status = pod_obj.get("status", {})
    assert status.get("phase") == "Running", f"{pod_name}: phase={status.get('phase')!r} != 'Running'"
    assert status.get("podIP") == pod_ip, f"{pod_name}: podIP={status.get('podIP')!r} != {pod_ip!r}"
    conds = status.get("conditions", [])
    assert condition_status(conds, "Ready")[0] == "True", f"{pod_name}: Ready != True in {conds}"

    for sl in slices_obj.get("items", []):
        for ep in sl.get("endpoints", []):
            if pod_ip not in ep.get("addresses", []):
                continue
            if ep.get("conditions", {}).get("ready") is not True:
                continue
            target_ref = ep.get("targetRef")
            if target_ref is not None:
                if target_ref.get("name") != pod_name or target_ref.get("uid") != expected_uid:
                    continue
            return
    raise AssertionError(
        f"{pod_name} ({pod_ip}, uid={expected_uid}) is not listed as ready in EndpointSlices"
    )


def _assert_pod_ready_and_in_endpointslice(
    pod_name: str,
    pod_ip: str,
    expected_uid: str,
    service_name: str,
) -> None:
    pod_obj = _kubectl_json(["-n", APP_NS, "get", "pod", pod_name])
    slices_obj = _kubectl_json(
        ["-n", APP_NS, "get", "endpointslices", "-l", f"kubernetes.io/service-name={service_name}"]
    )
    assert_pod_ready_in_endpointslice(
        pod_obj,
        slices_obj,
        pod_name=pod_name,
        pod_ip=pod_ip,
        expected_uid=expected_uid,
    )


def _ready_controller_pods() -> list[tuple[bool, str, str]]:
    data = _kubectl_json(
        ["-n", CONTROLLER_NS, "get", "pods", "-l", "app.kubernetes.io/component=controller"]
    )
    candidates: list[tuple[bool, str, str]] = []
    for item in data.get("items", []):
        meta = item.get("metadata", {})
        if meta.get("deletionTimestamp") is not None:
            continue
        status = item.get("status", {})
        conds = status.get("conditions", [])
        pod_ip = status.get("podIP")
        pod_uid = meta.get("uid")
        if (
            status.get("phase") == "Running"
            and condition_status(conds, "Ready")[0] == "True"
            and pod_ip
            and pod_uid
        ):
            is_leader = meta.get("labels", {}).get("minkgw.dev/leader") == "true"
            candidates.append((is_leader, str(pod_ip), str(pod_uid)))
    candidates.sort(key=lambda entry: (not entry[0], entry[1]))
    return candidates


def _running_controller_pod_uids() -> set[str]:
    data = _kubectl_json(
        ["-n", CONTROLLER_NS, "get", "pods", "-l", "app.kubernetes.io/component=controller"]
    )
    return {
        str(item["metadata"]["uid"])
        for item in data.get("items", [])
        if item.get("metadata", {}).get("uid")
    }


def _fetch_controller_metrics() -> str:
    candidates = _ready_controller_pods()
    assert candidates, "no Ready minkgw-controller pods found"
    return fetch_http_text(candidates[0][1], CONTROLLER_METRICS_PORT, "/metrics")


def _recycle_controller_pods(*, allow_controller_restart: bool = False, verbose: bool) -> None:
    """Restart controller pods so isolated Pod B's established gRPC socket is severed.

    On k3s/kube-router, newly applied egress NetworkPolicies do not tear down
    already-established conntrack flows; recycling the controller forces fresh
    TCP SYNs so Pod B is blocked while Pod A reconnects immediately.
    """
    if not allow_controller_restart:
        raise RuntimeError(
            "Refusing to delete minkgw-controller pods without allow_controller_restart=True "
            "(--allow-controller-restart)"
        )
    old_uids = _running_controller_pod_uids()
    if verbose:
        print(
            f"==> Recycling minkgw-controller pods (old UIDs={sorted(old_uids)}) "
            f"to sever established gRPC stream...",
            flush=True,
        )
    _run_cmd(
        [
            "kubectl",
            "-n",
            CONTROLLER_NS,
            "delete",
            "pod",
            "-l",
            "app.kubernetes.io/component=controller",
            "--wait=true",
        ]
    )

    def check_replacement_ready() -> None:
        ready = _ready_controller_pods()
        replacements = [c for c in ready if c[2] not in old_uids]
        assert replacements, f"waiting for new Ready controller pod (old_uids={sorted(old_uids)}, ready={ready})"
        fetch_http_text(replacements[0][1], CONTROLLER_METRICS_PORT, "/metrics")

    assert_eventually("replacement minkgw-controller Ready", check_replacement_ready, timeout=120.0, interval=1.0)


def _fetch_pod_metrics(pod_ip: str) -> str:
    return fetch_http_text(pod_ip, DATAPLANE_METRICS_PORT, "/metrics")


def _patch_policy_configmap(policy_yaml: str, *, expected_uid: str | None = None) -> None:
    ops: list[dict[str, Any]] = []
    if expected_uid is not None:
        ops.append({"op": "test", "path": "/metadata/uid", "value": expected_uid})
    ops.append(
        {
            "op": "replace",
            "path": f"/data/{_json_pointer_escape(POLICY_DATA_KEY)}",
            "value": policy_yaml,
        }
    )
    cmd = [
        "kubectl",
        "-n",
        POLICY_CONFIGMAP_NS,
        "patch",
        "configmap",
        POLICY_CONFIGMAP_NAME,
        "--type=json",
        "-p",
        json.dumps(ops),
    ]
    proc = _run_cmd(cmd, check=False)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        lower = detail.lower()
        if expected_uid is not None and any(
            tok in lower
            for tok in ("test", "does not match", "not found", "conflict", "invalid", "422", "409", "404")
        ):
            raise RuntimeError(
                f"lost ownership of ConfigMap {POLICY_CONFIGMAP_NS}/{POLICY_CONFIGMAP_NAME} "
                f"(expected UID {expected_uid!r}): {detail}"
            )
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )


# ---------------------------------------------------------------------------
# Live e2e stages
# ---------------------------------------------------------------------------


def _wait_for_initial_ready(verbose: bool) -> tuple[str, list[tuple[str, str, str]]]:
    def log(msg: str) -> None:
        if verbose:
            print(msg, flush=True)

    log("==> Waiting for echo-ca Deployment (2/2 Ready)...")
    _run_cmd(["kubectl", "-n", APP_NS, "rollout", "status", f"deploy/{BACKEND_NAME}", "--timeout=180s"])

    log(f"==> Waiting for GatewayClass/{GATEWAY_CLASS} Accepted & ParametersValid...")
    assert_eventually(
        f"GatewayClass {GATEWAY_CLASS} valid",
        lambda: assert_gateway_class_valid(_kubectl_json(["get", "gatewayclass", GATEWAY_CLASS])),
        timeout=90.0,
        interval=1.0,
    )

    log(f"==> Waiting for Gateway/{GATEWAY_NAME} Programmed and HTTPS listener ResolvedRefs=True...")

    def check_gateway() -> str:
        gw = _kubectl_json(["-n", APP_NS, "get", "gateway", GATEWAY_NAME])
        status = gw.get("status", {})
        conds = status.get("conditions", [])
        assert condition_status(conds, "Accepted")[0] == "True", f"Gateway Accepted={conds}"
        assert condition_status(conds, "Programmed")[0] == "True", f"Gateway Programmed={conds}"
        addrs = status.get("addresses", [])
        assert addrs, f"Gateway status.addresses empty: {status}"
        listeners = {entry["name"]: entry for entry in status.get("listeners", [])}
        assert "https" in listeners, f"missing https listener status: {listeners}"
        lconds = listeners["https"].get("conditions", [])
        for ctype in ("Accepted", "ResolvedRefs", "Programmed"):
            assert condition_status(lconds, ctype)[0] == "True", f"Gateway listener {ctype}={lconds}"
        return str(addrs[0]["value"])

    cluster_ip = assert_eventually("Gateway ca-gw ready", check_gateway, timeout=120.0, interval=2.0)

    log(f"==> Waiting for HTTPRoute/{ROUTE_NAME} Accepted & ResolvedRefs...")

    def check_route() -> None:
        route = _kubectl_json(["-n", APP_NS, "get", "httproute", ROUTE_NAME])
        gen = route.get("metadata", {}).get("generation")
        parents = route.get("status", {}).get("parents", [])
        ours = [
            p
            for p in parents
            if p.get("controllerName") == CONTROLLER_NAME
            and p.get("parentRef", {}).get("name") == GATEWAY_NAME
        ]
        assert ours, f"HTTPRoute {ROUTE_NAME} missing parent status for {GATEWAY_NAME}: {parents}"
        pconds = ours[0].get("conditions", [])
        for ctype in ("Accepted", "ResolvedRefs"):
            st, reason, obs = condition_status(pconds, ctype)
            assert st == "True", f"{ROUTE_NAME} {ctype}=({st}, {reason}) in {pconds}"
            assert obs == gen, f"{ROUTE_NAME} {ctype} observedGeneration={obs} != generation={gen}"

    assert_eventually("HTTPRoute ca-route programmed", check_route, timeout=90.0, interval=2.0)

    log("==> Waiting for 2 Ready dataplane pods for ca-gw...")

    def check_two_pods() -> list[tuple[str, str, str]]:
        pods = _ready_dataplane_pods()
        assert len(pods) == 2, f"expected 2 Ready dataplane pods, got {pods}"
        return pods

    pods = assert_eventually("2 Ready dataplane pods", check_two_pods, timeout=180.0, interval=1.0)
    log(f"    Gateway ClusterIP={cluster_ip}, pods={pods}")
    return cluster_ip, pods


def _stage1_audit_mode(
    cluster_ip: str,
    pods: list[tuple[str, str, str]],
    certs: EphemeralCertBundle,
    verbose: bool,
) -> None:
    if verbose:
        print(
            f"==> Stage 1: Verifying audit mode (expected audit_digest={EXPECTED_BLOCK_P256_DIGEST})...",
            flush=True,
        )

    def check_controller_stage1() -> None:
        m = _fetch_controller_metrics()
        nc = get_metric_value(
            m,
            "minkgw_controller_noncompliant_certs",
            {"gateway_class": GATEWAY_CLASS, "role": "listener"},
            default=0.0,
        )
        assert nc >= 1.0, f"expected controller noncompliant_certs >= 1, got {nc}"
        assert_controller_pending_pods(m, 0, context="Stage 1 audit")

    assert_eventually("controller Stage 1 audit gauges", check_controller_stage1, timeout=90.0, interval=1.0)

    expected_p256_fp = pem_cert_sha256(certs.p256_cert_pem)
    for pod_name, pod_ip, _pod_uid in pods:
        def check_pod_stage1(name: str = pod_name, ip: str = pod_ip) -> None:
            m = _fetch_pod_metrics(ip)
            assert_policy_applied(
                m,
                enforce_digest=DIGEST_DEFAULT,
                audit_digest=EXPECTED_BLOCK_P256_DIGEST,
                label=name,
            )
            nc = get_metric_value(
                m,
                "minkgw_tls_noncompliant_certs",
                {"role": "listener", "algorithm": "p256"},
                default=0.0,
            )
            assert nc >= 1.0, f"{name}: expected minkgw_tls_noncompliant_certs{{listener,p256}} >= 1, got {nc}"

        assert_eventually(f"{pod_name} Stage 1 audit metrics", check_pod_stage1, timeout=90.0, interval=1.0)

        def check_pod_p256_leaf(name: str = pod_name, ip: str = pod_ip) -> None:
            actual_fp = fetch_served_cert_sha256(ip, ca_cert_path=certs.ca_cert_path, curve="X25519")
            assert actual_fp == expected_p256_fp, (
                f"{name}: expected served leaf SHA-256 {expected_p256_fp} (P-256), got {actual_fp}"
            )

        assert_eventually(f"{pod_name} serves initial P-256 leaf cert", check_pod_p256_leaf, timeout=30.0, interval=0.5)

    # Probe Pod A directly so violation deltas are deterministic on a single pod.
    pod_a_name, pod_a_ip, _pod_a_uid = pods[0]
    before_metrics = _fetch_pod_metrics(pod_a_ip)
    audited_kx_labels = {
        "direction": "frontend",
        "action": "audited",
        "reason": "kx_group",
        "algorithm": "secp256r1",
    }
    audited_before = get_metric_value(
        before_metrics,
        "minkgw_tls_policy_violations_total",
        audited_kx_labels,
        default=0.0,
    )
    kx_total_before = sum_metric_values(
        before_metrics,
        "minkgw_tls_policy_violations_total",
        {"direction": "frontend", "action": "audited", "reason": "kx_group"},
    )

    # P-256-only client must succeed under audit and increment audited kx_group violation.
    send_https_get(pod_a_ip, ca_cert_path=certs.ca_cert_path, curve="prime256v1")

    def check_p256_audited() -> float:
        m = _fetch_pod_metrics(pod_a_ip)
        after = get_metric_value(
            m,
            "minkgw_tls_policy_violations_total",
            audited_kx_labels,
            default=0.0,
        )
        assert after > audited_before, (
            f"{pod_a_name}: expected audited kx_group/secp256r1 violation to increment "
            f"(before={audited_before}, after={after})"
        )
        return sum_metric_values(
            m,
            "minkgw_tls_policy_violations_total",
            {"direction": "frontend", "action": "audited", "reason": "kx_group"},
        )

    kx_total_after_p256 = assert_eventually(
        f"{pod_a_name} audited secp256r1 kx_group violation",
        check_p256_audited,
        timeout=30.0,
        interval=0.5,
    )
    assert kx_total_after_p256 > kx_total_before

    # Compliant X25519 client must succeed without adding any kx_group violation.
    send_https_get(pod_a_ip, ca_cert_path=certs.ca_cert_path, curve="X25519")
    send_https_get(cluster_ip, ca_cert_path=certs.ca_cert_path, curve="X25519")
    time.sleep(0.5)
    after_x25519 = _fetch_pod_metrics(pod_a_ip)
    kx_total_after_x25519 = sum_metric_values(
        after_x25519,
        "minkgw_tls_policy_violations_total",
        {"direction": "frontend", "action": "audited", "reason": "kx_group"},
    )
    assert kx_total_after_x25519 == kx_total_after_p256, (
        f"{pod_a_name}: X25519 handshake unexpectedly incremented kx_group violations "
        f"(before={kx_total_after_p256}, after={kx_total_after_x25519})"
    )

    print(
        "[PASS] Stage 1 (audit mode): policy applied, P-256 leaf verified on both pods, "
        "noncompliant certs reported, P-256 audited, X25519 clean",
        flush=True,
    )


def _stage2_cert_rotation(
    cluster_ip: str,
    pods: list[tuple[str, str, str]],
    certs: EphemeralCertBundle,
    verbose: bool,
) -> None:
    if verbose:
        print("==> Stage 2: Rotating listener Secret from P-256 to P-384 under continuous HTTPS traffic...", flush=True)

    expected_p384_fp = pem_cert_sha256(certs.p384_cert_pem)
    runner = HttpsClusterIpLoadRunner(
        cluster_ip,
        GATEWAY_HTTPS_PORT,
        ca_cert_path=certs.ca_cert_path,
        curve="X25519",
    )
    runner.start()
    try:
        time.sleep(1.0)
        _kubectl_apply(render_tls_secret(certs.p384_cert_pem, certs.p384_key_pem))

        def check_controller_zero() -> None:
            m = _fetch_controller_metrics()
            nc = get_metric_value(
                m,
                "minkgw_controller_noncompliant_certs",
                {"gateway_class": GATEWAY_CLASS, "role": "listener"},
                default=0.0,
            )
            assert nc == 0.0, f"expected controller noncompliant_certs == 0, got {nc}"

        assert_eventually("controller noncompliant_certs == 0", check_controller_zero, timeout=90.0, interval=1.0)

        for pod_name, pod_ip, _pod_uid in pods:
            def check_pod_zero(name: str = pod_name, ip: str = pod_ip) -> None:
                m = _fetch_pod_metrics(ip)
                nc = sum_metric_values(m, "minkgw_tls_noncompliant_certs")
                assert nc == 0.0, f"{name}: expected minkgw_tls_noncompliant_certs == 0, got {nc}"

            assert_eventually(f"{pod_name} noncompliant_certs == 0", check_pod_zero, timeout=90.0, interval=1.0)

            def check_pod_p384_leaf(name: str = pod_name, ip: str = pod_ip) -> None:
                actual_fp = fetch_served_cert_sha256(ip, ca_cert_path=certs.ca_cert_path, curve="X25519")
                assert actual_fp == expected_p384_fp, (
                    f"{name}: expected served leaf SHA-256 {expected_p384_fp} (P-384), got {actual_fp}"
                )

            assert_eventually(f"{pod_name} serves rotated P-384 leaf cert", check_pod_p384_leaf, timeout=30.0, interval=0.5)

        time.sleep(1.0)
    finally:
        stats = runner.stop()

    print(
        f"[PASS] Stage 2 (zero-downtime cert rotation): P-384 leaf verified on both pods, "
        f"requests={stats.total}, succeeded={stats.succeeded}, "
        f"failed={stats.failed}, duration={stats.duration_secs:.2f}s, rps={stats.rps:.1f}",
        flush=True,
    )
    assert stats.total >= 20, f"Stage 2 sent too few requests ({stats.total} < 20)"
    assert stats.failed == 0, (
        f"Stage 2 dropped {stats.failed}/{stats.total} HTTPS requests; samples={stats.error_samples}"
    )


def _assert_isolated_pod_b_lkg_serving(
    pod_b_name: str,
    pod_b_ip: str,
    pod_b_uid: str,
    gw_svc_name: str,
    certs: EphemeralCertBundle,
) -> None:
    _assert_pod_ready_and_in_endpointslice(pod_b_name, pod_b_ip, pod_b_uid, gw_svc_name)
    m = _fetch_pod_metrics(pod_b_ip)
    conn_val = get_metric_value(m, "grpc_stream_connected", default=-1.0)
    assert conn_val == 0.0, f"{pod_b_name}: expected grpc_stream_connected == 0 while isolated, got {conn_val}"
    assert_policy_applied(
        m,
        enforce_digest=DIGEST_DEFAULT,
        audit_digest=EXPECTED_BLOCK_P256_DIGEST,
        label=f"{pod_b_name} (isolated LKG)",
    )
    send_https_get(pod_b_ip, ca_cert_path=certs.ca_cert_path, curve="prime256v1")
    send_https_get(pod_b_ip, ca_cert_path=certs.ca_cert_path, curve="X25519")


def _stage3_live_enforce_cutover(
    pods: list[tuple[str, str, str]],
    certs: EphemeralCertBundle,
    *,
    configmap_uid: str,
    allow_controller_restart: bool = False,
    verbose: bool,
) -> None:
    (pod_a_name, pod_a_ip, pod_a_uid), (pod_b_name, pod_b_ip, pod_b_uid) = pods[0], pods[1]
    gw_svc_name = _gateway_dataplane_service_name()
    if verbose:
        print(
            f"==> Stage 3: Live audit->enforce cutover (svc={gw_svc_name}, "
            f"Pod A={pod_a_name}/{pod_a_ip}, isolated Pod B={pod_b_name}/{pod_b_ip})...",
            flush=True,
        )

    # Label Pod B and apply a CNI-portable egress NetworkPolicy allowing only echo-ca.
    _run_cmd(
        [
            "kubectl",
            "-n",
            APP_NS,
            "label",
            "pod",
            pod_b_name,
            f"{ISOLATE_LABEL_KEY}={ISOLATE_LABEL_VALUE}",
            "--overwrite",
        ]
    )
    isolated_pod: str | None = pod_b_name
    _kubectl_apply(render_isolate_pod_network_policy())

    # Give kube-router time to program Pod B's egress rules before cutting the existing socket.
    time.sleep(3.0)
    _recycle_controller_pods(
        allow_controller_restart=allow_controller_restart,
        verbose=verbose,
    )

    def check_split_connectivity() -> None:
        ma = _fetch_pod_metrics(pod_a_ip)
        conn_a = get_metric_value(ma, "grpc_stream_connected", default=0.0)
        assert conn_a == 1.0, f"{pod_a_name}: expected grpc_stream_connected == 1, got {conn_a}"
        assert_policy_applied(
            ma,
            enforce_digest=DIGEST_DEFAULT,
            audit_digest=EXPECTED_BLOCK_P256_DIGEST,
            label=pod_a_name,
        )
        mb = _fetch_pod_metrics(pod_b_ip)
        conn_b = get_metric_value(mb, "grpc_stream_connected", default=-1.0)
        assert conn_b == 0.0, f"{pod_b_name}: expected grpc_stream_connected == 0, got {conn_b}"
        assert_policy_applied(
            mb,
            enforce_digest=DIGEST_DEFAULT,
            audit_digest=EXPECTED_BLOCK_P256_DIGEST,
            label=pod_b_name,
        )

    assert_eventually(
        f"Pod A connected and isolated {pod_b_name} disconnected",
        check_split_connectivity,
        timeout=90.0,
        interval=1.0,
    )

    # Hold an active pre-flip secp256r1 HTTPS keep-alive connection to Pod A
    # opened only after Pod B disconnects so it cannot idle-close during the wait.
    p256_ctx = build_tls_client_context(certs.ca_cert_path, curve="prime256v1")
    pre_flip_conn = _SniHTTPSConnection(
        pod_a_ip,
        GATEWAY_HTTPS_PORT,
        sni_hostname=GATEWAY_HOST,
        context=p256_ctx,
        timeout=10.0,
    )
    try:
        send_keepalive_get(pre_flip_conn)

        # Flip policy from audit to enforce while Pod B is isolated and pre_flip_conn is open.
        _patch_policy_configmap(ENFORCE_BLOCK_P256_YAML, expected_uid=configmap_uid)

        def check_pod_a_enforced_and_stale() -> None:
            m = _fetch_pod_metrics(pod_a_ip)
            assert_policy_applied(
                m,
                enforce_digest=EXPECTED_BLOCK_P256_DIGEST,
                audit_digest=DIGEST_NONE,
                label=pod_a_name,
            )
            stale = get_metric_value(
                m,
                "minkgw_tls_connections_stale_policy",
                {"direction": "frontend"},
                default=0.0,
            )
            assert stale >= 1.0, f"{pod_a_name}: expected stale_policy >= 1, got {stale}"

        assert_eventually(
            f"{pod_a_name} enforces policy with stale_policy >= 1",
            check_pod_a_enforced_and_stale,
            timeout=90.0,
            interval=1.0,
        )

        # After Pod A's ACK, controller must report exactly 1 pending endpoint (Pod B).
        def check_controller_pending_one() -> None:
            m = _fetch_controller_metrics()
            assert_controller_pending_pods(m, 1, context="Stage 3 Pod B isolated")

        assert_eventually(
            "controller pending_pods == 1 while Pod B isolated",
            check_controller_pending_one,
            timeout=60.0,
            interval=1.0,
        )

        # Isolated Pod B must remain Ready in EndpointSlice and keep serving LKG audit traffic.
        _assert_isolated_pod_b_lkg_serving(pod_b_name, pod_b_ip, pod_b_uid, gw_svc_name, certs)

        # Pre-flip P-256 keep-alive connection continues serving HTTP 200.
        send_keepalive_get(pre_flip_conn)

        # New P-256-only handshake to Pod A must fail at TLS handshake and increment Pod A counters.
        assert_p256_rejected(
            pod_a_ip,
            ca_cert_path=certs.ca_cert_path,
            label=pod_a_name,
            fetch_metrics=lambda: _fetch_pod_metrics(pod_a_ip),
        )

        # Compliant X25519 still succeeds on Pod A.
        send_https_get(pod_a_ip, ca_cert_path=certs.ca_cert_path, curve="X25519")
    finally:
        pre_flip_conn.close()

    # Closing pre-flip keep-alive connection must return stale_policy to 0 on Pod A.
    def check_stale_zero() -> None:
        m = _fetch_pod_metrics(pod_a_ip)
        stale = get_metric_value(
            m,
            "minkgw_tls_connections_stale_policy",
            {"direction": "frontend"},
            default=0.0,
        )
        assert stale == 0.0, f"{pod_a_name}: expected stale_policy == 0 after closing keep-alive, got {stale}"

    assert_eventually(f"{pod_a_name} stale_policy returns to 0", check_stale_zero, timeout=30.0, interval=0.5)

    # Re-verify isolated Pod B LKG serving and explicit pending_pods == 1 right before unisolating.
    _assert_isolated_pod_b_lkg_serving(pod_b_name, pod_b_ip, pod_b_uid, gw_svc_name, certs)
    assert_controller_pending_pods(
        _fetch_controller_metrics(),
        1,
        context=f"Stage 3 before unisolating {pod_b_name}",
    )

    # Remove NetworkPolicy and wait for Pod B to reconnect, converge, and enforce.
    _remove_network_policy_and_label(isolated_pod, verbose=verbose)
    isolated_pod = None

    def check_pod_b_reconnected_and_enforced() -> None:
        m = _fetch_pod_metrics(pod_b_ip)
        conn_val = get_metric_value(m, "grpc_stream_connected", default=0.0)
        assert conn_val == 1.0, f"{pod_b_name}: expected grpc_stream_connected == 1, got {conn_val}"
        assert_policy_applied(
            m,
            enforce_digest=EXPECTED_BLOCK_P256_DIGEST,
            audit_digest=DIGEST_NONE,
            label=pod_b_name,
        )

    assert_eventually(
        f"{pod_b_name} reconnects and enforces policy",
        check_pod_b_reconnected_and_enforced,
        timeout=120.0,
        interval=1.0,
    )

    def check_controller_pending_zero() -> None:
        m = _fetch_controller_metrics()
        assert_controller_pending_pods(m, 0, context="Stage 3 Pod B recovery")

    assert_eventually("controller pending_pods returns to 0", check_controller_pending_zero, timeout=90.0, interval=1.0)

    # Confirm both pods kept their original UIDs, stay Ready in EndpointSlices,
    # remain connected, and report the enforced policy digest at the recovery barrier.
    for pod_name, pod_ip, pod_uid in pods:
        _assert_pod_ready_and_in_endpointslice(pod_name, pod_ip, pod_uid, gw_svc_name)
        pm = _fetch_pod_metrics(pod_ip)
        conn_val = get_metric_value(pm, "grpc_stream_connected", default=0.0)
        assert conn_val == 1.0, f"{pod_name}: expected grpc_stream_connected == 1 at recovery barrier, got {conn_val}"
        assert_policy_applied(
            pm,
            enforce_digest=EXPECTED_BLOCK_P256_DIGEST,
            audit_digest=DIGEST_NONE,
            label=f"{pod_name} (recovery barrier)",
        )

    # Both pods must now reject P-256 at the TLS handshake with correlated counters and serve X25519.
    for pod_name, pod_ip, _pod_uid in pods:
        assert_p256_rejected(
            pod_ip,
            ca_cert_path=certs.ca_cert_path,
            label=pod_name,
            fetch_metrics=lambda ip=pod_ip: _fetch_pod_metrics(ip),
        )
        send_https_get(pod_ip, ca_cert_path=certs.ca_cert_path, curve="X25519")

    print(
        "[PASS] Stage 3 (live audit->enforce cutover): stale-policy tracking verified, "
        "isolated Pod B kept serving LKG while pending_pods == 1, cleared to 0 on recovery, both pods enforcing",
        flush=True,
    )


def _stage4_invalid_lkg_retention(
    pods: list[tuple[str, str, str]],
    certs: EphemeralCertBundle,
    *,
    configmap_uid: str,
    verbose: bool,
) -> None:
    if verbose:
        print("==> Stage 4: Patching invalid YAML to verify LKG retention and recovery...", flush=True)

    _patch_policy_configmap(INVALID_POLICY_YAML, expected_uid=configmap_uid)

    def check_invalid_state() -> None:
        assert_gateway_class_invalid(_kubectl_json(["get", "gatewayclass", GATEWAY_CLASS]))
        m = _fetch_controller_metrics()
        invalid = get_metric_value(
            m,
            "minkgw_controller_tls_policy_invalid",
            {"gateway_class": GATEWAY_CLASS},
            default=0.0,
        )
        assert invalid == 1.0, f"expected minkgw_controller_tls_policy_invalid == 1, got {invalid}"

    assert_eventually("GatewayClass invalid & metric == 1", check_invalid_state, timeout=90.0, interval=1.0)

    # Gateway must remain Programmed=True and both pods must keep enforcing LKG policy.
    gw = _kubectl_json(["-n", APP_NS, "get", "gateway", GATEWAY_NAME])
    gw_conds = gw.get("status", {}).get("conditions", [])
    assert condition_status(gw_conds, "Programmed")[0] == "True", (
        f"expected Gateway {GATEWAY_NAME} to remain Programmed=True during invalid policy, got {gw_conds}"
    )
    for pod_name, pod_ip, _pod_uid in pods:
        assert_p256_rejected(
            pod_ip,
            ca_cert_path=certs.ca_cert_path,
            label=f"{pod_name} (LKG)",
            fetch_metrics=lambda ip=pod_ip: _fetch_pod_metrics(ip),
        )
        send_https_get(pod_ip, ca_cert_path=certs.ca_cert_path, curve="X25519")

    # Restore valid enforce policy and verify recovery.
    _patch_policy_configmap(ENFORCE_BLOCK_P256_YAML, expected_uid=configmap_uid)

    def check_recovered_state() -> None:
        assert_gateway_class_valid(_kubectl_json(["get", "gatewayclass", GATEWAY_CLASS]))
        m = _fetch_controller_metrics()
        invalid = get_metric_value(
            m,
            "minkgw_controller_tls_policy_invalid",
            {"gateway_class": GATEWAY_CLASS},
            default=0.0,
        )
        assert invalid == 0.0, f"expected minkgw_controller_tls_policy_invalid == 0 after recovery, got {invalid}"

    assert_eventually("GatewayClass recovered & metric == 0", check_recovered_state, timeout=90.0, interval=1.0)

    print(
        "[PASS] Stage 4 (invalid ConfigMap LKG retention & recovery): invalid rejected while LKG enforced, recovered cleanly",
        flush=True,
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--echo-image",
        default=DEFAULT_ECHO_IMAGE,
        help=f"Echo backend image (default: {DEFAULT_ECHO_IMAGE})",
    )
    parser.add_argument(
        "--cleanup",
        action="store_true",
        help="Delete newly created test resources on completion (NetworkPolicy/temp files are always removed)",
    )
    parser.add_argument(
        "--allow-controller-restart",
        action="store_true",
        help=(
            "Required opt-in for dedicated/disposable clusters: Stage 3 deletes "
            "minkgw-controller pods in namespace 'minkgw' to sever an established "
            "gRPC stream across conntrack."
        ),
    )
    parser.add_argument("--verbose", action="store_true", help="Print step progress")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if not args.allow_controller_restart:
        raise RuntimeError(
            "Refusing to run without --allow-controller-restart: Stage 3 deletes "
            "minkgw-controller pods in namespace 'minkgw' to sever an existing gRPC "
            "stream across conntrack. Pass --allow-controller-restart only against "
            "a dedicated/disposable cluster."
        )
    owned = OwnedFixtures()
    isolated_pod: str | None = None

    with tempfile.TemporaryDirectory(prefix="minkgw-ca-e2e-") as workdir:
        certs = generate_ephemeral_certs(workdir, hostname=GATEWAY_HOST)
        manifest = render_manifests(
            cert_pem=certs.p256_cert_pem,
            key_pem=certs.p256_key_pem,
            policy_yaml=AUDIT_BLOCK_P256_YAML,
            echo_image=args.echo_image,
            include_shared_fixtures=False,
        )
        owned = create_exclusive_fixtures(AUDIT_BLOCK_P256_YAML, verbose=args.verbose)
        try:
            assert owned.configmap is not None
            configmap_uid = owned.configmap[2]
            if args.verbose:
                print("==> Applying crypto-agility e2e app manifests...", flush=True)
            _kubectl_apply(manifest)

            cluster_ip, pods = _wait_for_initial_ready(args.verbose)
            _stage1_audit_mode(cluster_ip, pods, certs, args.verbose)
            _stage2_cert_rotation(cluster_ip, pods, certs, args.verbose)
            # Track Pod B label so finally always strips it if Stage 3 fails midway.
            isolated_pod = pods[1][0]
            _stage3_live_enforce_cutover(
                pods,
                certs,
                configmap_uid=configmap_uid,
                allow_controller_restart=args.allow_controller_restart,
                verbose=args.verbose,
            )
            isolated_pod = None
            _stage4_invalid_lkg_retention(
                pods,
                certs,
                configmap_uid=configmap_uid,
                verbose=args.verbose,
            )
        finally:
            if isolated_pod is not None:
                _remove_network_policy_and_label(isolated_pod, verbose=args.verbose)
            if args.cleanup:
                _cleanup_resources(owned, verbose=args.verbose)

    print("All MIP-0002 Phase 4 k3s crypto agility e2e checks passed!", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
