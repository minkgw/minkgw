#!/usr/bin/env python3
"""Live k3s end-to-end smoke test for minkgw ExternalAuth using Istio's ext-authz image.

Exercises GEP-5224 (Gateway / ListenerSet pre-routing ExternalAuth) and GEP-1494
(HTTPRoute post-routing ExternalAuth) against a running Kubernetes cluster with
Gateway API v1.7.0 experimental CRDs and minkgw already installed:

  1. Unprotected listener baseline (no ext-authz invocation).
  2. Post-routing HTTPRoute ExternalAuth, grpc.allowedHeaders filtering, deny/allow,
     and response/request header override propagation.
  3. Post-routing forwardBody.maxSize (small POST allowed & inspected; Content-Length
     and unknown-length chunked uploads > maxSize rejected with 413).
  4. Pre-routing Gateway listener ExternalAuth + identity-based HTTPRoute header match
     + anti-spoofing when ext-authz denies.
  5. Pre-routing ListenerSet ExternalAuth (allow + deny).
  6. Cross-namespace ReferenceGrant missing -> fail-closed sentinel (500).
  7. Missing ext-authz Service endpoints -> 500; invalid BackendTLSPolicy -> 502.
  8. HTTPS SNI/Host 421 Misdirected Request bypass prevention + AllowInsecureFallback
     frontend mTLS leaf certificate forwarding to ext-authz.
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
import pathlib
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse
from typing import Any, Callable, TypeVar

DEFAULT_EXT_AUTHZ_IMAGE = (
    "registry.istio.io/testing/ext-authz"
    "@sha256:0069ec02cc33deee0d1b955fd364a6f9932d223f9d98d74b05111ceb6cdea0a2"
)
DEFAULT_ECHO_IMAGE = "registry.k8s.io/gateway-api/conformance/echo-basic:v0.2.0"

APP_NS = "ext-authz-e2e"
AUTH_NS = "ext-authz-system"
DENIED_NS = "ext-authz-denied"
E2E_NAMESPACES = (APP_NS, AUTH_NS, DENIED_NS)

GATEWAY_NAME = "ext-authz-gw"
GATEWAY_CLASS = "minkgw"
LISTENERSET_NAME = "ext-authz-ls"
CONTROLLER_NAME = "github.com/minkgw/minkgw"

T = TypeVar("T")


@dataclasses.dataclass(frozen=True)
class TlsMaterial:
    ca_cert_pem: str
    server_cert_pem: str
    server_key_pem: str
    client_cert_pem: str
    client_key_pem: str
    ca_cert_path: pathlib.Path
    client_cert_path: pathlib.Path
    client_key_path: pathlib.Path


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


def condition_status(conditions: list[dict[str, Any]], cond_type: str) -> tuple[str | None, str | None]:
    """Return `(status, reason)` for `cond_type` in a Kubernetes conditions list."""
    for cond in conditions:
        if cond.get("type") == cond_type:
            return cond.get("status"), cond.get("reason")
    return None, None


def get_header_ci(headers: dict[str, list[str]], name: str) -> list[str]:
    """Case-insensitive header lookup over a `{name: [values]}` mapping."""
    target = name.lower()
    values: list[str] = []
    for k, v in headers.items():
        if k.lower() == target:
            values.extend(v)
    return values


def extract_forwarded_cert_der(received_dump: str) -> bytes | None:
    """Decode `attributes.source.certificate` URL-escaped PEM from ext-authz dump into DER bytes."""
    match = re.search(r'certificate:\s*"([^"]+)"', received_dump)
    if match is None:
        return None
    pem = urllib.parse.unquote(match.group(1))
    return ssl.PEM_cert_to_DER_cert(pem)


def cert_sha256_hex(der_bytes: bytes) -> str:
    """Return lowercase SHA-256 hex digest of a DER-encoded X.509 certificate."""
    return hashlib.sha256(der_bytes).hexdigest()


def assert_eventually(
    description: str,
    fn: Callable[[], T],
    *,
    timeout: float = 30.0,
    interval: float = 0.5,
) -> T:
    """Retry `fn()` until it succeeds or `timeout` seconds elapse."""
    deadline = time.monotonic() + timeout
    last_exc: Exception | None = None
    while True:
        try:
            return fn()
        except (AssertionError, OSError, http.client.HTTPException, ssl.SSLError, json.JSONDecodeError) as exc:
            last_exc = exc
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"timed out after {timeout:.1f}s waiting for {description}: {last_exc}"
                ) from last_exc
            time.sleep(interval)


def generate_tls_material(tmp_dir: pathlib.Path) -> TlsMaterial:
    """Generate ECDSA P-256 CA, server (SANs auth/protected.example.com), and client certs."""
    tmp_dir.mkdir(parents=True, exist_ok=True)
    ca_key = tmp_dir / "ca.key"
    ca_cert = tmp_dir / "ca.crt"
    ca_ext = tmp_dir / "ca.ext"
    ca_ext.write_text(
        "[v3_ca]\n"
        "basicConstraints = critical,CA:TRUE\n"
        "keyUsage = critical,keyCertSign,cRLSign\n"
        "subjectKeyIdentifier = hash\n",
        encoding="utf-8",
    )
    _run_cmd(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(ca_key)])
    _run_cmd(
        [
            "openssl",
            "req",
            "-new",
            "-x509",
            "-key",
            str(ca_key),
            "-out",
            str(ca_cert),
            "-days",
            "7",
            "-subj",
            "/CN=minkgw-e2e-ca",
            "-extensions",
            "v3_ca",
            "-config",
            _openssl_req_config(tmp_dir / "ca-req.cnf", "minkgw-e2e-ca", ca_ext.read_text(encoding="utf-8")),
        ]
    )

    server_key = tmp_dir / "server.key"
    server_csr = tmp_dir / "server.csr"
    server_cert = tmp_dir / "server.crt"
    server_ext = tmp_dir / "server.ext"
    server_ext.write_text(
        "basicConstraints = CA:FALSE\n"
        "keyUsage = critical,digitalSignature\n"
        "extendedKeyUsage = serverAuth\n"
        "subjectAltName = DNS:auth.example.com,DNS:protected.example.com\n",
        encoding="utf-8",
    )
    _run_cmd(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(server_key)])
    _run_cmd(
        [
            "openssl",
            "req",
            "-new",
            "-key",
            str(server_key),
            "-out",
            str(server_csr),
            "-subj",
            "/CN=protected.example.com",
        ]
    )
    _run_cmd(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(server_csr),
            "-CA",
            str(ca_cert),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-out",
            str(server_cert),
            "-days",
            "7",
            "-extfile",
            str(server_ext),
        ]
    )

    client_key = tmp_dir / "client.key"
    client_csr = tmp_dir / "client.csr"
    client_cert = tmp_dir / "client.crt"
    client_ext = tmp_dir / "client.ext"
    client_ext.write_text(
        "basicConstraints = CA:FALSE\n"
        "keyUsage = critical,digitalSignature\n"
        "extendedKeyUsage = clientAuth\n"
        "subjectAltName = DNS:client.example.com\n",
        encoding="utf-8",
    )
    _run_cmd(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(client_key)])
    _run_cmd(
        [
            "openssl",
            "req",
            "-new",
            "-key",
            str(client_key),
            "-out",
            str(client_csr),
            "-subj",
            "/CN=client.example.com",
        ]
    )
    _run_cmd(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(client_csr),
            "-CA",
            str(ca_cert),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-out",
            str(client_cert),
            "-days",
            "7",
            "-extfile",
            str(client_ext),
        ]
    )

    return TlsMaterial(
        ca_cert_pem=ca_cert.read_text(encoding="utf-8"),
        server_cert_pem=server_cert.read_text(encoding="utf-8"),
        server_key_pem=server_key.read_text(encoding="utf-8"),
        client_cert_pem=client_cert.read_text(encoding="utf-8"),
        client_key_pem=client_key.read_text(encoding="utf-8"),
        ca_cert_path=ca_cert,
        client_cert_path=client_cert,
        client_key_path=client_key,
    )


def _openssl_req_config(path: pathlib.Path, cn: str, v3_ca_body: str) -> str:
    path.write_text(
        "[req]\n"
        "distinguished_name = dn\n"
        "prompt = no\n"
        "[dn]\n"
        f"CN = {cn}\n"
        f"{v3_ca_body}",
        encoding="utf-8",
    )
    return str(path)


def _echo_deployment_and_service(name: str, echo_image: str) -> list[dict[str, Any]]:
    return [
        {
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": name, "namespace": APP_NS},
            "spec": {
                "replicas": 1,
                "selector": {"matchLabels": {"app": name}},
                "template": {
                    "metadata": {"labels": {"app": name}},
                    "spec": {
                        "containers": [
                            {
                                "name": name,
                                "image": echo_image,
                                "imagePullPolicy": "IfNotPresent",
                                "env": [
                                    {"name": "SERVICE_NAME", "value": name},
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
            "metadata": {"name": name, "namespace": APP_NS},
            "spec": {
                "selector": {"app": name},
                "ports": [{"name": "http", "port": 8080, "targetPort": 3000}],
            },
        },
    ]


def _external_auth_grpc_filter(
    *,
    service_name: str,
    namespace: str | None = None,
    port: int = 9000,
    allowed_headers: list[str] | None = None,
    forward_body_max_size: int | None = None,
) -> dict[str, Any]:
    backend_ref: dict[str, Any] = {"name": service_name, "port": port}
    if namespace is not None:
        backend_ref["namespace"] = namespace
    grpc_cfg: dict[str, Any] = {}
    if allowed_headers is not None:
        grpc_cfg["allowedHeaders"] = allowed_headers
    ext_auth: dict[str, Any] = {
        "protocol": "GRPC",
        "backendRef": backend_ref,
        "grpc": grpc_cfg,
    }
    if forward_body_max_size is not None:
        ext_auth["forwardBody"] = {"maxSize": forward_body_max_size}
    return {"type": "ExternalAuth", "externalAuth": ext_auth}


def _http_route(
    *,
    name: str,
    parent_kind: str = "Gateway",
    parent_name: str = GATEWAY_NAME,
    section_name: str,
    rules: list[dict[str, Any]],
) -> dict[str, Any]:
    parent_ref: dict[str, Any] = {
        "group": "gateway.networking.k8s.io",
        "kind": parent_kind,
        "name": parent_name,
        "sectionName": section_name,
    }
    return {
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "HTTPRoute",
        "metadata": {"name": name, "namespace": APP_NS},
        "spec": {
            "parentRefs": [parent_ref],
            "rules": rules,
        },
    }


def render_manifests(
    *,
    ext_authz_image: str = DEFAULT_EXT_AUTHZ_IMAGE,
    echo_image: str = DEFAULT_ECHO_IMAGE,
    tls: TlsMaterial,
) -> dict[str, Any]:
    """Build a Kubernetes List manifest covering all 8 ext-authz e2e smoke scenarios."""
    b64 = lambda s: base64.b64encode(s.encode("utf-8")).decode("ascii")

    items: list[dict[str, Any]] = [
        # Istio testing ext-authz Deployment + Services in AUTH_NS
        {
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": "ext-authz", "namespace": AUTH_NS},
            "spec": {
                "replicas": 1,
                "selector": {"matchLabels": {"app": "ext-authz"}},
                "template": {
                    "metadata": {"labels": {"app": "ext-authz"}},
                    "spec": {
                        "containers": [
                            {
                                "name": "ext-authz",
                                "image": ext_authz_image,
                                "imagePullPolicy": "IfNotPresent",
                                "ports": [
                                    {"containerPort": 8000, "name": "http"},
                                    {"containerPort": 9000, "name": "grpc"},
                                ],
                                "readinessProbe": {
                                    "tcpSocket": {"port": 9000},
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
            "metadata": {"name": "ext-authz", "namespace": AUTH_NS},
            "spec": {
                "selector": {"app": "ext-authz"},
                "ports": [
                    {"name": "http", "port": 8000, "targetPort": 8000},
                    {"name": "grpc", "port": 9000, "targetPort": 9000},
                ],
            },
        },
        {
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "ext-authz-bad-tls", "namespace": AUTH_NS},
            "spec": {
                "selector": {"app": "ext-authz"},
                "ports": [{"name": "grpc", "port": 9000, "targetPort": 9000}],
            },
        },
        {
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "BackendTLSPolicy",
            "metadata": {"name": "ext-authz-bad-tls-policy", "namespace": AUTH_NS},
            "spec": {
                "targetRefs": [{"group": "", "kind": "Service", "name": "ext-authz-bad-tls"}],
                "validation": {
                    "hostname": "ext-authz.invalid.local",
                    "caCertificateRefs": [
                        {"group": "", "kind": "ConfigMap", "name": "nonexistent-ca-configmap"}
                    ],
                },
            },
        },
        {
            "apiVersion": "gateway.networking.k8s.io/v1beta1",
            "kind": "ReferenceGrant",
            "metadata": {"name": "allow-ext-authz-e2e", "namespace": AUTH_NS},
            "spec": {
                "from": [
                    {
                        "group": "gateway.networking.k8s.io",
                        "kind": "Gateway",
                        "namespace": APP_NS,
                    },
                    {
                        "group": "gateway.networking.k8s.io",
                        "kind": "ListenerSet",
                        "namespace": APP_NS,
                    },
                    {
                        "group": "gateway.networking.k8s.io",
                        "kind": "HTTPRoute",
                        "namespace": APP_NS,
                    },
                ],
                "to": [{"group": "", "kind": "Service"}],
            },
        },
        # Service without ReferenceGrant in DENIED_NS
        {
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "ext-authz", "namespace": DENIED_NS},
            "spec": {
                "selector": {"app": "ext-authz"},
                "ports": [{"name": "grpc", "port": 9000, "targetPort": 9000}],
            },
        },
        # TLS Secret + Client CA ConfigMap + selectorless ext-authz Service in APP_NS
        {
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {"name": "e2e-server-tls", "namespace": APP_NS},
            "type": "kubernetes.io/tls",
            "data": {
                "tls.crt": b64(tls.server_cert_pem),
                "tls.key": b64(tls.server_key_pem),
            },
        },
        {
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "e2e-client-ca", "namespace": APP_NS},
            "data": {"ca.crt": tls.ca_cert_pem},
        },
        {
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "ext-authz-empty", "namespace": APP_NS},
            "spec": {
                "ports": [{"name": "grpc", "port": 9000, "targetPort": 9000}],
            },
        },
    ]

    items.extend(_echo_deployment_and_service("echo-v1", echo_image))
    items.extend(_echo_deployment_and_service("echo-v2", echo_image))

    listener_auth_filter = _external_auth_grpc_filter(
        service_name="ext-authz",
        namespace=AUTH_NS,
        port=9000,
    )

    items.append(
        {
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": GATEWAY_NAME, "namespace": APP_NS},
            "spec": {
                "gatewayClassName": GATEWAY_CLASS,
                "allowedListeners": {"namespaces": {"from": "Same"}},
                "tls": {
                    "frontend": {
                        "default": {
                            "validation": {
                                "mode": "AllowInsecureFallback",
                                "caCertificateRefs": [
                                    {"group": "", "kind": "ConfigMap", "name": "e2e-client-ca"}
                                ],
                            }
                        }
                    }
                },
                "listeners": [
                    {
                        "name": "http-unprotected",
                        "port": 80,
                        "protocol": "HTTP",
                        "hostname": "unprotected.example.com",
                    },
                    {
                        "name": "http-protected",
                        "port": 80,
                        "protocol": "HTTP",
                        "hostname": "protected.example.com",
                        "filters": {"requests": [listener_auth_filter]},
                    },
                    {
                        "name": "https-auth",
                        "port": 443,
                        "protocol": "HTTPS",
                        "hostname": "auth.example.com",
                        "tls": {
                            "mode": "Terminate",
                            "certificateRefs": [{"name": "e2e-server-tls"}],
                        },
                    },
                    {
                        "name": "https-protected",
                        "port": 443,
                        "protocol": "HTTPS",
                        "hostname": "protected.example.com",
                        "tls": {
                            "mode": "Terminate",
                            "certificateRefs": [{"name": "e2e-server-tls"}],
                        },
                        "filters": {"requests": [listener_auth_filter]},
                    },
                ],
            },
        }
    )

    items.append(
        {
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "ListenerSet",
            "metadata": {"name": LISTENERSET_NAME, "namespace": APP_NS},
            "spec": {
                "parentRef": {
                    "group": "gateway.networking.k8s.io",
                    "kind": "Gateway",
                    "name": GATEWAY_NAME,
                },
                "listeners": [
                    {
                        "name": "ls-http-protected",
                        "port": 80,
                        "protocol": "HTTP",
                        "hostname": "ls-protected.example.com",
                        "filters": {"requests": [listener_auth_filter]},
                    }
                ],
            },
        }
    )

    items.extend(
        [
            _http_route(
                name="public-route",
                section_name="http-unprotected",
                rules=[
                    {
                        "matches": [{"path": {"type": "PathPrefix", "value": "/public"}}],
                        "backendRefs": [{"name": "echo-v1", "port": 8080}],
                    }
                ],
            ),
            _http_route(
                name="route-auth",
                section_name="http-unprotected",
                rules=[
                    {
                        "matches": [{"path": {"type": "PathPrefix", "value": "/route-auth"}}],
                        "filters": [
                            _external_auth_grpc_filter(
                                service_name="ext-authz",
                                namespace=AUTH_NS,
                                port=9000,
                                allowed_headers=["x-ext-authz", "x-client-only"],
                            )
                        ],
                        "backendRefs": [{"name": "echo-v1", "port": 8080}],
                    }
                ],
            ),
            _http_route(
                name="body-auth",
                section_name="http-unprotected",
                rules=[
                    {
                        "matches": [{"path": {"type": "PathPrefix", "value": "/body-auth"}}],
                        "filters": [
                            _external_auth_grpc_filter(
                                service_name="ext-authz",
                                namespace=AUTH_NS,
                                port=9000,
                                forward_body_max_size=64,
                            )
                        ],
                        "backendRefs": [{"name": "echo-v1", "port": 8080}],
                    }
                ],
            ),
            _http_route(
                name="xns-no-grant-route",
                section_name="http-unprotected",
                rules=[
                    {
                        "matches": [{"path": {"type": "PathPrefix", "value": "/xns-no-grant"}}],
                        "filters": [
                            _external_auth_grpc_filter(
                                service_name="ext-authz",
                                namespace=DENIED_NS,
                                port=9000,
                            )
                        ],
                        "backendRefs": [{"name": "echo-v1", "port": 8080}],
                    }
                ],
            ),
            _http_route(
                name="missing-endpoints-route",
                section_name="http-unprotected",
                rules=[
                    {
                        "matches": [{"path": {"type": "PathPrefix", "value": "/missing-endpoints"}}],
                        "filters": [
                            _external_auth_grpc_filter(
                                service_name="ext-authz-empty",
                                namespace=APP_NS,
                                port=9000,
                            )
                        ],
                        "backendRefs": [{"name": "echo-v1", "port": 8080}],
                    }
                ],
            ),
            _http_route(
                name="bad-tls-route",
                section_name="http-unprotected",
                rules=[
                    {
                        "matches": [{"path": {"type": "PathPrefix", "value": "/bad-tls"}}],
                        "filters": [
                            _external_auth_grpc_filter(
                                service_name="ext-authz-bad-tls",
                                namespace=AUTH_NS,
                                port=9000,
                            )
                        ],
                        "backendRefs": [{"name": "echo-v1", "port": 8080}],
                    }
                ],
            ),
            _http_route(
                name="protected-route",
                section_name="http-protected",
                rules=[
                    {
                        "matches": [
                            {
                                "path": {"type": "PathPrefix", "value": "/"},
                                "headers": [
                                    {
                                        "type": "Exact",
                                        "name": "x-ext-authz-check-result",
                                        "value": "allowed",
                                    }
                                ],
                            }
                        ],
                        "backendRefs": [{"name": "echo-v2", "port": 8080}],
                    },
                    {
                        "matches": [{"path": {"type": "PathPrefix", "value": "/"}}],
                        "backendRefs": [{"name": "echo-v1", "port": 8080}],
                    },
                ],
            ),
            _http_route(
                name="ls-protected-route",
                parent_kind="ListenerSet",
                parent_name=LISTENERSET_NAME,
                section_name="ls-http-protected",
                rules=[
                    {
                        "matches": [{"path": {"type": "PathPrefix", "value": "/"}}],
                        "backendRefs": [{"name": "echo-v1", "port": 8080}],
                    }
                ],
            ),
            _http_route(
                name="https-auth-route",
                section_name="https-auth",
                rules=[
                    {
                        "matches": [{"path": {"type": "PathPrefix", "value": "/"}}],
                        "backendRefs": [{"name": "echo-v1", "port": 8080}],
                    }
                ],
            ),
            _http_route(
                name="https-protected-route",
                section_name="https-protected",
                rules=[
                    {
                        "matches": [{"path": {"type": "PathPrefix", "value": "/"}}],
                        "backendRefs": [{"name": "echo-v1", "port": 8080}],
                    }
                ],
            ),
        ]
    )

    return {"apiVersion": "v1", "kind": "List", "items": items}


def send_chunked_request(
    host: str,
    port: int,
    path: str,
    *,
    http_host: str,
    headers: dict[str, str],
    chunks: list[bytes],
    timeout: float = 10.0,
) -> tuple[int, dict[str, list[str]], bytes]:
    """Send an HTTP/1.1 Transfer-Encoding: chunked POST with no Content-Length."""
    header_lines = [
        f"POST {path} HTTP/1.1",
        f"Host: {http_host}",
        "Transfer-Encoding: chunked",
        "Connection: close",
    ]
    for k, v in headers.items():
        if k.lower() in {"host", "transfer-encoding", "content-length", "connection"}:
            continue
        header_lines.append(f"{k}: {v}")
    preamble = ("\r\n".join(header_lines) + "\r\n\r\n").encode("ascii")

    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(preamble)
        try:
            for chunk in chunks:
                if not chunk:
                    continue
                sock.sendall(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
            sock.sendall(b"0\r\n\r\n")
        except (BrokenPipeError, ConnectionResetError):
            pass

        with contextlib.closing(http.client.HTTPResponse(sock, method="POST")) as resp:
            resp.begin()
            resp_headers: dict[str, list[str]] = {}
            for k, v in resp.getheaders():
                resp_headers.setdefault(k.lower(), []).append(v)
            body = resp.read()
            return resp.status, resp_headers, body


class _SniHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection allowing an explicit TLS SNI distinct from the TCP target host."""

    def __init__(
        self,
        connect_host: str,
        port: int,
        *,
        server_hostname: str,
        context: ssl.SSLContext,
        timeout: float = 10.0,
    ) -> None:
        super().__init__(connect_host, port=port, timeout=timeout, context=context)
        self._server_hostname = server_hostname

    def connect(self) -> None:
        raw_sock = socket.create_connection((self.host, self.port), self.timeout, self.source_address)
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._server_hostname)
        except Exception:
            raw_sock.close()
            raise


def _free_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _port_accepting(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
            return True
    except OSError:
        return False


class PortForwarder:
    """Manages a background `kubectl port-forward` for HTTP (80) and HTTPS (443)."""

    def __init__(self, namespace: str, service_name: str) -> None:
        self.namespace = namespace
        self.service_name = service_name
        self.http_port = _free_local_port()
        self.https_port = _free_local_port()
        self._proc: subprocess.Popen[str] | None = None

    def __enter__(self) -> "PortForwarder":
        self._start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._stop()

    def ensure_alive(self) -> None:
        if self._proc is None or self._proc.poll() is not None or not (
            _port_accepting(self.http_port) and _port_accepting(self.https_port)
        ):
            self._stop()
            self.http_port = _free_local_port()
            self.https_port = _free_local_port()
            self._start()

    def _start(self) -> None:
        cmd = [
            "kubectl",
            "-n",
            self.namespace,
            "port-forward",
            "--address",
            "127.0.0.1",
            f"svc/{self.service_name}",
            f"{self.http_port}:80",
            f"{self.https_port}:443",
        ]
        self._proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                stdout, stderr = self._proc.communicate()
                raise RuntimeError(
                    f"kubectl port-forward exited unexpectedly ({self._proc.returncode}):\n"
                    f"stdout:\n{stdout}\nstderr:\n{stderr}"
                )
            if _port_accepting(self.http_port) and _port_accepting(self.https_port):
                return
            time.sleep(0.2)
        self._stop()
        raise TimeoutError(f"timed out waiting for kubectl port-forward on svc/{self.service_name}")

    def _stop(self) -> None:
        if self._proc is None:
            return
        if self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait(timeout=5.0)
        if self._proc.stdout is not None:
            self._proc.stdout.close()
        if self._proc.stderr is not None:
            self._proc.stderr.close()
        self._proc = None


def _http_request(
    pf: PortForwarder,
    method: str,
    path: str,
    *,
    http_host: str,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, list[str]], bytes]:
    pf.ensure_alive()
    req_headers = {"Host": http_host, "Connection": "close"}
    if headers:
        req_headers.update(headers)
    with contextlib.closing(
        http.client.HTTPConnection("127.0.0.1", pf.http_port, timeout=10.0)
    ) as conn:
        conn.request(method, path, body=body, headers=req_headers)
        resp = conn.getresponse()
        resp_headers: dict[str, list[str]] = {}
        for k, v in resp.getheaders():
            resp_headers.setdefault(k.lower(), []).append(v)
        return resp.status, resp_headers, resp.read()


def _https_request(
    pf: PortForwarder,
    tls: TlsMaterial,
    method: str,
    path: str,
    *,
    sni: str,
    http_host: str,
    headers: dict[str, str] | None = None,
    use_client_cert: bool = False,
) -> tuple[int, dict[str, list[str]], bytes]:
    pf.ensure_alive()
    ctx = ssl.create_default_context(cafile=str(tls.ca_cert_path))
    ctx.check_hostname = True
    if use_client_cert:
        ctx.load_cert_chain(certfile=str(tls.client_cert_path), keyfile=str(tls.client_key_path))

    req_headers = {"Host": http_host, "Connection": "close"}
    if headers:
        req_headers.update(headers)

    with contextlib.closing(
        _SniHTTPSConnection(
            "127.0.0.1",
            pf.https_port,
            server_hostname=sni,
            context=ctx,
            timeout=10.0,
        )
    ) as conn:
        conn.request(method, path, headers=req_headers)
        resp = conn.getresponse()
        resp_headers: dict[str, list[str]] = {}
        for k, v in resp.getheaders():
            resp_headers.setdefault(k.lower(), []).append(v)
        return resp.status, resp_headers, resp.read()


def _wait_for_cluster_state(verbose: bool) -> str:
    def log(msg: str) -> None:
        if verbose:
            print(msg, flush=True)

    log("==> Waiting for workload Deployments (ext-authz, echo-v1, echo-v2)...")
    _run_cmd(["kubectl", "-n", AUTH_NS, "rollout", "status", "deploy/ext-authz", "--timeout=180s"])
    _run_cmd(["kubectl", "-n", APP_NS, "rollout", "status", "deploy/echo-v1", "--timeout=180s"])
    _run_cmd(["kubectl", "-n", APP_NS, "rollout", "status", "deploy/echo-v2", "--timeout=180s"])

    log("==> Waiting for Gateway/ext-authz-gw Accepted, Programmed, and addresses...")

    def check_gateway() -> str:
        gw = _kubectl_json(["-n", APP_NS, "get", "gateway", GATEWAY_NAME])
        status = gw.get("status", {})
        conds = status.get("conditions", [])
        assert condition_status(conds, "Accepted")[0] == "True", f"Gateway Accepted={conds}"
        assert condition_status(conds, "Programmed")[0] == "True", f"Gateway Programmed={conds}"
        addrs = status.get("addresses", [])
        assert addrs, f"Gateway status.addresses empty: {status}"
        listeners = {l["name"]: l for l in status.get("listeners", [])}
        for lname in ("http-unprotected", "http-protected", "https-auth", "https-protected"):
            assert lname in listeners, f"missing listener status {lname}"
            lconds = listeners[lname].get("conditions", [])
            for ctype in ("Accepted", "ResolvedRefs", "Programmed"):
                assert condition_status(lconds, ctype)[0] == "True", (
                    f"Gateway listener {lname} {ctype}!={lconds}"
                )
        return str(addrs[0].get("value", ""))

    gw_addr = assert_eventually("Gateway ext-authz-gw ready", check_gateway, timeout=120.0, interval=2.0)
    log(f"    Gateway address: {gw_addr}")

    log("==> Waiting for provisioned dataplane Deployment rollout...")

    def get_gw_resource(kind: str) -> str:
        data = _kubectl_json(
            ["-n", APP_NS, "get", kind, "-l", f"gateway.networking.k8s.io/gateway-name={GATEWAY_NAME}"]
        )
        items = data.get("items", [])
        assert len(items) == 1, f"expected 1 {kind} for gateway {GATEWAY_NAME}, found {len(items)}"
        return str(items[0]["metadata"]["name"])

    dp_deploy = assert_eventually(
        "provisioned dataplane Deployment created",
        lambda: get_gw_resource("deploy"),
        timeout=60.0,
        interval=1.0,
    )
    _run_cmd(["kubectl", "-n", APP_NS, "rollout", "status", f"deploy/{dp_deploy}", "--timeout=180s"])
    gw_svc = assert_eventually(
        "provisioned dataplane Service created",
        lambda: get_gw_resource("svc"),
        timeout=30.0,
        interval=1.0,
    )

    log("==> Waiting for ListenerSet, HTTPRoutes, and BackendTLSPolicy conditions...")

    def check_listenerset() -> None:
        ls = _kubectl_json(["-n", APP_NS, "get", "listenerset", LISTENERSET_NAME])
        status = ls.get("status", {})
        conds = status.get("conditions", [])
        assert condition_status(conds, "Accepted")[0] == "True", f"ListenerSet Accepted={conds}"
        assert condition_status(conds, "Programmed")[0] == "True", f"ListenerSet Programmed={conds}"
        listeners = {l["name"]: l for l in status.get("listeners", [])}
        assert "ls-http-protected" in listeners, f"missing ls listener status: {listeners}"
        lconds = listeners["ls-http-protected"].get("conditions", [])
        for ctype in ("Accepted", "ResolvedRefs", "Programmed"):
            assert condition_status(lconds, ctype)[0] == "True", (
                f"ListenerSet listener {ctype}!={lconds}"
            )

    assert_eventually("ListenerSet ext-authz-ls ready", check_listenerset, timeout=90.0, interval=2.0)

    healthy_routes = (
        "public-route",
        "route-auth",
        "body-auth",
        "missing-endpoints-route",
        "bad-tls-route",
        "protected-route",
        "ls-protected-route",
        "https-auth-route",
        "https-protected-route",
    )

    def check_routes_and_policies() -> None:
        for rname in healthy_routes:
            route = _kubectl_json(["-n", APP_NS, "get", "httproute", rname])
            parents = route.get("status", {}).get("parents", [])
            assert parents, f"HTTPRoute {rname} has empty status.parents"
            pconds = parents[0].get("conditions", [])
            assert condition_status(pconds, "Accepted")[0] == "True", f"{rname} Accepted={pconds}"
            assert condition_status(pconds, "ResolvedRefs")[0] == "True", f"{rname} ResolvedRefs={pconds}"

        xns = _kubectl_json(["-n", APP_NS, "get", "httproute", "xns-no-grant-route"])
        xns_parents = xns.get("status", {}).get("parents", [])
        assert xns_parents, "xns-no-grant-route missing status.parents"
        xns_conds = xns_parents[0].get("conditions", [])
        assert condition_status(xns_conds, "Accepted")[0] == "True", f"xns Accepted={xns_conds}"
        rr_status, rr_reason = condition_status(xns_conds, "ResolvedRefs")
        assert rr_status == "False" and rr_reason == "RefNotPermitted", (
            f"xns ResolvedRefs=({rr_status}, {rr_reason}) in {xns_conds}"
        )

        btls = _kubectl_json(["-n", AUTH_NS, "get", "backendtlspolicy", "ext-authz-bad-tls-policy"])
        ancestors = btls.get("status", {}).get("ancestors", [])
        ours = [a for a in ancestors if a.get("controllerName") == CONTROLLER_NAME]
        assert ours, f"BackendTLSPolicy missing minkgw ancestor status: {ancestors}"
        assert condition_status(ours[0].get("conditions", []), "ResolvedRefs")[0] == "False", (
            f"BackendTLSPolicy ResolvedRefs should be False: {ours[0]}"
        )

    assert_eventually("HTTPRoute & BackendTLSPolicy conditions", check_routes_and_policies, timeout=90.0, interval=2.0)
    log(f"==> Cluster resources converged (dataplane Service: {gw_svc}).")
    return gw_svc


def _run_smoke_scenarios(pf: PortForwarder, tls: TlsMaterial, verbose: bool) -> None:
    def log(msg: str) -> None:
        if verbose:
            print(msg, flush=True)

    # Scenario 1: Unprotected baseline
    def s1() -> None:
        status, _, raw = _http_request(pf, "GET", "/public", http_host="unprotected.example.com")
        assert status == 200, f"expected 200, got {status}: {raw!r}"
        payload = json.loads(raw)
        assert payload["service"] == "echo-v1", payload
        assert not get_header_ci(payload["headers"], "x-ext-authz-check-result"), payload["headers"]

    assert_eventually("Scenario 1: unprotected baseline", s1, timeout=45.0, interval=1.0)
    log("[PASS] Scenario 1: Unprotected baseline")

    # Scenario 2: Post-routing HTTPRoute ExternalAuth + allowedHeaders + header override
    def s2_deny() -> None:
        status, headers, raw = _http_request(pf, "GET", "/route-auth", http_host="unprotected.example.com")
        assert status == 403, f"expected 403, got {status}: {raw!r}"
        assert get_header_ci(headers, "x-ext-authz-check-result") == ["denied"], headers
        assert b"denied by ext_authz" in raw, raw

    def s2_allow() -> None:
        status, _, raw = _http_request(
            pf,
            "GET",
            "/route-auth",
            http_host="unprotected.example.com",
            headers={
                "x-ext-authz": "allow",
                "x-client-only": "visible-token",
                "x-not-forwarded": "secret-token",
                "x-ext-authz-additional-header-override": "spoofed",
            },
        )
        assert status == 200, f"expected 200, got {status}: {raw!r}"
        payload = json.loads(raw)
        assert payload["service"] == "echo-v1", payload
        assert get_header_ci(payload["headers"], "x-ext-authz-check-result") == ["allowed"], payload["headers"]
        assert get_header_ci(payload["headers"], "x-ext-authz-additional-header-override") == [
            "grpc-additional-header-override-value"
        ], payload["headers"]
        received = "\n".join(get_header_ci(payload["headers"], "x-ext-authz-check-received"))
        assert "x-ext-authz" in received and "visible-token" in received, received
        assert "secret-token" not in received and "x-not-forwarded" not in received, received

    assert_eventually("Scenario 2 (deny)", s2_deny, timeout=30.0, interval=0.5)
    assert_eventually("Scenario 2 (allow + allowedHeaders + override)", s2_allow, timeout=30.0, interval=0.5)
    log("[PASS] Scenario 2: Post-routing HTTPRoute ExternalAuth, allowedHeaders & header override")

    # Scenario 3: Post-routing forwardBody.maxSize = 64
    def s3_small() -> None:
        status, _, raw = _http_request(
            pf,
            "POST",
            "/body-auth",
            http_host="unprotected.example.com",
            headers={"x-ext-authz": "allow", "Content-Type": "text/plain"},
            body=b"hello-ext-authz!",
        )
        assert status == 200, f"expected 200, got {status}: {raw!r}"
        payload = json.loads(raw)
        assert payload["service"] == "echo-v1", payload
        assert payload["method"] == "POST", payload
        assert get_header_ci(payload["headers"], "content-length") == ["16"], payload["headers"]
        received = "\n".join(get_header_ci(payload["headers"], "x-ext-authz-check-received"))
        assert "hello-ext-authz!" in received, received

    def s3_large_cl() -> None:
        status, headers, _ = _http_request(
            pf,
            "POST",
            "/body-auth",
            http_host="unprotected.example.com",
            headers={"x-ext-authz": "allow", "Content-Type": "text/plain"},
            body=b"x" * 100,
        )
        assert status == 413, f"expected 413 for Content-Length=100, got {status}"
        assert not get_header_ci(headers, "x-ext-authz-check-result"), headers

    def s3_large_chunked() -> None:
        pf.ensure_alive()
        status, headers, _ = send_chunked_request(
            "127.0.0.1",
            pf.http_port,
            "/body-auth",
            http_host="unprotected.example.com",
            headers={"x-ext-authz": "allow", "Content-Type": "text/plain"},
            chunks=[b"a" * 40, b"b" * 40],
        )
        assert status == 413, f"expected 413 for chunked 80B body, got {status}"
        assert not get_header_ci(headers, "x-ext-authz-check-result"), headers

    assert_eventually("Scenario 3 (small POST)", s3_small, timeout=30.0, interval=0.5)
    assert_eventually("Scenario 3 (Content-Length > maxSize)", s3_large_cl, timeout=30.0, interval=0.5)
    assert_eventually("Scenario 3 (chunked > maxSize)", s3_large_chunked, timeout=30.0, interval=0.5)
    log("[PASS] Scenario 3: Post-routing forwardBody.maxSize (allow + 413 Content-Length + 413 chunked)")

    # Scenario 4: Pre-routing Gateway listener ExternalAuth + identity-based header routing
    def s4_spoof_denied() -> None:
        status, headers, _ = _http_request(
            pf,
            "GET",
            "/",
            http_host="protected.example.com",
            headers={"x-ext-authz-check-result": "allowed"},
        )
        assert status == 403, f"expected 403, got {status}"
        assert get_header_ci(headers, "x-ext-authz-check-result") == ["denied"], headers

    def s4_allow_echo_v2() -> None:
        status, _, raw = _http_request(
            pf,
            "GET",
            "/",
            http_host="protected.example.com",
            headers={"x-ext-authz": "allow"},
        )
        assert status == 200, f"expected 200, got {status}: {raw!r}"
        payload = json.loads(raw)
        assert payload["service"] == "echo-v2", payload

    assert_eventually("Scenario 4 (spoof denied)", s4_spoof_denied, timeout=30.0, interval=0.5)
    assert_eventually("Scenario 4 (identity routes to echo-v2)", s4_allow_echo_v2, timeout=30.0, interval=0.5)
    log("[PASS] Scenario 4: Pre-routing Gateway Listener ExternalAuth + identity-based routing")

    # Scenario 5: Pre-routing ListenerSet ExternalAuth
    def s5_deny() -> None:
        status, headers, _ = _http_request(pf, "GET", "/", http_host="ls-protected.example.com")
        assert status == 403, f"expected 403, got {status}"
        assert get_header_ci(headers, "x-ext-authz-check-result") == ["denied"], headers

    def s5_allow() -> None:
        status, _, raw = _http_request(
            pf,
            "GET",
            "/",
            http_host="ls-protected.example.com",
            headers={"x-ext-authz": "allow"},
        )
        assert status == 200, f"expected 200, got {status}: {raw!r}"
        payload = json.loads(raw)
        assert payload["service"] == "echo-v1", payload
        assert get_header_ci(payload["headers"], "x-ext-authz-check-result") == ["allowed"], payload["headers"]

    assert_eventually("Scenario 5 (ListenerSet deny)", s5_deny, timeout=30.0, interval=0.5)
    assert_eventually("Scenario 5 (ListenerSet allow)", s5_allow, timeout=30.0, interval=0.5)
    log("[PASS] Scenario 5: Pre-routing ListenerSet ExternalAuth")

    # Scenario 6: Cross-namespace ReferenceGrant missing -> fail-closed sentinel 500
    def s6_no_grant() -> None:
        status, _, _ = _http_request(
            pf,
            "GET",
            "/xns-no-grant",
            http_host="unprotected.example.com",
            headers={"x-ext-authz": "allow"},
        )
        assert status == 500, f"expected 500 fail-closed without ReferenceGrant, got {status}"

    assert_eventually("Scenario 6 (missing ReferenceGrant)", s6_no_grant, timeout=30.0, interval=0.5)
    log("[PASS] Scenario 6: Missing cross-namespace ReferenceGrant fails closed with 500")

    # Scenario 7: Zero-endpoint Service (500) & Invalid BackendTLSPolicy (502)
    def s7_missing_endpoints() -> None:
        status, _, _ = _http_request(
            pf,
            "GET",
            "/missing-endpoints",
            http_host="unprotected.example.com",
            headers={"x-ext-authz": "allow"},
        )
        assert status == 500, f"expected 500 for empty Service endpoints, got {status}"

    def s7_bad_tls() -> None:
        status, _, _ = _http_request(
            pf,
            "GET",
            "/bad-tls",
            http_host="unprotected.example.com",
            headers={"x-ext-authz": "allow"},
        )
        assert status == 502, f"expected 502 for invalid BackendTLSPolicy, got {status}"

    assert_eventually("Scenario 7 (missing endpoints)", s7_missing_endpoints, timeout=30.0, interval=0.5)
    assert_eventually("Scenario 7 (invalid BackendTLSPolicy)", s7_bad_tls, timeout=30.0, interval=0.5)
    log("[PASS] Scenario 7: Zero endpoints (500) & invalid BackendTLSPolicy (502)")

    # Scenario 8: HTTPS SNI/Host 421 + AllowInsecureFallback mTLS leaf certificate forwarding
    def s8_https_auth_unprotected() -> None:
        status, _, raw = _https_request(
            pf,
            tls,
            "GET",
            "/",
            sni="auth.example.com",
            http_host="auth.example.com",
        )
        assert status == 200, f"expected 200, got {status}: {raw!r}"
        payload = json.loads(raw)
        assert payload["service"] == "echo-v1", payload

    def s8_sni_host_mismatch_421() -> None:
        status, _, _ = _https_request(
            pf,
            tls,
            "GET",
            "/",
            sni="auth.example.com",
            http_host="protected.example.com",
            headers={"x-ext-authz": "allow"},
        )
        assert status == 421, f"expected 421 Misdirected Request on SNI/Host mismatch, got {status}"

    def s8_https_protected_deny() -> None:
        status, headers, _ = _https_request(
            pf,
            tls,
            "GET",
            "/",
            sni="protected.example.com",
            http_host="protected.example.com",
        )
        assert status == 403, f"expected 403, got {status}"
        assert get_header_ci(headers, "x-ext-authz-check-result") == ["denied"], headers

    def s8_https_no_client_cert() -> None:
        status, _, raw = _https_request(
            pf,
            tls,
            "GET",
            "/",
            sni="protected.example.com",
            http_host="protected.example.com",
            headers={"x-ext-authz": "allow"},
            use_client_cert=False,
        )
        assert status == 200, f"expected 200, got {status}: {raw!r}"
        payload = json.loads(raw)
        received = "\n".join(get_header_ci(payload["headers"], "x-ext-authz-check-received"))
        assert "-----BEGIN%20CERTIFICATE-----" not in received, received
        assert extract_forwarded_cert_der(received) is None, received

    def s8_https_with_client_cert() -> None:
        status, _, raw = _https_request(
            pf,
            tls,
            "GET",
            "/",
            sni="protected.example.com",
            http_host="protected.example.com",
            headers={"x-ext-authz": "allow"},
            use_client_cert=True,
        )
        assert status == 200, f"expected 200, got {status}: {raw!r}"
        payload = json.loads(raw)
        received = "\n".join(get_header_ci(payload["headers"], "x-ext-authz-check-received"))
        expected_der = ssl.PEM_cert_to_DER_cert(tls.client_cert_pem)
        forwarded_der = extract_forwarded_cert_der(received)
        assert forwarded_der is not None, f"missing forwarded client certificate in {received!r}"
        assert forwarded_der == expected_der, (
            f"forwarded client cert SHA-256 mismatch: got {cert_sha256_hex(forwarded_der)}, "
            f"expected {cert_sha256_hex(expected_der)}"
        )
        assert cert_sha256_hex(forwarded_der) == cert_sha256_hex(expected_der)

    assert_eventually("Scenario 8 (HTTPS unprotected)", s8_https_auth_unprotected, timeout=45.0, interval=1.0)
    assert_eventually("Scenario 8 (SNI/Host 421)", s8_sni_host_mismatch_421, timeout=30.0, interval=0.5)
    assert_eventually("Scenario 8 (HTTPS protected deny)", s8_https_protected_deny, timeout=30.0, interval=0.5)
    assert_eventually("Scenario 8 (HTTPS no client cert)", s8_https_no_client_cert, timeout=30.0, interval=0.5)
    assert_eventually("Scenario 8 (HTTPS mTLS leaf cert forwarded)", s8_https_with_client_cert, timeout=30.0, interval=0.5)
    log("[PASS] Scenario 8: HTTPS SNI/421 protection & frontend mTLS leaf cert forwarding")


def _delete_namespaces(namespaces: list[str], verbose: bool) -> None:
    if not namespaces:
        return
    if verbose:
        print(f"==> Deleting created namespaces {', '.join(namespaces)}...", flush=True)
    _run_cmd(
        [
            "kubectl",
            "delete",
            "namespace",
            *namespaces,
            "--ignore-not-found",
            "--wait=true",
        ],
        check=False,
    )


def create_exclusive_namespaces(
    namespaces: tuple[str, ...] = E2E_NAMESPACES,
    *,
    verbose: bool = False,
) -> list[str]:
    """Create fresh e2e namespaces exclusively; roll back only newly created ones on error."""
    created: list[str] = []
    for ns in namespaces:
        try:
            _run_cmd(["kubectl", "create", "namespace", ns])
        except Exception:
            _delete_namespaces(created, verbose=verbose)
            raise
        created.append(ns)
    return created


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--ext-authz-image",
        default=DEFAULT_EXT_AUTHZ_IMAGE,
        help=f"Istio ext-authz test image (default: {DEFAULT_EXT_AUTHZ_IMAGE})",
    )
    parser.add_argument(
        "--echo-image",
        default=DEFAULT_ECHO_IMAGE,
        help=f"Echo backend image (default: {DEFAULT_ECHO_IMAGE})",
    )
    parser.add_argument(
        "--cleanup",
        action="store_true",
        help="Delete newly created test namespaces on success (left intact on failure for diagnostics)",
    )
    parser.add_argument("--verbose", action="store_true", help="Print step progress")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    with tempfile.TemporaryDirectory(prefix="minkgw-ext-authz-e2e-") as tmp:
        tmp_dir = pathlib.Path(tmp)
        tls = generate_tls_material(tmp_dir)
        manifest = render_manifests(
            ext_authz_image=args.ext_authz_image,
            echo_image=args.echo_image,
            tls=tls,
        )
        created_namespaces = create_exclusive_namespaces(verbose=args.verbose)
        if args.verbose:
            print("==> Applying ext-authz e2e smoke manifests...", flush=True)
        _run_cmd(["kubectl", "apply", "-f", "-"], input_text=json.dumps(manifest))

        gw_svc = _wait_for_cluster_state(args.verbose)
        with PortForwarder(APP_NS, gw_svc) as pf:
            _run_smoke_scenarios(pf, tls, args.verbose)

        if args.cleanup:
            _delete_namespaces(created_namespaces, verbose=args.verbose)

    print("All 8 ext-authz k3s e2e smoke scenarios passed!", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
