#!/usr/bin/env python3
"""Offline unit tests for tests/e2e/ext_authz_smoke.py."""
from __future__ import annotations

import pathlib
import socket
import subprocess
import sys
import tempfile
import threading
import unittest

E2E_DIR = pathlib.Path(__file__).resolve().parent
if str(E2E_DIR) not in sys.path:
    sys.path.insert(0, str(E2E_DIR))

import ext_authz_smoke as smoke


def _collect_external_auth_filters(obj: object) -> list[dict]:
    found: list[dict] = []
    if isinstance(obj, dict):
        if obj.get("type") == "ExternalAuth" and isinstance(obj.get("externalAuth"), dict):
            found.append(obj["externalAuth"])
        for value in obj.values():
            found.extend(_collect_external_auth_filters(value))
    elif isinstance(obj, list):
        for item in obj:
            found.extend(_collect_external_auth_filters(item))
    return found


class ExtAuthzSmokeUnitTests(unittest.TestCase):
    def test_generate_tls_material_validates_with_openssl(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = pathlib.Path(tmp)
            tls = smoke.generate_tls_material(tmp_dir)

            ca_path = tmp_dir / "ca.crt"
            srv_path = tmp_dir / "server.crt"
            cli_path = tmp_dir / "client.crt"

            verify_srv = subprocess.run(
                ["openssl", "verify", "-CAfile", str(ca_path), str(srv_path)],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(verify_srv.returncode, 0, verify_srv.stderr)

            verify_cli = subprocess.run(
                ["openssl", "verify", "-CAfile", str(ca_path), str(cli_path)],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(verify_cli.returncode, 0, verify_cli.stderr)

            ca_text = subprocess.run(
                ["openssl", "x509", "-in", str(ca_path), "-noout", "-text"],
                text=True,
                capture_output=True,
                check=True,
            ).stdout
            self.assertIn("CA:TRUE", ca_text)

            srv_text = subprocess.run(
                ["openssl", "x509", "-in", str(srv_path), "-noout", "-text"],
                text=True,
                capture_output=True,
                check=True,
            ).stdout
            self.assertIn("DNS:auth.example.com", srv_text)
            self.assertIn("DNS:protected.example.com", srv_text)
            self.assertIn("TLS Web Server Authentication", srv_text)

            cli_text = subprocess.run(
                ["openssl", "x509", "-in", str(cli_path), "-noout", "-text"],
                text=True,
                capture_output=True,
                check=True,
            ).stdout
            self.assertIn("TLS Web Client Authentication", cli_text)

    def test_render_manifests_satisfies_cel_and_topology_requirements(self) -> None:
        self.assertEqual(smoke.CONTROLLER_NAME, "github.com/minkgw/minkgw")
        with tempfile.TemporaryDirectory() as tmp:
            tls = smoke.generate_tls_material(pathlib.Path(tmp))
            manifest = smoke.render_manifests(tls=tls)

        self.assertEqual(manifest["apiVersion"], "v1")
        self.assertEqual(manifest["kind"], "List")
        items = manifest["items"]

        # Every GRPC ExternalAuth filter across Gateway, ListenerSet, and HTTPRoutes
        # must include the `grpc` key to satisfy Gateway API v1.7.0 CEL rules.
        auth_filters = _collect_external_auth_filters(manifest)
        self.assertEqual(len(auth_filters), 8)
        for filt in auth_filters:
            self.assertEqual(filt["protocol"], "GRPC")
            self.assertIn("grpc", filt)
            self.assertEqual(filt["backendRef"]["port"], 9000)

        by_key = {
            (i["kind"], i["metadata"].get("namespace"), i["metadata"]["name"]): i for i in items
        }

        ext_dep = by_key[("Deployment", smoke.AUTH_NS, "ext-authz")]
        self.assertEqual(
            ext_dep["spec"]["template"]["spec"]["containers"][0]["image"],
            "registry.istio.io/testing/ext-authz:latest",
        )

        for echo_name in ("echo-v1", "echo-v2"):
            echo_dep = by_key[("Deployment", smoke.APP_NS, echo_name)]
            self.assertEqual(
                echo_dep["spec"]["template"]["spec"]["containers"][0]["image"],
                "registry.k8s.io/gateway-api/conformance/echo-basic:v0.2.0",
            )

        gw = by_key[("Gateway", smoke.APP_NS, smoke.GATEWAY_NAME)]
        self.assertEqual(gw["spec"]["allowedListeners"]["namespaces"]["from"], "Same")
        self.assertEqual(
            gw["spec"]["tls"]["frontend"]["default"]["validation"]["mode"],
            "AllowInsecureFallback",
        )

        grant = by_key[("ReferenceGrant", smoke.AUTH_NS, "allow-ext-authz-e2e")]
        self.assertEqual(grant["apiVersion"], "gateway.networking.k8s.io/v1beta1")
        from_kinds = {entry["kind"] for entry in grant["spec"]["from"]}
        self.assertEqual(from_kinds, {"Gateway", "ListenerSet", "HTTPRoute"})

        # Denied namespace must contain the Service and intentionally zero ReferenceGrants.
        self.assertIn(("Service", smoke.DENIED_NS, "ext-authz"), by_key)
        denied_grants = [
            i
            for i in items
            if i["kind"] == "ReferenceGrant" and i["metadata"].get("namespace") == smoke.DENIED_NS
        ]
        self.assertEqual(denied_grants, [])

    def test_send_chunked_request_normal_and_early_413_close(self) -> None:
        # 1. Normal chunked POST without Content-Length
        received_requests: list[bytes] = []

        def serve_ok(srv_sock: socket.socket) -> None:
            conn, _ = srv_sock.accept()
            with conn:
                buf = bytearray()
                while b"0\r\n\r\n" not in buf:
                    data = conn.recv(4096)
                    if not data:
                        break
                    buf.extend(data)
                received_requests.append(bytes(buf))
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nX-Test-Echo: yes\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                )

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            port = srv.getsockname()[1]
            t = threading.Thread(target=serve_ok, args=(srv,), daemon=True)
            t.start()
            status, hdrs, body = smoke.send_chunked_request(
                "127.0.0.1",
                port,
                "/body-auth",
                http_host="unprotected.example.com",
                headers={"x-ext-authz": "allow"},
                chunks=[b"hello-", b"world"],
            )
            t.join(timeout=5.0)

        self.assertEqual(status, 200)
        self.assertEqual(smoke.get_header_ci(hdrs, "x-test-echo"), ["yes"])
        self.assertEqual(body, b"ok")
        req_text = received_requests[0].decode("ascii")
        self.assertIn("Transfer-Encoding: chunked\r\n", req_text)
        self.assertNotIn("Content-Length:", req_text)
        self.assertIn("6\r\nhello-\r\n5\r\nworld\r\n0\r\n\r\n", req_text)

        # 2. Early 413 + immediate close before client finishes sending huge chunks
        def serve_early_413(srv_sock: socket.socket) -> None:
            conn, _ = srv_sock.accept()
            with conn:
                conn.recv(4096)
                conn.sendall(
                    b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 9\r\nConnection: close\r\n\r\ntoo large"
                )

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            port = srv.getsockname()[1]
            t = threading.Thread(target=serve_early_413, args=(srv,), daemon=True)
            t.start()
            status, _, body = smoke.send_chunked_request(
                "127.0.0.1",
                port,
                "/body-auth",
                http_host="unprotected.example.com",
                headers={"x-ext-authz": "allow"},
                chunks=[b"x" * 65536] * 16,
            )
            t.join(timeout=5.0)

        self.assertEqual(status, 413)
        self.assertEqual(body, b"too large")

    def test_condition_header_and_eventually_helpers(self) -> None:
        conds = [
            {"type": "Accepted", "status": "True", "reason": "Accepted"},
            {"type": "ResolvedRefs", "status": "False", "reason": "RefNotPermitted"},
        ]
        self.assertEqual(smoke.condition_status(conds, "Accepted"), ("True", "Accepted"))
        self.assertEqual(smoke.condition_status(conds, "ResolvedRefs"), ("False", "RefNotPermitted"))
        self.assertEqual(smoke.condition_status(conds, "Missing"), (None, None))

        hdrs = {"X-Ext-Authz-Check-Result": ["allowed"], "x-ext-authz-check-result": ["extra"]}
        self.assertEqual(
            smoke.get_header_ci(hdrs, "x-ext-authz-check-result"),
            ["allowed", "extra"],
        )

        attempts = {"n": 0}

        def flaky() -> str:
            attempts["n"] += 1
            if attempts["n"] < 3:
                raise AssertionError("not ready yet")
            return "ready"

        self.assertEqual(smoke.assert_eventually("flaky check", flaky, timeout=2.0, interval=0.01), "ready")
        with self.assertRaises(AssertionError):
            smoke.assert_eventually(
                "always fails",
                lambda: (_ for _ in ()).throw(AssertionError("still failing")),
                timeout=0.05,
                interval=0.01,
            )


if __name__ == "__main__":
    unittest.main()
