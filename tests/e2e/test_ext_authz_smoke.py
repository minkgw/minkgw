#!/usr/bin/env python3
"""Offline unit tests for tests/e2e/ext_authz_smoke.py."""
from __future__ import annotations

import os
import pathlib
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse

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
        self.assertTrue(
            smoke.DEFAULT_EXT_AUTHZ_IMAGE.startswith("registry.istio.io/testing/ext-authz@sha256:"),
            smoke.DEFAULT_EXT_AUTHZ_IMAGE,
        )
        with tempfile.TemporaryDirectory() as tmp:
            tls = smoke.generate_tls_material(pathlib.Path(tmp))
            manifest = smoke.render_manifests(tls=tls)
            custom_manifest = smoke.render_manifests(
                ext_authz_image="example.com/custom-ext-authz:v1",
                tls=tls,
            )

        self.assertEqual(manifest["apiVersion"], "v1")
        self.assertEqual(manifest["kind"], "List")
        items = manifest["items"]
        self.assertEqual([i for i in items if i.get("kind") == "Namespace"], [])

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
            smoke.DEFAULT_EXT_AUTHZ_IMAGE,
        )
        custom_by_key = {
            (i["kind"], i["metadata"].get("namespace"), i["metadata"]["name"]): i
            for i in custom_manifest["items"]
        }
        self.assertEqual(
            custom_by_key[("Deployment", smoke.AUTH_NS, "ext-authz")]["spec"]["template"]["spec"]["containers"][0]["image"],
            "example.com/custom-ext-authz:v1",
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

    def test_existing_namespace_aborts_before_apply_and_never_deletes_preexisting(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = pathlib.Path(tmp)
            log_path = tmp_dir / "kubectl.log"
            fake_kubectl = tmp_dir / "kubectl"
            fake_kubectl.write_text(
                "#!/usr/bin/env python3\n"
                "import os, pathlib, sys\n"
                "log_path = pathlib.Path(os.environ['KUBECTL_LOG'])\n"
                "with log_path.open('a', encoding='utf-8') as fh:\n"
                "    fh.write(' '.join(sys.argv[1:]) + '\\n')\n"
                "args = sys.argv[1:]\n"
                "if args[:2] == ['create', 'namespace'] and args[2] == 'ext-authz-system':\n"
                "    sys.stderr.write('Error from server (AlreadyExists): namespaces \"ext-authz-system\" already exists\\n')\n"
                "    raise SystemExit(1)\n"
                "raise SystemExit(0)\n",
                encoding="utf-8",
            )
            fake_kubectl.chmod(fake_kubectl.stat().st_mode | stat.S_IXUSR)

            env = dict(os.environ)
            env["PATH"] = f"{tmp_dir}:{env['PATH']}"
            env["KUBECTL_LOG"] = str(log_path)

            proc = subprocess.run(
                [sys.executable, "-W", "error", str(E2E_DIR / "ext_authz_smoke.py"), "--cleanup"],
                env=env,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("AlreadyExists", proc.stdout + proc.stderr)

            calls = log_path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(
                calls,
                [
                    "create namespace ext-authz-e2e",
                    "create namespace ext-authz-system",
                    "delete namespace ext-authz-e2e --ignore-not-found --wait=true",
                ],
            )
            self.assertFalse(any(line.startswith("apply") for line in calls), calls)
            self.assertFalse(
                any(
                    line.startswith("delete")
                    and ("ext-authz-system" in line or "ext-authz-denied" in line)
                    for line in calls
                ),
                calls,
            )

    def test_extract_forwarded_cert_der_matches_leaf_and_rejects_other_certs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tls = smoke.generate_tls_material(pathlib.Path(tmp))

        def mk_dump(pem: str) -> str:
            escaped = urllib.parse.quote(pem, safe="")
            return (
                'source:{address:{socket_address:{address:"127.0.0.1" port_value:443}} '
                f'certificate:"{escaped}"}}'
            )

        expected_der = ssl.PEM_cert_to_DER_cert(tls.client_cert_pem)
        forwarded_der = smoke.extract_forwarded_cert_der(mk_dump(tls.client_cert_pem))
        self.assertEqual(forwarded_der, expected_der)
        self.assertEqual(
            smoke.cert_sha256_hex(forwarded_der),
            smoke.cert_sha256_hex(expected_der),
        )

        # CA cert and server cert must decode cleanly but fail exact leaf DER/SHA-256 comparison.
        for wrong_pem in (tls.ca_cert_pem, tls.server_cert_pem):
            wrong_der = smoke.extract_forwarded_cert_der(mk_dump(wrong_pem))
            self.assertIsNotNone(wrong_der)
            self.assertNotEqual(wrong_der, expected_der)
            self.assertNotEqual(
                smoke.cert_sha256_hex(wrong_der),
                smoke.cert_sha256_hex(expected_der),
            )

        # Absent certificate attribute -> None
        self.assertIsNone(
            smoke.extract_forwarded_cert_der('source:{address:{socket_address:{address:"127.0.0.1"}}}')
        )


if __name__ == "__main__":
    unittest.main()
