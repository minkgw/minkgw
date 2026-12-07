#!/usr/bin/env python3
"""Offline unit tests for tests/e2e/ha_dataplane_smoke.py."""
from __future__ import annotations

import copy
import http.server
import json
import pathlib
import socketserver
import subprocess
import sys
import threading
import unittest
from unittest import mock

E2E_DIR = pathlib.Path(__file__).resolve().parent
if str(E2E_DIR) not in sys.path:
    sys.path.insert(0, str(E2E_DIR))

import ha_dataplane_smoke as ha_smoke


def _sample_phase2_objects() -> tuple[dict, dict, dict]:
    deployment = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "minkgw-ha-gw-1234", "namespace": ha_smoke.APP_NS},
        "spec": {
            "replicas": 2,
            "strategy": {
                "type": "RollingUpdate",
                "rollingUpdate": {"maxSurge": 1, "maxUnavailable": 0},
            },
            "template": {
                "spec": {
                    "terminationGracePeriodSeconds": 35,
                    "topologySpreadConstraints": [
                        {
                            "topologyKey": "topology.kubernetes.io/zone",
                            "maxSkew": 1,
                            "whenUnsatisfiable": "ScheduleAnyway",
                        },
                        {
                            "topologyKey": "kubernetes.io/hostname",
                            "maxSkew": 1,
                            "whenUnsatisfiable": "ScheduleAnyway",
                        },
                    ],
                    "containers": [
                        {
                            "name": "dataplane",
                            "lifecycle": {"preStop": {"sleep": {"seconds": 5}}},
                            "env": [
                                {"name": "MINKGW_DRAIN_SECONDS", "value": "25"},
                            ],
                        }
                    ],
                }
            },
        },
    }
    pdb = {
        "apiVersion": "policy/v1",
        "kind": "PodDisruptionBudget",
        "metadata": {"name": "minkgw-ha-gw-1234", "namespace": ha_smoke.APP_NS},
        "spec": {"maxUnavailable": 1},
    }
    service = {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": "minkgw-ha-gw-1234", "namespace": ha_smoke.APP_NS},
        "spec": {"clusterIP": "10.43.10.20"},
    }
    return deployment, pdb, service


class HaDataplaneSmokeUnitTests(unittest.TestCase):
    def test_render_manifests_structure(self) -> None:
        manifest = ha_smoke.render_manifests()
        self.assertEqual(manifest["apiVersion"], "v1")
        self.assertEqual(manifest["kind"], "List")
        items = manifest["items"]
        self.assertEqual([i for i in items if i.get("kind") == "Namespace"], [])
        by_kind = {i["kind"]: i for i in items}
        self.assertEqual(set(by_kind), {"Deployment", "Service", "Gateway", "HTTPRoute"})

        dep = by_kind["Deployment"]
        self.assertEqual(dep["metadata"]["namespace"], ha_smoke.APP_NS)
        self.assertEqual(dep["spec"]["replicas"], 2)

        gw = by_kind["Gateway"]
        self.assertEqual(gw["metadata"]["name"], ha_smoke.GATEWAY_NAME)
        self.assertEqual(gw["spec"]["gatewayClassName"], ha_smoke.GATEWAY_CLASS)
        self.assertEqual(gw["spec"]["listeners"][0]["hostname"], ha_smoke.GATEWAY_HOST)

        route = by_kind["HTTPRoute"]
        self.assertEqual(route["spec"]["parentRefs"][0]["name"], ha_smoke.GATEWAY_NAME)
        self.assertEqual(route["spec"]["hostnames"], [ha_smoke.GATEWAY_HOST])

    def test_verify_phase2_objects_valid_and_negative_cases(self) -> None:
        dep, pdb, svc = _sample_phase2_objects()
        ha_smoke.verify_phase2_objects(dep, pdb, svc, "10.43.10.20")

        bad_ip = copy.deepcopy(svc)
        bad_ip["spec"]["clusterIP"] = "10.43.10.99"
        with self.assertRaises(AssertionError):
            ha_smoke.verify_phase2_objects(dep, pdb, bad_ip, "10.43.10.20")

        no_prestop = copy.deepcopy(dep)
        del no_prestop["spec"]["template"]["spec"]["containers"][0]["lifecycle"]
        with self.assertRaises(AssertionError):
            ha_smoke.verify_phase2_objects(no_prestop, pdb, svc, "10.43.10.20")

        bad_grace = copy.deepcopy(dep)
        bad_grace["spec"]["template"]["spec"]["terminationGracePeriodSeconds"] = 30
        with self.assertRaises(AssertionError):
            ha_smoke.verify_phase2_objects(bad_grace, pdb, svc, "10.43.10.20")

        bad_drain = copy.deepcopy(dep)
        bad_drain["spec"]["template"]["spec"]["containers"][0]["env"] = [
            {"name": "MINKGW_DRAIN_SECONDS", "value": "0"}
        ]
        with self.assertRaises(AssertionError):
            ha_smoke.verify_phase2_objects(bad_drain, pdb, svc, "10.43.10.20")

        missing_zone_spread = copy.deepcopy(dep)
        missing_zone_spread["spec"]["template"]["spec"]["topologySpreadConstraints"] = [
            {
                "topologyKey": "kubernetes.io/hostname",
                "maxSkew": 1,
                "whenUnsatisfiable": "ScheduleAnyway",
            }
        ]
        with self.assertRaises(AssertionError):
            ha_smoke.verify_phase2_objects(missing_zone_spread, pdb, svc, "10.43.10.20")

        bad_pdb_min = copy.deepcopy(pdb)
        bad_pdb_min["spec"]["minAvailable"] = 1
        with self.assertRaises(AssertionError):
            ha_smoke.verify_phase2_objects(dep, bad_pdb_min, svc, "10.43.10.20")

        bad_pdb_max = copy.deepcopy(pdb)
        bad_pdb_max["spec"]["maxUnavailable"] = 2
        with self.assertRaises(AssertionError):
            ha_smoke.verify_phase2_objects(dep, bad_pdb_max, svc, "10.43.10.20")

    def test_cluster_ip_load_runner_counts_successes_and_failures(self) -> None:
        fail_state = {"fail": False}

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if fail_state["fail"]:
                    self.send_response(503)
                    self.end_headers()
                    self.wfile.write(b"unavailable")
                    return
                body = json.dumps({"service": ha_smoke.BACKEND_NAME}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                return

        class ThreadingServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True

        server = ThreadingServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            runner = ha_smoke.ClusterIpLoadRunner("127.0.0.1", port, workers=2, interval_ms=5.0)
            runner.start()
            import time

            time.sleep(0.25)
            stats_ok = runner.stop()
            self.assertGreater(stats_ok.total, 0)
            self.assertEqual(stats_ok.succeeded, stats_ok.total)
            self.assertEqual(stats_ok.failed, 0)
            self.assertEqual(stats_ok.error_samples, [])

            fail_state["fail"] = True
            runner_err = ha_smoke.ClusterIpLoadRunner("127.0.0.1", port, workers=2, interval_ms=5.0)
            runner_err.start()
            time.sleep(0.2)
            stats_err = runner_err.stop()
            self.assertGreater(stats_err.total, 0)
            self.assertGreater(stats_err.failed, 0)
            self.assertEqual(stats_err.succeeded, 0)
            self.assertTrue(any("HTTP 503" in s for s in stats_err.error_samples))
        finally:
            server.shutdown()
            server.server_close()

    def test_existing_namespace_aborts_before_apply_and_rolls_back(self) -> None:
        calls: list[list[str]] = []

        def fake_run(cmd: list[str], *, input_text=None, check=True):
            calls.append(cmd)
            if cmd[:3] == ["kubectl", "create", "namespace"]:
                raise RuntimeError("namespaces \"ha-dataplane-e2e\" already exists")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with mock.patch.object(ha_smoke, "_run_cmd", side_effect=fake_run):
            with self.assertRaises(RuntimeError):
                ha_smoke.create_exclusive_namespaces()

        self.assertEqual(calls, [["kubectl", "create", "namespace", ha_smoke.APP_NS]])


if __name__ == "__main__":
    unittest.main()
