#!/usr/bin/env python3
"""Offline unit tests for tests/e2e/ha_upgrade_and_failover_e2e.py."""
from __future__ import annotations

import copy
import http.server
import json
import pathlib
import socketserver
import sys
import threading
import unittest
from unittest import mock

E2E_DIR = pathlib.Path(__file__).resolve().parent
if str(E2E_DIR) not in sys.path:
    sys.path.insert(0, str(E2E_DIR))

import ha_upgrade_and_failover_e2e as ha_u


def _sample_gate_inputs() -> dict:
    ctrl_img = "ghcr.io/minkgw/controller:0.6.0"
    dp_img = "ghcr.io/minkgw/dataplane:0.6.0"
    ctrl_dep = {
        "metadata": {"name": "minkgw-controller", "namespace": "minkgw", "generation": 3},
        "spec": {
            "replicas": 1,
            "template": {"spec": {"containers": [{"name": "controller", "image": ctrl_img}]}},
        },
        "status": {
            "observedGeneration": 3,
            "updatedReplicas": 1,
            "readyReplicas": 1,
            "availableReplicas": 1,
        },
    }
    dp_dep = {
        "metadata": {"name": "minkgw-upgrade-gw-abcd", "namespace": ha_u.APP_NS, "generation": 2},
        "spec": {
            "replicas": 2,
            "template": {"spec": {"containers": [{"name": "dataplane", "image": dp_img}]}},
        },
        "status": {
            "observedGeneration": 2,
            "updatedReplicas": 2,
            "readyReplicas": 2,
            "availableReplicas": 2,
        },
    }
    pods = [
        {
            "metadata": {"name": "minkgw-upgrade-gw-abcd-pod1", "namespace": ha_u.APP_NS},
            "spec": {"containers": [{"name": "dataplane", "image": dp_img}]},
            "status": {
                "podIP": "10.42.0.10",
                "containerStatuses": [{"name": "dataplane", "image": dp_img}],
            },
        },
        {
            "metadata": {"name": "minkgw-upgrade-gw-abcd-pod2", "namespace": ha_u.APP_NS},
            "spec": {"containers": [{"name": "dataplane", "image": dp_img}]},
            "status": {
                "podIP": "10.42.0.11",
                "containerStatuses": [{"name": "dataplane", "image": dp_img}],
            },
        },
    ]
    ess = [
        {
            "metadata": {
                "name": "minkgw-upgrade-gw-abcd-1234",
                "namespace": ha_u.APP_NS,
                "labels": {"kubernetes.io/service-name": "minkgw-upgrade-gw-abcd"},
            },
            "endpoints": [
                {
                    "addresses": ["10.42.0.10"],
                    "conditions": {"ready": True, "serving": True},
                    "targetRef": {"kind": "Pod", "namespace": ha_u.APP_NS, "name": "minkgw-upgrade-gw-abcd-pod1"},
                },
                {
                    "addresses": ["10.42.0.11"],
                    "conditions": {"ready": True},
                    "targetRef": {"kind": "Pod", "namespace": ha_u.APP_NS, "name": "minkgw-upgrade-gw-abcd-pod2"},
                },
            ],
        }
    ]
    return {
        "controller_deploy": ctrl_dep,
        "dataplane_deploys": [dp_dep],
        "dataplane_pods": pods,
        "endpoint_slices": ess,
        "expected_controller_image": ctrl_img,
        "expected_dataplane_image": dp_img,
        "expected_gateway_services": {"minkgw-upgrade-gw-abcd"},
    }


class UpgradeAndFailoverTests(unittest.TestCase):
    def test_render_manifests_shapes(self) -> None:
        m = ha_u.render_upgrade_manifests()
        self.assertEqual(m["kind"], "List")
        kinds = {item["kind"]: item for item in m["items"]}
        self.assertIn("Deployment", kinds)
        self.assertIn("Service", kinds)
        self.assertIn("Gateway", kinds)
        self.assertIn("HTTPRoute", kinds)
        self.assertEqual(kinds["Deployment"]["metadata"]["namespace"], ha_u.APP_NS)
        self.assertEqual(kinds["Gateway"]["spec"]["gatewayClassName"], ha_u.GATEWAY_CLASS)
        self.assertEqual(kinds["HTTPRoute"]["spec"]["rules"][0]["matches"][0]["path"]["value"], "/")

        post = ha_u.render_post_failover_manifests()
        self.assertEqual(post["kind"], "HTTPRoute")
        self.assertEqual(post["metadata"]["name"], ha_u.POST_FAILOVER_ROUTE_NAME)
        post_rule = post["spec"]["rules"][0]
        self.assertEqual(post_rule["matches"][0]["path"]["value"], "/post-failover")
        self.assertEqual(
            post_rule["filters"],
            [
                {
                    "type": "ResponseHeaderModifier",
                    "responseHeaderModifier": {
                        "set": [
                            {
                                "name": ha_u.POST_FAILOVER_HEADER_NAME,
                                "value": ha_u.POST_FAILOVER_HEADER_VALUE,
                            }
                        ]
                    },
                }
            ],
        )

    def test_verify_completion_gate_pass_and_failure_modes(self) -> None:
        base = _sample_gate_inputs()
        self.assertEqual(ha_u.verify_completion_gate(**base), [])

        # Missing ready replicas on dataplane Deployment fails gate
        unready = copy.deepcopy(base)
        unready["dataplane_deploys"][0]["status"]["readyReplicas"] = 1
        errs = ha_u.verify_completion_gate(**unready)
        self.assertTrue(any("readyReplicas (1) != desired (2)" in e for e in errs), errs)

        # Stale controller image fails gate
        bad_ctrl = copy.deepcopy(base)
        bad_ctrl["controller_deploy"]["spec"]["template"]["spec"]["containers"][0]["image"] = "old:0.5.0"
        errs = ha_u.verify_completion_gate(**bad_ctrl)
        self.assertTrue(any("controller Deployment container controller image" in e for e in errs), errs)

        # Active draining (ready=False, serving=True) old 0.5.0 pod still fails gate (matching rollout.rs)
        draining_old = copy.deepcopy(base)
        old_pod = {
            "metadata": {"name": "minkgw-upgrade-gw-abcd-old", "namespace": ha_u.APP_NS},
            "spec": {"containers": [{"name": "dataplane", "image": "ghcr.io/minkgw/dataplane:0.5.0"}]},
            "status": {
                "podIP": "10.42.0.9",
                "containerStatuses": [{"name": "dataplane", "image": "ghcr.io/minkgw/dataplane:0.5.0"}],
            },
        }
        draining_old["dataplane_pods"].append(old_pod)
        draining_old["endpoint_slices"][0]["endpoints"].append(
            {
                "addresses": ["10.42.0.9"],
                "conditions": {"ready": False, "serving": True},
                "targetRef": {"kind": "Pod", "namespace": ha_u.APP_NS, "name": "minkgw-upgrade-gw-abcd-old"},
            }
        )
        errs = ha_u.verify_completion_gate(**draining_old)
        self.assertTrue(any("active endpoint pod" in e and "0.5.0" in e for e in errs), errs)

        # Endpoint explicitly ready=False and serving=False is inactive (ignored once removed from pods)
        inactive_ep = copy.deepcopy(base)
        inactive_ep["endpoint_slices"][0]["endpoints"].append(
            {
                "addresses": ["10.42.0.99"],
                "conditions": {"ready": False, "serving": False},
                "targetRef": {"kind": "Pod", "namespace": ha_u.APP_NS, "name": "gone-pod"},
            }
        )
        self.assertEqual(ha_u.verify_completion_gate(**inactive_ep), [])

        # Missing EndpointSlice for expected Gateway service fails gate
        no_es = copy.deepcopy(base)
        no_es["endpoint_slices"] = []
        errs = ha_u.verify_completion_gate(**no_es)
        self.assertTrue(any("0 active EndpointSlice endpoints" in e for e in errs), errs)

    def test_parse_controller_is_leader_and_prometheus_gauge(self) -> None:
        text_leader = """\
# HELP minkgw_controller_is_leader Whether this controller holds the leader lease.
# TYPE minkgw_controller_is_leader gauge
minkgw_controller_is_leader 1
config_last_update_timestamp 1765180000
"""
        self.assertEqual(ha_u.parse_controller_is_leader(text_leader), 1)
        self.assertEqual(ha_u.parse_prometheus_gauge(text_leader, "config_last_update_timestamp"), 1765180000.0)

        text_standby = 'minkgw_controller_is_leader{instance="pod-2"} 0.0\n'
        self.assertEqual(ha_u.parse_controller_is_leader(text_standby), 0)

        with self.assertRaises(ValueError):
            ha_u.parse_controller_is_leader("# only comments\nother_metric 1\n")
        with self.assertRaises(ValueError):
            ha_u.parse_controller_is_leader("minkgw_controller_is_leader 2\n")

    def test_manager_owns_spec_replicas(self) -> None:
        meta_owned = {
            "managedFields": [
                {
                    "manager": "minkgw-provisioner",
                    "operation": "Apply",
                    "fieldsV1": {"f:spec": {"f:replicas": {}, "f:template": {}}},
                }
            ]
        }
        self.assertTrue(ha_u.manager_owns_spec_replicas(meta_owned, "minkgw-provisioner"))
        self.assertFalse(ha_u.manager_owns_spec_replicas(meta_owned, "kubectl-scale"))

        # Subresource entries (like /scale) do not count as root spec.replicas ownership
        meta_subresource = {
            "managedFields": [
                {
                    "manager": "minkgw-provisioner",
                    "operation": "Update",
                    "subresource": "scale",
                    "fieldsV1": {"f:spec": {"f:replicas": {}}},
                }
            ]
        }
        self.assertFalse(ha_u.manager_owns_spec_replicas(meta_subresource, "minkgw-provisioner"))
        self.assertFalse(ha_u.manager_owns_spec_replicas({}, "minkgw-provisioner"))

    def test_compute_max_continuous_outage(self) -> None:
        self.assertEqual(ha_u.compute_max_continuous_outage([]), 0.0)
        self.assertEqual(ha_u.compute_max_continuous_outage([(1.0, True), (2.0, True)]), 0.0)
        samples = [
            (1.0, True),
            (2.0, False),
            (3.5, False),
            (4.25, True),
            (5.0, False),
            (5.5, True),
        ]
        self.assertAlmostEqual(ha_u.compute_max_continuous_outage(samples), 2.25)
        # Trailing failures without recovery
        self.assertAlmostEqual(
            ha_u.compute_max_continuous_outage([(1.0, True), (2.0, False), (5.0, False)]),
            3.0,
        )

    def test_load_runner_and_readyz_poller_against_local_http(self) -> None:
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/readyz":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"ok")
                    return
                body = json.dumps({"service": ha_u.BACKEND_NAME}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, _format: str, *_args: object) -> None:
                pass

        with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler) as srv:
            srv.daemon_threads = True
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                runner = ha_u.TimestampedClusterIpLoadRunner(
                    "127.0.0.1",
                    port=port,
                    workers=2,
                    interval_ms=10.0,
                )
                poller = ha_u.ReadyzPoller(
                    [("pod-1", "127.0.0.1")],
                    port=port,
                    interval_secs=0.02,
                )
                poller.start()
                runner.start()
                runner._stop_event.wait(0.2)
                stats = runner.stop()
                r_stats = poller.stop()
                self.assertGreaterEqual(stats.total, 5)
                self.assertEqual(stats.failed, 0)
                self.assertEqual(stats.max_continuous_outage_secs, 0.0)
                self.assertGreaterEqual(r_stats.total_polls, 3)
                self.assertEqual(r_stats.non_200_polls, 0)
                self.assertEqual(r_stats.max_dip_secs, 0.0)
            finally:
                srv.shutdown()

    def test_get_dataplane_deployment_requests_managed_fields(self) -> None:
        fake_dep = {"metadata": {"name": "minkgw-upgrade-gw-abcd", "managedFields": []}}
        with mock.patch.object(ha_u, "_kubectl_json", return_value={"items": [fake_dep]}) as m:
            dep = ha_u._get_dataplane_deployment()
        self.assertEqual(dep, fake_dep)
        called_args = m.call_args[0][0]
        self.assertIn("--show-managed-fields", called_args)

    def test_readyz_poller_skip_terminating_handles_termination_race(self) -> None:
        status_code = {"val": 200}
        terminating = {"pod-term": False, "pod-live": False}

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                code = status_code["val"]
                self.send_response(code)
                self.end_headers()
                self.wfile.write(b"ok" if code == 200 else b"unready")

            def log_message(self, _format: str, *_args: object) -> None:
                pass

        with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler) as srv:
            srv.daemon_threads = True
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                # 1. Flip pod-term to 503 AND terminating=True mid-flight -> discarded, pod retired.
                poller = ha_u.ReadyzPoller(
                    [("pod-term", "127.0.0.1")],
                    port=port,
                    interval_secs=0.02,
                    skip_terminating=True,
                    is_pod_terminating=lambda name: terminating.get(name, False),
                )
                poller.start()
                poller._stop_event.wait(0.08)
                terminating["pod-term"] = True
                status_code["val"] = 503
                poller._stop_event.wait(0.08)
                stats = poller.stop()
                self.assertGreaterEqual(stats.total_polls, 1)
                self.assertEqual(stats.non_200_polls, 0)

                # 2. Genuine 503 dip while is_pod_terminating=False IS recorded.
                status_code["val"] = 503
                poller_live = ha_u.ReadyzPoller(
                    [("pod-live", "127.0.0.1")],
                    port=port,
                    interval_secs=0.02,
                    skip_terminating=True,
                    is_pod_terminating=lambda _name: False,
                )
                poller_live.start()
                poller_live._stop_event.wait(0.1)
                live_stats = poller_live.stop()
                self.assertGreaterEqual(live_stats.total_polls, 2)
                self.assertEqual(live_stats.non_200_polls, live_stats.total_polls)
            finally:
                srv.shutdown()

    def test_wait_clusterip_settled_retries_until_consecutive_ok(self) -> None:
        calls = {"n": 0}
        body = json.dumps({"service": ha_u.BACKEND_NAME}).encode("utf-8")

        def fake_get(_ip: str, _path: str) -> tuple[int, dict[str, str], bytes]:
            calls["n"] += 1
            if calls["n"] == 1:
                raise TimeoutError("stale iptables endpoint")
            return 200, {}, body

        with (
            mock.patch.object(ha_u, "_http_gateway_get", side_effect=fake_get),
            mock.patch.object(ha_u.time, "sleep"),
        ):
            ha_u._wait_clusterip_settled("10.43.0.10", consecutive_ok=3, settle_secs=1.0, timeout=5.0)
        self.assertEqual(calls["n"], 4)

    def test_parse_args_and_cli_flags(self) -> None:
        args = ha_u.parse_args(
            [
                "--target-chart",
                "/tmp/minkgw.tgz",
                "--expected-controller-image",
                "ghcr.io/minkgw/controller:0.6.0",
                "--expected-dataplane-image",
                "ghcr.io/minkgw/dataplane:0.6.0",
                "--target-helm-set",
                "dataplane.service.type=ClusterIP",
                "--target-helm-set",
                "dataplane.threads=1",
                "--verbose",
            ]
        )
        self.assertEqual(args.target_chart, "/tmp/minkgw.tgz")
        self.assertEqual(
            args.target_helm_set,
            ["dataplane.service.type=ClusterIP", "dataplane.threads=1"],
        )
        self.assertEqual(args.baseline_version, "0.5.0")
        self.assertEqual(args.idle_seconds, 125.0)
        self.assertEqual(args.max_upgrade_readyz_dip_secs, 25.0)
        self.assertTrue(args.verbose)


if __name__ == "__main__":
    unittest.main()
