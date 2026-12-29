#!/usr/bin/env python3
"""Offline unit tests for tests/e2e/flux_namespace_move_e2e.py."""
from __future__ import annotations

import copy
import pathlib
import subprocess
import sys
import unittest
from typing import Any
from unittest import mock

E2E_DIR = pathlib.Path(__file__).resolve().parent
if str(E2E_DIR) not in sys.path:
    sys.path.insert(0, str(E2E_DIR))

import flux_namespace_move_e2e as flux

OLD, MOVED, REPLACED = flux.PLACEMENTS


def _helmrelease(namespace: str, *, ready: str = "True", observed: int = 2) -> dict[str, Any]:
    return {
        "metadata": {"namespace": namespace, "name": flux.RELEASE, "generation": 2},
        "status": {
            "conditions": [{"type": "Ready", "status": ready, "reason": "Test", "observedGeneration": observed}]
        },
    }


def _controller(namespace: str, available: int = 1) -> dict[str, Any]:
    return {"metadata": {"namespace": namespace}, "status": {"availableReplicas": available}}


class RevisionTest(unittest.TestCase):
    def _helmrelease(self, placement: flux.Placement) -> tuple[dict[str, Any], list[str]]:
        items = flux.render_revision(placement, registry="r:5000", chart_version="1.2.3", values={"a": 1})["items"]
        kinds = [i["kind"] for i in items]
        return items[kinds.index("HelmRelease")], kinds

    def test_first_move_only_changes_the_target_namespace(self) -> None:
        old, _ = self._helmrelease(OLD)
        moved, _ = self._helmrelease(MOVED)
        self.assertEqual(old["metadata"], moved["metadata"])
        expected = copy.deepcopy(old["spec"])
        expected["targetNamespace"] = MOVED.target_ns
        self.assertNotEqual(old["spec"], expected)
        self.assertEqual(moved["spec"], expected)

    def test_second_move_replaces_the_helmrelease(self) -> None:
        moved, moved_kinds = self._helmrelease(MOVED)
        replaced, kinds = self._helmrelease(REPLACED)
        self.assertNotEqual(moved["metadata"]["namespace"], replaced["metadata"]["namespace"])
        self.assertNotIn("Namespace", moved_kinds)
        self.assertIn("Namespace", kinds)

    def test_replaced_helmrelease_is_pruned(self) -> None:
        sync = flux.render_flux_sync("r:5000")["items"]
        self.assertIs(sync[1]["spec"]["prune"], True)


class SingleInstallTest(unittest.TestCase):
    def _check(self, helmreleases: list[dict[str, Any]], controllers: list[dict[str, Any]]) -> None:
        flux.check_single_install(MOVED, helmreleases=helmreleases, controllers=controllers)

    def test_accepts_one_ready_install(self) -> None:
        self._check([_helmrelease(flux.FLUX_NS)], [_controller(MOVED.target_ns)])

    def test_rejects_leftovers_and_unfinished_installs(self) -> None:
        release, controller = _helmrelease(flux.FLUX_NS), _controller(MOVED.target_ns)
        for name, releases, controllers in (
            ("old controller left behind", [release], [_controller(OLD.target_ns), controller]),
            ("no controller", [release], []),
            ("controller in the wrong namespace", [release], [_controller(OLD.target_ns)]),
            ("controller not available", [release], [_controller(MOVED.target_ns, 0)]),
            ("old HelmRelease left behind", [release, _helmrelease("minkgw-c")], [controller]),
            ("no HelmRelease", [], [controller]),
            ("HelmRelease not ready", [_helmrelease(flux.FLUX_NS, ready="False")], [controller]),
            ("Ready is of the revision before", [_helmrelease(flux.FLUX_NS, observed=1)], [controller]),
        ):
            with self.subTest(name), self.assertRaises(AssertionError):
                self._check(releases, controllers)


class PreflightTest(unittest.TestCase):
    """The suite prunes objects, so it must not write to a cluster that is in use."""

    def _run_suite(self, *args: str, cluster: dict[str, str], failing: str = "") -> list[list[str]]:
        """Runs the suite until it stops, and returns the commands."""
        commands: list[list[str]] = []

        def run(cmd: list[str], **_: Any) -> subprocess.CompletedProcess[str]:
            commands.append(cmd)
            if cmd[:2] != ["kubectl", "get"]:
                raise AssertionError(f"write: {cmd}")
            if cmd[2] == failing:
                raise RuntimeError("forbidden")
            return subprocess.CompletedProcess(cmd, 0, cluster.get(cmd[2], ""), "")

        parsed = flux.parse_args(["--chart", "c.tgz", "--values", "v.json", *args])
        with mock.patch.object(flux.ha, "_run_cmd", run), self.assertRaises((SystemExit, RuntimeError)):
            flux.run_suite(parsed)
        return commands

    def test_needs_the_opt_in(self) -> None:
        self.assertEqual(self._run_suite(cluster={}), [])

    def test_used_cluster_is_not_changed(self) -> None:
        for kind, name in (
            ("namespaces", flux.FLUX_NS),
            ("namespaces", flux.REGISTRY_NS),
            ("namespaces", flux.ha.APP_NS),
            ("namespaces", OLD.target_ns),
            ("namespaces", REPLACED.helmrelease_ns),
            ("customresourcedefinitions", "kustomizations.kustomize.toolkit.fluxcd.io"),
            ("gatewayclasses.gateway.networking.k8s.io", flux.ha.GATEWAY_CLASS),
            ("deployments", "minkgw-controller"),
        ):
            with self.subTest(kind=kind, name=name):
                self._run_suite("--disposable-cluster", cluster={kind: f"{name}\n"})

    def test_unreadable_cluster_is_not_changed(self) -> None:
        self._run_suite("--disposable-cluster", cluster={}, failing="customresourcedefinitions")

    def test_unrelated_objects_are_no_conflict(self) -> None:
        self.assertEqual(
            flux.find_conflicts(
                namespaces=["default", "kube-system"],
                crds=["gateways.gateway.networking.k8s.io"],
                gateway_classes=["other"],
                controllers=[],
            ),
            [],
        )


class LeftoversTest(unittest.TestCase):
    KINDS = ("Deployment", "Service", "ServiceAccount", "Secret", "ClusterRole")

    def _objects(self, *extra: tuple[str, str, str]) -> list[tuple[str, str, str]]:
        return [*((MOVED.target_ns, kind, "minkgw") for kind in self.KINDS), *extra]

    def test_accepts_one_complete_release(self) -> None:
        flux.check_no_leftovers(MOVED, self._objects())

    def test_rejects_a_secret_that_outlives_its_deployment(self) -> None:
        with self.assertRaisesRegex(AssertionError, "Secret minkgw-config-stream-tls of the release in minkgw-a"):
            flux.check_no_leftovers(MOVED, self._objects((OLD.target_ns, "Secret", "minkgw-config-stream-tls")))

    def test_rejects_an_incomplete_list(self) -> None:
        for kind in self.KINDS:
            with self.subTest(kind), self.assertRaisesRegex(AssertionError, f"has no {kind}$"):
                flux.check_no_leftovers(MOVED, [o for o in self._objects() if o[1] != kind])

    def test_only_objects_of_the_release_count(self) -> None:
        output = "Secret\ttls\tminkgw\tminkgw-a\nSecret\town\t\t\nService\tx\tother\tminkgw-a\n"
        self.assertEqual(flux.parse_release_objects(output), [("minkgw-a", "Secret", "tls")])


class DataplaneTest(unittest.TestCase):
    def _deployment(self, **status: int) -> dict[str, Any]:
        return {
            "metadata": {"uid": "u1", "generation": 3},
            "spec": {
                "replicas": 2,
                "template": {"spec": {"containers": [{"env": [{"value": "minkgw-controller.minkgw-b:50051"}]}]}},
            },
            "status": {"observedGeneration": 3, "replicas": 2, "updatedReplicas": 2, "availableReplicas": 2, **status},
        }

    def test_accepts_a_finished_rollout(self) -> None:
        flux.check_dataplane(self._deployment(), pods=2, uid="u1", controller_ns="minkgw-b")
        flux.check_dataplane(self._deployment(), pods=2, uid=None, controller_ns="minkgw-b")

    def test_rejects_other_states(self) -> None:
        good = self._deployment()
        for name, deployment, pods, uid, namespace in (
            ("replaced Deployment", good, 2, "u0", "minkgw-b"),
            ("dials the old controller", good, 2, "u1", "minkgw-a"),
            ("old pods still drain", good, 3, "u1", "minkgw-b"),
            ("old pods still serve", self._deployment(updatedReplicas=1), 2, "u1", "minkgw-b"),
            ("new pods not ready", self._deployment(availableReplicas=1), 2, "u1", "minkgw-b"),
            ("change not observed yet", self._deployment(observedGeneration=2), 2, "u1", "minkgw-b"),
        ):
            with self.subTest(name), self.assertRaises(AssertionError):
                flux.check_dataplane(deployment, pods=pods, uid=uid, controller_ns=namespace)


class MovedRouteTest(unittest.TestCase):
    def test_each_move_has_its_own_route(self) -> None:
        route = flux.render_moved_route("minkgw-b")
        self.assertEqual(route["metadata"]["name"], "moved-to-minkgw-b")
        rule = route["spec"]["rules"][0]
        self.assertEqual(rule["matches"][0]["path"]["value"], "/minkgw-b")
        self.assertEqual(
            rule["filters"][0]["responseHeaderModifier"]["set"], [{"name": flux.MOVED_HEADER, "value": "minkgw-b"}]
        )


if __name__ == "__main__":
    unittest.main()
