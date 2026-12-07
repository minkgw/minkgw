#!/usr/bin/env python3
"""Live k3s Phase 2 HA smoke test for minkgw dataplane rolling restart and eviction.

Exercises MIP-0001 Phase 2 behavior against a running Kubernetes cluster with
Gateway API v1.7.0 experimental CRDs and minkgw installed with default Phase 2
settings (`replicasPerGateway: 2`, `preStopSeconds: 5`, `drainSeconds: 25`,
`pdb.enabled: true`, `pdb.maxUnavailable: 1`, `topologySpread.enabled: true`):

  1. Provisions `ha-gw` + `ha-route` backed by `echo-ha` (2 replicas) and verifies
     all Phase 2 Deployment/PodSpec/PDB invariants.
  2. Sends continuous HTTP traffic directly to the Gateway Service ClusterIP while
     restarting the dataplane Deployment (`kubectl rollout restart`) and asserts
     0 dropped/failed requests across >= 50 requests.
  3. Sends continuous HTTP traffic directly to the Gateway Service ClusterIP while
     evicting one Ready dataplane pod via the `policy/v1` Eviction API and asserts
     the pod is cleanly replaced with 0 dropped/failed requests across >= 50 requests.
"""
from __future__ import annotations

import argparse
import contextlib
import dataclasses
import http.client
import json
import subprocess
import sys
import threading
import time
from typing import Any, Callable, TypeVar

DEFAULT_ECHO_IMAGE = "registry.k8s.io/gateway-api/conformance/echo-basic:v0.2.0"

APP_NS = "ha-dataplane-e2e"
GATEWAY_NAME = "ha-gw"
ROUTE_NAME = "ha-route"
BACKEND_NAME = "echo-ha"
GATEWAY_CLASS = "minkgw"
CONTROLLER_NAME = "github.com/minkgw/minkgw"
GATEWAY_HOST = "ha.example.com"

T = TypeVar("T")


@dataclasses.dataclass(frozen=True)
class LoadStats:
    total: int
    succeeded: int
    failed: int
    duration_secs: float
    rps: float
    error_samples: list[str]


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
            http.client.HTTPException,
            json.JSONDecodeError,
        ) as exc:
            last_exc = exc
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"timed out after {timeout:.1f}s waiting for {description}: {last_exc}"
                ) from last_exc
            time.sleep(interval)


def render_manifests(*, echo_image: str = DEFAULT_ECHO_IMAGE) -> dict[str, Any]:
    """Build namespace-scoped manifests for the Phase 2 live HA smoke test."""
    items: list[dict[str, Any]] = [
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
                        "name": "http",
                        "port": 80,
                        "protocol": "HTTP",
                        "hostname": GATEWAY_HOST,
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
                        "sectionName": "http",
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
    return {"apiVersion": "v1", "kind": "List", "items": items}


def verify_phase2_objects(
    deployment: dict[str, Any],
    pdb: dict[str, Any],
    service: dict[str, Any],
    expected_cluster_ip: str,
) -> None:
    """Assert that provisioned Deployment, PDB, and Service match Phase 2 defaults."""
    svc_ip = service.get("spec", {}).get("clusterIP")
    assert svc_ip == expected_cluster_ip, (
        f"Service clusterIP {svc_ip!r} != Gateway reported address {expected_cluster_ip!r}"
    )

    dep_spec = deployment.get("spec", {})
    assert dep_spec.get("replicas") == 2, f"expected replicas=2, got {dep_spec.get('replicas')!r}"
    strategy = dep_spec.get("strategy", {})
    assert strategy.get("type") == "RollingUpdate", f"unexpected strategy: {strategy}"
    rolling = strategy.get("rollingUpdate", {})
    assert rolling.get("maxSurge") == 1, f"unexpected maxSurge: {rolling}"
    assert rolling.get("maxUnavailable") == 0, f"unexpected maxUnavailable: {rolling}"

    pod_spec = dep_spec.get("template", {}).get("spec", {})
    assert pod_spec.get("terminationGracePeriodSeconds") == 35, (
        f"expected terminationGracePeriodSeconds=35, got {pod_spec.get('terminationGracePeriodSeconds')!r}"
    )

    containers = pod_spec.get("containers", [])
    dp_containers = [c for c in containers if c.get("name") == "dataplane"]
    assert len(dp_containers) == 1, f"expected 1 dataplane container, got {containers}"
    dp = dp_containers[0]

    sleep_secs = dp.get("lifecycle", {}).get("preStop", {}).get("sleep", {}).get("seconds")
    assert sleep_secs == 5, f"expected preStop.sleep.seconds=5, got {sleep_secs!r}: {dp.get('lifecycle')}"

    envs = {e.get("name"): e.get("value") for e in dp.get("env", [])}
    assert envs.get("MINKGW_DRAIN_SECONDS") == "25", (
        f"expected MINKGW_DRAIN_SECONDS='25', got {envs.get('MINKGW_DRAIN_SECONDS')!r}"
    )

    constraints = pod_spec.get("topologySpreadConstraints") or []
    by_key = {c.get("topologyKey"): c for c in constraints if isinstance(c, dict)}
    for required_key in ("topology.kubernetes.io/zone", "kubernetes.io/hostname"):
        assert required_key in by_key, (
            f"missing topologySpreadConstraint {required_key!r} in {constraints}"
        )
        c = by_key[required_key]
        assert c.get("maxSkew") == 1, f"unexpected maxSkew for {required_key}: {c}"
        assert c.get("whenUnsatisfiable") == "ScheduleAnyway", (
            f"unexpected whenUnsatisfiable for {required_key}: {c}"
        )

    pdb_spec = pdb.get("spec", {})
    assert pdb_spec.get("maxUnavailable") == 1, (
        f"expected PDB spec.maxUnavailable=1, got {pdb_spec}"
    )
    assert pdb_spec.get("minAvailable") is None, (
        f"expected PDB spec.minAvailable omitted, got {pdb_spec}"
    )


class ClusterIpLoadRunner:
    """Concurrent HTTP request generator hitting a ClusterIP directly with Connection: close."""

    def __init__(
        self,
        host: str,
        port: int = 80,
        *,
        http_host: str = GATEWAY_HOST,
        expected_service: str = BACKEND_NAME,
        workers: int = 4,
        interval_ms: float = 25.0,
        timeout: float = 5.0,
    ) -> None:
        self.host = host
        self.port = port
        self.http_host = http_host
        self.expected_service = expected_service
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
            raise RuntimeError("ClusterIpLoadRunner already started")
        self._stop_event.clear()
        self._started_at = time.monotonic()
        for idx in range(self.workers):
            t = threading.Thread(
                target=self._worker_loop,
                name=f"clusterip-load-{idx}",
                daemon=True,
            )
            t.start()
            self._threads.append(t)

    def _record_ok(self) -> None:
        with self._lock:
            self._total += 1
            self._succeeded += 1

    def _record_err(self, reason: str) -> None:
        with self._lock:
            self._total += 1
            self._failed += 1
            if len(self._error_samples) < 20:
                self._error_samples.append(reason)

    def _send_one(self) -> None:
        with contextlib.closing(
            http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        ) as conn:
            conn.request("GET", "/", headers={"Host": self.http_host, "Connection": "close"})
            resp = conn.getresponse()
            body = resp.read()
        if resp.status != 200:
            raise RuntimeError(f"HTTP {resp.status}: {body[:200]!r}")
        payload = json.loads(body)
        if payload.get("service") != self.expected_service:
            raise RuntimeError(f"unexpected service payload: {payload!r}")

    def _worker_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self._send_one()
                self._record_ok()
            except Exception as exc:
                self._record_err(f"{type(exc).__name__}: {exc}")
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
    namespaces: tuple[str, ...] = (APP_NS,),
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


def _get_gateway_resource(kind: str) -> dict[str, Any]:
    data = _kubectl_json(
        ["-n", APP_NS, "get", kind, "-l", f"gateway.networking.k8s.io/gateway-name={GATEWAY_NAME}"]
    )
    items = data.get("items", [])
    assert len(items) == 1, f"expected 1 {kind} for gateway {GATEWAY_NAME}, found {len(items)}"
    return items[0]


def _ready_dataplane_pods() -> list[tuple[str, str]]:
    """Return `(name, uid)` pairs of non-terminating Ready dataplane pods for `GATEWAY_NAME`."""
    data = _kubectl_json(
        ["-n", APP_NS, "get", "pods", "-l", f"gateway.networking.k8s.io/gateway-name={GATEWAY_NAME}"]
    )
    ready: list[tuple[str, str]] = []
    for item in data.get("items", []):
        meta = item.get("metadata", {})
        if meta.get("deletionTimestamp") is not None:
            continue
        status = item.get("status", {})
        conds = status.get("conditions", [])
        if status.get("phase") == "Running" and condition_status(conds, "Ready")[0] == "True":
            ready.append((str(meta["name"]), str(meta["uid"])))
    return sorted(ready)


def _all_dataplane_pod_uids() -> set[str]:
    data = _kubectl_json(
        ["-n", APP_NS, "get", "pods", "-l", f"gateway.networking.k8s.io/gateway-name={GATEWAY_NAME}"]
    )
    return {str(item["metadata"]["uid"]) for item in data.get("items", [])}


def _wait_for_pdb_healthy() -> dict[str, Any]:
    def check() -> dict[str, Any]:
        pdb = _get_gateway_resource("pdb")
        status = pdb.get("status", {})
        assert status.get("currentHealthy") == 2, f"PDB currentHealthy != 2: {status}"
        assert status.get("disruptionsAllowed") == 1, f"PDB disruptionsAllowed != 1: {status}"
        return pdb

    return assert_eventually("PDB currentHealthy=2 and disruptionsAllowed=1", check, timeout=180.0, interval=1.0)


def _wait_for_cluster_state(verbose: bool) -> tuple[str, str, str]:
    def log(msg: str) -> None:
        if verbose:
            print(msg, flush=True)

    log("==> Waiting for echo-ha Deployment (2/2 Ready)...")
    _run_cmd(["kubectl", "-n", APP_NS, "rollout", "status", f"deploy/{BACKEND_NAME}", "--timeout=180s"])

    log("==> Waiting for Gateway/ha-gw Accepted, Programmed, and ClusterIP address...")

    def check_gateway() -> str:
        gw = _kubectl_json(["-n", APP_NS, "get", "gateway", GATEWAY_NAME])
        status = gw.get("status", {})
        conds = status.get("conditions", [])
        assert condition_status(conds, "Accepted")[0] == "True", f"Gateway Accepted={conds}"
        assert condition_status(conds, "Programmed")[0] == "True", f"Gateway Programmed={conds}"
        addrs = status.get("addresses", [])
        assert addrs, f"Gateway status.addresses empty: {status}"
        listeners = {l["name"]: l for l in status.get("listeners", [])}
        assert "http" in listeners, f"missing http listener status: {listeners}"
        lconds = listeners["http"].get("conditions", [])
        for ctype in ("Accepted", "ResolvedRefs", "Programmed"):
            assert condition_status(lconds, ctype)[0] == "True", f"Gateway listener {ctype}={lconds}"
        return str(addrs[0]["value"])

    cluster_ip = assert_eventually("Gateway ha-gw ready", check_gateway, timeout=120.0, interval=2.0)
    log(f"    Gateway ClusterIP: {cluster_ip}")

    log("==> Waiting for HTTPRoute/ha-route Accepted and ResolvedRefs at observedGeneration...")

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

    assert_eventually("HTTPRoute ha-route programmed", check_route, timeout=90.0, interval=2.0)

    log("==> Waiting for provisioned dataplane Deployment, Service, and PDB...")
    dp_deploy_obj = assert_eventually(
        "provisioned dataplane Deployment",
        lambda: _get_gateway_resource("deploy"),
        timeout=60.0,
        interval=1.0,
    )
    dp_deploy_name = str(dp_deploy_obj["metadata"]["name"])
    _run_cmd(["kubectl", "-n", APP_NS, "rollout", "status", f"deploy/{dp_deploy_name}", "--timeout=180s"])

    dp_deploy_obj = _kubectl_json(["-n", APP_NS, "get", "deploy", dp_deploy_name])
    dp_svc_obj = assert_eventually(
        "provisioned dataplane Service",
        lambda: _get_gateway_resource("svc"),
        timeout=30.0,
        interval=1.0,
    )
    pdb_obj = _wait_for_pdb_healthy()
    verify_phase2_objects(dp_deploy_obj, pdb_obj, dp_svc_obj, cluster_ip)
    log(
        f"[PASS] Phase 2 objects verified (deploy={dp_deploy_name}, svc={dp_svc_obj['metadata']['name']}, clusterIP={cluster_ip})"
    )
    return cluster_ip, dp_deploy_name, str(pdb_obj["metadata"]["name"])


def _verify_baseline(cluster_ip: str, verbose: bool) -> None:
    if verbose:
        print(f"==> Verifying direct ClusterIP baseline ({cluster_ip}:80)...", flush=True)

    def send_five() -> None:
        probe = ClusterIpLoadRunner(cluster_ip, 80)
        for _ in range(5):
            probe._send_one()

    assert_eventually("5 consecutive baseline 200 responses", send_five, timeout=30.0, interval=0.5)
    if verbose:
        print("[PASS] Baseline ClusterIP traffic healthy (5/5 HTTP 200)", flush=True)


def _evict_pod(pod_name: str) -> None:
    eviction = {
        "apiVersion": "policy/v1",
        "kind": "Eviction",
        "metadata": {"name": pod_name, "namespace": APP_NS},
    }
    _run_cmd(
        [
            "kubectl",
            "create",
            "--raw",
            f"/api/v1/namespaces/{APP_NS}/pods/{pod_name}/eviction",
            "-f",
            "-",
        ],
        input_text=json.dumps(eviction),
    )


def _run_ha_operations(cluster_ip: str, dp_deploy_name: str, verbose: bool) -> None:
    def log(msg: str) -> None:
        if verbose:
            print(msg, flush=True)

    # Operation 1: Rolling Restart
    initial_ready = _ready_dataplane_pods()
    assert len(initial_ready) == 2, f"expected 2 initial Ready pods, got {initial_ready}"
    initial_uids = {uid for _, uid in initial_ready}
    log(f"==> Starting Operation 1 (rolling restart of {dp_deploy_name}, initial UIDs={sorted(initial_uids)})...")

    runner1 = ClusterIpLoadRunner(cluster_ip, 80)
    runner1.start()
    try:
        time.sleep(2.0)
        _run_cmd(["kubectl", "-n", APP_NS, "rollout", "restart", f"deployment/{dp_deploy_name}"])
        _run_cmd(["kubectl", "-n", APP_NS, "rollout", "status", f"deployment/{dp_deploy_name}", "--timeout=180s"])

        def check_rollout_complete() -> None:
            now_ready = _ready_dataplane_pods()
            now_uids = {uid for _, uid in now_ready}
            all_uids = _all_dataplane_pod_uids()
            assert len(now_ready) == 2, f"expected 2 Ready pods after rollout, got {now_ready}"
            assert now_uids.isdisjoint(initial_uids), (
                f"old pods still present after rollout: current={now_uids}, initial={initial_uids}"
            )
            assert all_uids.isdisjoint(initial_uids), (
                f"old terminating pods still present: all={all_uids}, initial={initial_uids}"
            )

        assert_eventually("2 new Ready pods after rolling restart", check_rollout_complete, timeout=180.0, interval=1.0)
        _wait_for_pdb_healthy()
        time.sleep(2.0)
    finally:
        stats1 = runner1.stop()

    print(
        f"[PASS] Operation 1 (rolling restart): requests={stats1.total}, succeeded={stats1.succeeded}, "
        f"failed={stats1.failed}, duration={stats1.duration_secs:.2f}s, rps={stats1.rps:.1f}",
        flush=True,
    )
    assert stats1.total >= 50, f"Operation 1 sent too few requests ({stats1.total} < 50)"
    assert stats1.failed == 0, (
        f"Operation 1 dropped {stats1.failed}/{stats1.total} requests; samples={stats1.error_samples}"
    )

    # Operation 2: Pod Eviction via policy/v1 Eviction API
    pre_evict_ready = _ready_dataplane_pods()
    assert len(pre_evict_ready) == 2, f"expected 2 Ready pods before eviction, got {pre_evict_ready}"
    (victim_name, victim_uid), (survivor_name, survivor_uid) = pre_evict_ready[0], pre_evict_ready[1]
    log(
        f"==> Starting Operation 2 (evicting pod {victim_name} [{victim_uid}], survivor={survivor_name} [{survivor_uid}])..."
    )

    runner2 = ClusterIpLoadRunner(cluster_ip, 80)
    runner2.start()
    try:
        time.sleep(2.0)
        _evict_pod(victim_name)

        def check_eviction_complete() -> None:
            all_uids = _all_dataplane_pod_uids()
            assert victim_uid not in all_uids, f"evicted pod {victim_name} ({victim_uid}) still exists"
            now_ready = _ready_dataplane_pods()
            now_uids = {uid for _, uid in now_ready}
            assert len(now_ready) == 2, f"expected 2 Ready pods after eviction, got {now_ready}"
            assert survivor_uid in now_uids, (
                f"survivor pod {survivor_name} ({survivor_uid}) missing after eviction: {now_ready}"
            )

        assert_eventually("replacement Ready pod after eviction", check_eviction_complete, timeout=180.0, interval=1.0)
        _wait_for_pdb_healthy()
        time.sleep(2.0)
    finally:
        stats2 = runner2.stop()

    print(
        f"[PASS] Operation 2 (pod eviction): requests={stats2.total}, succeeded={stats2.succeeded}, "
        f"failed={stats2.failed}, duration={stats2.duration_secs:.2f}s, rps={stats2.rps:.1f}",
        flush=True,
    )
    assert stats2.total >= 50, f"Operation 2 sent too few requests ({stats2.total} < 50)"
    assert stats2.failed == 0, (
        f"Operation 2 dropped {stats2.failed}/{stats2.total} requests; samples={stats2.error_samples}"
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
        help="Delete newly created test namespace on success (left intact on failure for diagnostics)",
    )
    parser.add_argument("--verbose", action="store_true", help="Print step progress")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    manifest = render_manifests(echo_image=args.echo_image)
    created_namespaces = create_exclusive_namespaces(verbose=args.verbose)
    if args.verbose:
        print("==> Applying ha-dataplane e2e smoke manifests...", flush=True)
    _run_cmd(["kubectl", "apply", "-f", "-"], input_text=json.dumps(manifest))

    cluster_ip, dp_deploy_name, _pdb_name = _wait_for_cluster_state(args.verbose)
    _verify_baseline(cluster_ip, args.verbose)
    _run_ha_operations(cluster_ip, dp_deploy_name, args.verbose)

    if args.cleanup:
        _delete_namespaces(created_namespaces, verbose=args.verbose)

    print("All Phase 2 k3s HA dataplane smoke checks passed!", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
