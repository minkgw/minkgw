#!/usr/bin/env python3
"""Live k3s Phase 4b HA upgrade, failover, and autoscaling e2e suite.

Exercises MIP-0001 Phase 4b end-to-end against a running Kubernetes cluster with
Gateway API v1.7.0 experimental CRDs:

  1. Single-step `v0.5.0 -> target` upgrade on a Gateway idle >120s under
     continuous ClusterIP traffic + `/readyz` polling, verifying the §2.3
     completion gate, bounded one-time transition dip, and zero-dip subsequent
     controller rolling restarts.
  2. `controller.replicas=2` HA verification: warm standby `/readyz=200`,
     `:8082/metrics` `sum(minkgw_controller_is_leader) == 1`, leader Service
     EndpointSlice targeting, graceful leader delete failover, hard crash
     (`--grace-period=0 --force`) failover, and post-failover HTTPRoute
     reconciliation (`Accepted=True`, `ResolvedRefs=True`, HTTP 200).
  3. Live dataplane replica management: `dataplane.manageReplicas=false`
     safe non-forced SSA handoff preserving 5 live replicas, `kubectl scale`
     to 7 surviving reconcile + controller restart, and controller-managed
     `autoscaling/v2` `HorizontalPodAutoscaler` lifecycle (`apply` + cleanup).
"""
from __future__ import annotations

import argparse
import contextlib
import dataclasses
import http.client
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Callable, TypeVar

DEFAULT_ECHO_IMAGE = "registry.k8s.io/gateway-api/conformance/echo-basic:v0.2.0"
DEFAULT_BASELINE_CHART = "oci://ghcr.io/minkgw/charts/minkgw"
DEFAULT_BASELINE_VERSION = "0.5.0"

CONTROLLER_NS = "minkgw"
CONTROLLER_DEPLOY = "minkgw-controller"
CONTROLLER_SVC = "minkgw-controller"

APP_NS = "ha-upgrade-e2e"
GATEWAY_NAME = "upgrade-gw"
ROUTE_NAME = "upgrade-route"
POST_FAILOVER_ROUTE_NAME = "post-failover-route"
POST_FAILOVER_HEADER_NAME = "X-Post-Failover-Route"
POST_FAILOVER_HEADER_VALUE = "active"
BACKEND_NAME = "echo-upgrade"
GATEWAY_CLASS = "minkgw"
CONTROLLER_NAME = "github.com/minkgw/minkgw"
GATEWAY_HOST = "upgrade.example.com"

PROVISIONER_FIELD_MANAGER = "minkgw-provisioner"
LEADER_LABEL_KEY = "minkgw.dev/leader"

T = TypeVar("T")


@dataclasses.dataclass(frozen=True)
class LoadStats:
    total: int
    succeeded: int
    failed: int
    duration_secs: float
    rps: float
    max_continuous_outage_secs: float
    error_samples: list[str]


@dataclasses.dataclass(frozen=True)
class ReadyzStats:
    total_polls: int
    non_200_polls: int
    max_dip_secs: float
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


def _kubectl_apply(manifest: dict[str, Any]) -> None:
    _run_cmd(["kubectl", "apply", "-f", "-"], input_text=json.dumps(manifest))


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


def render_upgrade_manifests(*, echo_image: str = DEFAULT_ECHO_IMAGE) -> dict[str, Any]:
    """Build namespace-scoped manifests for the live v0.5.0 upgrade and failover tests."""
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


def render_post_failover_manifests() -> dict[str, Any]:
    """Build the post-failover HTTPRoute manifest verifying leader reconciliation."""
    return {
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "HTTPRoute",
        "metadata": {"name": POST_FAILOVER_ROUTE_NAME, "namespace": APP_NS},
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
                    "matches": [{"path": {"type": "PathPrefix", "value": "/post-failover"}}],
                    "filters": [
                        {
                            "type": "ResponseHeaderModifier",
                            "responseHeaderModifier": {
                                "set": [
                                    {
                                        "name": POST_FAILOVER_HEADER_NAME,
                                        "value": POST_FAILOVER_HEADER_VALUE,
                                    }
                                ]
                            },
                        }
                    ],
                    "backendRefs": [{"name": BACKEND_NAME, "port": 8080}],
                }
            ],
        },
    }


def _check_deployment_converged(
    deploy: dict[str, Any],
    *,
    expected_container: str,
    expected_image: str,
    label: str,
) -> list[str]:
    violations: list[str] = []
    meta = deploy.get("metadata", {})
    spec = deploy.get("spec", {})
    status = deploy.get("status", {})
    desired = spec.get("replicas", 1)
    gen = meta.get("generation")
    obs = status.get("observedGeneration")
    if obs != gen:
        violations.append(f"{label} observedGeneration ({obs}) != generation ({gen})")
    for field in ("updatedReplicas", "readyReplicas", "availableReplicas"):
        val = status.get(field) or 0
        if val != desired:
            violations.append(f"{label} {field} ({val}) != desired ({desired})")

    containers = spec.get("template", {}).get("spec", {}).get("containers", [])
    matching = [c for c in containers if c.get("name") == expected_container]
    if not matching:
        violations.append(f"{label} missing container {expected_container!r}")
    else:
        img = matching[0].get("image")
        if img != expected_image:
            violations.append(f"{label} container {expected_container} image {img!r} != {expected_image!r}")
    return violations


def _pod_images(pod: dict[str, Any], container_name: str = "dataplane") -> tuple[str | None, str | None]:
    spec_img: str | None = None
    for c in pod.get("spec", {}).get("containers", []):
        if c.get("name") == container_name:
            spec_img = c.get("image")
            break
    status_img: str | None = None
    for cs in pod.get("status", {}).get("containerStatuses", []):
        if cs.get("name") == container_name:
            status_img = cs.get("image")
            break
    return spec_img, status_img


def _endpoint_is_active(ep: dict[str, Any]) -> bool:
    """Match `rollout.rs`: active unless ready is explicitly False and serving is not True."""
    conds = ep.get("conditions")
    if not isinstance(conds, dict):
        return True
    if conds.get("ready") is False and conds.get("serving") is not True:
        return False
    return True


def verify_completion_gate(
    *,
    controller_deploy: dict[str, Any],
    dataplane_deploys: list[dict[str, Any]],
    dataplane_pods: list[dict[str, Any]],
    endpoint_slices: list[dict[str, Any]],
    expected_controller_image: str,
    expected_dataplane_image: str,
    expected_gateway_services: set[str],
) -> list[str]:
    """Verify the MIP-0001 §2.3 upgrade completion gate. Returns list of violations (empty = pass)."""
    violations: list[str] = []

    violations.extend(
        _check_deployment_converged(
            controller_deploy,
            expected_container="controller",
            expected_image=expected_controller_image,
            label="controller Deployment",
        )
    )

    if expected_gateway_services and not dataplane_deploys:
        violations.append("no dataplane Deployments found while Gateway Services are expected")

    for dep in dataplane_deploys:
        dep_meta = dep.get("metadata", {})
        dep_name = f"{dep_meta.get('namespace', '?')}/{dep_meta.get('name', '?')}"
        violations.extend(
            _check_deployment_converged(
                dep,
                expected_container="dataplane",
                expected_image=expected_dataplane_image,
                label=f"dataplane Deployment {dep_name}",
            )
        )

    pods_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    pods_by_ip: dict[str, dict[str, Any]] = {}
    for pod in dataplane_pods:
        meta = pod.get("metadata", {})
        ns = meta.get("namespace", "")
        name = meta.get("name", "")
        pods_by_key[(ns, name)] = pod
        pod_ip = pod.get("status", {}).get("podIP")
        if pod_ip:
            pods_by_ip[pod_ip] = pod

        spec_img, status_img = _pod_images(pod, "dataplane")
        if spec_img != expected_dataplane_image:
            violations.append(
                f"dataplane pod {ns}/{name} spec image {spec_img!r} != {expected_dataplane_image!r}"
            )
        if status_img != expected_dataplane_image:
            violations.append(
                f"dataplane pod {ns}/{name} status image {status_img!r} != {expected_dataplane_image!r}"
            )

    slices_by_svc: dict[str, list[dict[str, Any]]] = {svc: [] for svc in expected_gateway_services}
    for es in endpoint_slices:
        svc_name = es.get("metadata", {}).get("labels", {}).get("kubernetes.io/service-name")
        if svc_name in slices_by_svc:
            slices_by_svc[svc_name].append(es)

    for svc_name in sorted(expected_gateway_services):
        active_count = 0
        for es in slices_by_svc[svc_name]:
            es_ns = es.get("metadata", {}).get("namespace", "")
            for ep in es.get("endpoints", []):
                if not _endpoint_is_active(ep):
                    continue
                active_count += 1
                target_ref = ep.get("targetRef") or {}
                pod = None
                if target_ref.get("kind") == "Pod":
                    pod = pods_by_key.get((target_ref.get("namespace") or es_ns, target_ref.get("name", "")))
                if pod is None:
                    for addr in ep.get("addresses", []):
                        if addr in pods_by_ip:
                            pod = pods_by_ip[addr]
                            break
                if pod is None:
                    violations.append(
                        f"service {svc_name} active endpoint {ep!r} did not resolve to a known dataplane pod"
                    )
                    continue
                pod_meta = pod.get("metadata", {})
                pod_id = f"{pod_meta.get('namespace', '')}/{pod_meta.get('name', '')}"
                spec_img, status_img = _pod_images(pod, "dataplane")
                if status_img != expected_dataplane_image or spec_img != expected_dataplane_image:
                    violations.append(
                        f"service {svc_name} active endpoint pod {pod_id} runs {status_img!r}/{spec_img!r}, "
                        f"expected {expected_dataplane_image!r}"
                    )
        if active_count == 0:
            violations.append(f"service {svc_name} has 0 active EndpointSlice endpoints")

    return violations


def parse_prometheus_gauge(metrics_text: str, metric_name: str) -> float:
    """Parse a single Prometheus gauge metric value from exposition text."""
    for raw_line in metrics_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        # Match `<metric_name>` or `<metric_name>{...}` followed by whitespace + value
        if not line.startswith(metric_name):
            continue
        rest = line[len(metric_name) :]
        if rest.startswith("{"):
            end_labels = rest.find("}")
            if end_labels == -1:
                continue
            rest = rest[end_labels + 1 :]
        elif not rest or not rest[0].isspace():
            continue
        parts = rest.split()
        if not parts:
            continue
        try:
            return float(parts[0])
        except ValueError as exc:
            raise ValueError(f"invalid value for {metric_name!r} in line {raw_line!r}") from exc
    raise ValueError(f"metric {metric_name!r} not found in Prometheus exposition output")


def parse_controller_is_leader(metrics_text: str) -> int:
    """Parse `minkgw_controller_is_leader` gauge as integer 0 or 1."""
    val = parse_prometheus_gauge(metrics_text, "minkgw_controller_is_leader")
    if val not in (0.0, 1.0):
        raise ValueError(f"minkgw_controller_is_leader must be 0 or 1, got {val!r}")
    return int(val)


def manager_owns_spec_replicas(metadata: dict[str, Any], manager: str) -> bool:
    """Mirror `provisioner::manager_owns_spec_replicas`: check root-resource f:spec.f:replicas ownership."""
    for entry in metadata.get("managedFields") or []:
        if entry.get("manager") != manager:
            continue
        if entry.get("subresource"):
            continue
        fv1 = entry.get("fieldsV1") or {}
        spec = fv1.get("f:spec")
        if isinstance(spec, dict) and "f:replicas" in spec:
            return True
    return False


def compute_max_continuous_outage(samples: list[tuple[float, bool]]) -> float:
    """Compute maximum duration (seconds) of consecutive failed samples in chronological order."""
    if not samples:
        return 0.0
    ordered = sorted(samples, key=lambda s: s[0])
    max_span = 0.0
    fail_start: float | None = None
    last_fail_ts: float | None = None
    for ts, ok in ordered:
        if not ok:
            if fail_start is None:
                fail_start = ts
            last_fail_ts = ts
        else:
            if fail_start is not None:
                max_span = max(max_span, max(0.0, ts - fail_start))
                fail_start = None
                last_fail_ts = None
    if fail_start is not None and last_fail_ts is not None:
        max_span = max(max_span, max(0.0, last_fail_ts - fail_start))
    return max_span


class TimestampedClusterIpLoadRunner:
    """Concurrent HTTP request generator hitting a ClusterIP directly and recording timestamped outcomes."""

    def __init__(
        self,
        host: str,
        port: int = 80,
        *,
        http_host: str = GATEWAY_HOST,
        path: str = "/",
        expected_service: str = BACKEND_NAME,
        workers: int = 4,
        interval_ms: float = 25.0,
        timeout: float = 5.0,
    ) -> None:
        self.host = host
        self.port = port
        self.http_host = http_host
        self.path = path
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
        self._samples: list[tuple[float, bool]] = []
        self._error_samples: list[str] = []

    def start(self) -> None:
        if self._threads:
            raise RuntimeError("TimestampedClusterIpLoadRunner already started")
        self._stop_event.clear()
        self._started_at = time.monotonic()
        for idx in range(self.workers):
            t = threading.Thread(
                target=self._worker_loop,
                name=f"upgrade-load-{idx}",
                daemon=True,
            )
            t.start()
            self._threads.append(t)

    def _record_ok(self, ts: float) -> None:
        with self._lock:
            self._total += 1
            self._succeeded += 1
            self._samples.append((ts, True))

    def _record_err(self, ts: float, reason: str) -> None:
        with self._lock:
            self._total += 1
            self._failed += 1
            self._samples.append((ts, False))
            if len(self._error_samples) < 20:
                self._error_samples.append(reason)

    def _send_one(self) -> None:
        with contextlib.closing(
            http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        ) as conn:
            conn.request("GET", self.path, headers={"Host": self.http_host, "Connection": "close"})
            resp = conn.getresponse()
            body = resp.read()
        if resp.status != 200:
            raise RuntimeError(f"HTTP {resp.status}: {body[:200]!r}")
        payload = json.loads(body)
        if payload.get("service") != self.expected_service:
            raise RuntimeError(f"unexpected service payload: {payload!r}")

    def _worker_loop(self) -> None:
        while not self._stop_event.is_set():
            ts = time.monotonic()
            try:
                self._send_one()
                self._record_ok(ts)
            except Exception as exc:
                elapsed = time.monotonic() - ts
                offset = ts - (self._started_at or ts)
                self._record_err(ts, f"t+{offset:.2f}s (dur={elapsed:.2f}s) {type(exc).__name__}: {exc}")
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
                max_continuous_outage_secs=compute_max_continuous_outage(self._samples),
                error_samples=list(self._error_samples),
            )


def _default_is_pod_terminating_or_gone(pod_name: str) -> bool:
    """Return True if pod is missing (NotFound) or has deletionTimestamp set."""
    proc = _run_cmd(
        ["kubectl", "get", "pod", pod_name, "-n", APP_NS, "-o", "json"],
        check=False,
    )
    if proc.returncode != 0:
        return "NotFound" in proc.stderr or "not found" in proc.stderr.lower()
    pod = json.loads(proc.stdout)
    return bool(pod.get("metadata", {}).get("deletionTimestamp"))


class ReadyzPoller:
    """Polls `http://<pod-ip>:<port>/readyz` every `interval_secs` across target pods."""

    def __init__(
        self,
        pod_targets: list[tuple[str, str]],
        *,
        port: int = 8081,
        interval_secs: float = 0.25,
        timeout_secs: float = 1.0,
        skip_terminating: bool = False,
        is_pod_terminating: Callable[[str], bool] | None = None,
    ) -> None:
        self._targets = list(pod_targets)
        self.port = port
        self.interval_secs = interval_secs
        self.timeout_secs = timeout_secs
        self.skip_terminating = skip_terminating
        self._is_pod_terminating = is_pod_terminating
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._total = 0
        self._non_200 = 0
        self._samples_by_pod: dict[str, list[tuple[float, bool]]] = {
            name: [] for name, _ip in self._targets
        }
        self._retired_pods: set[str] = set()
        self._errors: list[str] = []

    def retire_pod(self, pod_name: str) -> None:
        with self._lock:
            self._retired_pods.add(pod_name)

    def start(self) -> None:
        if self._thread is not None:
            raise RuntimeError("ReadyzPoller already started")
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._loop, name="readyz-poller", daemon=True)
        self._thread.start()

    def _poll_one(self, name: str, ip: str) -> None:
        ts = time.monotonic()
        ok = False
        err: str | None = None
        try:
            with contextlib.closing(
                http.client.HTTPConnection(ip, self.port, timeout=self.timeout_secs)
            ) as conn:
                conn.request("GET", "/readyz", headers={"Connection": "close"})
                resp = conn.getresponse()
                resp.read()
                if resp.status == 200:
                    ok = True
                else:
                    err = f"{name} /readyz returned HTTP {resp.status}"
        except Exception as exc:
            err = f"{name} /readyz error: {type(exc).__name__}: {exc}"

        if not ok and self.skip_terminating:
            check_fn = self._is_pod_terminating or _default_is_pod_terminating_or_gone
            try:
                if check_fn(name):
                    with self._lock:
                        self._retired_pods.add(name)
                    return
            except Exception:
                pass

        with self._lock:
            if name in self._retired_pods:
                return
            self._total += 1
            if not ok:
                self._non_200 += 1
                if err and len(self._errors) < 20:
                    self._errors.append(err)
            self._samples_by_pod[name].append((ts, ok))

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            if self.skip_terminating:
                if self._is_pod_terminating is not None:
                    with self._lock:
                        candidates = [n for n, _ip in self._targets if n not in self._retired_pods]
                    terminating = set()
                    for name in candidates:
                        try:
                            if self._is_pod_terminating(name):
                                terminating.add(name)
                        except Exception:
                            pass
                    if terminating:
                        with self._lock:
                            self._retired_pods.update(terminating)
                else:
                    try:
                        pods = _kubectl_json(
                            [
                                "get",
                                "pods",
                                "-n",
                                APP_NS,
                                "-l",
                                f"gateway.networking.k8s.io/gateway-name={GATEWAY_NAME}",
                            ]
                        ).get("items", [])
                        terminating = {
                            p["metadata"]["name"]
                            for p in pods
                            if p.get("metadata", {}).get("deletionTimestamp")
                        }
                        live_names = {p["metadata"]["name"] for p in pods}
                        with self._lock:
                            for name, _ip in self._targets:
                                if name in terminating or name not in live_names:
                                    self._retired_pods.add(name)
                    except Exception:
                        pass

            with self._lock:
                active = [(n, ip) for n, ip in self._targets if n not in self._retired_pods]
            for name, ip in active:
                if self._stop_event.is_set():
                    break
                self._poll_one(name, ip)
            if self._stop_event.wait(self.interval_secs):
                break

    def stop(self) -> ReadyzStats:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=self.timeout_secs + 2.0)
            self._thread = None
        with self._lock:
            max_dip = max(
                (compute_max_continuous_outage(samples) for samples in self._samples_by_pod.values()),
                default=0.0,
            )
            return ReadyzStats(
                total_polls=self._total,
                non_200_polls=self._non_200,
                max_dip_secs=max_dip,
                error_samples=list(self._errors),
            )


def _fetch_http_text(host: str, port: int, path: str, timeout: float = 3.0) -> str:
    url = f"http://{host}:{port}{path}"
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        if resp.status != 200:
            raise RuntimeError(f"{url} returned HTTP {resp.status}")
        return resp.read().decode("utf-8", errors="replace")


def _http_gateway_get(cluster_ip: str, path: str) -> tuple[int, dict[str, str], bytes]:
    with contextlib.closing(http.client.HTTPConnection(cluster_ip, 80, timeout=3.0)) as conn:
        conn.request("GET", path, headers={"Host": GATEWAY_HOST, "Connection": "close"})
        resp = conn.getresponse()
        headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, headers, resp.read()


def _wait_clusterip_settled(
    cluster_ip: str,
    *,
    consecutive_ok: int = 10,
    settle_secs: float = 2.0,
    timeout: float = 30.0,
) -> None:
    """Sleep `settle_secs` and verify `consecutive_ok` clean HTTP 200 responses through `cluster_ip`."""
    if settle_secs > 0:
        time.sleep(settle_secs)

    def _probe_batch() -> None:
        for _ in range(consecutive_ok):
            status, _, body = _http_gateway_get(cluster_ip, "/")
            assert status == 200, f"GET / -> HTTP {status}: {body[:200]!r}"
            payload = json.loads(body)
            assert payload.get("service") == BACKEND_NAME, f"unexpected echo payload: {payload!r}"

    assert_eventually(
        f"ClusterIP {cluster_ip} settled ({consecutive_ok} consecutive HTTP 200)",
        _probe_batch,
        timeout=timeout,
        interval=0.5,
    )


def _helm_install_baseline(
    *,
    baseline_chart: str,
    baseline_version: str,
    verbose: bool,
) -> None:
    if verbose:
        print(f"==> Installing baseline chart {baseline_chart}:{baseline_version}...", flush=True)
    with tempfile.TemporaryDirectory() as tmpdir:
        for attempt in range(1, 6):
            proc = _run_cmd(
                [
                    "helm",
                    "pull",
                    baseline_chart,
                    "--version",
                    baseline_version,
                    "--destination",
                    tmpdir,
                ],
                check=False,
            )
            if proc.returncode == 0:
                break
            if attempt == 5:
                raise RuntimeError(
                    f"failed to pull {baseline_chart}:{baseline_version} after 5 attempts:\n{proc.stderr}"
                )
            time.sleep(5)

        tarballs = [f for f in os.listdir(tmpdir) if f.endswith(".tgz")]
        if len(tarballs) != 1:
            raise RuntimeError(f"expected 1 baseline chart tarball in {tmpdir}, got {tarballs}")
        chart_tgz = os.path.join(tmpdir, tarballs[0])
        _run_cmd(
            [
                "helm",
                "upgrade",
                "--install",
                "minkgw",
                chart_tgz,
                "--namespace",
                CONTROLLER_NS,
                "--create-namespace",
                "--set",
                "controller.resources.requests.cpu=50m",
                "--set",
                "controller.resources.requests.memory=64Mi",
                "--set",
                "dataplane.service.type=ClusterIP",
                "--set",
                "dataplane.replicasPerGateway=2",
                "--set",
                "dataplane.resources.requests.cpu=10m",
                "--set",
                "dataplane.resources.requests.memory=32Mi",
                "--set",
                "dataplane.threads=1",
                "--wait",
                "--timeout",
                "240s",
            ]
        )


def _helm_upgrade_target(
    *,
    target_chart: str,
    base_sets: list[str],
    extra_sets: list[str],
    timeout: str = "240s",
) -> None:
    cmd = [
        "helm",
        "upgrade",
        "--install",
        "minkgw",
        target_chart,
        "--namespace",
        CONTROLLER_NS,
        "--create-namespace",
    ]
    for s in base_sets:
        cmd.extend(["--set", s])
    for s in extra_sets:
        cmd.extend(["--set", s])
    cmd.extend(["--wait", "--timeout", timeout])
    _run_cmd(cmd)


def _get_gateway_service() -> tuple[str, str]:
    svcs = _kubectl_json(
        [
            "get",
            "services",
            "-n",
            APP_NS,
            "-l",
            f"gateway.networking.k8s.io/gateway-name={GATEWAY_NAME}",
        ]
    ).get("items", [])
    assert len(svcs) == 1, f"expected 1 Gateway Service in {APP_NS}, got {len(svcs)}"
    svc = svcs[0]
    svc_name = svc["metadata"]["name"]
    cluster_ip = svc.get("spec", {}).get("clusterIP")
    assert cluster_ip, f"Service {svc_name} missing clusterIP"
    return svc_name, cluster_ip


def _get_dataplane_deployment() -> dict[str, Any]:
    deps = _kubectl_json(
        [
            "get",
            "deployments",
            "-n",
            APP_NS,
            "-l",
            f"gateway.networking.k8s.io/gateway-name={GATEWAY_NAME}",
            "--show-managed-fields",
        ]
    ).get("items", [])
    assert len(deps) == 1, f"expected 1 dataplane Deployment in {APP_NS}, got {len(deps)}"
    return deps[0]


def _get_dataplane_pods(*, ready_only: bool = False) -> list[dict[str, Any]]:
    pods = _kubectl_json(
        [
            "get",
            "pods",
            "-n",
            APP_NS,
            "-l",
            f"gateway.networking.k8s.io/gateway-name={GATEWAY_NAME}",
        ]
    ).get("items", [])
    if not ready_only:
        return pods
    out: list[dict[str, Any]] = []
    for p in pods:
        if p.get("metadata", {}).get("deletionTimestamp"):
            continue
        conds = p.get("status", {}).get("conditions", [])
        ready = any(c.get("type") == "Ready" and c.get("status") == "True" for c in conds)
        if ready and p.get("status", {}).get("podIP"):
            out.append(p)
    return out


def _get_controller_pods() -> list[dict[str, Any]]:
    return _kubectl_json(
        [
            "get",
            "pods",
            "-n",
            CONTROLLER_NS,
            "-l",
            "app.kubernetes.io/component=controller",
        ]
    ).get("items", [])


def _wait_gateway_and_route_ready(
    route_name: str,
    *,
    path: str,
    expected_header: tuple[str, str] | None = None,
    timeout: float = 120.0,
) -> tuple[str, str]:
    def _gw_ready() -> str:
        gw = _kubectl_json(["get", "gateway", GATEWAY_NAME, "-n", APP_NS])
        gen = gw.get("metadata", {}).get("generation")
        status, reason, obs = condition_status(gw.get("status", {}).get("conditions", []), "Programmed")
        assert status == "True" and obs == gen, (
            f"Gateway Programmed={status} reason={reason} obs={obs} gen={gen}"
        )
        addrs = gw.get("status", {}).get("addresses", [])
        assert addrs and addrs[0].get("value"), f"Gateway missing addresses: {gw.get('status')}"
        return str(addrs[0]["value"])

    cluster_ip = assert_eventually(f"Gateway {GATEWAY_NAME} Programmed=True", _gw_ready, timeout=timeout)

    def _route_ready() -> None:
        route = _kubectl_json(["get", "httproute", route_name, "-n", APP_NS])
        gen = route.get("metadata", {}).get("generation")
        matched = False
        for parent in route.get("status", {}).get("parents", []):
            if parent.get("controllerName") == CONTROLLER_NAME:
                matched = True
                acc, acc_r, acc_obs = condition_status(parent.get("conditions", []), "Accepted")
                res, res_r, res_obs = condition_status(parent.get("conditions", []), "ResolvedRefs")
                assert acc == "True" and acc_obs == gen, f"{route_name} Accepted={acc}/{acc_r} obs={acc_obs} gen={gen}"
                assert res == "True" and res_obs == gen, f"{route_name} ResolvedRefs={res}/{res_r} obs={res_obs} gen={gen}"
        assert matched, f"{route_name} missing controller parent status: {route.get('status')}"

    assert_eventually(f"HTTPRoute {route_name} Accepted/ResolvedRefs", _route_ready, timeout=timeout)

    def _http_ok() -> None:
        status, headers, body = _http_gateway_get(cluster_ip, path)
        assert status == 200, f"GET {path} -> HTTP {status}: {body[:200]!r}"
        payload = json.loads(body)
        assert payload.get("service") == BACKEND_NAME, f"unexpected echo payload: {payload!r}"
        if expected_header is not None:
            hdr_name, hdr_value = expected_header
            observed = headers.get(hdr_name.lower())
            assert observed == hdr_value, (
                f"GET {path} expected response header {hdr_name}={hdr_value!r}, got {observed!r} in {headers!r}"
            )

    assert_eventually(f"GET {path} -> HTTP 200", _http_ok, timeout=timeout)
    svc_name, _ = _get_gateway_service()
    return svc_name, cluster_ip


def _create_exclusive_namespace(ns: str, *, verbose: bool) -> None:
    if verbose:
        print(f"==> Creating exclusive e2e namespace {ns}...", flush=True)
    _run_cmd(["kubectl", "create", "namespace", ns])


def _delete_namespace(ns: str, *, verbose: bool) -> None:
    if verbose:
        print(f"==> Deleting namespace {ns}...", flush=True)
    _run_cmd(["kubectl", "delete", "namespace", ns, "--ignore-not-found", "--wait=true"], check=False)


def _dump_namespace_diagnostics(ns: str) -> None:
    """Capture dataplane pod logs and namespace resources before cleanup removes them."""
    print(f"==> Capturing pre-cleanup diagnostics for namespace {ns}...", flush=True)
    for label, cmd in (
        (
            "namespace resources",
            ["kubectl", "get", "deploy,pods,svc,endpointslices,pdb,hpa", "-n", ns, "-o", "wide"],
        ),
        (
            "namespace events",
            ["kubectl", "get", "events", "-n", ns, "--sort-by=.lastTimestamp"],
        ),
        (
            "dataplane pod logs",
            [
                "kubectl",
                "logs",
                "-n",
                ns,
                "-l",
                f"gateway.networking.k8s.io/gateway-name={GATEWAY_NAME}",
                "--tail=100",
            ],
        ),
    ):
        proc = _run_cmd(cmd, check=False)
        print(f"--- {label} (rc={proc.returncode}) ---", flush=True)
        if proc.stdout:
            print(proc.stdout.rstrip(), flush=True)
        if proc.stderr:
            print(proc.stderr.rstrip(), flush=True)


def _assert_completion_gate(
    *,
    expected_controller_image: str,
    expected_dataplane_image: str,
    expected_gateway_services: set[str],
    timeout: float = 180.0,
) -> None:
    def _gate() -> None:
        ctrl_dep = _kubectl_json(["get", "deployment", CONTROLLER_DEPLOY, "-n", CONTROLLER_NS])
        dp_deps = _kubectl_json(
            [
                "get",
                "deployments",
                "-n",
                APP_NS,
                "-l",
                f"gateway.networking.k8s.io/gateway-name={GATEWAY_NAME}",
            ]
        ).get("items", [])
        dp_pods = _kubectl_json(
            [
                "get",
                "pods",
                "-n",
                APP_NS,
                "-l",
                f"gateway.networking.k8s.io/gateway-name={GATEWAY_NAME}",
            ]
        ).get("items", [])
        ess = _kubectl_json(["get", "endpointslices", "-n", APP_NS]).get("items", [])
        violations = verify_completion_gate(
            controller_deploy=ctrl_dep,
            dataplane_deploys=dp_deps,
            dataplane_pods=dp_pods,
            endpoint_slices=ess,
            expected_controller_image=expected_controller_image,
            expected_dataplane_image=expected_dataplane_image,
            expected_gateway_services=expected_gateway_services,
        )
        assert not violations, "; ".join(violations)

    assert_eventually("MIP-0001 §2.3 completion gate", _gate, timeout=timeout, interval=2.0)


def _probe_leader_and_standbys(expected_replicas: int) -> tuple[str, str, list[str]]:
    """Verify controller pod readiness, `:8082/metrics` `sum==1`, leader label, and Service EndpointSlice."""
    pods = _get_controller_pods()
    live_pods = [p for p in pods if not p.get("metadata", {}).get("deletionTimestamp")]
    assert len(live_pods) == expected_replicas, (
        f"expected {expected_replicas} live controller pods, got {len(live_pods)}: "
        f"{[p['metadata']['name'] for p in live_pods]}"
    )

    leader_pods: list[str] = []
    leader_ip: str | None = None
    standby_pods: list[str] = []
    total_leaders = 0

    for pod in live_pods:
        name = pod["metadata"]["name"]
        pod_ip = pod.get("status", {}).get("podIP")
        assert pod_ip, f"controller pod {name} missing podIP"
        conds = pod.get("status", {}).get("conditions", [])
        ready = any(c.get("type") == "Ready" and c.get("status") == "True" for c in conds)
        assert ready, f"controller pod {name} is not Ready: {conds}"

        # Assert /readyz == 200 directly (standbys must return 200 without crash-looping)
        readyz_body = _fetch_http_text(pod_ip, 8082, "/readyz")
        assert readyz_body is not None

        metrics_text = _fetch_http_text(pod_ip, 8082, "/metrics")
        is_leader = parse_controller_is_leader(metrics_text)
        total_leaders += is_leader
        has_label = pod["metadata"].get("labels", {}).get(LEADER_LABEL_KEY) == "true"
        if is_leader == 1:
            assert has_label, f"leader pod {name} missing {LEADER_LABEL_KEY}=true"
            leader_pods.append(name)
            leader_ip = pod_ip
        else:
            assert not has_label, f"standby pod {name} unexpectedly carries {LEADER_LABEL_KEY}=true"
            standby_pods.append(name)

    assert total_leaders == 1 and len(leader_pods) == 1 and leader_ip is not None, (
        f"expected exactly 1 leader (sum==1), got total={total_leaders}, leaders={leader_pods}, standbys={standby_pods}"
    )

    # Check Service EndpointSlice selects ONLY the leader Pod IP
    ess = _kubectl_json(
        [
            "get",
            "endpointslices",
            "-n",
            CONTROLLER_NS,
            "-l",
            f"kubernetes.io/service-name={CONTROLLER_SVC}",
        ]
    ).get("items", [])
    active_ips: list[str] = []
    for es in ess:
        for ep in es.get("endpoints", []):
            if _endpoint_is_active(ep):
                active_ips.extend(ep.get("addresses", []))
    assert active_ips == [leader_ip], (
        f"controller Service EndpointSlice active IPs {active_ips!r} != leader IP [{leader_ip!r}]"
    )
    return leader_pods[0], leader_ip, standby_pods


def _patch_infra_annotation_barrier(token: str) -> None:
    patch_body = {
        "spec": {
            "infrastructure": {
                "annotations": {"e2e.minkgw.dev/handoff-check": token},
            }
        }
    }
    _run_cmd(
        [
            "kubectl",
            "patch",
            "gateway",
            GATEWAY_NAME,
            "-n",
            APP_NS,
            "--type=merge",
            "-p",
            json.dumps(patch_body),
        ]
    )
    assert_eventually(
        f"Deployment infrastructure annotation handoff-check={token}",
        lambda: _assert_dep_infra_annotation(token),
        timeout=60.0,
        interval=1.0,
    )


def _assert_dep_infra_annotation(token: str) -> None:
    dep = _get_dataplane_deployment()
    observed = dep.get("metadata", {}).get("annotations", {}).get("e2e.minkgw.dev/handoff-check")
    assert observed == token, f"expected handoff-check={token!r}, got {observed!r}"


def run_suite(args: argparse.Namespace) -> None:
    verbose: bool = args.verbose
    base_sets: list[str] = list(args.target_helm_set or [])

    # ------------------------------------------------------------------
    # Scenario 1: Single-step v0.5.0 -> target upgrade on >120s idle GW
    # ------------------------------------------------------------------
    _helm_install_baseline(
        baseline_chart=args.baseline_chart,
        baseline_version=args.baseline_version,
        verbose=verbose,
    )
    _create_exclusive_namespace(APP_NS, verbose=verbose)

    try:
        if verbose:
            print("==> Deploying Gateway + HTTPRoute + echo-upgrade on v0.5.0...", flush=True)
        _kubectl_apply(render_upgrade_manifests(echo_image=args.echo_image))
        svc_name, cluster_ip = _wait_gateway_and_route_ready(ROUTE_NAME, path="/", timeout=180.0)

        def _two_ready_dp_pods() -> list[dict[str, Any]]:
            pods = _get_dataplane_pods(ready_only=True)
            assert len(pods) == 2, f"expected 2 ready 0.5.0 dataplane pods, got {len(pods)}"
            return pods

        dp_pods_050 = assert_eventually("2 ready 0.5.0 dataplane pods", _two_ready_dp_pods, timeout=120.0)

        if verbose:
            print(
                f"==> Waiting {args.idle_seconds:.0f}s with zero config changes so 0.5.0 idle timer (>120s) expires...",
                flush=True,
            )
        time.sleep(args.idle_seconds)

        def _idle_aged() -> None:
            now = time.time()
            for p in dp_pods_050:
                ip = p["status"]["podIP"]
                txt = _fetch_http_text(ip, 9090, "/metrics")
                last_ts = parse_prometheus_gauge(txt, "config_last_update_timestamp")
                age = now - last_ts
                assert age >= 120.0, (
                    f"0.5.0 pod {p['metadata']['name']} config age {age:.1f}s < 120s"
                )
                if verbose:
                    print(f"    0.5.0 pod {p['metadata']['name']} idle age: {age:.1f}s", flush=True)

        assert_eventually("0.5.0 dataplanes idle >= 120s", _idle_aged, timeout=30.0, interval=2.0)

        dp_targets_050 = [(p["metadata"]["name"], p["status"]["podIP"]) for p in dp_pods_050]
        load_upgrade = TimestampedClusterIpLoadRunner(cluster_ip, path="/")
        poller_upgrade = ReadyzPoller(dp_targets_050, skip_terminating=True)
        poller_upgrade.start()
        load_upgrade.start()
        try:
            if verbose:
                print(
                    "==> Running single-step helm upgrade v0.5.0 -> target (leaderSelector.enabled=true)...",
                    flush=True,
                )
            _helm_upgrade_target(
                target_chart=args.target_chart,
                base_sets=base_sets,
                extra_sets=[],
                timeout="240s",
            )
            _assert_completion_gate(
                expected_controller_image=args.expected_controller_image,
                expected_dataplane_image=args.expected_dataplane_image,
                expected_gateway_services={svc_name},
                timeout=180.0,
            )
        finally:
            upgrade_stats = load_upgrade.stop()
            readyz_upgrade = poller_upgrade.stop()

        ctrl_svc = _kubectl_json(["get", "service", CONTROLLER_SVC, "-n", CONTROLLER_NS])
        assert ctrl_svc.get("spec", {}).get("selector", {}).get(LEADER_LABEL_KEY) == "true", (
            f"controller Service missing {LEADER_LABEL_KEY}=true selector: {ctrl_svc.get('spec')}"
        )
        ctrl_dep = _kubectl_json(["get", "deployment", CONTROLLER_DEPLOY, "-n", CONTROLLER_NS])
        ctrl_strategy = ctrl_dep.get("spec", {}).get("strategy", {})
        assert ctrl_strategy.get("type") == "RollingUpdate", f"unexpected controller strategy: {ctrl_strategy}"

        print(
            f"[Scenario 1a upgrade v0.5.0->target] requests={upgrade_stats.total}, "
            f"ok={upgrade_stats.succeeded}, failed={upgrade_stats.failed}, "
            f"max_continuous_outage={upgrade_stats.max_continuous_outage_secs:.2f}s, "
            f"0.5.0_readyz_non200={readyz_upgrade.non_200_polls}/{readyz_upgrade.total_polls} "
            f"(max_dip={readyz_upgrade.max_dip_secs:.2f}s)",
            flush=True,
        )
        assert upgrade_stats.total >= 50, f"expected >= 50 requests during upgrade, got {upgrade_stats.total}"
        assert upgrade_stats.succeeded >= 40, (
            f"expected >= 40 succeeded requests during upgrade, got {upgrade_stats.succeeded}"
        )
        assert upgrade_stats.max_continuous_outage_secs <= args.max_upgrade_outage_secs, (
            f"upgrade continuous outage {upgrade_stats.max_continuous_outage_secs:.2f}s > "
            f"max allowed {args.max_upgrade_outage_secs:.2f}s; samples={upgrade_stats.error_samples}"
        )
        assert readyz_upgrade.total_polls > 0, "expected >= 1 /readyz poll during v0.5.0 -> target upgrade"
        assert readyz_upgrade.max_dip_secs <= args.max_upgrade_readyz_dip_secs, (
            f"0.5.0 dataplane /readyz dip {readyz_upgrade.max_dip_secs:.2f}s > "
            f"max allowed {args.max_upgrade_readyz_dip_secs:.2f}s; samples={readyz_upgrade.error_samples}"
        )

        # Scenario 1b: Subsequent controller rolling restart must produce 0 dataplane /readyz dips & 0 dropped requests
        target_dp_pods = assert_eventually(
            "2 ready target dataplane pods",
            lambda: _two_ready_pods_or_fail(),
            timeout=120.0,
        )
        dp_targets_target = [(p["metadata"]["name"], p["status"]["podIP"]) for p in target_dp_pods]

        def _grpc_connected() -> None:
            for name, ip in dp_targets_target:
                txt = _fetch_http_text(ip, 9090, "/metrics")
                val = parse_prometheus_gauge(txt, "grpc_stream_connected")
                assert val == 1.0, f"target pod {name} grpc_stream_connected={val} != 1"

        assert_eventually("target dataplanes connected to controller gRPC", _grpc_connected, timeout=60.0)
        _wait_clusterip_settled(cluster_ip)

        load_restart = TimestampedClusterIpLoadRunner(cluster_ip, path="/")
        poller_restart = ReadyzPoller(dp_targets_target, skip_terminating=False)
        poller_restart.start()
        load_restart.start()
        try:
            if verbose:
                print("==> Running subsequent controller rolling restart (must have 0 dips & 0 drops)...", flush=True)
            _run_cmd(["kubectl", "rollout", "restart", f"deployment/{CONTROLLER_DEPLOY}", "-n", CONTROLLER_NS])
            _run_cmd(
                [
                    "kubectl",
                    "rollout",
                    "status",
                    f"deployment/{CONTROLLER_DEPLOY}",
                    "-n",
                    CONTROLLER_NS,
                    "--timeout=180s",
                ]
            )
            assert_eventually(
                "leader pod elected after rolling restart",
                lambda: _probe_leader_and_standbys(1),
                timeout=60.0,
            )
            time.sleep(2.0)
        finally:
            restart_stats = load_restart.stop()
            readyz_restart = poller_restart.stop()

        print(
            f"[Scenario 1b post-upgrade controller restart] requests={restart_stats.total}, "
            f"failed={restart_stats.failed}, readyz_non200={readyz_restart.non_200_polls}/{readyz_restart.total_polls}",
            flush=True,
        )
        assert restart_stats.total >= 50, f"expected >= 50 requests during controller restart, got {restart_stats.total}"
        assert restart_stats.failed == 0, (
            f"post-upgrade controller restart dropped {restart_stats.failed} requests: {restart_stats.error_samples}"
        )
        assert readyz_restart.total_polls > 0, "expected >= 1 /readyz poll during controller rolling restart"
        assert readyz_restart.non_200_polls == 0, (
            f"post-upgrade controller restart saw dataplane /readyz dips: {readyz_restart.error_samples}"
        )

        # ------------------------------------------------------------------
        # Scenario 2: controller.replicas=2 failover & post-failover route
        # ------------------------------------------------------------------
        if verbose:
            print("==> Upgrading controller to replicas=2 for HA failover & chaos checks...", flush=True)
        _helm_upgrade_target(
            target_chart=args.target_chart,
            base_sets=base_sets,
            extra_sets=["controller.replicas=2"],
            timeout="180s",
        )
        ctrl_pdb = _kubectl_json(["get", "pdb", f"{CONTROLLER_DEPLOY}", "-n", CONTROLLER_NS])
        assert ctrl_pdb.get("spec", {}).get("minAvailable") == 1, f"unexpected controller PDB: {ctrl_pdb}"
        ctrl_dep = _kubectl_json(["get", "deployment", CONTROLLER_DEPLOY, "-n", CONTROLLER_NS])
        ctrl_pod_spec = ctrl_dep.get("spec", {}).get("template", {}).get("spec", {})
        ctrl_tsc = ctrl_pod_spec.get("topologySpreadConstraints") or []
        assert ctrl_tsc and ctrl_tsc[0].get("matchLabelKeys") == ["pod-template-hash"], (
            f"unexpected controller topologySpreadConstraints: {ctrl_tsc}"
        )
        ctrl_ann = ctrl_dep.get("spec", {}).get("template", {}).get("metadata", {}).get("annotations", {})
        assert ctrl_ann.get("prometheus.io/scrape") == "true" and ctrl_ann.get("prometheus.io/port") == "8082", (
            f"missing controller Prometheus annotations: {ctrl_ann}"
        )

        leader_name, _leader_ip, _ = assert_eventually(
            "2 healthy controller pods (1 leader + 1 standby)",
            lambda: _probe_leader_and_standbys(2),
            timeout=60.0,
        )

        # Graceful failover: delete active leader
        load_graceful = TimestampedClusterIpLoadRunner(cluster_ip, path="/")
        poller_graceful = ReadyzPoller(dp_targets_target, skip_terminating=False)
        poller_graceful.start()
        load_graceful.start()
        try:
            t0 = time.monotonic()
            if verbose:
                print(f"==> Deleting active leader pod {leader_name} gracefully...", flush=True)
            _run_cmd(["kubectl", "delete", "pod", leader_name, "-n", CONTROLLER_NS, "--wait=false"])

            def _graceful_promoted() -> str:
                new_leader, _, new_standbys = _probe_leader_and_standbys(2)
                assert new_leader != leader_name, (
                    f"expected a replacement leader != {leader_name}, got leader={new_leader} standbys={new_standbys}"
                )
                assert len(new_standbys) == 1, f"expected 1 standby after failover, got {new_standbys}"
                return new_leader

            leader_after_graceful = assert_eventually(
                "standby promotion + replacement after graceful delete",
                _graceful_promoted,
                timeout=45.0,
                interval=1.0,
            )
            graceful_secs = time.monotonic() - t0
            time.sleep(2.0)
        finally:
            graceful_stats = load_graceful.stop()
            readyz_graceful = poller_graceful.stop()

        print(
            f"[Scenario 2a graceful failover] leader={leader_name}->{leader_after_graceful} "
            f"in {graceful_secs:.2f}s, requests={graceful_stats.total}, failed={graceful_stats.failed}, "
            f"readyz_non200={readyz_graceful.non_200_polls}",
            flush=True,
        )
        assert graceful_stats.total >= 50
        assert graceful_stats.failed == 0, f"graceful failover dropped requests: {graceful_stats.error_samples}"
        assert readyz_graceful.total_polls > 0, "expected >= 1 /readyz poll during graceful failover"
        assert readyz_graceful.non_200_polls == 0, f"graceful failover /readyz dips: {readyz_graceful.error_samples}"

        # Hard crash failover: force-delete active leader (--grace-period=0 --force)
        leader_before_crash, _, _ = _probe_leader_and_standbys(2)
        load_crash = TimestampedClusterIpLoadRunner(cluster_ip, path="/")
        poller_crash = ReadyzPoller(dp_targets_target, skip_terminating=False)
        poller_crash.start()
        load_crash.start()
        try:
            t0 = time.monotonic()
            if verbose:
                print(f"==> Force-deleting active leader pod {leader_before_crash} (hard crash)...", flush=True)
            _run_cmd(
                [
                    "kubectl",
                    "delete",
                    "pod",
                    leader_before_crash,
                    "-n",
                    CONTROLLER_NS,
                    "--grace-period=0",
                    "--force",
                ]
            )

            def _crash_promoted() -> str:
                new_leader, _, new_standbys = _probe_leader_and_standbys(2)
                assert new_leader != leader_before_crash, (
                    f"expected a replacement leader != {leader_before_crash} after crash, got {new_leader}"
                )
                assert len(new_standbys) == 1, f"expected 1 standby after crash failover, got {new_standbys}"
                return new_leader

            leader_after_crash = assert_eventually(
                "standby takeover after Lease expiry on hard crash",
                _crash_promoted,
                timeout=60.0,
                interval=1.0,
            )
            crash_secs = time.monotonic() - t0
            time.sleep(2.0)
        finally:
            crash_stats = load_crash.stop()
            readyz_crash = poller_crash.stop()

        print(
            f"[Scenario 2b hard crash failover] leader={leader_before_crash}->{leader_after_crash} "
            f"in {crash_secs:.2f}s, requests={crash_stats.total}, failed={crash_stats.failed}, "
            f"readyz_non200={readyz_crash.non_200_polls}",
            flush=True,
        )
        assert crash_stats.total >= 50
        assert crash_stats.failed == 0, f"hard crash failover dropped requests: {crash_stats.error_samples}"
        assert readyz_crash.total_polls > 0, "expected >= 1 /readyz poll during hard crash failover"
        assert readyz_crash.non_200_polls == 0, f"hard crash failover /readyz dips: {readyz_crash.error_samples}"

        # Post-failover HTTPRoute reconciliation
        if verbose:
            print("==> Verifying post-failover HTTPRoute reconciliation within 30s...", flush=True)
        pre_status, pre_headers, _ = _http_gateway_get(cluster_ip, "/post-failover")
        assert pre_status == 200, f"expected baseline GET /post-failover -> 200, got HTTP {pre_status}"
        assert pre_headers.get(POST_FAILOVER_HEADER_NAME.lower()) != POST_FAILOVER_HEADER_VALUE, (
            f"pre-failover GET /post-failover unexpectedly carried {POST_FAILOVER_HEADER_NAME}: {pre_headers!r}"
        )
        _kubectl_apply(render_post_failover_manifests())
        _wait_gateway_and_route_ready(
            POST_FAILOVER_ROUTE_NAME,
            path="/post-failover",
            expected_header=(POST_FAILOVER_HEADER_NAME, POST_FAILOVER_HEADER_VALUE),
            timeout=30.0,
        )

        # ------------------------------------------------------------------
        # Scenario 3: Live manageReplicas SSA handoff + kubectl scale + HPA
        # ------------------------------------------------------------------
        if verbose:
            print("==> Testing dataplane.manageReplicas SSA handoff & autoscaling/v2 HPA...", flush=True)
        _helm_upgrade_target(
            target_chart=args.target_chart,
            base_sets=base_sets,
            extra_sets=["controller.replicas=2", "dataplane.replicasPerGateway=5"],
            timeout="180s",
        )
        assert_eventually(
            "dataplane scaled to 5 replicas by minkgw-provisioner",
            lambda: _assert_dep_replicas_and_ownership(expected_replicas=5, expected_owner=True),
            timeout=120.0,
        )

        # Transition manageReplicas true -> false with replicasPerGateway=2 (must retain 5!)
        _helm_upgrade_target(
            target_chart=args.target_chart,
            base_sets=base_sets,
            extra_sets=[
                "controller.replicas=2",
                "dataplane.replicasPerGateway=2",
                "dataplane.manageReplicas=false",
            ],
            timeout="180s",
        )
        _patch_infra_annotation_barrier("handoff-1")
        _assert_dep_replicas_and_ownership(expected_replicas=5, expected_owner=False)

        # External scale via kubectl scale --replicas=7 survives reconcile and controller restart
        dep_name = _get_dataplane_deployment()["metadata"]["name"]
        _run_cmd(["kubectl", "scale", f"deployment/{dep_name}", "-n", APP_NS, "--replicas=7"])
        assert_eventually(
            "kubectl scale=7 ready",
            lambda: _assert_dep_replicas_and_ownership(expected_replicas=7, expected_owner=False),
            timeout=120.0,
        )
        _patch_infra_annotation_barrier("handoff-2")
        _assert_dep_replicas_and_ownership(expected_replicas=7, expected_owner=False)

        _run_cmd(["kubectl", "rollout", "restart", f"deployment/{CONTROLLER_DEPLOY}", "-n", CONTROLLER_NS])
        _run_cmd(
            [
                "kubectl",
                "rollout",
                "status",
                f"deployment/{CONTROLLER_DEPLOY}",
                "-n",
                CONTROLLER_NS,
                "--timeout=180s",
            ]
        )
        _patch_infra_annotation_barrier("handoff-3")
        _assert_dep_replicas_and_ownership(expected_replicas=7, expected_owner=False)

        # Enable controller-managed autoscaling/v2 HPA
        _helm_upgrade_target(
            target_chart=args.target_chart,
            base_sets=base_sets,
            extra_sets=[
                "controller.replicas=2",
                "dataplane.replicasPerGateway=2",
                "dataplane.manageReplicas=true",
                "dataplane.autoscaling.enabled=true",
                "dataplane.autoscaling.minReplicas=2",
                "dataplane.autoscaling.maxReplicas=6",
                "dataplane.autoscaling.targetCPUUtilizationPercentage=75",
            ],
            timeout="180s",
        )
        assert_eventually(
            "autoscaling/v2 HPA created and Deployment replicas delegated",
            lambda: _assert_hpa_state(dep_name=dep_name),
            timeout=90.0,
        )

        # Disable HPA -> cleaned up, ownership restored, replicas back to 2, HTTP 200
        _helm_upgrade_target(
            target_chart=args.target_chart,
            base_sets=base_sets,
            extra_sets=[
                "controller.replicas=2",
                "dataplane.replicasPerGateway=2",
                "dataplane.manageReplicas=true",
                "dataplane.autoscaling.enabled=false",
            ],
            timeout="180s",
        )
        assert_eventually(
            "HPA deleted and Deployment scaled back to 2 under minkgw-provisioner",
            lambda: _assert_hpa_deleted_and_restored(dep_name=dep_name),
            timeout=120.0,
        )
        status, _, _ = _http_gateway_get(cluster_ip, "/")
        assert status == 200, f"expected GET / -> 200 after Scenario 3, got HTTP {status}"
        print("[Scenario 3 manageReplicas & HPA] PASSED", flush=True)
    except Exception:
        _dump_namespace_diagnostics(APP_NS)
        raise
    finally:
        _delete_namespace(APP_NS, verbose=verbose)


def _two_ready_pods_or_fail() -> list[dict[str, Any]]:
    pods = _get_dataplane_pods(ready_only=True)
    assert len(pods) == 2, f"expected 2 ready target dataplane pods, got {len(pods)}"
    return pods


def _assert_dep_replicas_and_ownership(*, expected_replicas: int, expected_owner: bool) -> None:
    dep = _get_dataplane_deployment()
    spec_r = dep.get("spec", {}).get("replicas")
    ready_r = dep.get("status", {}).get("readyReplicas") or 0
    owns = manager_owns_spec_replicas(dep.get("metadata", {}), PROVISIONER_FIELD_MANAGER)
    assert spec_r == expected_replicas, f"expected spec.replicas={expected_replicas}, got {spec_r!r}"
    assert ready_r == expected_replicas, f"expected readyReplicas={expected_replicas}, got {ready_r!r}"
    assert owns is expected_owner, (
        f"expected manager_owns_spec_replicas({PROVISIONER_FIELD_MANAGER!r}) == {expected_owner}, got {owns}"
    )


def _assert_hpa_state(*, dep_name: str) -> None:
    hpa = _kubectl_json(["get", "hpa.v2.autoscaling", dep_name, "-n", APP_NS])
    owners = hpa.get("metadata", {}).get("ownerReferences") or []
    assert any(
        o.get("kind") == "Gateway" and o.get("name") == GATEWAY_NAME and o.get("controller") is True
        for o in owners
    ), f"HPA {dep_name} missing controller OwnerReference to {GATEWAY_NAME}: {owners}"
    hpa_spec = hpa.get("spec", {})
    ref = hpa_spec.get("scaleTargetRef", {})
    assert ref.get("kind") == "Deployment" and ref.get("name") == dep_name, f"unexpected HPA target: {ref}"
    assert hpa_spec.get("minReplicas") == 2 and hpa_spec.get("maxReplicas") == 6, f"unexpected bounds: {hpa_spec}"
    metrics = hpa_spec.get("metrics") or []
    assert any(
        m.get("type") == "Resource"
        and m.get("resource", {}).get("name") == "cpu"
        and m.get("resource", {}).get("target", {}).get("averageUtilization") == 75
        for m in metrics
    ), f"unexpected HPA metrics: {metrics}"

    pdb = _kubectl_json(["get", "pdb", dep_name, "-n", APP_NS])
    assert pdb.get("spec", {}).get("maxUnavailable") == 1, f"expected PDB maxUnavailable=1: {pdb.get('spec')}"

    dep = _get_dataplane_deployment()
    assert not manager_owns_spec_replicas(dep.get("metadata", {}), PROVISIONER_FIELD_MANAGER), (
        "minkgw-provisioner must not own Deployment.spec.replicas when HPA is enabled"
    )


def _assert_hpa_deleted_and_restored(*, dep_name: str) -> None:
    proc = _run_cmd(["kubectl", "get", "hpa.v2.autoscaling", dep_name, "-n", APP_NS], check=False)
    assert proc.returncode != 0 and "NotFound" in proc.stderr, (
        f"expected HPA {dep_name} to be deleted, rc={proc.returncode} stdout={proc.stdout} stderr={proc.stderr}"
    )
    _assert_dep_replicas_and_ownership(expected_replicas=2, expected_owner=True)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run live k3s Phase 4b HA upgrade, failover, and autoscaling e2e tests."
    )
    parser.add_argument("--target-chart", required=True, help="Path to target Helm chart tarball or directory.")
    parser.add_argument("--expected-controller-image", required=True, help="Expected controller container image.")
    parser.add_argument("--expected-dataplane-image", required=True, help="Expected dataplane container image.")
    parser.add_argument(
        "--target-helm-set",
        action="append",
        default=[],
        help="Additional --set key=val args for target chart upgrades (repeatable).",
    )
    parser.add_argument(
        "--baseline-chart",
        default=DEFAULT_BASELINE_CHART,
        help=f"Baseline chart OCI reference (default: {DEFAULT_BASELINE_CHART}).",
    )
    parser.add_argument(
        "--baseline-version",
        default=DEFAULT_BASELINE_VERSION,
        help=f"Baseline chart version (default: {DEFAULT_BASELINE_VERSION}).",
    )
    parser.add_argument(
        "--idle-seconds",
        type=float,
        default=125.0,
        help="Seconds to keep v0.5.0 dataplanes idle before upgrading (default: 125.0).",
    )
    parser.add_argument(
        "--max-upgrade-outage-secs",
        type=float,
        default=25.0,
        help="Maximum allowed continuous HTTP outage seconds during v0.5.0->target upgrade (default: 25.0).",
    )
    parser.add_argument(
        "--max-upgrade-readyz-dip-secs",
        type=float,
        default=25.0,
        help="Maximum allowed v0.5.0 dataplane /readyz dip seconds during v0.5.0->target upgrade (default: 25.0).",
    )
    parser.add_argument(
        "--echo-image",
        default=DEFAULT_ECHO_IMAGE,
        help=f"Backend echo container image (default: {DEFAULT_ECHO_IMAGE}).",
    )
    parser.add_argument("--verbose", action="store_true", help="Print verbose progress logs.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    run_suite(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
