#!/usr/bin/env python3
"""Live k3s e2e test: Flux moves a minkgw release to another namespace.

Needs a disposable cluster with the Gateway API CRDs but without Flux and minkgw,
and `flux`, `helm` and `kubectl` on the PATH. A registry in the cluster stands in
for the Git repository, and one pushed revision is one commit:

  1. Install minkgw with a HelmRelease.
  2. Change `targetNamespace` of the HelmRelease.
  3. Replace the HelmRelease with one in another namespace.

Every move is one revision, with a Gateway in place and requests running. After
each, nothing of the old release may be left, the new controller must run the same
dataplane Deployment, and it must apply a new route. No request may fail.
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import pathlib
import sys
import tempfile
import time
from typing import Any

E2E_DIR = pathlib.Path(__file__).resolve().parent
if str(E2E_DIR) not in sys.path:
    sys.path.insert(0, str(E2E_DIR))

import ha_upgrade_and_failover_e2e as ha

FLUX_NS = "flux-system"
FLUX_COMPONENTS = "source-controller,kustomize-controller,helm-controller"
REGISTRY_NS = "flux-e2e-registry"
REGISTRY_IMAGE = "docker.io/library/registry:2@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373"
CONFIG_NAME = "cluster-config"
CHART_SOURCE = "minkgw-chart"
RELEASE = "minkgw"
MOVED_HEADER = "X-Moved-To"
# Every namespaced or per-namespace kind of the chart. The GatewayClass is shared by both releases.
RELEASE_KINDS = (
    "deployments,services,serviceaccounts,secrets,configmaps,poddisruptionbudgets,networkpolicies,"
    "roles,rolebindings,clusterroles,clusterrolebindings"
)
CONTROLLER_SELECTOR = "app.kubernetes.io/name=minkgw,app.kubernetes.io/component=controller"


@dataclasses.dataclass(frozen=True)
class Placement:
    """Where one revision puts the HelmRelease and what it installs."""

    title: str
    helmrelease_ns: str
    target_ns: str


PLACEMENTS = (
    Placement("install", FLUX_NS, "minkgw-a"),
    Placement("change targetNamespace", FLUX_NS, "minkgw-b"),
    Placement("replace the HelmRelease", "minkgw-c", "minkgw-c"),
)


def render_registry() -> dict[str, Any]:
    labels = {"app": "registry"}
    return {
        "apiVersion": "v1",
        "kind": "List",
        "items": [
            {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": REGISTRY_NS}},
            {
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {"name": "registry", "namespace": REGISTRY_NS},
                "spec": {
                    "selector": {"matchLabels": labels},
                    "template": {
                        "metadata": {"labels": labels},
                        "spec": {
                            "containers": [
                                {
                                    "name": "registry",
                                    "image": REGISTRY_IMAGE,
                                    "ports": [{"containerPort": 5000}],
                                    "readinessProbe": {"httpGet": {"path": "/v2/", "port": 5000}},
                                }
                            ]
                        },
                    },
                },
            },
            {
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "registry", "namespace": REGISTRY_NS},
                "spec": {"selector": labels, "ports": [{"port": 5000}]},
            },
        ],
    }


def _oci_repository(name: str, url: str, tag: str) -> dict[str, Any]:
    return {
        "apiVersion": "source.toolkit.fluxcd.io/v1",
        "kind": "OCIRepository",
        "metadata": {"name": name, "namespace": FLUX_NS},
        "spec": {"interval": "1h", "url": url, "insecure": True, "ref": {"tag": tag}},
    }


def render_flux_sync(registry: str) -> dict[str, Any]:
    """The source and the Kustomization that apply every pushed revision."""
    return {
        "apiVersion": "v1",
        "kind": "List",
        "items": [
            _oci_repository(CONFIG_NAME, f"oci://{registry}/{CONFIG_NAME}", "main"),
            {
                "apiVersion": "kustomize.toolkit.fluxcd.io/v1",
                "kind": "Kustomization",
                "metadata": {"name": CONFIG_NAME, "namespace": FLUX_NS},
                "spec": {
                    "interval": "1h",
                    "retryInterval": "10s",
                    "prune": True,
                    "path": "./",
                    "sourceRef": {"kind": "OCIRepository", "name": CONFIG_NAME},
                },
            },
        ],
    }


def render_revision(
    placement: Placement, *, registry: str, chart_version: str, values: dict[str, Any]
) -> dict[str, Any]:
    """The whole content of one commit."""
    items: list[dict[str, Any]] = [
        _oci_repository(CHART_SOURCE, f"oci://{registry}/charts/minkgw", chart_version)
    ]
    if placement.helmrelease_ns != FLUX_NS:
        items.append(
            {
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {"name": placement.helmrelease_ns},
            }
        )
    items.append(
        {
            "apiVersion": "helm.toolkit.fluxcd.io/v2",
            "kind": "HelmRelease",
            "metadata": {"name": RELEASE, "namespace": placement.helmrelease_ns},
            "spec": {
                "interval": "1h",
                "releaseName": RELEASE,
                "targetNamespace": placement.target_ns,
                "chartRef": {"kind": "OCIRepository", "name": CHART_SOURCE, "namespace": FLUX_NS},
                "install": {"createNamespace": True},
                "values": values,
            },
        }
    )
    return {"apiVersion": "v1", "kind": "List", "items": items}


def render_moved_route(target_ns: str) -> dict[str, Any]:
    """A route that only a controller running after the move can have applied."""
    route = ha.render_post_failover_manifests()
    route["metadata"]["name"] = f"moved-to-{target_ns}"
    rule = route["spec"]["rules"][0]
    rule["matches"] = [{"path": {"type": "PathPrefix", "value": f"/{target_ns}"}}]
    rule["filters"][0]["responseHeaderModifier"]["set"] = [{"name": MOVED_HEADER, "value": target_ns}]
    return route


def find_conflicts(
    *, namespaces: list[str], crds: list[str], gateway_classes: list[str], controllers: list[str]
) -> list[str]:
    """What in the cluster this suite would overwrite or prune."""
    ours = {FLUX_NS, REGISTRY_NS, ha.APP_NS} | {ns for p in PLACEMENTS for ns in (p.helmrelease_ns, p.target_ns)}
    return [
        *(f"namespace {ns}" for ns in namespaces if ns in ours),
        *(f"CRD {crd}" for crd in crds if crd.endswith(".fluxcd.io")),
        *(f"GatewayClass {name}" for name in gateway_classes if name == ha.GATEWAY_CLASS),
        *(f"minkgw controller {name}" for name in controllers),
    ]


def preflight(*, disposable_cluster: bool) -> None:
    """Stop before the first write unless the cluster is meant for this suite. Only reads."""
    if not disposable_cluster:
        raise SystemExit("this suite installs Flux and prunes objects: pass --disposable-cluster to run it")

    def names(*args: str) -> list[str]:
        template = '{range .items[*]}{.metadata.name}{"\\n"}{end}'
        return ha._run_cmd(["kubectl", "get", *args, "-o", f"jsonpath={template}"]).stdout.split()

    conflicts = find_conflicts(
        namespaces=names("namespaces"),
        crds=names("customresourcedefinitions"),
        gateway_classes=names("gatewayclasses.gateway.networking.k8s.io"),
        controllers=names("deployments", "-A", "-l", CONTROLLER_SELECTOR),
    )
    if conflicts:
        raise SystemExit(f"the cluster is already in use, nothing was changed: {', '.join(conflicts)}")


def parse_release_objects(output: str) -> list[tuple[str, str, str]]:
    """`(release namespace, kind, name)` of every object that Helm marked as part of RELEASE."""
    rows = [line.split("\t") for line in output.splitlines()]
    return sorted((namespace, kind, name) for kind, name, release, namespace in rows if release == RELEASE)


def check_no_leftovers(placement: Placement, objects: list[tuple[str, str, str]]) -> None:
    """The release in `target_ns` is complete, and no object of another one is left."""
    leftovers = [f"{kind} {name} of the release in {ns}" for ns, kind, name in objects if ns != placement.target_ns]
    assert not leftovers, f"left behind: {', '.join(leftovers)}"
    missing = {"Deployment", "Service", "ServiceAccount", "Secret", "ClusterRole"} - {kind for _, kind, _ in objects}
    assert not missing, f"the release in {placement.target_ns} has no {', '.join(sorted(missing))}"


def _release_objects() -> list[tuple[str, str, str]]:
    # Only metadata, so that no Secret data can end up in an error message.
    annotation = r"{.metadata.annotations.meta\.helm\.sh/release-%s}"
    template = (
        r'{range .items[*]}{.kind}{"\t"}{.metadata.name}{"\t"}'
        + annotation % "name" + r'{"\t"}' + annotation % "namespace" + r'{"\n"}{end}'
    )  # fmt: skip
    return parse_release_objects(ha._run_cmd(["kubectl", "get", RELEASE_KINDS, "-A", "-o", f"jsonpath={template}"]).stdout)


def check_single_install(
    placement: Placement,
    *,
    helmreleases: list[dict[str, Any]],
    controllers: list[dict[str, Any]],
) -> None:
    """Exactly one ready HelmRelease and one available controller, both where they belong."""
    found = [(h["metadata"]["namespace"], h["metadata"]["name"]) for h in helmreleases]
    assert found == [(placement.helmrelease_ns, RELEASE)], f"unexpected HelmReleases: {found}"
    release = helmreleases[0]
    status, reason, observed = ha.condition_status(release.get("status", {}).get("conditions", []), "Ready")
    generation = release["metadata"]["generation"]
    assert status == "True" and observed == generation, (
        f"HelmRelease Ready={status} reason={reason} observed={observed} generation={generation}"
    )
    namespaces = [d["metadata"]["namespace"] for d in controllers]
    assert namespaces == [placement.target_ns], f"controllers in {namespaces}, expected {placement.target_ns}"
    available = controllers[0].get("status", {}).get("availableReplicas", 0)
    assert available == 1, f"controller in {placement.target_ns} has {available} available replicas"


def check_dataplane(deployment: dict[str, Any], *, pods: int, uid: str | None, controller_ns: str) -> None:
    """The same Deployment as before, completely rolled over to the controller in `controller_ns`."""
    meta, spec, status = deployment["metadata"], deployment["spec"], deployment.get("status", {})
    assert uid in (None, meta["uid"]), f"dataplane Deployment was replaced: {uid} -> {meta['uid']}"
    text = json.dumps(spec["template"]["spec"])
    assert f"{ha.CONTROLLER_SVC}.{controller_ns}" in text, f"dataplane does not dial the controller in {controller_ns}"
    want = spec["replicas"]
    counts = {k: status.get(k, 0) for k in ("replicas", "updatedReplicas", "availableReplicas")}
    assert status.get("observedGeneration") == meta["generation"] and set(counts.values()) == {want}, (
        f"dataplane rollout not finished: {counts}, expected {want}"
    )
    # Terminating pods no longer count as replicas, but still drain.
    assert pods == want, f"{pods} dataplane pods, expected {want}"


def _items(*args: str) -> list[dict[str, Any]]:
    return ha._kubectl_json(["get", *args])["items"]


def _push_revision(registry: str, revision: str, manifests: dict[str, Any]) -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        pathlib.Path(tmpdir, "manifests.yaml").write_text(json.dumps(manifests), encoding="utf-8")
        ha._run_cmd(
            [
                "flux", "push", "artifact", f"oci://{registry}/{CONFIG_NAME}:main",
                "--path", tmpdir, "--source", "e2e", "--revision", revision, "--insecure-registry",
            ]
        )  # fmt: skip
    ha._run_cmd(["flux", "reconcile", "source", "oci", CONFIG_NAME, "--timeout", "60s"])


def _wait_installed(placement: Placement, uid: str | None, timeout: float) -> str:
    def _check() -> str:
        check_single_install(
            placement,
            helmreleases=_items("helmreleases.helm.toolkit.fluxcd.io", "-A"),
            controllers=_items("deployments", "-A", "-l", CONTROLLER_SELECTOR),
        )
        check_no_leftovers(placement, _release_objects())
        gateway_class = ha._kubectl_json(["get", "gatewayclass", ha.GATEWAY_CLASS])
        accepted, reason, _ = ha.condition_status(gateway_class.get("status", {}).get("conditions", []), "Accepted")
        assert accepted == "True", f"GatewayClass Accepted={accepted} reason={reason}"
        deployment = ha._get_dataplane_deployment()
        check_dataplane(
            deployment, pods=len(ha._get_dataplane_pods()), uid=uid, controller_ns=placement.target_ns
        )
        return str(deployment["metadata"]["uid"])

    return ha.assert_eventually(f"{placement.title}: one install in {placement.target_ns}", _check, timeout=timeout)


def run_suite(args: argparse.Namespace) -> None:
    def log(message: str) -> None:
        if args.verbose:
            print(f"==> {message}", flush=True)

    preflight(disposable_cluster=args.disposable_cluster)
    log("Installing Flux and the registry...")
    ha._run_cmd(["flux", "install", "--components", FLUX_COMPONENTS, "--timeout", "5m"])
    ha._kubectl_apply(render_registry())
    ha._run_cmd(["kubectl", "rollout", "status", "deploy/registry", "-n", REGISTRY_NS, "--timeout=180s"])
    service = ha._kubectl_json(["get", "service", "registry", "-n", REGISTRY_NS])
    registry = f"{service['spec']['clusterIP']}:5000"

    metadata = ha._run_cmd(["helm", "show", "chart", args.chart]).stdout
    chart_version = next(line.split()[1] for line in metadata.splitlines() if line.startswith("version:"))
    # The Service can refuse connections for a moment after the pod is ready.
    ha.assert_eventually(
        "chart push to the registry",
        lambda: ha._run_cmd(["helm", "push", args.chart, f"oci://{registry}/charts", "--plain-http"]),
        timeout=60.0,
    )
    values = json.loads(pathlib.Path(args.values).read_text(encoding="utf-8"))
    ha._kubectl_apply(render_flux_sync(registry))

    ha._create_exclusive_namespace(ha.APP_NS, verbose=args.verbose)
    ha._kubectl_apply(ha.render_upgrade_manifests(echo_image=args.echo_image))

    uid: str | None = None
    cluster_ip = ""
    for number, placement in enumerate(PLACEMENTS, start=1):
        log(f"Revision {number}: {placement.title} -> {placement.target_ns}")
        load = ha.TimestampedClusterIpLoadRunner(cluster_ip) if cluster_ip else None
        if load:
            load.start()
        started = time.monotonic()
        try:
            _push_revision(
                registry,
                f"main@sha1:{number:040x}",
                render_revision(placement, registry=registry, chart_version=chart_version, values=values),
            )
            uid = _wait_installed(placement, uid, args.move_timeout)
            elapsed = time.monotonic() - started
            ha._kubectl_apply(render_moved_route(placement.target_ns))
            _, cluster_ip = ha._wait_gateway_and_route_ready(
                f"moved-to-{placement.target_ns}",
                path=f"/{placement.target_ns}",
                expected_header=(MOVED_HEADER, placement.target_ns),
            )
        finally:
            stats = load.stop() if load else None
        log(f"{placement.title}: done after {elapsed:.0f}s")
        if stats:
            log(f"requests={stats.total}, failed={stats.failed}, max outage={stats.max_continuous_outage_secs:.2f}s")
            assert stats.succeeded > 0 and stats.failed == 0, (
                f"{placement.title}: {stats.failed} of {stats.total} requests failed: {stats.error_samples}"
            )
    log("All moves passed.")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Move a minkgw release between namespaces with Flux.")
    parser.add_argument("--chart", required=True, help="Packaged minkgw chart (.tgz).")
    parser.add_argument("--values", required=True, help="JSON file with the chart values of the HelmRelease.")
    parser.add_argument("--echo-image", default=ha.DEFAULT_ECHO_IMAGE, help="Backend image (default: %(default)s).")
    parser.add_argument(
        "--move-timeout", type=float, default=240.0, help="Seconds for the install and for each move (default: %(default)s)."
    )
    parser.add_argument(
        "--disposable-cluster",
        action="store_true",
        help="Required: confirms that the current kube context is a cluster that this suite may change.",
    )
    parser.add_argument("--verbose", action="store_true", help="Print progress.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    run_suite(parse_args(argv))
    return 0


if __name__ == "__main__":
    sys.exit(main())
