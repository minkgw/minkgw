# minkgw Deployment and Operations Guide

minkgw is a Kubernetes Gateway API implementation in Rust. It deploys as a controller (a Kubernetes operator) that watches Gateway API resources, compiles routing config and streams it over gRPC with TLS to the dataplanes (proxies on the Rama network stack) it provisions: one Deployment, Service, PodDisruptionBudget, and optional HorizontalPodAutoscaler per Gateway.

## Prerequisites

- Kubernetes 1.32+ (the Gateway API v1.7 CRDs use CEL helpers older API servers lack)
- Helm 3.8+ (OCI registry support)
- `kubectl` with cluster-admin access (the controller needs a ClusterRole for Gateway API resources, Secrets, Services, Deployments, PodDisruptionBudgets, HorizontalPodAutoscalers, and EndpointSlices)

## Installing

### Gateway API CRDs

Gateway API v1.7.1's standard bundle (`standard-install.yaml`) includes all ten CRDs; experimental `ExternalAuth` filters (GEP-1494 / GEP-5224) and CI conformance tests require the experimental bundle:

```bash
kubectl apply --server-side --force-conflicts \
  -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.1/experimental-install.yaml
```

On k3s >= v1.37, set `--disable=gateway-api-crd` before first start so its bundled chart does not overwrite the Gateway API CRDs.

### Helm chart

The chart is published to GHCR as an OCI artifact with every release, and its images (`ghcr.io/minkgw/controller`, `ghcr.io/minkgw/dataplane`, `linux/amd64` and `linux/arm64`) are tagged with the same version, which the chart pins as its `appVersion`:

```bash
helm install minkgw oci://ghcr.io/minkgw/charts/minkgw --version 0.9.1 \
  --namespace minkgw --create-namespace
```

The chart creates:

- the controller **Deployment** (`RollingUpdate` with `maxSurge: 1, maxUnavailable: 0`, warm standby pods when `controller.replicas >= 2`), its optional **PodDisruptionBudget** (enabled automatically when `controller.replicas >= 2`), and its ClusterIP **Service** (selecting only the active leader Pod via `minkgw.dev/leader: "true"` when `controller.leaderSelector.enabled: true`);
- the **GatewayClass** `controller.gatewayClassName` (default `minkgw`), with the `controllerName` `controller.controllerName` (default `github.com/minkgw/minkgw`), and a **ConfigMap** with a copy, from which the controller creates the GatewayClass again if it is missing;
- the **ServiceAccount**, **ClusterRole** and **ClusterRoleBinding** for the controller, plus a namespaced Role for its leader-election `Lease` (`get`, `create`, `update`) and controller Pod leader labels (`get`, `list`, `patch`);
- the TLS **Secret** for the config stream (see below), and an optional **NetworkPolicy** for the controller.

Dataplanes are not chart objects. For every accepted Gateway the controller provisions a dataplane **Deployment** (`dataplane.replicasPerGateway` pods, or delegated when `dataplane.manageReplicas: false` / `dataplane.autoscaling.enabled: true`), a **Service** (`dataplane.service.type`, one port per listener), a **PodDisruptionBudget**, and an optional `autoscaling/v2` **HorizontalPodAutoscaler** (when `dataplane.autoscaling.enabled: true`) in the Gateway's namespace, all owned by the Gateway and garbage-collected with it. The `dataplane.*` values are the template for those objects. Provisioned object names are `minkgw-<gateway>-<first 8 alnum chars of uid>` (truncated to 63 characters, with RFC 1035 DNS-label sanitization for Services). Objects are labelled `gateway.minkgw.dev/name`, `gateway.minkgw.dev/namespace`, and `gateway.networking.k8s.io/gateway-name`, and carry the Gateway's `spec.infrastructure.labels` / `.annotations`. For Gateway names up to 63 characters both `gateway.minkgw.dev/name` (also used in the pod selector) and `gateway.networking.k8s.io/gateway-name` carry the verbatim name; for names over 63 characters both use `<first <=46 chars>_<16-hex FNV-1a-64>` (with a `gw_` fallback prefix if the truncated prefix has no alphanumeric characters), so `-l gateway.networking.k8s.io/gateway-name=<name>` and `-l gateway.minkgw.dev/name=<name>` will not match objects of Gateways with names over 63 characters. Each dataplane receives only its Gateway's config over the gRPC stream and has no Kubernetes API access. The Gateway's `status.addresses` is the Service's address (the LoadBalancer ingress once assigned, the ClusterIP otherwise), published once the controller can reach a ready dataplane through it. Until then, and whenever the last ready dataplane pod is gone, `status.addresses` is empty and the Gateway is `Programmed=False` (`Reason=AddressNotAssigned` if a dataplane has applied the config, `Pending` otherwise). A Gateway that is not accepted has no address either and reports `Reason=Invalid`.

### Several installs in one cluster

One install serves all Gateways of a cluster. If you need a second one, give it a namespace, a release name, a `controller.gatewayClassName` and a `controller.controllerName` of its own:

```bash
helm install minkgw-staging deploy/helm -n minkgw-staging --create-namespace \
  --set controller.gatewayClassName=minkgw-staging \
  --set controller.controllerName=example.com/minkgw-staging
```

Two installs in one namespace share the leader election Lease, so only one of them works. Kubernetes does not let you change the `controllerName` of a GatewayClass, so choose it at the first install.

Two installs with the same `controllerName` would both serve every GatewayClass that has it, and overwrite each other's dataplanes. The controllers detect this:

- A controller waits, without serving anything, while another install is active. If two are already active, the one that became leader later steps down. Dataplanes keep serving their last config meanwhile.
- Releases up to `0.8.3` do not detect other installs, so a newer controller always gives way to one of them in another namespace. This does not affect upgrading an install in place.
- The waiting controller logs an error, and `minkgw_controller_install_conflict` is `1`. Its pods are ready, so `helm install --wait` succeeds.
- It takes over within about 10 seconds after the other install is uninstalled, or about a minute after the other controller stops for another reason.

A controller finds other installs by the ClusterRoleBinding of the chart. It does not find an install without that binding, or without the binding's `helm.sh/chart` label.

If you already have two installs with the same `controllerName`, and need only one, uninstall the other one and move its Gateways to the remaining GatewayClass. To keep both:

1. Upgrade the install that keeps the name. While the other one still runs `0.8.3` or older, the upgraded controller waits and the other one serves all Gateways.
2. Upgrade the other install with a new `controller.controllerName` **and** a new `controller.gatewayClassName`, because the name of an existing GatewayClass cannot change. Helm replaces its old GatewayClass with the new one.
3. Check with `kubectl get gatewayclass` that both classes exist. If the two installs shared one GatewayClass, step 2 may delete it, and the first controller creates it again after about 30 seconds.
4. Set `spec.gatewayClassName` of the second install's Gateways to the new class. Until then no controller serves them, and their dataplanes keep serving their last config.

### Upgrading

`helm upgrade` upgrades the controller and the chart's objects; the controller then rolls every Gateway's dataplane. Pass your values with `-f` on every upgrade rather than `--reuse-values`, which ignores new chart defaults. For production HA, set `controller.replicas: 2`.

- **Upgrading from `0.5.0` (default single-step path):** `controller.leaderSelector.enabled: true` uses `RollingUpdate` (`maxSurge: 1, maxUnavailable: 0`), pulling and booting the new controller as a standby while the `0.5.0` controller continues serving. Established `StreamConfig` connections normally survive under `kube-proxy` iptables/IPVS conntrack; once `0.5.0` exits, `0.5.0` dataplane pods idle for >120s briefly report `/readyz = 503` until they reconnect to the promoted leader (bounded by promotion plus `<= 5s` reconnect backoff). All subsequent controller upgrades and failovers have zero dataplane readiness dips.
- **Optional conservative two-stage path:** To keep the legacy Service selector during the initial upgrade, pass `--set controller.leaderSelector.enabled=false` (selects `Recreate` automatically while still rolling dataplanes onto `disconnected_since` readiness), verify all Gateways pass the completion gate in [MIP-0001 §2.3](./mip-0001-ha.md#23-routing-dataplanes-strictly-to-the-active-leader), and then upgrade again with `controller.leaderSelector.enabled: true` (and `controller.replicas: 2` if desired).

- **Config stream schema (`5.0.0`):** a controller only serves dataplanes with the same schema major version, and rejects others with `FailedPrecondition`. Dataplanes from releases with schema `3.x` (up to `0.7.1`) keep serving their last config, without endpoint, route or certificate updates, until they are replaced. Do not pin `controller.image.tag` or `dataplane.image.tag` to different releases. With another schema major version, the dataplane pods receive no config, and new ones never become ready. With the same one, for example `0.8.0` and `0.8.1`, they keep working without an error, but fixes in the older image are missing. The same holds for a rollback.
- **Config stream key (upgrading from `0.7.1` or older):** these releases copied the controller's TLS private key into every Gateway's namespace, where it gave access to the config of every Gateway. The chart now generates a new CA and certificate in a Secret with a new name, Helm removes the old Secret, and the controller deletes each copy once its Gateway's Deployment has finished rolling out.
  - If you set `grpcTls.secretName`, create a **new CA**, issue a new certificate from it and update the Secret in the same upgrade. The holder of the old key can otherwise still pose as the controller to dataplanes that trust the old CA.
  - If users you do not trust could read Secrets or create pods in a Gateway's namespace, also replace the private keys of all listener certificates and backend client certificates.
  - Copies of the old key remain while a rollout is stuck. List what is left with `kubectl get secrets -A -l app.kubernetes.io/managed-by=minkgw --field-selector type=kubernetes.io/tls`.
- **Removing a client CA or certificate around an upgrade:** a rejected dataplane keeps the client CAs and certificates of its last config, and `Programmed` can reflect a single updated pod. Before you consider a CA removed, check that every pod of the Gateway runs the new image and that the old ones have left the Service's endpoints:

  ```bash
  kubectl get pods -A -l app.kubernetes.io/managed-by=minkgw,app.kubernetes.io/component=dataplane \
    -o 'custom-columns=NAMESPACE:.metadata.namespace,POD:.metadata.name,IMAGE:.spec.containers[*].image'
  kubectl get endpointslices -n <gateway-namespace> -l kubernetes.io/service-name=<gateway-service>
  ```

### Moving to another namespace

Leave the Gateways in place, and install minkgw in the new namespace with the same `controller.gatewayClassName` and `controller.controllerName`. It does not matter whether the new release is installed before or after the old one is removed, so with Flux one commit is enough: change `targetNamespace` of the HelmRelease, or replace it with one in another namespace.

- With Helm, either uninstall the old release first, or install the new one with `--take-ownership` and then uninstall the old one.
- While both are installed, the new controller waits. After the old one is removed, it takes over the existing dataplanes and rolls them, usually within a minute.
- Uninstalling the old release can delete the GatewayClass, which both releases contain. The new controller creates it again after about 30 seconds.
- In between, the dataplanes keep serving their last config, without endpoint, route or certificate updates, and new pods do not become ready. If `dataplane.staleConfigGraceSeconds` is above `0`, it should be longer than the move takes.
- What your values refer to must also exist in the new namespace, for example the Secret of `grpcTls.secretName`. Its certificate must be valid for the controller Service there.

The old release can be `0.8.3` or older, but the new one must be `0.9.0` or later. Otherwise, remove the old release first and wait until it is gone.

**Changing `targetNamespace` while `0.8.3` or older is installed** leaves the old controller's Deployment, Service, ServiceAccount and Secrets behind, although Flux reports a successful uninstall. Flux looks for them in the new namespace, because the charts up to `0.8.3` do not name the namespace of these objects. The new install works, and the old controller has no permissions any more. To avoid this, first upgrade in the old namespace and move with a second commit, or replace the HelmRelease with one in another namespace. To clean up afterwards, first list what Helm installed in the old namespace:

```bash
kubectl get deployment,service,serviceaccount,secret,configmap,poddisruptionbudget,networkpolicy \
  -n <old-namespace> -l app.kubernetes.io/managed-by=Helm \
  -o 'custom-columns=KIND:.kind,NAME:.metadata.name,CHART:.metadata.labels.helm\.sh/chart,RELEASE:.metadata.annotations.meta\.helm\.sh/release-name,RELEASE_NAMESPACE:.metadata.annotations.meta\.helm\.sh/release-namespace'
```

The leftovers have a `CHART` that starts with `minkgw-`, and the old namespace as `RELEASE_NAMESPACE`. Check that `RELEASE` is the release that you moved, and delete each of them with `kubectl delete <kind> <name> -n <old-namespace>`. One of the Secrets holds the private key of the old config stream.

### Uninstalling

Delete the Gateways first, then the release:

```bash
kubectl get gateways -A
kubectl delete gateway <gateway> -n <gateway-namespace>
helm uninstall minkgw -n minkgw
```

`helm uninstall` removes the controller, the GatewayClass and the chart's other objects, but not the dataplanes. The Deployment, Service and other objects of a dataplane belong to its Gateway, and Kubernetes deletes them with it. If you uninstall while a Gateway still exists, its dataplane pods keep serving their last config, without endpoint, route or certificate updates, and pods that start later never become ready. With `dataplane.staleConfigGraceSeconds` above `0`, the serving pods also stop being ready after that time, so that the Service no longer sends them traffic. To clean up afterwards, delete the Gateway. The Gateway API CRDs stay installed; deleting them deletes every Gateway and route in the cluster, also those of other implementations.

### Dataplane Autoscaling & External Scalers

By default (`dataplane.manageReplicas: true`), the controller manages `Deployment.spec.replicas` at `dataplane.replicasPerGateway`. Two scaling modes delegate `spec.replicas` safely without resetting existing Gateways to `1`:

- **External scalers (`dataplane.manageReplicas: false`):** Leaves scaling to `kubectl scale`, Argo Rollouts, KEDA, or custom HPAs. New Gateways are created once with `spec.replicas = dataplane.replicasPerGateway`; existing Deployments transfer `f:spec.f:replicas` ownership safely using a non-forced Server-Side Apply claim (`minkgw-provisioner-replicas-handoff` guarded by `resourceVersion`) before dropping `minkgw-provisioner`'s field ownership, preserving the current live pod count and surviving reconciles and controller restarts.
- **Built-in `autoscaling/v2` HPA (`dataplane.autoscaling.enabled: true`):** Provisions a Gateway-owned `HorizontalPodAutoscaler` targeting the per-Gateway dataplane `Deployment` (`minReplicas`, `maxReplicas`, `targetCPUUtilizationPercentage`, and/or `targetMemoryUtilizationPercentage`), automatically delegates `Deployment.spec.replicas`, configures the dataplane PDB (`maxUnavailable: 1` when `minReplicas >= 2`), and deletes the owned HPA if `dataplane.autoscaling.enabled` is turned back off.

### TLS and dataplane identity on the config stream

The stream between controller and dataplanes carries the compiled routing config and the Gateways' TLS private keys, so it is encrypted by default (`grpcTls.enabled: true`), and a dataplane only gets the config of the Gateway it was provisioned for:

- With `grpcTls.secretName` empty, the chart generates a CA and a certificate for the controller Service (SANs `<release>-minkgw-controller`, `.<namespace>`, `.<namespace>.svc`, `.<namespace>.svc.cluster.local`; ten years) into the Secret `<release>-minkgw-config-stream-tls`, and keeps the existing material on every upgrade.
- To bring your own, set `grpcTls.secretName` to a Secret in the release namespace with `ca.crt`, `tls.crt` and `tls.key`. The certificate must be valid for the host the dataplanes dial: the controller Service name, or `dataplane.controllerUrl` when set. It needs the `serverAuth` extended key usage.
- A pod can only mount Secrets from its own namespace, so the controller copies `ca.crt`, and nothing else, into a Gateway-owned Secret (`mgw-ca-<gateway>-<uid>`) in each Gateway's namespace. The private key stays in the release namespace. Changing the source Secret re-provisions every Gateway.
- To rotate the certificate or the CA, change the Secret; nothing needs a restart. The controller loads the new files within seconds after the kubelet has updated them in its pod, which takes about a minute. Open streams stay. A dataplane that connects while only one side has the new CA tries again until both have it, and keeps serving its last config meanwhile. If the controller cannot use the new files, it logs a warning and keeps the certificate that it has.
- `helm template`, and with it Argo CD, cannot see the existing Secret and renders a new CA each time. Every sync would then rotate it, and the application would always be out of sync. Set `grpcTls.secretName` to a Secret that is managed elsewhere, for example by cert-manager, or have Argo CD keep the Secret of the first sync:

  ```yaml
  # In the spec of the Argo CD Application
  ignoreDifferences:
    - kind: Secret
      name: <release>-minkgw-config-stream-tls
      jsonPointers:
        - /data
  syncPolicy:
    syncOptions:
      - RespectIgnoreDifferences=true
  ```
- Every dataplane pod mounts a projected ServiceAccount token that is valid for one hour and only for the audience `minkgw.dev/gateway/<namespace>/<name>` of its Gateway. The kubelet renews it, and the dataplane reads it again for every call. The controller has the API server check it (`TokenReview`, for which it needs `create` on `tokenreviews.authentication.k8s.io`), and accepts only a token of a pod in the Gateway's namespace. This is always on, also with `grpcTls.enabled: false`.
- The controller checks the token of an open stream again every five minutes and closes the stream when the token has expired or the pod is gone. A healthy pod reconnects at once with its new token and keeps serving, so a reconnect about every hour is normal. While the API server gives no answer, a stream stays open for up to about an hour after its last successful check.
- One client address can have four checks at a time, and a failed one counts for a second longer. Pods behind one address, for example because of source NAT, share this limit.
- **The namespace is the boundary.** Anyone who can create pods in a Gateway's namespace, or tokens for its ServiceAccounts, can read that Gateway's config, including the listener private keys. They cannot read the config of a Gateway in another namespace. Give tenants that must not see each other's keys their own namespaces, not only their own Gateways.
- `controller.networkPolicy.enabled: true` adds a NetworkPolicy that admits only pods with the dataplane labels to port 50051. It is a second layer: any pod can carry these labels.
- `grpcTls.enabled: false` sends the stream, tokens included, in plaintext. Local development only.

### Cloud LoadBalancers

`dataplane.service.type` defaults to `LoadBalancer`, so every Gateway gets its own external address from the cloud provider. `dataplane.service.annotations` (rendered onto every generated Service) carries provider settings such as the load balancer type or scheme. Node security groups must allow every Gateway listener port from the VPC CIDR: ClusterIP traffic between nodes uses the node network, and a group that only allows the NodePort range shows up as intermittent 502s (same-node requests work, cross-node ones do not). The controller talks only to the Kubernetes API and needs no cloud IAM permissions; `serviceAccount.annotations` is there for clusters that require an identity on every pod.

### Client Scheme and Host (`X-Forwarded-*`)

The dataplane tells backends, `ExternalAuth` servers and mirrors which scheme and host the client used. It adds these headers only if the request does not have them, so that a load balancer in front of the Gateway can set them:

- **`X-Forwarded-Proto`:** `https` on an `HTTPS` listener. On an `HTTP` listener the header is never added.
- **`X-Forwarded-Host`:** the host that the client asked for, before any rewrite.

So a client that sends these headers itself is believed. If clients can reach the Gateway without a load balancer that sets or removes them, do not base access decisions on them, or set them with a `RequestHeaderModifier` filter on the route. The filter runs after `ExternalAuth` and the route's header matches.

### Bare-Metal & Static Gateway Addresses

`Gateway.spec.addresses` supports static `IPAddress` requests (`GatewayStaticAddresses`):

- **Default (`dataplane.service.type: LoadBalancer`, empty `dataplane.service.loadBalancerIpAnnotation`):** Single static `IPAddress` values are placed on `Service.spec.loadBalancerIP`, which MetalLB, Cilium LB-IPAM, kube-vip, and most cloud providers honor.
- **Provider annotation mode (`dataplane.service.loadBalancerIpAnnotation`):** Set e.g. `metallb.io/loadBalancerIPs`, `lbipam.cilium.io/ips`, `kube-vip.io/loadbalancerIPs`, or `networking.gke.io/load-balancer-ip-addresses` to emit static IP(s) via that Service annotation instead of deprecated `spec.loadBalancerIP`. In this mode multiple static IPs (e.g., dual-stack IPv4 + IPv6) are joined with commas.
- **`ClusterIP` / `NodePort` mode:** Single static `IPAddress` values are written as `Service.spec.clusterIP` (validated against the cluster `ServiceCIDR`). Changing a static `ClusterIP` pre-checks the replacement IP before replacing the owned Service, keeping the working Service intact if validation or admission fails. In `NodePort` mode, unchanged `(port, protocol)` pairs carry their allocated `nodePort` values across replacement and rollback, falling back to freshly allocated node ports only if a previous `nodePort` is claimed concurrently during the brief delete/recreate window.
- **Status reporting:** If a static IP is invalid, unsupported (e.g. static `Hostname`), rejected by the Kubernetes API (`422`), or not yet assigned on `Service.status.loadBalancer.ingress`, the Gateway reports `Accepted=True` and `Programmed=False` (`Reason=AddressNotUsable`) without falling back to `ClusterIP`.

### Helm values reference

| Value | Default | Description |
|-------|---------|-------------|
| `controller.image.repository` | `ghcr.io/minkgw/controller` | Controller image |
| `controller.image.tag` | `""` (the chart's `appVersion`) | Image tag |
| `controller.image.pullPolicy` | `IfNotPresent` | Image pull policy |
| `controller.replicas` | `1` | Controller replicas (`RollingUpdate` + Lease handoff; extra replicas run as cold standbys ready to take over in ~15s on node failure). Recommend `controller.replicas: 2` for production HA |
| `controller.leaderSelector.enabled` | `true` | Route the controller ClusterIP `Service` exclusively to the active leader Pod (`minkgw.dev/leader: "true"`). Set `false` during Stage 1 of the optional conservative `0.5.0` upgrade path |
| `controller.updateStrategy` | `""` | Deployment strategy override (`RollingUpdate` with `maxSurge: 1, maxUnavailable: 0` when `controller.leaderSelector.enabled` is `true`, `Recreate` when `false`) |
| `controller.pdb.enabled` / `.minAvailable` / `.maxUnavailable` | `null` / `1` / `null` | Controller `PodDisruptionBudget` (`null` enables automatically when `controller.replicas >= 2`; `minAvailable` and `maxUnavailable` are mutually exclusive) |
| `controller.topologySpreadConstraints` / `.affinity` / `.nodeSelector` / `.tolerations` / `.priorityClassName` | `[]` / `{}` / `{}` / `[]` / `""` | Controller Pod placement controls (`topologySpreadConstraints` defaults to soft hostname spreading with `matchLabelKeys: [pod-template-hash]` when `controller.replicas >= 2`) |
| `controller.resources` | 100m / 256Mi requests, 512Mi memory limit | No CPU limit |
| `controller.grpcPort` | `50051` | Port of the controller Service for the config stream; the container always listens on `50051` |
| `controller.logLevel` | `info` | `RUST_LOG` (`env_logger` syntax, e.g. `minkgw_controller=debug`) |
| `controller.gatewayClassName` | `minkgw` | Name of the GatewayClass that the chart creates |
| `controller.controllerName` | `github.com/minkgw/minkgw` | `controllerName` of that GatewayClass. The controller serves every GatewayClass with it. See [Several installs in one cluster](#several-installs-in-one-cluster) |
| `controller.parametersRef.group` | `""` | Optional `GatewayClass.spec.parametersRef.group` (string; must be `""` for core `ConfigMap` when set) |
| `controller.parametersRef.kind` | `""` | Optional `GatewayClass.spec.parametersRef.kind` (string; set to `"ConfigMap"` to attach) |
| `controller.parametersRef.namespace` | `""` | Optional `GatewayClass.spec.parametersRef.namespace` (string) |
| `controller.parametersRef.name` | `""` | Optional `GatewayClass.spec.parametersRef.name` (string; overrides the `tlsPolicy.enabled` starter ConfigMap ref when set) |
| `controller.securityContext` / `.containerSecurityContext` | non-root UID 1000, read-only root, no capabilities | Pod and container security contexts |
| `dataplane.image.repository` | `ghcr.io/minkgw/dataplane` | Dataplane image the controller provisions |
| `dataplane.image.tag` | `""` (the chart's `appVersion`) | Image tag |
| `dataplane.image.pullPolicy` | `IfNotPresent` | Image pull policy |
| `dataplane.replicasPerGateway` | `2` | Pods per Gateway (`PDB` defaults to `maxUnavailable: 1` when `>= 2`) |
| `dataplane.manageReplicas` | `true` | Controller manages `Deployment.spec.replicas`; set `false` for `kubectl scale` or external HPAs (safe non-forced SSA handoff preserves existing live replicas) |
| `dataplane.autoscaling.enabled` / `.minReplicas` / `.maxReplicas` | `false` / `2` / `10` | Optional controller-managed `autoscaling/v2` `HorizontalPodAutoscaler` per Gateway (when `true`, delegates `Deployment.spec.replicas` automatically) |
| `dataplane.autoscaling.targetCPUUtilizationPercentage` / `.targetMemoryUtilizationPercentage` | `80` / `null` | CPU/memory average utilization targets (`1..=100` or `null`) for the managed HPA; at least one non-null target is required when autoscaling is enabled |
| `dataplane.staleConfigGraceSeconds` | `0` | Seconds after a gRPC stream disconnect before dataplane `/readyz` turns `503` (`0` = unbounded default; positive values opt into fail-closed readiness shedding) |
| `dataplane.preStopSeconds` | `5` | `lifecycle.preStop.sleep` duration in seconds before `SIGTERM` (`0` omits `lifecycle.preStop`; raise behind cloud load balancers with >5s deregistration windows) |
| `dataplane.drainSeconds` | `25` | Seconds to drain in-flight requests and open TCP, TLS, UDP and WebSocket sessions after `SIGTERM` (`terminationGracePeriodSeconds` is `preStopSeconds + drainSeconds + 5`) |
| `dataplane.backendConnectTimeoutSeconds` | `10` | Seconds for the TCP connect and TLS handshake with a backend together, on every route type (`0` = no limit); see `MINKGW_BACKEND_CONNECT_TIMEOUT_SECONDS` below |
| `dataplane.websocketIdleTimeoutSeconds` | `3600` | Seconds after which a WebSocket that has carried no bytes in either direction is closed (`0` = never) |
| `dataplane.l4IdleTimeoutSeconds` | `3600` | Seconds after which a `TCPRoute` or `TLSRoute` session that has carried no bytes in either direction is closed (at least `1`) |
| `dataplane.udpIdleTimeoutSeconds` | `60` | Seconds after which a silent `UDPRoute` client is forgotten (at least `1`) |
| `dataplane.externalAuthTimeoutMilliseconds` | `5000` | Milliseconds for the answer of an `ExternalAuth` server; then the client gets `504` (at least `1`) |
| `dataplane.maxRequestBodyBytes` | `10485760` | Bytes of the largest request body that is forwarded; a larger one is answered with `413` (`0` = no limit) |
| `dataplane.pdb.enabled` / `.maxUnavailable` | `true` / `1` | Per-Gateway dataplane `PodDisruptionBudget` (`maxUnavailable: 1` when `replicasPerGateway >= 2` or `autoscaling.minReplicas >= 2`) |
| `dataplane.topologySpread.enabled` / `.whenUnsatisfiable` / `.constraints` | `true` / `ScheduleAnyway` / `[]` | Default soft zone + hostname spreading per Gateway (`constraints` overrides the default constraints) |
| `dataplane.nodeSelector` / `.tolerations` / `.priorityClassName` | `{}` / `[]` / `""` | Optional Pod scheduling and priority overrides for per-Gateway dataplane Deployments |
| `dataplane.resources` | 250m / 256Mi requests, 512Mi memory limit | No CPU limit |
| `dataplane.threads` | `""` | Proxy worker threads per pod (`DATAPLANE_THREADS`); empty sizes from the cgroup CPU limit if one is set, else the node's CPU count |
| `dataplane.logLevel` | `info` | `RUST_LOG` |
| `dataplane.accessLog` | `false` | One line per request on the `minkgw_dataplane::access` target (`MINKGW_ACCESS_LOG`): client address, method, path, Service, status, duration and hostname. If no Service got the request, the line has a word from the `host` label of the [metrics](#dataplane-metrics-9090metrics) instead |
| `dataplane.tracing.endpoint` | `""` | OTLP/gRPC collector for request spans (`http://` or `https://`); empty turns tracing off. See [Tracing](#tracing) |
| `dataplane.tracing.sampler` / `.samplerArg` | `""` / `""` | `OTEL_TRACES_SAMPLER` and its ratio; empty is `parentbased_always_on` |
| `dataplane.tracing.headersSecret` | `""` | Name of a Secret in each Gateway's namespace whose key `headers` is sent with every export. See [Tracing](#tracing) |
| `dataplane.controllerUrl` | `""` | `host:port` the dataplanes dial; empty means the controller Service (`<release>-minkgw-controller.<namespace>:<grpcPort>`) |
| `dataplane.service.type` | `LoadBalancer` | Type of every per-Gateway Service; `ClusterIP` on k3d and for in-cluster clients |
| `dataplane.service.annotations` | `{}` | Annotations on every per-Gateway Service |
| `dataplane.service.loadBalancerIpAnnotation` | `""` | Optional annotation key on `LoadBalancer` Services for static `Gateway.spec.addresses` IPs (e.g. `metallb.io/loadBalancerIPs`); empty uses `spec.loadBalancerIP` |
| `controller.networkPolicy.enabled` | `false` | NetworkPolicy that admits only dataplane pods to the config stream port |
| `grpcTls.enabled` | `true` | TLS on the config stream |
| `grpcTls.secretName` | `""` | Your own Secret (`ca.crt`, `tls.crt`, `tls.key`); empty generates an RSA-2048 secret (`genSignedCert`; supply your own when enforcing `blockedKeyAlgorithms: ["RSA"]` or `minRsaBits: 3072`) |
| `tlsPolicy.enabled` | `false` | Render an optional starter `ConfigMap` for `GatewayClass` TLS policy (bool; decoupled from Deployment pod specs for zero restarts) |
| `tlsPolicy.configMapName` | `""` | Starter `ConfigMap` name (string; defaults to `<fullname>-tls-policy` when empty) |
| `tlsPolicy.yaml` | `""` | Policy YAML written to `ConfigMap` `data["tlsPolicy.yaml"]` (string) |
| `serviceAccount.create` / `.name` / `.annotations` | `true` / `""` / `{}` | Controller ServiceAccount |
| `nameOverride` / `fullnameOverride` | `""` | Resource naming |

## Cryptographic Agility (`GatewayClass` TLS Policy)

Cluster administrators can enforce or dry-run cryptographic TLS policies per `GatewayClass` via `GatewayClass.spec.parametersRef` pointing to a core `ConfigMap` containing `tlsPolicy.yaml` (see [MIP-0002](./mip-0002-ca.md)). Either attach an existing `ConfigMap` with `controller.parametersRef.*` or let the chart render a starter `ConfigMap` with `tlsPolicy.enabled: true` and `tlsPolicy.yaml`.

For example, these Helm values create a starter `ConfigMap` that runs a dry-run audit flagging `P-256` usage (see the [full `tlsPolicy.yaml` schema](./mip-0002-ca.md#22-gatewayclassspecparametersref-and-configmap-schema) for `enforce:`, `minTlsVersion`, `kxGroups`, `cipherSuites`, `signatureAlgorithms`, `minRsaBits`, and scope options):

```yaml
tlsPolicy:
  enabled: true
  yaml: |
    audit:
      blockedKeyAlgorithms:
        - P-256
```

> **Live propagation per Gateway API `v1.7.1`:** Changes to a `GatewayClass`'s referenced `ConfigMap` propagate **live** to existing Gateways with **zero controller or dataplane pod restarts**. New handshakes (including session resumptions) immediately use the updated policy; already-established HTTP/2, gRPC, WebSocket, and L4 TLS connections finish serving cleanly while tracked in `minkgw_tls_connections_stale_policy`.

> **Auto-generated `grpcTls` Secret uses RSA-2048:** `templates/grpc-tls-secret.yaml` generates an RSA-2048 certificate by default (`genSignedCert`). The control-plane `grpcTls` config stream is kept strictly separate from `GatewayClass` policy so corrective updates can always be pushed, and deployments enforcing `blockedKeyAlgorithms: ["RSA"]` or `minRsaBits: 3072` should supply their own Secret via `grpcTls.secretName` (e.g., `P-384` or `RSA-3072`).

### Upgrade and Rollback Order (`0.8.x` ↔ `enforce:`)

Treat both upgrades and rollbacks as **two-step, observed transitions** rather than back-to-back edits:

- **Upgrading from `0.8.x`:** Upgrade both the controller and dataplane images first, wait for both rollouts to complete across all active pods, and **only then** enable `enforce:` in `tlsPolicy.yaml`.
- **Rolling back to `0.8.x`:** Remove `enforce:` (either clear `tlsPolicy.yaml` or change it to an `audit:`-only policy) **and verify reconciliation completed before changing any images**:
  1. Confirm the `GatewayClass` reports valid status (`Accepted=True`, `minkgw.dev/ParametersValid=True`) with `observedGeneration` matching its current `metadata.generation` and `minkgw.dev/ParametersValid`'s `message` referencing the current `ConfigMap` `resourceVersion` (`rv=<rv>`).
  2. Confirm the controller-namespace `Secret` `minkgw-tls-policy-lkg` no longer carries `enforce:` for that class — either the raw `<class>` key is absent (for an empty policy) or its stored record reflects the `audit:`-only policy. The controller persists or deletes LKG before updating serving state, and a failed LKG write requeues while retaining the old policy.
  3. Confirm `minkgw_controller_dataplane_policy_pending_pods == 0` and every active dataplane pod's `:9090/metrics` exposes the cleared `enforce_digest="default"` (and expected `audit_digest`, or `none` for an empty policy) on `minkgw_tls_policy_applied_info`.

  Starting the image rollback before those checks pass risks starting a legacy `0.8.x` controller against an LKG record that still contains `enforce:`: it rejects the `ConfigMap` (`Accepted=False`), falls back to the stored `enforce:` record, and `0.8.x` dataplane pods refuse that config and never become ready (leaving the rollout stuck because `maxUnavailable: 0` keeps the newer pods serving).

### Mixed `signatureAlgorithms` Lists and TLS 1.3

Protocol versions are chosen per rule set rather than per certificate. A mixed `signatureAlgorithms` list such as `["rsa_pkcs1_sha256", "ecdsa_secp256r1_sha256"]` keeps TLS 1.3 enabled (for ECDSA certificates), so an RSA listener under that rule set rejects clients that offer TLS 1.3 because PKCS#1 signatures are disallowed in TLS 1.3. Include at least one `rsa_pss_rsae_*` entry (for example, `rsa_pss_rsae_sha256` or `rsa_pss_rsae_sha384`) whenever RSA certificates must serve TLS 1.3.

### Zero-Downtime Cutover Runbook

1. **Stage candidate rules under `audit:`** (keeping any active `enforce:` rules intact) in `ConfigMap` key `tlsPolicy.yaml` referenced by `GatewayClass.spec.parametersRef`. Monitor `minkgw_controller_noncompliant_certs` (`:8082/metrics`), `minkgw_tls_noncompliant_certs` (`:9090/metrics`), Gateway/`ListenerSet`/`BackendTLSPolicy` `Warning` events, `rate(minkgw_tls_policy_violations_total{action="audited"}[5m])`, and `minkgw_dataplane::tls_compliance` logs.
2. **Confirm the candidate `audit:` policy is actually installed on every serving replica before reading audit metrics:** A malformed `ConfigMap` retains LKG and a disconnected replica keeps serving its prior policy — both produce zero new audit events. Read the expected `enforce_digest` and `audit_digest` from the `GatewayClass` `minkgw.dev/ParametersValid` condition message (`ConfigMap <ns>/<name> (rv=<rv>) active; enforce_digest=<digest>, audit_digest=<digest>`):

   ```bash
   kubectl get gatewayclass <class> -o jsonpath='{.status.conditions[?(@.type=="minkgw.dev/ParametersValid")].message}'
   ```

   **Wait for freshness before trusting those digests:** After an edit, `Accepted=True`, `ParametersValid=True`, `minkgw_controller_dataplane_policy_pending_pods == 0`, and matching pod digests can all remain true for the *previous* revision until the controller processes the watch event. Confirm that `minkgw.dev/ParametersValid`'s `observedGeneration` matches `GatewayClass.metadata.generation` and that `rv=<rv>` in its `message` matches the current `ConfigMap` `metadata.resourceVersion` (`kubectl get configmap <name> -n <ns> -o jsonpath='{.metadata.resourceVersion}'`). When a block is omitted, its fixed digest value is `default` (no `enforce:` block) or `none` (no `audit:` block); for an empty/default policy, the condition message reads `ConfigMap <ns>/<name> (rv=<rv>) specifies empty/default TLS policy` with no digest text, in which case the expected pair is `enforce_digest="default"`, `audit_digest="none"`. Verify:
   - The `GatewayClass` reports `Accepted=True` and `minkgw.dev/ParametersValid=True` for the current `generation` and `ConfigMap` `rv`, with healthy/fresh scrapes on the controller (`:8082/metrics`) and every active dataplane pod (`:9090/metrics`).
   - `minkgw_controller_dataplane_policy_pending_pods == 0` on `:8082/metrics` (treating missing pods or scrapes as pending, never compliant).
   - Every active dataplane pod's `:9090/metrics` exposes `minkgw_tls_policy_applied_info{enforce_digest="<expected>",audit_digest="<expected>"} == 1`.
3. **Rotate non-compliant credentials with zero downtime:** Replace non-compliant listener `Secret`s, `clientCertificateRef` `Secret`s, backend server certs, and CA `ConfigMap`s with compliant keys (for example, `P-384` or `RSA-3072`; reserve `Ed25519` for internal mTLS and backend certs since browsers and CA/B Baseline Requirements exclude it). If enforcing `RSA` / `minRsaBits: 3072` cluster-wide, also supply `grpcTls.secretName`.
4. **Verify a clean audit window before promoting:** Ensure representative frontend and backend handshakes actually exercised the candidate `audit:` policy across the window, with continuous healthy scrapes on every active pod (accounting for pod restarts or scrape gaps, which make the window incomplete; `minkgw_dataplane::tls_compliance` logs can corroborate):
   - No positive increase **and** no newly appearing nonzero `minkgw_tls_policy_violations_total{action="audited"}` series across the observation window. This counter resolves labeled handles lazily on the first violation, so a clean deployment emits no `action="audited"` series at all, and a single violation between scrapes can appear at `1` and stay flat — making `rate()` alone empty at first and then `0`. Check for active `minkgw_tls_handshakes_total` traffic and compare raw counter series (handling absent clean series explicitly rather than coalescing missing rates to zero).
   - No positive `minkgw_controller_noncompliant_certs` (`:8082/metrics`) or `minkgw_tls_noncompliant_certs` (`:9090/metrics`) series. Both gauges emit only positive counts (no zero-valued series when clean), so check with `(sum(minkgw_controller_noncompliant_certs) or vector(0)) == 0` and `(sum(minkgw_tls_noncompliant_certs) or vector(0)) == 0` **only after** confirming the controller and every active dataplane target are `up` and scraped successfully.
5. **Promote to `enforce:` and verify every active endpoint:** Because the audited candidate is the effective `enforce ∩ audit` rule set per direction, author `enforce:` as the **complete intended replacement policy** preserving all existing restrictions and scopes (unless deliberately relaxing them) — replacing `enforce:` with an incremental `audit:` block alone can accidentally re-enable previously blocked algorithms (for example, promoting `audit: {minRsaBits: 3072}` on top of `enforce: {blockedKeyAlgorithms: ["P-256"]}` must set **both** in `enforce:`). Do **not** rely on `Gateway` `Programmed=True` alone to confirm convergence (a disconnected or skewed replica could still run the prior policy). Wait until `minkgw.dev/ParametersValid` reflects the current `GatewayClass` `generation` and new `ConfigMap` `resourceVersion` (`rv=<rv>`), read the updated expected digests as in step 2 (`audit_digest` is `none` if the `audit:` block was removed), and verify **both**:
   - `minkgw_controller_dataplane_policy_pending_pods == 0` on `:8082/metrics`, **and**
   - Every active dataplane pod's `:9090/metrics` exposes `minkgw_tls_policy_applied_info{enforce_digest="<expected>",audit_digest="<expected>"} == 1` (treating missing pods as pending).

   Watch `minkgw_tls_connections_stale_policy` return to `0` as pre-flip connections close. To perform a **controlled, accelerated cutover** (gracefully replacing pods instead of waiting indefinitely for idle long-lived streams), run:

   ```bash
   kubectl rollout restart -n <gateway-namespace> deployment/<gateway-deployment>
   kubectl rollout status -n <gateway-namespace> deployment/<gateway-deployment>
   ```

   This is a **rolling replacement, not an immediate cutoff**: existing sessions on old pods keep running through pod scheduling/rollout plus `preStop` and `drainSeconds` (default `5s` preStop + `25s` drain, `35s` total `terminationGracePeriodSeconds`), and a pod's `minkgw_tls_connections_stale_policy` gauge can disappear from the scrape set once its endpoint leaves rotation even while its connections are still draining. Wait for the rollout to complete and old pod UIDs to terminate, then re-verify `minkgw_tls_policy_applied_info` on every new endpoint. For a **truly immediate incident response** (for example, revoking a compromised algorithm where even 25–35s of continued serving is unacceptable), use an externally enforced isolation or session-termination mechanism known to cover already-established flows across all ingress and egress paths, and verify old connections are actually gone or unreachable before declaring containment. Deployment-dependent Kubernetes actions such as `NetworkPolicy` updates (which may leave existing conntrack flows open depending on the CNI plugin), load-balancer endpoint removal (which may drain existing connections), or force-deleting pods (which removes the API object without confirming the process stopped) are potentially disruptive measures, not guarantees of immediate termination.

### Compliance Metrics & Structured Logs

**Controller (`:8082/metrics`):**

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `minkgw_controller_tls_policy_invalid` | Gauge | `gateway_class` | `1` when `parametersRef` cannot be resolved or fails validation |
| `minkgw_controller_tls_policy_errors_total` | Counter | `gateway_class`, `reason` | Policy resolution, validation, and `minkgw-tls-policy-lkg` persistence errors (including `lkg_write_failed`) |
| `minkgw_controller_noncompliant_certs` | Gauge | `gateway_class`, `role` | Referenced `Secret`s / CA `ConfigMap`s violating active `enforce` or `audit` policy (`listener`, `backend_client`, `frontend_ca`, `backend_ca`) |
| `minkgw_controller_dataplane_policy_pending_pods` | Gauge | `gateway_namespace`, `gateway_name` | Active `EndpointSlice` pods lacking matching applied `(enforce_digest, audit_digest)` ACKs |

**Dataplane (`:9090/metrics`):**

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `minkgw_tls_policy_applied_info` | Gauge | `enforce_digest`, `audit_digest` | `1` for the pod's currently installed `(enforce_digest, audit_digest)` pair (old label sets removed on swap) |
| `minkgw_tls_handshakes_total` | Counter | `direction`, `protocol_version`, `kx_group` | Successful TLS handshakes (`direction`: `frontend` \| `backend`; `"resumed"` when `kx_group` is omitted) |
| `minkgw_tls_negotiated_cipher_suites_total` | Counter | `direction`, `cipher_suite` | Successful TLS negotiations by IANA cipher suite name |
| `minkgw_tls_handshake_failures_total` | Counter | `direction`, `reason` | Failed TLS handshakes (`kx_group`, `signature_scheme`, `tls_version`, `cipher_suite`, `server_cert_key`, `client_cert_key`, `backend_cert_key`, `trust_anchor_key`, `no_client_cert`, `peer_alert`, `timeout`, `other`) |
| `minkgw_tls_policy_violations_total` | Counter | `direction`, `action`, `reason`, `algorithm` | Policy violations (`action`: `rejected` \| `audited`) |
| `minkgw_tls_noncompliant_certs` | Gauge | `role`, `algorithm` | Non-compliant loaded certs/anchors (excludes the internal `P-384` bootstrap cert) |
| `minkgw_tls_connections_stale_policy` | Gauge | `direction` | Live TLS connections accepted or dialed under an earlier `enforce_policy_digest` (including upgraded WebSockets and `TLSRoute` `Terminate`) |

**Structured compliance logs (`minkgw_dataplane::tls_compliance`, `WARN`):** Emitted on violation events with `direction`, `action`, `reason`, `algorithm`, `suppressed`, `listener_port`, `backend_service`, `backend_port`, `sni`, `peer_ip`, `tls_version`, `kx_group`, `signature_scheme`, `cert_serial`, and `cert_subject_cn`. Logs are rate-limited per `(direction, reason, algorithm)` via a token bucket (burst `10`, refill `1/s`, reporting `suppressed=N` on the next emitted line) and **never** contain private keys, PEM material, or request payloads.

## Building Images

Both images build from `rust:1.100.1-alpine` with musl into a `FROM scratch` final stage: no shell, no libc, just the binary, running as UID 1000. `deploy/docker/Dockerfile.controller` and `Dockerfile.dataplane` are the release builds; the `.dev` variants build the debug profile for fast iteration. BuildKit cache mounts keep the cargo registry and target directory between builds.

```bash
make build                # both release images, tagged minkgw/{controller,dataplane}:dev
docker buildx build --platform linux/amd64 -t my-registry/minkgw-controller:x -f deploy/docker/Dockerfile.controller .
```

Cross-architecture builds go through QEMU and are slow (the release workflow avoids this by building each architecture on a native runner). To run your own images, override `controller.image.*` and `dataplane.image.*`.

### Releasing

Pushing a `vX.Y.Z` tag runs `.github/workflows/release.yml`: a preflight job checks that the tagged commit is on `main` or a `release-X.Y` branch, and that the tag matches `deploy/helm/Chart.yaml`, workspace crate versions, `CHANGELOG.md`, and docs `--version` pins before native `linux/amd64` and `linux/arm64` image builds push by digest and join into one manifest list (`X.Y.Z`, and `latest` for the highest version), the chart pushes to `oci://ghcr.io/minkgw/charts/minkgw`, and a GitHub release is created with the install commands. Because `ci-checks` requires the docs' `--version` pins to equal `Chart.yaml`'s version (for stable releases), `vX.Y.Z` should be tagged as soon as a version-bump PR merges. Merging it to `main` starts `.github/workflows/tag-release.yml`, which waits until `ci-checks` has passed on the merge commit, shows the release notes, and creates the tag after a reviewer of the `release` environment approves it on github.com or in the GitHub app. The comment in that file lists the repository settings it needs. To release the head of a `release-X.Y` branch, start that workflow by hand on `main` and give it the branch. `latest` moves only if no higher version is released. A release starts two more workflows on `main`: `.github/workflows/conformance.yml` tests the published version, and `.github/workflows/publish-advisory.yml` publishes the draft security advisories that the release notes link to, after a reviewer of the `advisory` environment approves it.

The base images of a release are pinned by digest and the crates to `Cargo.lock`, and the build uses no cache of another workflow. The build tools (`musl-dev`, `cmake`, `make`, `perl`, `build-base` and `protoc`) are not pinned: the builder installs the current packages of its Alpine version, whose signatures `apk` checks. A later build of the same commit can use newer ones.

## k3d Local Development

### Cluster Creation

The Makefile handles cluster creation with the pinned k3s image and flags:

```bash
make k3d-up
```

This creates a k3d cluster named `minkgw-local` running `rancher/k3s:v1.37.2-k3s1` without host port mappings (local dev deploys per-Gateway dataplanes with `ClusterIP` Services and runs conformance in-cluster). It disables Traefik (k3s's default ingress controller) since minkgw replaces it, and disables k3s's bundled `gateway-api-crd` addon (shipped by default in k3s >= v1.37) so minkgw installs and validates the pinned Gateway API experimental CRDs cleanly.

To create the cluster manually (to reach a Gateway from the host via `-p` port mappings, also install with `dataplane.service.type=LoadBalancer` since `make deploy` sets `ClusterIP`; note that k3s ServiceLB binds each host port to at most one `LoadBalancer` Service at a time):

```bash
k3d cluster create minkgw-local \
  --image rancher/k3s:v1.37.2-k3s1 \
  --k3s-arg "--disable=traefik@server:0" \
  --k3s-arg "--disable=gateway-api-crd@server:0" \
  --wait
```

> **Upgrading an existing k3d cluster to k3s >= v1.37:** Recreate the cluster (`make k3d-down k3d-up`) so k3s boots without its bundled `gateway-api-crd` HelmChart; `make deploy` refuses to proceed if `kube-system/gateway-api-crd` is active.

### Dev Loop

The typical development cycle is build, import, deploy:

```bash
# Build images
make build

# Deploy (imports images into k3d, installs CRDs, runs helm upgrade)
make deploy
```

On k3d, `make deploy` targets the `minkgw-local` cluster (`K3D_CLUSTER`) whatever your current kube context is. With `PLATFORM=colima` or `PLATFORM=machine` it uses your `KUBECONFIG`.

If you want unique tags to force image pulls (useful when debugging caching issues):

```bash
TAG="dev-$(date +%s)"
docker build -t minkgw/controller:$TAG -f deploy/docker/Dockerfile.controller .
docker build -t minkgw/dataplane:$TAG -f deploy/docker/Dockerfile.dataplane .
k3d image import minkgw/controller:$TAG minkgw/dataplane:$TAG -c minkgw-local
helm upgrade --install minkgw deploy/helm --namespace minkgw \
  --set controller.image.repository=minkgw/controller --set controller.image.tag=$TAG --set controller.image.pullPolicy=Never \
  --set dataplane.image.repository=minkgw/dataplane --set dataplane.image.tag=$TAG --set dataplane.image.pullPolicy=Never \
  --set dataplane.service.type=ClusterIP --set dataplane.replicasPerGateway=1 \
  --wait
```

`pullPolicy=Never` keeps Kubernetes from pulling the chart's default `ghcr.io` images instead of the ones imported into k3d. The default TLS and pod token authentication work locally too; nothing needs to be disabled.

### Teardown

```bash
make k3d-down    # deletes the k3d cluster
make clean       # alias for k3d-down
```

## Environment Variables

### Controller

| Variable | Default | Description |
|----------|---------|-------------|
| `RUST_LOG` | `info` | Log level. Supports `env_logger` filter syntax. |
| `CONTROLLER_NAME` | `github.com/minkgw/minkgw` | The controller serves every GatewayClass with this `controllerName`, whatever its name, and writes it to the status of routes and policies. |

The dataplane template the provisioner uses comes from `MINKGW_DATAPLANE_*` variables plus `MINKGW_CONTROLLER_ADDR`, `MINKGW_GRPC_TLS_SECRET` and `MINKGW_NAMESPACE` (downward API), all rendered by the chart from the `dataplane.*` and `grpcTls.*` values; they are not meant to be set by hand.

The controller always listens for the config stream on `[::]:50051`, or on `0.0.0.0:50051` on a node whose kernel has no IPv6. `controller.grpcPort` changes only the port of its Service, which the dataplanes dial.

### Dataplane

The provisioner sets these from the `dataplane.*` values. The chart has no value for the `OTEL_*` variables other than the endpoint, the sampler and the headers.

| Variable | Default | Description |
|----------|---------|-------------|
| `RUST_LOG` | `info` | Log level. |
| `CONTROLLER_ADDR` | `minkgw-controller:50051` | gRPC address of the controller. The Helm chart auto-generates this from the controller Service name and port. |
| `L4_IDLE_TIMEOUT_SECS` | `3600` | Idle timeout for L4 sessions (SNI mux passthrough/terminate, TCPRoute). A session is closed once neither direction has carried bytes for this long, also while a write or the final shutdown is blocked. On `TLSRoute` termination, sending bytes that the TLS stream has already accepted does not count, so a slow client must receive each buffered chunk (up to 16 KiB) within the timeout. Sessions are not limited otherwise, so long-lived protocols such as MQTT stay up as long as they exchange keepalives. Set from `dataplane.l4IdleTimeoutSeconds`. |
| `UDP_IDLE_TIMEOUT_SECS` | `60` | Idle timeout for UDPRoute client sessions (one per client source address per listener port). A client that stays quiet this long gets a fresh backend choice on its next datagram. Set from `dataplane.udpIdleTimeoutSeconds`. |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | unset | OTLP/gRPC collector; set turns tracing on. The other standard `OTEL_*` variables apply too: see [Tracing](#tracing). |
| `MINKGW_DRAIN_SECONDS` | `25` | How long a dataplane pod keeps serving requests already in flight and open TCP, TLS, UDP and WebSocket sessions after `SIGTERM`. The provisioner sets `terminationGracePeriodSeconds` to `preStopSeconds + drainSeconds + 5` (default `35`). |
| `MINKGW_BACKEND_CONNECT_TIMEOUT_SECONDS` | `10` | Limit on opening a connection to a backend: the TCP connect and the TLS handshake together (`0` = no limit). Set from `dataplane.backendConnectTimeoutSeconds`. For `HTTPRoute` and `GRPCRoute` a timeout is a connect failure: it takes the endpoint out of rotation when another endpoint is ready, is retried if the rule has `retry`, and otherwise answers `502`. `timeouts.request` and `timeouts.backendRequest` still answer `504` when they end first. A `TCPRoute` or `TLSRoute` connection is closed. Connecting to a mirror takes at most 5 s in any case, and the `ExternalAuth` server has its own limit, `MINKGW_EXT_AUTHZ_TIMEOUT_MS`. With `0`, the TLS handshake with a `TLSRoute` backend in `Terminate` mode has no limit either, so a backend that accepts the connection and never answers holds one of the pod's 10,000 L4 connections for as long as it stays silent. With more than `10`, the length of a first ejection, a connect that started before the endpoint was ejected can time out after it is back in rotation. That ejects the endpoint again, and for longer (20 s the second time), even if it has recovered. |
| `MINKGW_WEBSOCKET_IDLE_TIMEOUT_SECONDS` | `3600` | Idle timeout for WebSocket and other upgraded HTTP/1 connections. One that has carried no bytes in either direction for this long is closed on both sides, without a WebSocket close frame; ping and pong frames count as traffic. On HTTPS listeners and TLS backends, bytes count when the TLS stream accepts them. `0` turns the timeout off. The provisioner sets it from `dataplane.websocketIdleTimeoutSeconds`. |
| `MINKGW_EXT_AUTHZ_TIMEOUT_MS` | `5000` | Limit on one call to an `ExternalAuth` server, in milliseconds. Set from `dataplane.externalAuthTimeoutMilliseconds`. |
| `MINKGW_MAX_REQUEST_BODY_BYTES` | `10485760` | Largest request body that is forwarded (`0` = no limit). Bodies are streamed, so a higher limit does not cost memory, except for those sent to an `ExternalAuth` server, which `forwardBody.maxSize` limits too. Set from `dataplane.maxRequestBodyBytes`. |
| `MINKGW_STALE_CONFIG_GRACE_SECS` | `0` | Seconds after a gRPC stream disconnect before a dataplane pod marks `/readyz` unready (`0` = unbounded; setting a positive value opts into fail-closed readiness shedding). |

A dataplane pod also has two fixed limits. Nobody can take the last places, so that a full port or a busy client does not lock out the others:

| Limit | Shared by | One alone gets at most |
|---|---|---|
| 10,000 connections to `TLSRoute` and `TCPRoute` backends. An HTTP or HTTPS connection counts only until its listener is known | all TCP ports | 9,000 |
| 65,536 `UDPRoute` clients per port | the clients' IPv4 addresses and IPv6 `/64` networks | 58,983 |

At a limit, new connections are closed and datagrams of new clients are dropped, with a warning in the log. If a load balancer or a node replaces the clients' addresses, many clients count as one.

The dataplane listens on `[::]`, for IPv4 and IPv6 clients, or on `0.0.0.0` on a node whose kernel has no IPv6. Backends, authorization servers and access logs see IPv4 clients under their IPv4 address.

## Health Checks

The dataplane exposes health and readiness endpoints on port `8081`:

- **`/healthz`** -- always returns `200`. The process is alive.
- **`/readyz`** -- returns `200` if the dataplane is not draining and has received at least one config from the controller (`version > 0`), AND either the gRPC stream is connected or `MINKGW_STALE_CONFIG_GRACE_SECS` (`dataplane.staleConfigGraceSeconds`, default `0`) is unbounded / has not elapsed since `disconnected_since` (measured from when `StreamConfig` actually dropped, rather than the last config change). Returns `503` otherwise.

Port `8081` and the metrics port `9090` are reserved: a `Gateway` or `ListenerSet` listener on either one, TCP or UDP, is rejected with `Accepted=False`, reason `PortUnavailable`.

With the default `dataplane.staleConfigGraceSeconds: 0`, multi-pod Gateways continue serving their last-known-good `ArcSwap` snapshot indefinitely if the controller is unreachable, preventing simultaneous `NotReady` blackouts across idle routes. Setting `dataplane.staleConfigGraceSeconds > 0` is an explicit fail-closed option when disconnected dataplanes must shed traffic after a bounded window.

On `SIGTERM` (a rollout, scale-down, or node drain), when `dataplane.preStopSeconds > 0` (default `5` via Kubernetes `lifecycle.preStop.sleep`), kubelet pauses `preStopSeconds` while `EndpointSlice` removal propagates asynchronously before delivering `SIGTERM` (`preStopSeconds: 0` omits `lifecycle.preStop`). Raise `preStopSeconds` when operating behind external cloud load balancers whose health-check deregistration exceeds `5s`. Once `SIGTERM` arrives, a Rama-stack pod reports `503` on `/readyz`, stops accepting new connections, lets in-flight requests and open `TCPRoute`, `TLSRoute`, `UDPRoute` and WebSocket sessions go on for up to `MINKGW_DRAIN_SECONDS`, and exits `0` once all have ended (or `1` on timeout, which closes the rest). UDP clients without a session are ignored during the drain, and a UDP session ends only after `UDP_IDLE_TIMEOUT_SECS` without traffic, so with the default `60` a pod with recent UDP clients uses the whole window.

On cold start, the dataplane waits up to `60s` for its initial config snapshot from the controller (`503` until received) and exits with an error if none arrives.

The controller exposes HTTP probes and metrics on port `8082`:

- **`/healthz`** -- returns `200` as soon as the controller process starts (so waiting standbys never crash-loop).
- **`/readyz`** -- returns `200` for standby pods once startup preflight succeeds (reachable Kubernetes API/Lease, readable gRPC TLS secrets when enabled, and no stale `minkgw.dev/leader` label left on the Pod after container restart); flips to `503` upon Lease acquisition until initial informer sync, initial compilation (`CompiledConfig` `version > 0`), gRPC `:50051` bind, and leader Pod label sync finish; returns `503` immediately on shutdown or Lease loss.

## Monitoring

### Prometheus Metrics

Both the dataplane pods (port `9090`) and controller pods (port `8082`) carry `prometheus.io/scrape: "true"` and `prometheus.io/port` annotations for automatic Prometheus discovery (scraping every controller pod directly covers both the active leader and standbys).

#### Dataplane Metrics (`:9090/metrics`)

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `proxy_requests_total` | Counter | `host`, `status`, `protocol` | Total requests. `host` is the name of the backend Service, not the hostname of the request, or a word that says why no Service got it: `no_route` (no route matches), `gateway_reply` (the dataplane answered for a route or listener itself, such as a redirect, a CORS preflight or an error), `ext_authz` (an authorization filter refused it), `bad_host` or `bad_content_length` |
| `proxy_request_duration_seconds` | Histogram | `host`, `protocol` | Request latency. Buckets: 1ms, 5ms, 10ms, 25ms, 50ms, 100ms, 250ms, 500ms, 1s, 5s, 30s |
| `proxy_routes_loaded` | Gauge | -- | Number of routes in the current route map |
| `proxy_endpoints_loaded` | Gauge | `service` | Number of endpoints per backend service |
| `proxy_watcher_errors_total` | Counter | `watcher` | Config-path errors: `grpc_config_stream` (stream dropped), `config_validation` (config applied with validation warnings) |
| `proxy_tls_cert_expiry_seconds` | Gauge | -- | Unix timestamp at which the first listener certificate expires; `0` without certificates |
| `proxy_upstream_connect_errors_total` | Counter | `service` | Upstream connection failures per service |
| `proxy_upstream_ejections_total` | Counter | `service` | Endpoints of backends and authorization servers passively ejected after failures |
| `proxy_mirror_failures_total` | Counter | `service`, `reason` | Mirrored requests not sent completely, by mirror Service. Reasons: `invalid_tls`, `no_endpoint`, `busy` (128 in flight, or 64 with a streaming body), `connect`, `write`, `timeout`, `idle` (client paused its upload for 5 s), `closed` (target closed before the end of the body), `overflow` (over 1 MiB behind the primary), `aborted` (request body ended early) |
| `proxy_upstream_pool_events_total` | Counter | `event` | Decisions of the upstream connection pool, for example `dial`, `reuse`, `h2_reuse`, `returned`, `idle_expired` |
| `minkgw_ext_authz_requests_total` | Counter | `phase`, `protocol`, `decision` | ExternalAuth checks. Phases: `pre_routing`, `post_routing`. Decisions: `allow`, `deny`, `timeout`, `error`, `body_too_large` |
| `minkgw_ext_authz_duration_seconds` | Histogram | `phase`, `protocol` | Duration of ExternalAuth checks |
| `config_last_update_timestamp` | Gauge | -- | Unix timestamp of the last config update from the controller |
| `grpc_stream_connected` | Gauge | -- | 1 if the gRPC stream to the controller is connected, 0 if disconnected |
| `proxy_grpc_disconnected_seconds` | Gauge | -- | Seconds elapsed since the gRPC config stream disconnected (`0` while connected) |

#### Controller Metrics (`:8082/metrics`)

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `minkgw_controller_is_leader` | Gauge | -- | `1` while this pod holds active leadership, `0` on standbys or after fencing/shutdown |
| `minkgw_controller_lease_transitions_total` | Counter | -- | Local leadership acquisitions and losses |
| `minkgw_controller_lease_renew_errors_total` | Counter | -- | Failed or timed-out Lease renew / ownership-probe attempts |
| `minkgw_controller_leader_label_sync_errors_total` | Counter | -- | Failures inspecting, preflight-clearing, syncing, or cleaning up controller Pod leader labels |
| `minkgw_controller_install_conflict` | Gauge | -- | `1` while another active install in the cluster serves the same `controllerName` ([details](#several-installs-in-one-cluster)) |
| `minkgw_controller_reconciles_total` | Counter | `kind` | Total reconciliations executed per resource kind |
| `minkgw_controller_reconcile_errors_total` | Counter | `kind` | Reconciliations returning errors per resource kind |
| `minkgw_controller_reconcile_duration_seconds_sum` | Counter | `kind` | Cumulative reconciliation latency seconds per resource kind |
| `minkgw_controller_reconcile_duration_seconds_max` | Gauge | `kind` | Maximum observed reconciliation latency seconds per resource kind |

#### Key Metrics and Recommended Alerts

- **Stale dataplane config (`max(proxy_grpc_disconnected_seconds) > 120`):** Alerts when any dataplane pod stays disconnected from the controller config stream for over 2 minutes (even though `staleConfigGraceSeconds: 0` keeps it serving traffic). Check `grpc_stream_connected` and controller pod health if this fires.
- **Missing or split-brain controller leader (`(sum(minkgw_controller_is_leader{namespace="<release-ns>"}) or vector(0)) != 1` for `1m`):** Catches zero active leaders, zero scraped controller pods (`or vector(0)` prevents missing-metric alert blindness), and multiple active leaders in a single release namespace (scope the selector by `namespace` / release so separate cluster installs do not sum together).
- **Two installs with one name (`max(minkgw_controller_install_conflict) == 1` for `5m`):** Only one of them serves the Gateways. Remove one, or give each its own `controller.controllerName`.
- **TLS expiry (`proxy_tls_cert_expiry_seconds`):** Tracks dataplane certificate validity (controller pushes new certs over `StreamConfig` whenever the underlying Kubernetes `Secret` changes).

### Tracing

With `dataplane.tracing.endpoint` set, every Gateway's pods export one OpenTelemetry span per forwarded request over OTLP/gRPC:

```yaml
dataplane:
  tracing:
    endpoint: http://otel-collector.observability:4317
    sampler: parentbased_traceidratio
    samplerArg: "0.1"
```

A hosted collector usually wants an API key. Put it in a Secret and name that in `dataplane.tracing.headersSecret`. The dataplane pods read the Secret in their own namespace, so create it in the namespace of every Gateway. Where it is missing, the pods serve traffic but the collector refuses their spans. Pods read it when they start, so restart them after a change.

```bash
kubectl create secret generic otlp-headers -n <gateway-namespace> \
  --from-literal=headers='authorization=Bearer <token>'
```

- **Propagation.** A valid W3C `traceparent` from the client is continued; otherwise the span starts a new trace. The backend always receives a `traceparent` naming the gateway's span as its parent, so its own spans nest under it. A client `tracestate` passes through with the trace it belongs to and is dropped when the span starts a new trace.
- **Sampling.** The standard samplers (`always_on`, `always_off`, `traceidratio`, and their `parentbased_` forms). The default, `parentbased_always_on`, follows the client's sampled flag and samples every new trace. An unsampled request still propagates its context with the flag cleared.
- **Span contents.** A `SERVER` span named after the method, with `http.request.method`, `url.path`, `url.scheme`, `server.address`, `client.address`, `user_agent.original`, `http.response.status_code`, `minkgw.backend.service` and `minkgw.backend.port`. A 5xx, or no response at all, marks it as an error. The resource carries `service.name=minkgw-dataplane`, `k8s.namespace.name` and `gateway.name`.
- **What is not traced.** Requests the gateway answers itself (redirects, CORS preflights, 404/421/413) have no span.
- **Export.** Spans are batched (up to 512, at least every 5 s) on a thread of their own. When the collector is down or the 8192-span queue is full, spans are dropped and the pod logs a warning; requests are never held up.

The dataplane reads standard `OTEL_*` variables: `OTEL_EXPORTER_OTLP_ENDPOINT` (or `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`), `OTEL_TRACES_SAMPLER`, `OTEL_TRACES_SAMPLER_ARG`, `OTEL_SERVICE_NAME`, `OTEL_RESOURCE_ATTRIBUTES`, `OTEL_EXPORTER_OTLP_HEADERS` and `OTEL_EXPORTER_OTLP_TIMEOUT`. `OTEL_SDK_DISABLED=true` or `OTEL_TRACES_EXPORTER=none` turn tracing off.

## Troubleshooting

The dataplane pods of a Gateway run in the namespace of the Gateway, `<gateway-namespace>` below. The controller runs in the namespace of the release, here `minkgw`.

### Compilation Loop Stalled

**Symptom**: `config_last_update_timestamp` stops advancing. Routes created or modified in Kubernetes don't take effect.

**What to check**: Look at the controller logs for `PANIC` or `BUG` messages. The compilation loop runs on a dedicated thread with its own tokio runtime. If it panics, the controller logs `BUG: compilation_loop exited -- no more configs will be sent to data planes`. The controller process stays alive (reconcilers still run), but no new compiled config is produced.

```bash
kubectl logs -n minkgw deploy/minkgw-controller | grep -E 'PANIC|BUG|compilation_loop'
```

If you see the BUG message, the controller needs a restart. File a bug with the preceding panic backtrace.

### Dataplane Pods Do Not Start

**Symptom**: A Gateway stays `Programmed=False` with reason `NoResources` and `The data plane pods do not start: ...`.

**What to check**: The rest of the message is what Kubernetes reports on the Deployment of the Gateway. An admission rule or a quota of the namespace refuses the pods, or they were not ready within ten minutes, for example because the image cannot be pulled. The pods meet the Pod Security level `restricted`, but not every rule of other admission controllers.

```bash
kubectl describe gateway -n <gateway-namespace> <gateway>
kubectl get events -n <gateway-namespace> --field-selector type=Warning
```

### gRPC Stream Disconnects

**Symptom**: `grpc_stream_connected` flapping between 0 and 1, or stuck at 0. Dataplane logs show stream errors.

**What to check**: The dataplane reconnects automatically with backoff, so brief disconnects during controller restarts are normal. Persistent disconnects usually mean the controller Service is unreachable or the controller pod is crash-looping.

```bash
kubectl logs -n <gateway-namespace> -l app.kubernetes.io/component=dataplane --tail=50 | grep -i stream
kubectl get pods -n minkgw -l app.kubernetes.io/component=controller
```

The gRPC connection uses HTTP/2 keepalives (15s interval, 60s timeout) and adaptive flow control. If you're seeing disconnects across a service mesh or network policy boundary, make sure port 50051 TCP is allowed between dataplane and controller pods.

### TLS Certificate Not Loading

**Symptom**: HTTPS requests fail with TLS errors. The dataplane presents its self-signed bootstrap cert instead of the real one, or ends the handshake with an `access denied` alert.

**What to check**: Look for `HTTPS port <port>:` in the dataplane's logs. The dataplane logs a warning for each HTTPS port that has no certificate and for each hostname it denies because the controller withheld a malformed certificate, and an error for each certificate it cannot load itself.

```bash
kubectl logs -n <gateway-namespace> -l app.kubernetes.io/component=dataplane --tail=100 | grep -i tls
```

Common causes:
- The TLS Secret referenced by the Gateway listener doesn't exist or is in a different namespace without a ReferenceGrant.
- The Secret data is malformed (not valid PEM or X.509, or the cert and key don't match). The listener reports `ResolvedRefs=False` with reason `InvalidCertificateRef`, and handshakes for its hostname are denied until the Secret is repaired.
- If every client is rejected on a port with client certificate validation, no `caCertificateRefs` ConfigMap of the policy is usable.
- The controller doesn't have permission to read Secrets (check the ClusterRole).

### Routes Not Compiling

**Symptom**: HTTPRoutes or GRPCRoutes exist in Kubernetes but traffic returns 404 or doesn't route as expected.

**What to check**: The controller logs the compiled config summary each time it recompiles. Look for the route count:

```bash
kubectl logs -n minkgw deploy/minkgw-controller | grep -i 'compiled'
```

If the route count is 0 or lower than expected:
- Check that the route's `parentRefs` reference a Gateway with the correct `gatewayClassName` (`minkgw` by default).
- Check that the Gateway's listeners match the route's hostnames and ports.
- Check the route's status conditions for `Accepted` and `ResolvedRefs`.
- If using cross-namespace references, ensure a ReferenceGrant exists in the target namespace.
- A route with `Accepted=False`, the reason `UnsupportedValue` and the message "Route is too large" needs more than 4 MiB, or 16 MiB in the memory of the controller, when its filters and backends are copied for each match and hostname. Many short header values take little of the first and much of the second. The requests of the route get an error. If its matches alone are too large, all requests for its hostnames do, also those of other routes. Split the route, or set fewer or shorter headers. If the controller logs that the routes of a Gateway need more than 40 MiB, or 64 MiB in memory, move some of them to another Gateway: the newest ones are answered with an error. If even those errors need too much room, whole hostnames get them, also for older routes. The log names some of these hostnames.

Deletions are evicted from the ConfigStore as the watch reports them; a pruning task (every 120 seconds) is the safety net. If you see routes disappearing, check whether the underlying Kubernetes resources actually exist:

```bash
kubectl get httproutes -A
kubectl get gateways -A
```

### Dataplane Exits on Startup

**Symptom**: Dataplane pod is in CrashLoopBackOff. Logs show `timed out waiting for first config after 60s`.

**Cause**: The dataplane waits 60 seconds for the first config from the controller on startup. If the controller is not reachable, the dataplane exits.

**What to check**:
- Is the controller pod running? `kubectl get pods -n minkgw`
- Can the dataplane resolve the controller Service? The default address is `<release>-minkgw-controller.<namespace>:50051`, without `-minkgw` if the release name contains `minkgw`, and with the port from `controller.grpcPort`.
- Is there a NetworkPolicy blocking port 50051 between the components?

## Running Conformance Tests

Conformance tests live in `tests/conformance/` and use the official Gateway API conformance test suite. They run **inside the cluster**: Gateway addresses are per-Gateway Service ClusterIPs that only pods can reach, so the Go suite is compiled into an image (`deploy/conformance/Dockerfile.runner`) and run as a Job with cluster-admin.

```bash
make conformance-image            # build + import the runner image
make conformance-run              # HTTP, GRPC, TLS, TCP and UDP profiles; ~7 min
make conformance-run CONFORMANCE_RUN='TestConformance/HTTPRouteSimpleSameNamespace$$'
```

The report is extracted to `tests/conformance/conformance-report.yaml` and the full log to `/tmp/conformance-incluster.txt`. `make conformance-run` waits for a previous run's namespaces to be gone first; never run two suites against one cluster at once.

### Crypto-Agility Live E2E Suite

To run the live k3s MIP-0002 cryptographic agility suite (`tests/e2e/crypto_agility_e2e.py`) against a dedicated cluster:

```bash
make crypto-agility-e2e CRYPTO_AGILITY_E2E_ARGS=--allow-controller-restart
```

`--allow-controller-restart` is opt-in because Stage 3 recycles `minkgw-controller` pods in namespace `minkgw` to sever an existing gRPC stream across conntrack. By default the `Makefile` target passes `--cleanup`; CI (`.github/workflows/conformance.yml`) passes `--verbose --allow-controller-restart --cleanup-on-success`, which removes owned test fixtures using server-side UID preconditions (`kubectl delete --raw ... -f -`) only after all four stages pass.

