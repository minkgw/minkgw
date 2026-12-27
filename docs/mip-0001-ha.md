# MIP-0001: High Availability for Control Plane and Data Plane

- **MIP:** 0001
- **Title:** High Availability for Control Plane and Data Plane
- **Status:** Implemented
- **Created:** 2026-12-06
- **Affected Components:** `minkgw-controller`, `minkgw-dataplane-core`, `minkgw-dataplane`, `deploy/helm`
- **Schema Impact:** None (`SCHEMA_VERSION` stays `3.0.0`)

---

## 1. Context & Current HA Gaps

`minkgw` already provides a solid single-Gateway HA foundation for the data plane:

- Each accepted `Gateway` gets an isolated per-Gateway `Deployment` (defaulting to `dataplane.replicasPerGateway: 2` in [`deploy/helm/values.yaml`](../deploy/helm/values.yaml)), `Service`, and `PodDisruptionBudget` (`provisioner::apply` in [`crates/minkgw-controller/src/reconcilers/provisioner.rs`](../crates/minkgw-controller/src/reconcilers/provisioner.rs)).
- Dataplane rollouts use `RollingUpdate` with `maxSurge: 1` and `maxUnavailable: 0`, a per-Gateway `PodDisruptionBudget`, `ArcSwap` lock-free config reloads, and graceful `SIGTERM` connection draining (`DRAIN_SECONDS = 25` within `terminationGracePeriodSeconds: 30`, [`crates/minkgw-dataplane/src/rama/mod.rs`](../crates/minkgw-dataplane/src/rama/mod.rs)).
- The controller runs active-standby leader election via a Kubernetes `Lease` ([`crates/minkgw-controller/src/leader_election.rs`](../crates/minkgw-controller/src/leader_election/mod.rs)) with explicit `release_lease()` handoff on clean shutdown.

However, an audit of the control-plane lifecycle, gRPC config stream resilience, Kubernetes scheduling, and autoscaling reveals **six concrete HA gaps** in the current implementation:

### Gap 1: Standby Controller Pods Crash-Loop & Block Shutdown on `acquire_lease()`
- [`crates/minkgw-controller/src/main.rs`](../crates/minkgw-controller/src/main.rs) blocks in `leader_election::acquire_lease()` **before** spawning the HTTP `:8082` `/healthz` and `/readyz` listener (lines 71 vs. 535).
- [`deploy/helm/templates/controller-deployment.yaml`](../deploy/helm/templates/controller-deployment.yaml) configures `livenessProbe` on `/healthz:8082` (`initialDelaySeconds: 10`, `periodSeconds: 30`). If an operator sets `controller.replicas >= 2`, standby pods fail `/healthz` and continuously `CrashLoopBackOff` instead of staying warm.
- `acquire_lease()` sleeps in a loop without listening for `SIGTERM`/`SIGINT`, forcing Kubernetes to wait the full `terminationGracePeriodSeconds` (`20s`) to terminate a standby or waiting controller pod.

### Gap 2: Non-Atomic `Lease` Takeover & 60s Dual-Leader Window
- `try_acquire_or_renew()` in `leader_election.rs` uses `PatchParams::apply("minkgw-leader-election").force()`. Server-Side Apply with `.force()` ignores `metadata.resourceVersion`, so two standby pods racing after lease expiry can silently overwrite each other's `holderIdentity` and both return `Ok(true)`.
- Inside `spawn_renewal_task()`, receiving `Ok(false)` (another pod owns the Lease) increments `consecutive_failures` and sleeps `LEASE_DURATION_SECONDS` (`15s`) up to `MAX_RENEWAL_FAILURES` (`3`), keeping the deposed pod running for **`3 * (5s + 15s) = 60s`** while another leader is active, rather than fencing immediately.

### Gap 3: Controller `Recreate` Outage Window, Missing PDB, and `/readyz` Coupling
- `controller-deployment.yaml` hardcodes `strategy: type: Recreate`, guaranteeing a control-plane outage (and blocking new `Gateway`/`HTTPRoute`/`EndpointSlice` updates) during every controller image upgrade or config change.
- There is no `PodDisruptionBudget` for the controller `Deployment`.
- `:8082/readyz` in `main.rs` unconditionally returns `200 OK` immediately on bind (even though its comment documents waiting for `compiled_version > 0`), and `controller-service.yaml` selects every controller pod regardless of leadership.

### Gap 4: Dataplane `/readyz` Drops Healthy Pods After >120s Controller Idle
- [`Readiness::is_ready()`](../crates/minkgw-dataplane-core/src/readiness.rs) marks a dataplane pod unready (`503`) once `grpc_connected == false` AND `unix_now() - last_config_time >= 120` (`STALE_CONFIG_GRACE_SECS`).
- `last_config_time` is only updated when a non-sentinel (`version > 0`) snapshot arrives over `StreamConfig` ([`config_receiver.rs`](../crates/minkgw-dataplane-core/src/config_receiver.rs)), and [`grpc_server.rs`](../crates/minkgw-controller/src/grpc_server.rs) wraps `WatchStream` which emits **only when config changes** (no periodic heartbeats).
- **Result:** If no Kubernetes resource changes for >2 minutes and the controller restarts (takes >1s before reconnect), `last_config_time` is already >120s old. All dataplane pods in all Gateways immediately flip `/readyz` to `503` simultaneously, pulling every endpoint out of the Gateway `Service` and causing a full data-plane blackout while serving traffic was still healthy.

### Gap 5: No Fault-Domain Spreading & `SIGTERM` Endpoint-Deregistration Race
- Neither `controller-deployment.yaml` nor `provisioner::desired_deployment()` configures `topologySpreadConstraints` or `podAntiAffinity`. Even with `replicasPerGateway >= 2`, all replicas of a Gateway can be co-located on a single node or availability zone.
- For `replicas >= 3`, `desired_pdb()` uses `minAvailable: 1`, which permits kube-drain to evict `N - 1` pods at once instead of bounding concurrent disruptions (`maxUnavailable: 1`).
- On `SIGTERM`, `minkgw-dataplane` flips `readiness.start_draining()` and **immediately** stops accepting new connections while kube-proxy, Cilium, or cloud load-balancer endpoint removal (`EndpointSlice` `ready: false` propagation) is still asynchronous. Because [`Dockerfile.dataplane`](../deploy/docker/Dockerfile.dataplane) uses `FROM scratch`, a shell `preStop` sleep hook cannot be used; native `lifecycle.preStop.sleep` (`PodLifecycleSleepAction`, Beta and enabled by default since Kubernetes 1.30 including 1.32) fills this gap when enabled on the cluster, though it remains optional/tunable (`preStopSeconds: 0` omits it) for clusters where the feature gate is disabled.

### Gap 6: Forced SSA `spec.replicas` Prevents HPA & External Scaling
- `provisioner::apply()` patches per-Gateway `Deployment` objects with `.force()` Server-Side Apply and unconditionally writes `spec.replicas: Some(tpl.replicas)`. Any manual `kubectl scale` or `HorizontalPodAutoscaler` scaling is reverted on the next `Gateway` reconcile.

---

### Goals & Non-Goals

#### Goals
1. Zero-downtime controller upgrades and node drains for both `controller.replicas: 1` (using `RollingUpdate` surge + Lease handoff) and warm-standby `controller.replicas >= 2` HA.
2. Atomic `Lease` ownership (optimistic CAS) with immediate split-brain fencing (`< LEASE_DURATION_SECONDS`).
3. Strict control-plane isolation so dataplane pods continue serving and stay `Ready` across controller restarts regardless of idle duration.
4. Default soft zone/node spreading across per-Gateway dataplanes, configurable `preStop.sleep` draining on `FROM scratch` (zero drops on verified in-cluster topologies), and full `HorizontalPodAutoscaler` compatibility.
5. Zero new custom CRDs and zero breaking config-stream wire changes (`SCHEMA_VERSION` remains `3.0.0`).

#### Non-Goals
- Active-active sharded multi-leader controllers (controller state and memory footprint fit comfortably in a single active leader).
- Cross-cluster federation or global server load balancing.
- New `minkgw.dev` custom policy CRDs.

---

## 2. Control Plane HA Design (`minkgw-controller` & Helm)

### 2.1 Startup Ordering, Standby Probes, and Interruptible Lease Acquisition

Move HTTP `:8082` health/metrics listener startup **before** `acquire_lease()`, backed by an atomic shared `ControllerHealth` struct:

```rust
pub struct ControllerHealth {
    /// True once initial Kubernetes client/Lease check succeeds and required
    /// gRPC TLS files (when configured) are readable.
    pub standby_ready: AtomicBool,
    /// True only while this pod currently holds the Lease, has completed initial
    /// informer sync + first compilation (`compiled_version > 0`), and bound :grpc.
    pub active_leader: AtomicBool,
}
```

- **`GET /healthz`:** Always returns `200 OK` once the process and Tokio runtime are running — both active and standby pods stay healthy and never crash-loop.
- **`GET /readyz`:**
  - While acquiring the Lease (standby): returns `200 OK` once preflight checks succeed (reachable API server + readable `GRPC_TLS_*` secret files), proving the standby pod is healthy and ready to assume leadership without stalling `RollingUpdate` or PDBs.
  - After acquiring the Lease (active): returns `200 OK` once the gRPC server binds and initial compilation succeeds (and stays `200 OK` until shutdown or leadership loss).
- **Interruptible `acquire_lease()`:** Pass a `CancellationToken` driven by `SIGTERM`/`SIGINT` into `acquire_lease()` via `tokio::select!`. Waiting standbys exit cleanly in milliseconds instead of hanging until `terminationGracePeriodSeconds`.

### 2.2 Atomic CAS Lease Election & Strict Fencing

Replace forced SSA mutations in [`crates/minkgw-controller/src/leader_election.rs`](../crates/minkgw-controller/src/leader_election/mod.rs) with optimistic Concurrency Control (`metadata.resourceVersion`) and `create` / `replace`:

1. **Create when missing (`404`):** Build the `Lease` with `holderIdentity: self.identity`, `acquireTime`, `renewTime`, `leaseDurationSeconds: 15`, `leaseTransitions: 0`, and call `leases.create()`. Treat `409 Conflict` / `AlreadyExists` as a lost race (`Ok(false)`), not a fatal error.
2. **Renew or Takeover (`200`) with local monotonic observation:** Copy `existing.metadata.resource_version` onto the updated `Lease` and call `leases.replace()`.
   - Do **not** compare cross-node wall-clock `renewTime` against local `Utc::now()`: clock skew across nodes can let a candidate with a fast wall clock hijack a healthy leader's Lease early or wait too long.
   - Instead, track Kubernetes `client-go`-style local monotonic observation state across polls: `(observed_holder, observed_renew_time, observed_transitions, observed_at: Instant)`. Whenever the fetched Lease shows a different `holderIdentity`, `renewTime`, or `leaseTransitions`, reset `observed_at = Instant::now()`.
   - If `holderIdentity` is non-empty and belongs to another pod, only treat the Lease as expired once `observed_at.elapsed() >= Duration::from_secs(lease_duration_seconds)`. Before that local monotonic duration elapses, return `Ok(false)` without mutating the Lease.
   - If expired (`observed_at.elapsed() >= lease_duration_seconds`) or voluntarily released (`holderIdentity == ""`), increment `leaseTransitions` and call `leases.replace()`. A concurrent `409 Conflict` proves another candidate won the election and cleanly yields `Ok(false)`.
3. **Standby retry cadence:** Poll every `2s` (optionally woken earlier by a `Lease` watch event in future polish) so failover completes promptly on both graceful handoff (`release_lease`) and hard crash (`15s` expiry).
4. **Enforceable `10s` renewal deadline anchored to attempt start (`status::API_WRITE_TIMEOUT` interaction):**
   - [`crates/minkgw-controller/src/status.rs`](../crates/minkgw-controller/src/status.rs) defines `API_WRITE_TIMEOUT = 15s` per Kubernetes API call. Applying `15s` independently inside both `leases.get()` and `leases.replace()` lets a single stalled renewal attempt block for up to `30s`, blowing right past `RENEW_DEADLINE_SECS` (`10s`) before the renewal loop even checks `last_renewed_ok`.
   - Maintain constants: `LEASE_DURATION_SECONDS = 15`, `RENEW_DEADLINE_SECS = 10`, `RETRY_PERIOD_SECS = 2`.
   - Track `last_renewed_ok: Instant` and compute `deadline = last_renewed_ok + Duration::from_secs(RENEW_DEADLINE_SECS)`.
   - **Before both initial acquisition (`acquire_lease()`) and every subsequent renewal attempt**, capture `let attempt_started = Instant::now();` on the leader's monotonic clock, and wrap the **entire** attempt (`create()` / `get()` + `replace()`, and any `status::with_timeout` wrapper) in `tokio::time::timeout_at(deadline, ...)` once leading (or fail fast immediately if `Instant::now() >= deadline`).
   - **Anchor `last_renewed_ok` to `attempt_started` on `Ok(true)`** (never to when the HTTP response arrives). Otherwise a slow commit prevents safe fencing: if the API commits at `t = 2s` (starting a standby's `15s` local monotonic observation toward takeover at `t = 17s`) while the reply returns to the leader at `t = 9s`, anchoring on response arrival shifts the leader's next deadline to `t = 19s` (`2s` past standby takeover). Anchoring `last_renewed_ok = attempt_started` (`t = 0s`) — including from initial `acquire_lease()` onward — keeps the leader's next deadline at `t = 10s`, strictly before any standby can take over even if an earlier commit succeeded at `t = 0s` (`15s` expiry).
   - If `try_acquire_or_renew()` returns `Ok(false)` (another pod holds the Lease) or `deadline` expires, initiate immediate fencing / step-down — never wait 60s.
5. **Ordered shutdown & fencing before `release_lease()`:**
   - Share a root `leader_shutdown: CancellationToken` across all leader-owned subsystems.
   - On involuntary Lease loss, `RENEW_DEADLINE_SECS` expiration, or `SIGTERM`:
     1. Cancel `leader_shutdown` and set `active_leader = false` (`leader_tx.send(false)`).
     2. Stop leader-only reconcilers and `compilation_loop` (await bounded completion).
     3. Remove `minkgw.dev/leader` from the pod label (within a short bounded timeout).
     4. Close the gRPC listener and cancel all active `StreamConfig` streams (`stream.take_until(leader_shutdown.cancelled())`).
   - **Voluntary shutdown (`SIGTERM`):** Only **after** steps 1–4 complete, call `release_lease()` clearing `holderIdentity: ""` with `leaseDurationSeconds: 1` (using `replace` + `resourceVersion` when still held by `self.identity`) so no standby can become leader while old controller status writes or config pushes are still in flight. On graceful `RollingUpdate`, standby takeover still completes in `<2s`.
   - **Involuntary loss or renewal deadline expiry:** Complete steps 1–4 and **exit immediately without calling `release_lease()`**, avoiding any race where an evicted leader deletes the new leader's Lease.

### 2.3 Routing Dataplanes Strictly to the Active Leader

With `controller.replicas >= 2` (or `controller.replicas: 1` during a `RollingUpdate` surge), two healthy controller pods can temporarily exist in the Deployment at once. Dataplanes connect over ClusterIP via `controller-service.yaml`, so `Service` endpoints must select **only the active leader** without marking healthy standbys unready.

#### Options Considered

| Option | Design | Outcome / Tradeoff |
|---|---|---|
| **A (Recommended)** | Active leader sets pod label `minkgw.dev/leader: "true"` on `$HOSTNAME`; `controller-service.yaml` selects `minkgw.dev/leader: "true"` | `Service` routes gRPC exclusively to the warmed-up active leader; standby pods remain `Ready` for `RollingUpdate` and PDB accounting; requires one extra namespaced RBAC rule (`pods: [get, list, patch]` on release namespace). |
| **B** | Standby pods return `503` on `/readyz` | **Rejected:** breaks `RollingUpdate` (`maxUnavailable: 0` starts surging pod, waits for `Ready`, old leader holds Lease and blocks new pod forever — same deadlock noted in `controller-deployment.yaml` line 10) and causes PDB `minAvailable: 1` violations because standbys never count as `Ready`. |
| **C** | All pods match Service selector; standbys reject `StreamConfig` with `Unavailable` | **Rejected:** kube-proxy round-robins across all `N` pods, causing `(N - 1) / N` reconnect errors per attempt and wasted TLS handshakes during every reconnect backoff loop. |

#### Leader Pod Label Mechanics (Option A)

1. **Pod identity & RBAC:** In [`controller-rbac.yaml`](../deploy/helm/templates/controller-rbac.yaml), extend the namespaced Role (`{{ include "minkgw.fullname" . }}-leader-election`, already scoped to `.Release.Namespace`) with `resources: ["pods"]`, `verbs: ["get", "list", "patch"]` (no cluster-wide Pod write access).
2. **Delayed promotion (after initial sync & gRPC bind):** After acquiring the Lease, the new leader initializes informers, waits for the first `CompiledConfig` (`version > 0`) and binds `:50051`, **then** strips stale `minkgw.dev/leader` labels from any other pods matching the controller label selector (handles hard crashes/evictions where the old pod never cleared its label) and sets `minkgw.dev/leader: "true"` on its own pod (`$HOSTNAME`, using Strategic Merge Patch with field manager `minkgw-leader-election`).
3. **Pre-release teardown on graceful shutdown:** On `SIGTERM`, the leader **first** stops leader-only reconcilers and `compilation_loop`, removes `minkgw.dev/leader` from its own pod (removing it from `EndpointSlice`), and closes its gRPC listener plus all active `StreamConfig` streams (`leader_shutdown.cancelled()`), and **only then** calls `release_lease()` so the surging/standby pod takes over cleanly with zero overlapping leader activity, builds its initial `CompiledConfig`, and publishes itself into `controller-service.yaml`.
4. **Startup self-label preflight on container restart:** Before `standby_ready` flips to `true` (`/readyz: 200`) or `try_acquire()` runs, [`LeaderElector::acquire`](../crates/minkgw-controller/src/leader_election/mod.rs) checks `$HOSTNAME` once until clean (`1 GET + 0 PATCH` on a clean boot; steady-state standby polls add zero Pod API calls) and removes any stale `minkgw.dev/leader` key (`resourceVersion`-conditioned Strategic Merge Patch with `409` re-`GET` retry, interruptible on `SIGTERM`). On a Pod API error, standby `/readyz` stays `503`, `minkgw_controller_leader_label_sync_errors_total` increments, and retries continue while still competing for the Lease (`sync_label` overrides on promotion).

```mermaid
sequenceDiagram
    participant K8s as "Kubernetes API (Lease + Pod Labels)"
    participant Old as "Old Leader Pod (minkgw.dev/leader=true)"
    participant New as "New / Standby Pod"
    participant DP as "Dataplane Pods"

    Note over New: Starts :8082 (/healthz=200, /readyz=200)
    New->>K8s: Watch/Poll Lease (held by Old) -> standby waits (2s)
    Note over Old,K8s: Deployment RollingUpdate sends SIGTERM to Old
    Old->>Old: Cancel leader_shutdown -> stop reconcilers & compilation_loop
    Old->>K8s: Remove minkgw.dev/leader label from self
    Old-->>DP: Close gRPC listener & active StreamConfig streams
    Old->>K8s: release_lease() (holderIdentity="", duration=1s)
    New->>K8s: CAS replace() Lease -> Acquired!
    New->>K8s: Sync informers + compile first snapshot (version > 0)
    New->>K8s: Clear stale leader labels + set minkgw.dev/leader=true on self
    DP->>New: Reconnect via controller-service (ClusterIP -> New)
```

#### Default Single-Step Upgrade from Shipped `0.5.0` Dataplanes

Why upgrading a live `0.5.0` cluster carries a **documented one-time readiness dip** on idle (`>120s`) Gateways — and why **single-step (`controller.leaderSelector.enabled: true`, the chart default)** keeps that window strictly shorter than `Recreate`:
- Shipped `0.5.0` dataplane pods run the old `crates/minkgw-dataplane-core/src/readiness.rs` rule (`unix_now() - last_config_time < 120` when disconnected). Any Gateway without a config push for `>120s` flips `/readyz` to `503` immediately when its `StreamConfig` connection drops.
- A dataplane-first rollout that keeps the `0.5.0` controller serving continuously until new dataplanes are ready is not possible without modifying `0.5.0`: `0.5.0`'s [`controller-deployment.yaml`](../deploy/helm/templates/controller-deployment.yaml) embeds `MINKGW_DATAPLANE_IMAGE` directly in the controller env, `0.5.0`'s `provisioner` reconciler continuously reverts manual dataplane `Deployment` edits via forced SSA, and the `0.5.0` controller holds the singleton `Lease` until exit.
- **Default single-step path (`controller.leaderSelector.enabled: true`):** Because `controller.updateStrategy` defaults to `RollingUpdate` (`maxSurge: 1`, `maxUnavailable: 0`), the `0.6.0` controller image is pulled and booted as a warm standby **while the `0.5.0` leader keeps serving**. Established `StreamConfig` gRPC streams normally survive the controller `Service` selector switch under `kube-proxy` iptables/IPVS conntrack (other CNI behavior to be confirmed by Phase 4b live e2e). Once `0.5.0` exits, idle (`>120s`) `0.5.0` dataplanes reconnect to the new leader (`stream_from_client` sets `grpc_connected = true` on connect and the initial snapshot triggers `ApplyDecision::Heartbeat` refreshing `last_config_time`), so the one-time `/readyz = 503` dip is **bounded by new-leader promotion plus `next_backoff` (`<= 5s`) — not the dataplane image rollout**. Existing active proxy connections keep running throughout.
- **Optional conservative two-stage path (`--set controller.leaderSelector.enabled=false`):** Operators who prefer keeping the legacy selector across the initial `0.5.0` handoff (accepting a longer `Recreate` controller stop-then-pull window) can set `controller.leaderSelector.enabled: false` (`controller.updateStrategy` automatically selects `Recreate` with `controller.replicas: 1`) for the first upgrade, confirm every Gateway has rolled onto `0.6.0` dataplanes (`disconnected_since` readiness), and then set `controller.leaderSelector.enabled: true` (plus `controller.replicas: 2`).
- **Two-stage completion gate before re-enabling `controller.leaderSelector.enabled: true` (do *not* rely on empty `kubectl get pods` output or legacy selector names):**
  Per [`provisioner.rs`](../crates/minkgw-controller/src/reconcilers/provisioner.rs#L378-L397), per-Gateway dataplane Deployments, Pods, and Services are labeled `app.kubernetes.io/managed-by=minkgw` and `app.kubernetes.io/component=dataplane` (container name `dataplane`). Before switching `leaderSelector.enabled` back to `true`, verify **all** of the following across every expected `Gateway` (failing immediately if any query returns empty results or misses an expected Gateway):
  1. **Non-empty Deployment rollout complete (`desired > 0`):** Every expected Gateway has a matched dataplane `Deployment` passing `kubectl rollout status` (`observedGeneration >= generation`, `updatedReplicas == replicas == availableReplicas`, `unavailableReplicas == 0`).
  2. **Explicit dataplane container image check (runtime status + spec):** Inspect both `status.containerStatuses` and `spec.containers` for container `dataplane` (matching [`rollout.rs::pod_dataplane_image`](../crates/minkgw-controller/src/rollout.rs#L36-L58)), failing on empty output or if any pod still runs `0.5.0` or differs from `<target-dataplane-image>`:
     ```bash
     kubectl get pods -A \
       -l app.kubernetes.io/managed-by=minkgw,app.kubernetes.io/component=dataplane \
       -o jsonpath='{range .items[*]}{.metadata.namespace}{"\t"}{.metadata.name}{"\t"}{.status.containerStatuses[?(@.name=="dataplane")].image}{"\t"}{.spec.containers[?(@.name=="dataplane")].image}{"\n"}{end}'
     ```
  3. **Active `EndpointSlice` coverage matching [`rollout.rs`](../crates/minkgw-controller/src/rollout.rs#L63-L175):** For each expected Gateway's `Service` (`kubernetes.io/service-name=<gw-service>`), require `active_endpoints > 0` (when `desired > 0`), counting every endpoint as active unless `conditions.ready` is explicitly `false` and `conditions.serving` is not `true` (covering draining `ready: false, serving: true` pods, omitted `ready`, and absent `conditions`), and verify every active endpoint resolves to a pod running `<target-dataplane-image>`.
- After this one-time transition off `0.5.0`, updated dataplanes remain `Ready` across arbitrary controller disconnects (`MINKGW_STALE_CONFIG_GRACE_SECS=0`), so every subsequent controller upgrade and failover executes with **zero `/readyz` dips and zero dropped requests**.

### 2.4 Controller Deployment Strategy, PDB & Topology Spreading

Update [`deploy/helm/values.yaml`](../deploy/helm/values.yaml), [`controller-deployment.yaml`](../deploy/helm/templates/controller-deployment.yaml), and add `deploy/helm/templates/controller-pdb.yaml`:

- **Deployment strategy:** Expose `controller.updateStrategy` in `values.yaml` aligned with `controller.leaderSelector.enabled`: default `controller.leaderSelector.enabled: true` uses `RollingUpdate` (`maxSurge: 1`, `maxUnavailable: 0`), while `controller.leaderSelector.enabled: false` (the optional conservative upgrade mode) selects `Recreate` automatically so standby pods do not receive `StreamConfig` connections via the legacy selector. With leader-only Service selection and standby `/readyz: 200`, `RollingUpdate` works for both `controller.replicas: 1` (surging pod waits as standby until old pod finishes cleanup and releases Lease) and `controller.replicas >= 2`.
- **Controller PDB (`controller-pdb.yaml`):** Render a `PodDisruptionBudget` (default `minAvailable: 1`, or mutually exclusive `maxUnavailable` with `minAvailable: null`) whenever `controller.replicas >= 2` (or when `controller.pdb.enabled` is explicitly `true`), configurable under `controller.pdb`. Keep PDB disabled by default when `controller.replicas == 1` so node drains do not hang single-replica dev/default installs unless opted in (alternatively, operators wanting HA enable `controller.replicas: 2`).
- **Controller pod placement & spreading:**
  - Add configurable `controller.topologySpreadConstraints`, `controller.affinity`, `controller.nodeSelector`, `controller.tolerations`, and `controller.priorityClassName` in `values.yaml`.
  - When `controller.replicas >= 2` and no custom `controller.topologySpreadConstraints` are provided, emit a soft default (`whenUnsatisfiable: ScheduleAnyway`, `maxSkew: 1`, `topologyKey: kubernetes.io/hostname`, `matchLabelKeys: [pod-template-hash]`) so multi-replica controllers spread across nodes when available without deadlocking single-node clusters.

---

## 3. Data Plane Control-Plane Isolation (`minkgw-dataplane-core`)

Decouple dataplane pod `/readyz` from how recently any Gateway API config resource changed.

### 3.1 Replace `last_config_time` Grace with `disconnected_since`

In [`crates/minkgw-dataplane-core/src/readiness.rs`](../crates/minkgw-dataplane-core/src/readiness.rs):

- Add `pub disconnected_since: AtomicU64` (`0` while connected) alongside `last_config_time: AtomicU64` (`last_config_time` stays useful for `config_last_update_timestamp` telemetry, not for disconnection expiry).
- Add explicit state transition helpers:
  - `mark_configured()`: sets `config_received = true`, `grpc_connected = true`, `disconnected_since = 0`, `last_config_time = unix_now()`.
  - `mark_connected()` / `mark_disconnected()`: updates `grpc_connected`; on transition from connected to disconnected (`disconnected_since == 0`), records `disconnected_since = unix_now()`; on reconnect, resets `disconnected_since = 0`.
- Drive `mark_disconnected()` / `mark_connected()` from [`config_receiver.rs`](../crates/minkgw-dataplane-core/src/config_receiver.rs) whenever the `StreamConfig` stream opens or drops.

### 3.2 `MINKGW_STALE_CONFIG_GRACE_SECS` Semantics (Default `0` = Unbounded)

Update `Readiness::is_ready()`:

1. If `draining == true`: return **`false`** (immediate deregistration on `SIGTERM` / termination).
2. If `config_received == false`: return **`false`** (cold-start gate: never accept traffic before first snapshot).
3. If `grpc_connected == true`: return **`true`**.
4. When `grpc_connected == false`:
   - If `MINKGW_STALE_CONFIG_GRACE_SECS == 0` (**new default**): return **`true`**. The pod keeps serving its last-known-good `ArcSwap` snapshot across extended controller outages, just like Envoy and NGINX Gateways.
   - If `MINKGW_STALE_CONFIG_GRACE_SECS > 0` (configurable via Helm `dataplane.staleConfigGraceSeconds`, default `0`): return `unix_now().saturating_sub(disconnected_since) < grace_secs`. Because elapsed time is measured from **when the gRPC stream actually dropped** rather than the last config edit, an idle cluster retains the full grace window before shedding traffic.

> **Why not periodic `CompiledConfig` heartbeats?** Relying on HTTP/2 keepalive pings (`15s` interval / `60s` timeout, already configured in `config_receiver.rs` lines 1754–1758) plus `disconnected_since` achieves faster dead-stream detection without waking `StreamConfig` consumers or sending no-op protobuf frames across every Gateway deployment. Furthermore, incompatible schema upgrades (`FailedPrecondition` on `SCHEMA_VERSION` mismatch) continue to behave cleanly: unupgraded pods never reconnect (`grpc_connected = false`) until rolled over, while already-running traffic continues uninterrupted during rolling upgrade.

---

## 4. Data Plane Spreading, Zero-Drop Drain & HPA Support (`provisioner.rs` & Helm)

### 4.1 Default Topology Spreading & Node Placement

In [`crates/minkgw-controller/src/reconcilers/provisioner.rs`](../crates/minkgw-controller/src/reconcilers/provisioner.rs):

- Extend `DataplaneTemplate` (and `values.yaml` under `dataplane.*`) with:
  - `dataplane.topologySpread`: defaults to soft zone + host spreading:
    - Constraint 1: `topologyKey: topology.kubernetes.io/zone`, `maxSkew: 1`, `whenUnsatisfiable: ScheduleAnyway`, `labelSelector: pod_selector(gw)`.
    - Constraint 2: `topologyKey: kubernetes.io/hostname`, `maxSkew: 1`, `whenUnsatisfiable: ScheduleAnyway`, `labelSelector: pod_selector(gw)`.
    - Exposed setting (`dataplane.topologySpread.whenUnsatisfiable: ScheduleAnyway | DoNotSchedule` or full list override) so multi-AZ production clusters can opt into strict `DoNotSchedule` while single-node, kind/k3d, and CI clusters never hang in `Pending`.
  - Optional `dataplane.nodeSelector`, `dataplane.tolerations` (encoded via chart config / JSON env or controller config file if needed), and `dataplane.priorityClassName` so Gateway pods can run on dedicated edge/ingress node pools with system-level priority.

### 4.2 Per-Gateway PDB Scaling (`maxUnavailable: 1`)

In `provisioner::desired_pdb()`:

- Previously, `minAvailable` was hardcoded to `1` for any `replicas > 1`. With `replicas = 5`, `minAvailable: 1` permits Kubernetes eviction APIs to evict 4 pods at once (`80%` capacity loss).
- Switch to `maxUnavailable` for multi-replica Gateways:
  - When `tpl.replicas >= 2` (or when `manage_replicas == false` and HPA `minReplicas >= 2`): set `spec.maxUnavailable = Some(IntOrString::Int(1))` and `spec.minAvailable = None` (configurable via `dataplane.pdb.maxUnavailable`).
  - When `tpl.replicas == 1` (dev/CI): keep `minAvailable: 0` (or omit PDB when `dataplane.pdb.enabled == false`) so voluntary drains are never blocked.

### 4.3 Reduced-Drop Graceful Termination (`FROM scratch` Compatible)

Because `minkgw-dataplane` runs `FROM scratch` with no `/bin/sh` binary, traditional `preStop: { exec: ["sh", "-c", "sleep 5"] }` hooks fail with container runtime errors.

On Kubernetes 1.32+ (our documented minimum in [`README.md`](../README.md)), the native **`lifecycle.preStop.sleep`** action is **Beta and enabled by default** (`PodLifecycleSleepAction`, graduating to GA in Kubernetes 1.34) and requires zero image bloat:

```yaml
lifecycle:
  preStop:
    sleep:
      seconds: 5   # omitted completely when MINKGW_DATAPLANE_PRE_STOP_SECONDS=0
```

Timeline on pod deletion (`replicas >= 2`):
1. `t = 0s`: Kubernetes marks the pod terminating and updates `EndpointSlice` to `ready: false, serving: true` asynchronously while starting `lifecycle.preStop.sleep` (`5s` default). The dataplane process **has not received `SIGTERM` yet**, `/readyz` continues cleanly until the Service endpoint propagation catches up, reducing dropped SYNs on new connections.
2. `t = preStopSeconds`: Kubelet sends `SIGTERM` to `/dataplane`. [`crates/minkgw-dataplane/src/rama/mod.rs`](../crates/minkgw-dataplane/src/rama/mod.rs) cancels `shutdown` -> sets `readiness.start_draining()` -> stops accepting new connections and waits up to `MINKGW_DRAIN_SECONDS` (`25s`) for in-flight HTTP/1.1, HTTP/2, gRPC, and L4 proxy sessions to finish.
3. Size `terminationGracePeriodSeconds` dynamically:
   `pre_stop_seconds + drain_seconds + 5` (default `5 + 25 + 5 = 35s`), preventing `SIGKILL` from cutting short active connections while `preStop.sleep` is active.
4. Expose `dataplane.preStopSeconds` (default `5`) and `dataplane.drainSeconds` (default `25`) in Helm values:
   - Setting `dataplane.preStopSeconds: 0` (`MINKGW_DATAPLANE_PRE_STOP_SECONDS=0`) **omits `lifecycle.preStop` completely** from the container spec (never emitting `sleep: { seconds: 0 }`) so clusters on Kubernetes 1.32–1.33 that explicitly disabled `PodLifecycleSleepAction` still schedule and run cleanly (with an optional in-process pre-drain delay before shutting down acceptors as a future fallback if needed for `PodLifecycleSleepAction=false` clusters).
   - `5s` targets in-cluster `kube-proxy`/CNI propagation; external cloud LoadBalancers (NLB/GLB/ALB) often take longer than `5s` to deregister endpoints based on health-check intervals and thresholds, so operators behind external LBs should raise `dataplane.preStopSeconds` to cover their LB deregistration window.
   - Zero dropped requests during termination is treated as a **measured acceptance criterion on a specified topology** (in-cluster k3s `ClusterIP` with `preStopSeconds: 5` under continuous request load during rolling upgrade and eviction), rather than an unconditional guarantee across external cloud load balancers.

> **Rollout gate note:** `crates/minkgw-controller/src/rollout.rs` already treats endpoints as active whenever `conditions.ready` is not explicitly `false` or `conditions.serving` is `true` (so `ready: false, serving: true` counts as active during image/schema rollouts), meaning `preStop.sleep` composes cleanly without weakening rollout safety gates.

### 4.4 HorizontalPodAutoscaler & External Scaling Compatibility

Today `provisioner::apply()` uses forced SSA with `Deployment.spec.replicas = Some(tpl.replicas)`, overwriting external scaling. However, naively changing `spec.replicas` to `None` inside an SSA apply after previously owning `spec.replicas` causes Kubernetes Server-Side Apply to **delete `.spec.replicas` from the Deployment**, silently scaling existing Gateways down to `1` replica (the API server default when `spec.replicas` is omitted).

Design two explicit modes plus Kubernetes' documented [temporary field-manager ownership transfer](https://kubernetes.io/docs/reference/using-api/server-side-apply/#transferring-ownership-between-managers):

1. **`dataplane.manageReplicas` (default `true`, opt-in `false` for manual `kubectl scale` / user-managed HPA):**
   - **New Deployments (`404`):** When `manageReplicas == false`, create the `Deployment` once via `deployments.create()` with initial `spec.replicas: Some(tpl.replicas)`, and omit `spec.replicas` from all subsequent `minkgw-provisioner` SSA applies so `minkgw-provisioner` never claims `f:spec.f:replicas`.
   - **Existing Deployments owned by `minkgw-provisioner`:** Inspect `existing.metadata.managed_fields`. Whenever `minkgw-provisioner` owns `f:spec.f:replicas`:
     1. **Step A (Co-own live count safely):** Send a **non-forced** SSA patch as temporary manager `minkgw-provisioner-replicas-handoff` containing only `metadata.name`, `metadata.resourceVersion = existing.resource_version`, and `spec.replicas = existing.spec.replicas`. Because it is non-forced and matches the live value, the API server records shared ownership without altering `spec.replicas`. If a concurrent HPA/`kubectl scale` updates `spec.replicas` in the meantime, `409 Conflict` prevents writing a stale count back (re-read and retry; if the scaler already took exclusive ownership, skip Step A).
     2. **Step B (Drop `minkgw-provisioner` ownership):** Immediately apply `desired_deployment` as `minkgw-provisioner` with `spec.replicas: None`. Because `minkgw-provisioner-replicas-handoff` (or an external scaler) now co-owns `f:spec.f:replicas`, omitting it in `minkgw-provisioner`'s apply drops `minkgw-provisioner` ownership without deleting `.spec.replicas` or resetting replicas to `1`.
     3. **Step C (Steady state):** External scalers (`kubectl scale`, HPA) modify `spec.replicas` freely; repeated reconciles and controller restarts never overwrite it.
2. **Built-in optional `autoscaling/v2` `HorizontalPodAutoscaler` (`dataplane.autoscaling.*`):**
   - Under `values.yaml` (`dataplane.autoscaling.enabled: false` by default), allow operators to specify `minReplicas`, `maxReplicas`, and CPU/memory target utilization (`targetCPUUtilizationPercentage`, `targetMemoryUtilizationPercentage`), propagating to `controller-deployment.yaml` + `DataplaneTemplate` + `controller-rbac.yaml` (`autoscaling` `horizontalpodautoscalers`).
   - When enabled, the controller provisions an owned `HorizontalPodAutoscaler` targeting the per-Gateway `Deployment`, omits `spec.replicas` from `minkgw-provisioner` SSA (using the same temporary-manager ownership handoff if migrating an existing Deployment), sets `PDB` `maxUnavailable: 1`, and cleans up the HPA when `enabled` flips back to `false`.

---

## 5. Failure-Mode & Recovery Matrix

| Failure Scenario | Current Behavior | Proposed Behavior (MIP-0001) |
|---|---|---|
| **Single dataplane pod crash / OOMKill** | Healthy peer pods keep serving (`replicas >= 2`); crash restarts pod; Readiness probes `1s`. | Same, plus peers spread across nodes/zones when cluster has multiple nodes/zones. |
| **Worker node drain (`kubectl drain`)** | `PDB minAvailable: 1` may evict `N - 1` pods on `replicas >= 3`; immediate `SIGTERM` can drop SYNs arriving before kube-proxy/LB removes pod; co-located replicas may all sit on one node. | `PDB maxUnavailable: 1` evicts 1 pod at a time; configurable `preStop.sleep` (`5s` default) prevents dropped SYNs in tested in-cluster topologies; `topologySpreadConstraints` spreads pods across hosts & AZs. |
| **Dataplane rolling upgrade** | `RollingUpdate (1 surge, 0 unavail)`; `preStop` absent -> brief SYN drops on old pod deletion. | `RollingUpdate (1 surge, 0 unavail)` + `preStop.sleep` (default `5s`) + `25s` drain (`terminationGracePeriodSeconds: 35`). |
| **Controller crash / pod eviction (`replicas: 1`)** | New pod recreated (~2s + up to `15s` Lease expiry if crash ungraceful); idle dataplanes >120s flip `NotReady`. | `RollingUpdate` surge minimizes downtime on upgrades; hard crash recovers within `<= 15s` local observation TTL; dataplanes with Phase 1 stay `Ready` and keep serving (`grace = 0`). |
| **Controller rolling upgrade (`replicas >= 1`)** | **Broken today:** standby pods crash-loop on `/healthz`; `Recreate` tears down leader first. | Warm standbys answer `/healthz: 200` and `/readyz: 200` (after clearing any stale self leader label); `RollingUpdate` (`maxSurge: 1, maxUnavailable: 0`) + atomic CAS Lease + leader label handoff achieves `< 2s` Lease acquisition with zero dataplane readiness dips once dataplanes run `disconnected_since` readiness (default single-step `0.5.0` upgrade dips only across promotion + `<= 5s` reconnect). |
| **Controller outage >120s when routes idle** | **Full data-plane outage:** `/readyz` returns `503` on all dataplanes simultaneously, removing all Service endpoints. | Dataplanes remain `Ready` and keep serving last-known-good `ArcSwap` config indefinitely (`MINKGW_STALE_CONFIG_GRACE_SECS=0` default). |
| **Transient kube-apiserver blip (>10s)** | Active leader hangs up to `15s` per write timeout and retries `3 * (5s + 15s) = 60s` while another node can take the Lease. | Bounded total renewal budget enforces `RENEW_DEADLINE_SECS = 10s` (< `15s` TTL); controller cancels leader tasks/gRPC streams and exits before standby takeover. |
| **Dual standby race or clock skew on Lease** | Forced SSA skips `resourceVersion`; wall-clock `renewTime` comparison breaks under clock skew. | CAS `leases.replace()` with `metadata.resourceVersion` (`409` yields) + Kubernetes-style local monotonic observation duration (`observed_at.elapsed() >= leaseDurationSeconds`). |
| **Single AZ failure** | All replicas of a Gateway can schedule into one AZ. | Default zone `topologySpreadConstraints` distributes replicas across zones automatically. |

---

## 6. Observability & Metrics

Add Prometheus metrics on both components to make HA behavior auditable in alerts and tests:

- **Controller (`crates/minkgw-controller` `:8082/metrics`):**
  - `minkgw_controller_is_leader` (gauge, `0` or `1`): tracks standby vs. active leader state.
  - `minkgw_controller_lease_transitions_total` (counter): increments on local leadership acquisition/loss.
  - `minkgw_controller_lease_renew_errors_total` (counter): increments on failed or timed-out renew/ownership-probe attempts.
  - `minkgw_controller_leader_label_sync_errors_total` (counter): tracks Pod leader-label sync failures.
- **Dataplane (`crates/minkgw-dataplane-core` `:9090/metrics`):**
  - `proxy_grpc_disconnected_seconds` (gauge): current seconds spent disconnected (`0` when `grpc_stream_connected == 1`), complementing existing `grpc_stream_connected` and `config_last_update_timestamp`.

---

## 7. Phased Implementation & Verification Plan

Deliver across independently testable PRs with zero `SCHEMA_VERSION` bump:

| Phase | Scope | Key Verification |
|---|---|---|
| **Phase 1: Data Plane Control-Plane Isolation** | `disconnected_since` + `MINKGW_STALE_CONFIG_GRACE_SECS` (`0` default) in `readiness.rs` / `config_receiver.rs`, `proxy_grpc_disconnected_seconds` metric, Helm `dataplane.staleConfigGraceSeconds`, plus controller leader pod label publishing (initially gated behind `controller.leaderSelector.enabled: false`). | Unit tests for idle-then-disconnect >120s remaining `Ready`, finite grace expiration after `disconnected_since`, cold-start `NotReady`, `SIGTERM` immediate `NotReady`, and `0 -> 1 -> 0` reconnect reset. |
| **Phase 2: Dataplane Spreading, `preStop.sleep` & `maxUnavailable` PDB** | Default soft zone/host `topologySpreadConstraints`, conditional `preStop.sleep` (`5s` default; omitted when `0`) + computed `terminationGracePeriodSeconds`, `PDB maxUnavailable: 1` (`replicas >= 2`), placement knobs (`nodeSelector`, `tolerations`, `priorityClassName`). | Unit tests in `provisioner.rs` covering `desired_deployment`, `desired_pdb`, `preStopSeconds == 0` hook omission; `helm lint` / `helm template` checks; live k3s `ClusterIP` rolling/eviction load test measuring 0 dropped requests on `preStopSeconds: 5`. |
| **Phase 3: Control Plane HA (`minkgw-controller` & Chart)** | Health server before `acquire_lease`, interruptible acquisition, monotonic `10s` deadline anchored to attempt start bounding full `get()`+`replace()`, local-observation Lease expiry + CAS `replace`, ordered loss/shutdown closing active gRPC streams before `release_lease()`, default `controller.leaderSelector.enabled: true` + `RollingUpdate` + `controller-pdb.yaml`, controller metrics, plus structural refactor (#33 / #34). | Unit & mock-apiserver tests verifying: (a) stalled renewal >`10s` aborts mid-attempt, stops reconcilers, and drops active gRPC streams; (b) delayed-success renewal (API commits at `t = 2s` while `200` reply returns at `t = 9s`) anchors `last_renewed_ok` at `attempt_started` (`t = 0s`) so the leader fences at `<= 10s` before standby takeover at `t = 15s..17s`; (c) two candidates with offset wall clocks (`+10s`) do not take over an active Lease; (d) standby `/healthz` + `/readyz` + `409` CAS conflicts + Phase 3 fencing drain; (e) Helm template tests. |
| **Phase 4a: Accepted Defaults, Startup Self-Label Preflight & Docs (#35)** | Lock §8 design decisions, clear stale `minkgw.dev/leader` label on `$HOSTNAME` in `LeaderElector::acquire` before setting `standby_ready = true` (bounding restart exposure without blocking Lease competition on Pod API errors), add `prometheus.io/scrape: "true"` / `prometheus.io/port: "8082"` annotations to controller Pods, reconcile `docs/deployment.md`, `.claude/CLAUDE.md`, `config_receiver.rs` backoff comment, and MIP-0001 status (`Accepted`), and open `0.7.0` follow-up issue #36 to flip `controller.replicas` default to `2`. | Mock-apiserver unit tests (a)–(f) covering standby/restart/`409`/stalled-`GET`/error-resilience self-label preflight, Helm annotation checks, and doc/release drift tests. |
| **Phase 4b: HPA Ownership Transfer, Live `v0.5.0` Upgrade & Failover E2E** | `dataplane.manageReplicas` + `minkgw-provisioner-replicas-handoff` non-forced SSA ownership transfer, optional controller-managed `autoscaling/v2` HPA, live k3s `v0.5.0 -> 0.6.0` **single-step** upgrade e2e (plus optional conservative two-stage verification) + `controller.replicas: 2` failover/chaos e2e, `CHANGELOG.md` `0.5.0 -> 0.6.0` upgrade note, and flip MIP-0001 status to `Implemented` before tagging `0.6.0`. | API-server tests verifying a 5-replica Deployment retains `5` on `manageReplicas: true -> false`, handles concurrent scaler `409` cleanly, and keeps `kubectl scale --replicas=7` across reconciles + restart; live `v0.5.0` single-step upgrade test (Gateway idle `>120s` under continuous traffic) asserting the readiness dip is bounded by controller promotion + reconnect (`<= 5s`) and verifying 0 dropped requests across subsequent controller restarts and `HTTPRoute` reconciliation (`Accepted=True`, `ResolvedRefs=True`, `200`). |

---

## 8. Resolved Design Decisions

All four open questions were resolved by consensus in issue #35:

1. **Default `controller.replicas` (`1` in `0.6.0`, `2` in `0.7.0` — tracked in #36):** Keep `controller.replicas: 1` for `0.6.0` (`RollingUpdate` + Lease handoff already covers planned upgrades and drains), recommend `controller.replicas: 2` for production in [deployment.md](./deployment.md) (cold standbys avoid background informer overhead while cutting unplanned node-loss recovery from ~5 minutes `tolerationSeconds: 300` to ~15s + sync/compile), and flip `values.yaml` default to `2` in `0.7.0` (#36) after Phase 4b failover/chaos e2e passes across the `0.6.x` cycle.
2. **Stale-config grace default (`0` = unbounded) & HA alerting:** Keep `MINKGW_STALE_CONFIG_GRACE_SECS=0` / `dataplane.staleConfigGraceSeconds: 0` as the default (matching Envoy Gateway, NGINX Gateway Fabric, and Istio) so multi-pod Gateways never expire `/readyz` simultaneously during a controller outage. Document positive values strictly as an explicit fail-closed opt-in, add `prometheus.io/scrape: "true"` and `prometheus.io/port: "8082"` annotations directly to controller Pods (scraping both active and standby replicas), and recommend `max(proxy_grpc_disconnected_seconds) > 120` plus `(sum(minkgw_controller_is_leader{namespace="<release-ns>"}) or vector(0)) != 1` (`for: 1m`) in [deployment.md](./deployment.md).
3. **Leader Pod label vs. dedicated Kubernetes `Endpoints` management:** Keep Option A (`minkgw.dev/leader: "true"` on `$HOSTNAME` via namespaced `pods: [get, list, patch]`), hardened by the startup self-label preflight in `LeaderElector::acquire`. Manually patching a selectorless `EndpointSlice` would require `endpointslices` write RBAC and duplicate kubelet `ready`/`serving`/`terminating` tracking, while still facing stale-entry cleanup after crashes.
4. **Single-step upgrade from `0.5.0` as default (`controller.leaderSelector.enabled: true`):** Keep `controller.leaderSelector.enabled: true` (`RollingUpdate` `maxSurge: 1, maxUnavailable: 0`) as the default without adding a chart `NOTES.txt` `lookup` hook (which does not run in `helm template` or GitOps tools like Argo CD/Flux and would render too late). Single-step upgrade boots `0.6.0` standby before `0.5.0` exits and bounds the idle-`>120s` `0.5.0` `/readyz = 503` dip to new-leader promotion + reconnect backoff (`<= 5s`), while `--set controller.leaderSelector.enabled=false` plus the §2.3 completion gate remains documented as an optional conservative path.

