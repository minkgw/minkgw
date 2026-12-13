//! Per-Gateway dataplane provisioning.
//!
//! Every accepted Gateway gets its own dataplane `Deployment`, a `Service`
//! exposing exactly its listener ports, a `PodDisruptionBudget` and, when the
//! config stream runs over mTLS, a copy of the controller's TLS `Secret` in
//! the Gateway's namespace (a pod can only mount Secrets from its own
//! namespace), all owned by the Gateway (garbage-collected with it). The
//! Service's address is what the Gateway reports in `status.addresses`, so two
//! Gateways never share an
//! address and each dataplane only ever runs its own Gateway's config
//! (`compiler::scope_config`, selected by the `GATEWAY_NAMESPACE`/`GATEWAY_NAME`
//! environment the Deployment sets).
//!
//! The builders here are pure (spec in, object out) so they can be tested
//! without a cluster; `apply` performs the server-side-apply writes.

use std::collections::BTreeMap;

use k8s_openapi::api::apps::v1::{
    Deployment, DeploymentSpec, DeploymentStrategy, RollingUpdateDeployment,
};
use k8s_openapi::api::autoscaling::v2::{
    CrossVersionObjectReference, HorizontalPodAutoscaler, HorizontalPodAutoscalerSpec, MetricSpec,
    MetricTarget, ResourceMetricSource,
};
use k8s_openapi::api::core::v1::{
    Capabilities, Container, ContainerPort, EnvVar, HTTPGetAction, Lifecycle, LifecycleHandler,
    PodSecurityContext, PodSpec, PodTemplateSpec, Probe, ResourceRequirements, Secret,
    SecretVolumeSource, SecurityContext, Service, ServicePort, ServiceSpec, SleepAction,
    Toleration, TopologySpreadConstraint, Volume, VolumeMount,
};
use k8s_openapi::api::policy::v1::{PodDisruptionBudget, PodDisruptionBudgetSpec};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{LabelSelector, ObjectMeta, OwnerReference};
use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;
use kube::api::{Api, DeleteParams, ListParams, Patch, PatchParams, PostParams, Preconditions};

use crate::gateway_types::{Gateway, GatewayAddress};
use crate::status::{api_code, with_write_timeout};

/// Field manager for every object the provisioner writes.
pub const FIELD_MANAGER: &str = "minkgw-provisioner";
/// Temporary field manager used to hand off `Deployment.spec.replicas` ownership without deleting it.
pub const REPLICAS_HANDOFF_FIELD_MANAGER: &str = "minkgw-provisioner-replicas-handoff";
/// Field manager used when creating a Service with a static `spec.clusterIP` so
/// `FIELD_MANAGER` never takes SSA ownership of immutable `spec.clusterIP`.
pub const SERVICE_CREATE_FIELD_MANAGER: &str = "minkgw-provisioner-service-create";
const MAX_REPLICAS_HANDOFF_ATTEMPTS: usize = 3;
const MAX_SERVICE_APPLY_ATTEMPTS: usize = 5;
const SERVICE_DELETE_WAIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const SERVICE_DELETE_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(100);
const SERVICE_REPLACEMENT_BACKOFF_BASE: std::time::Duration = std::time::Duration::from_secs(30);
const SERVICE_REPLACEMENT_BACKOFF_MAX: std::time::Duration = std::time::Duration::from_secs(60);
/// Labels identifying the Gateway an object belongs to.
pub const LABEL_GATEWAY_NAME: &str = "gateway.minkgw.dev/name";
pub const LABEL_GATEWAY_NAMESPACE: &str = "gateway.minkgw.dev/namespace";
pub const LABEL_MANAGED_BY: &str = "app.kubernetes.io/managed-by";
/// Gateway API's standard label for generated infrastructure
/// (`GatewayNameLabelKey`); the conformance suite finds our objects by it.
pub const LABEL_GATEWAY_API_NAME: &str = "gateway.networking.k8s.io/gateway-name";
pub const LABEL_COMPONENT: &str = "app.kubernetes.io/component";

const HEALTH_PORT: i32 = 8081;
const METRICS_PORT: i32 = 9090;

/// How per-Gateway dataplane Pods are spread across failure domains.
#[derive(Debug, Clone, PartialEq)]
pub enum TopologySpreadMode {
    /// Emit no `topologySpreadConstraints`.
    Disabled,
    /// Emit default zone + hostname constraints with the given
    /// `whenUnsatisfiable` policy (`"ScheduleAnyway"` or `"DoNotSchedule"`).
    Default { when_unsatisfiable: String },
    /// Emit explicit user-supplied constraints; any constraint omitting
    /// `label_selector` gets the Gateway's `pod_selector(gw)`.
    Custom(Vec<TopologySpreadConstraint>),
}

/// Everything the provisioner needs to know that does not come from the
/// Gateway itself. Populated from the controller's environment (rendered by
/// the Helm chart) so a bare `GatewayClass` with no `parametersRef` works.
#[derive(Debug, Clone, PartialEq)]
pub struct DataplaneTemplate {
    pub image: String,
    pub image_pull_policy: String,
    pub replicas: i32,
    /// Kubernetes Service type for the per-Gateway Service.
    pub service_type: String,
    /// Extra annotations for the per-Gateway Service (cloud LB settings).
    pub service_annotations: BTreeMap<String, String>,
    /// Optional annotation key used to request static LoadBalancer IPs
    /// (e.g. `metallb.io/loadBalancerIPs`, `lbipam.cilium.io/ips`).
    pub load_balancer_ip_annotation: Option<String>,
    /// `host:port` of the controller's gRPC config stream.
    pub controller_addr: String,
    /// Namespace the controller runs in: where `grpc_tls_secret` lives.
    pub controller_namespace: String,
    /// Secret in `controller_namespace` with `ca.crt`, `tls.crt`, `tls.key`
    /// for the gRPC stream, copied into every Gateway's namespace; None =
    /// plaintext (`GRPC_TLS_INSECURE=true`, dev only).
    pub grpc_tls_secret: Option<String>,
    pub log_level: String,
    /// Emit one access-log line per request (`MINKGW_ACCESS_LOG` on the pods).
    pub access_log: bool,
    /// Proxy worker threads per pod (`DATAPLANE_THREADS`). None lets the
    /// dataplane size itself from its cgroup CPU limit or the node's CPU count.
    pub threads: Option<usize>,
    /// OpenTelemetry tracing for the pods, when an OTLP endpoint is set.
    pub tracing: Option<TracingTemplate>,
    /// ServiceAccount for dataplane pods. Must exist in every Gateway's
    /// namespace, so it is normally unset (default SA, token automount off).
    pub service_account: Option<String>,
    pub cpu_request: String,
    pub memory_request: String,
    pub memory_limit: String,
    /// Seconds a dataplane pod remains Ready while disconnected from the controller (`0` = unbounded).
    pub stale_config_grace_secs: u64,
    /// Seconds kubelet sleeps before sending SIGTERM (`0` omits `lifecycle.preStop`).
    pub pre_stop_seconds: u64,
    /// Seconds the dataplane drains in-flight connections after SIGTERM.
    pub drain_seconds: u64,
    /// Whether to provision/keep a per-Gateway `PodDisruptionBudget`.
    pub pdb_enabled: bool,
    /// `maxUnavailable` used by the PDB when `replicas >= 2` (integer >= 1 or percentage).
    pub pdb_max_unavailable: IntOrString,
    /// Fault-domain spreading policy for per-Gateway dataplane Pods.
    pub topology_spread: TopologySpreadMode,
    /// Optional `PodSpec.nodeSelector` labels for dataplane Pods.
    pub node_selector: BTreeMap<String, String>,
    /// Optional `PodSpec.tolerations` for dataplane Pods.
    pub tolerations: Vec<Toleration>,
    /// Optional `PodSpec.priorityClassName` for dataplane Pods.
    pub priority_class_name: Option<String>,
    /// Whether `minkgw-provisioner` enforces `Deployment.spec.replicas` (true)
    /// or delegates replica scaling to external scalers / HPA (false).
    pub manage_replicas: bool,
    /// Optional controller-managed `autoscaling/v2` HPA template.
    pub autoscaling: Option<AutoscalingTemplate>,
}

/// HorizontalPodAutoscaler (`autoscaling/v2`) configuration template per Gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoscalingTemplate {
    pub min_replicas: i32,
    pub max_replicas: i32,
    pub target_cpu_utilization_percentage: Option<i32>,
    pub target_memory_utilization_percentage: Option<i32>,
}

pub(crate) fn parse_load_balancer_ip_annotation(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

pub(crate) fn parse_stale_config_grace_secs(raw: Option<&str>) -> u64 {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => 0,
        Some(v) => match v.parse::<u64>() {
            Ok(secs) => secs,
            Err(e) => {
                log::warn!(
                    "invalid MINKGW_DATAPLANE_STALE_CONFIG_GRACE_SECS={v:?} ({e}); falling back to 0"
                );
                0
            }
        },
    }
}

pub(crate) fn parse_u64_with_default(name: &str, raw: Option<&str>, default: u64) -> u64 {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => default,
        Some(v) => match v.parse::<u64>() {
            Ok(secs) => secs,
            Err(e) => {
                log::warn!("invalid {name}={v:?} ({e}); falling back to {default}");
                default
            }
        },
    }
}

pub(crate) fn parse_bool_with_default(name: &str, raw: Option<&str>, default: bool) -> bool {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => default,
        Some(v) => match v.to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => true,
            "false" | "0" | "no" | "off" => false,
            _ => {
                log::warn!("invalid {name}={v:?}; falling back to {default}");
                default
            }
        },
    }
}

pub(crate) fn parse_pdb_max_unavailable(raw: Option<&str>) -> IntOrString {
    let Some(v) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return IntOrString::Int(1);
    };
    if let Some(pct_str) = v.strip_suffix('%') {
        match pct_str.trim().parse::<u32>() {
            Ok(pct) if (1..=100).contains(&pct) => IntOrString::String(format!("{pct}%")),
            _ => {
                log::warn!(
                    "invalid MINKGW_DATAPLANE_PDB_MAX_UNAVAILABLE={v:?}: percentage must be 1%-100%; falling back to 1"
                );
                IntOrString::Int(1)
            }
        }
    } else {
        match v.parse::<i32>() {
            Ok(n) if n >= 1 => IntOrString::Int(n),
            _ => {
                log::warn!(
                    "invalid MINKGW_DATAPLANE_PDB_MAX_UNAVAILABLE={v:?}: integer must be >= 1; falling back to 1"
                );
                IntOrString::Int(1)
            }
        }
    }
}

pub(crate) fn parse_topology_spread(
    enabled_raw: Option<&str>,
    when_unsatisfiable_raw: Option<&str>,
    constraints_raw: Option<&str>,
) -> TopologySpreadMode {
    if !parse_bool_with_default(
        "MINKGW_DATAPLANE_TOPOLOGY_SPREAD_ENABLED",
        enabled_raw,
        true,
    ) {
        return TopologySpreadMode::Disabled;
    }
    let when_unsatisfiable = match when_unsatisfiable_raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => "ScheduleAnyway".to_string(),
        Some("ScheduleAnyway") => "ScheduleAnyway".to_string(),
        Some("DoNotSchedule") => "DoNotSchedule".to_string(),
        Some(other) => {
            log::warn!(
                "invalid MINKGW_DATAPLANE_TOPOLOGY_SPREAD_WHEN_UNSATISFIABLE={other:?}; falling back to ScheduleAnyway"
            );
            "ScheduleAnyway".to_string()
        }
    };
    if let Some(raw) = constraints_raw.map(str::trim).filter(|s| !s.is_empty()) {
        match serde_json::from_str::<Vec<TopologySpreadConstraint>>(raw) {
            Ok(list) if !list.is_empty() => {
                let valid = list.iter().all(|c| {
                    c.max_skew >= 1
                        && !c.topology_key.trim().is_empty()
                        && matches!(
                            c.when_unsatisfiable.as_str(),
                            "ScheduleAnyway" | "DoNotSchedule"
                        )
                });
                if valid {
                    return TopologySpreadMode::Custom(list);
                }
                log::warn!(
                    "invalid MINKGW_DATAPLANE_TOPOLOGY_SPREAD_CONSTRAINTS entries (maxSkew >= 1, non-empty topologyKey, ScheduleAnyway|DoNotSchedule required); falling back to defaults"
                );
            }
            Ok(_) => {}
            Err(e) => {
                log::warn!(
                    "invalid MINKGW_DATAPLANE_TOPOLOGY_SPREAD_CONSTRAINTS JSON ({e}); falling back to defaults"
                );
            }
        }
    }
    TopologySpreadMode::Default { when_unsatisfiable }
}

pub(crate) fn parse_node_selector(raw: Option<&str>) -> BTreeMap<String, String> {
    let Some(v) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return BTreeMap::new();
    };
    match serde_json::from_str::<BTreeMap<String, String>>(v) {
        Ok(map) => map,
        Err(e) => {
            log::warn!("invalid MINKGW_DATAPLANE_NODE_SELECTOR JSON ({e}); ignoring");
            BTreeMap::new()
        }
    }
}

pub(crate) fn parse_tolerations(raw: Option<&str>) -> Vec<Toleration> {
    let Some(v) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Vec::new();
    };
    match serde_json::from_str::<Vec<Toleration>>(v) {
        Ok(list) => list,
        Err(e) => {
            log::warn!("invalid MINKGW_DATAPLANE_TOLERATIONS JSON ({e}); ignoring");
            Vec::new()
        }
    }
}

pub(crate) fn parse_autoscaling(
    enabled_raw: Option<&str>,
    min_raw: Option<&str>,
    max_raw: Option<&str>,
    cpu_raw: Option<&str>,
    mem_raw: Option<&str>,
) -> Option<AutoscalingTemplate> {
    if !parse_bool_with_default("MINKGW_DATAPLANE_AUTOSCALING_ENABLED", enabled_raw, false) {
        return None;
    }

    let parse_min_one = |name: &str, raw: Option<&str>, default: i32| -> i32 {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None => default,
            Some(v) => match v.parse::<i32>() {
                Ok(n) if n >= 1 => n,
                _ => {
                    log::warn!(
                        "invalid {name}={v:?}: integer must be >= 1; falling back to {default}"
                    );
                    default
                }
            },
        }
    };
    let min_replicas = parse_min_one("MINKGW_DATAPLANE_AUTOSCALING_MIN_REPLICAS", min_raw, 2);
    let raw_max = parse_min_one("MINKGW_DATAPLANE_AUTOSCALING_MAX_REPLICAS", max_raw, 10);
    let max_replicas = if raw_max < min_replicas {
        log::warn!(
            "MINKGW_DATAPLANE_AUTOSCALING_MAX_REPLICAS ({raw_max}) < MIN_REPLICAS ({min_replicas}); clamping maxReplicas to {min_replicas}"
        );
        min_replicas
    } else {
        raw_max
    };

    let parse_pct = |name: &str, raw: Option<&str>| -> Option<i32> {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None => None,
            Some(v) => match v.parse::<i32>() {
                Ok(pct) if (1..=100).contains(&pct) => Some(pct),
                _ => {
                    log::warn!("invalid {name}={v:?}: percentage must be 1..=100; ignoring");
                    None
                }
            },
        }
    };
    let mut cpu = parse_pct(
        "MINKGW_DATAPLANE_AUTOSCALING_TARGET_CPU_UTILIZATION",
        cpu_raw,
    );
    let memory = parse_pct(
        "MINKGW_DATAPLANE_AUTOSCALING_TARGET_MEMORY_UTILIZATION",
        mem_raw,
    );
    if cpu.is_none() && memory.is_none() {
        log::warn!(
            "MINKGW_DATAPLANE_AUTOSCALING_ENABLED is true with no valid CPU/memory target; defaulting targetCPUUtilizationPercentage to 80"
        );
        cpu = Some(80);
    }

    Some(AutoscalingTemplate {
        min_replicas,
        max_replicas,
        target_cpu_utilization_percentage: cpu,
        target_memory_utilization_percentage: memory,
    })
}

/// Where the dataplane pods export spans and how they sample, passed to them
/// as the standard `OTEL_*` variables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TracingTemplate {
    /// OTLP/gRPC endpoint (`OTEL_EXPORTER_OTLP_ENDPOINT`).
    pub endpoint: String,
    /// `OTEL_TRACES_SAMPLER`; None leaves the SDK default (`parentbased_always_on`).
    pub sampler: Option<String>,
    /// `OTEL_TRACES_SAMPLER_ARG`, the ratio for the `traceidratio` samplers.
    pub sampler_arg: Option<String>,
}

impl DataplaneTemplate {
    /// Read the template from `MINKGW_DATAPLANE_*` / `MINKGW_*` environment
    /// variables. Missing variables fall back to the chart defaults.
    pub fn from_env() -> Self {
        let var = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        let kv_list = |k: &str| -> BTreeMap<String, String> {
            var(k)
                .map(|v| {
                    v.split(',')
                        .filter_map(|pair| {
                            let (a, b) = pair.split_once('=')?;
                            Some((a.trim().to_string(), b.trim().to_string()))
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        Self {
            image: var("MINKGW_DATAPLANE_IMAGE")
                .unwrap_or_else(|| "minkgw-dataplane:latest".into()),
            image_pull_policy: var("MINKGW_DATAPLANE_PULL_POLICY")
                .unwrap_or_else(|| "IfNotPresent".into()),
            replicas: var("MINKGW_DATAPLANE_REPLICAS")
                .and_then(|v| v.parse().ok())
                .filter(|r: &i32| *r >= 1)
                .unwrap_or(2),
            service_type: var("MINKGW_DATAPLANE_SERVICE_TYPE")
                .unwrap_or_else(|| "LoadBalancer".into()),
            service_annotations: kv_list("MINKGW_DATAPLANE_SERVICE_ANNOTATIONS"),
            load_balancer_ip_annotation: parse_load_balancer_ip_annotation(
                std::env::var("MINKGW_DATAPLANE_SERVICE_LB_IP_ANNOTATION")
                    .ok()
                    .as_deref(),
            ),
            controller_addr: var("MINKGW_CONTROLLER_ADDR")
                .unwrap_or_else(|| "minkgw-controller:50051".into()),
            controller_namespace: var("MINKGW_NAMESPACE").unwrap_or_else(|| "minkgw".into()),
            grpc_tls_secret: var("MINKGW_GRPC_TLS_SECRET"),
            log_level: var("MINKGW_DATAPLANE_LOG_LEVEL").unwrap_or_else(|| "info".into()),
            access_log: var("MINKGW_DATAPLANE_ACCESS_LOG").is_some_and(|v| parse_bool(&v)),
            threads: var("MINKGW_DATAPLANE_THREADS")
                .and_then(|v| v.trim().parse().ok())
                .filter(|n: &usize| *n > 0),
            tracing: var("MINKGW_DATAPLANE_OTLP_ENDPOINT").map(|endpoint| TracingTemplate {
                endpoint,
                sampler: var("MINKGW_DATAPLANE_TRACES_SAMPLER"),
                sampler_arg: var("MINKGW_DATAPLANE_TRACES_SAMPLER_ARG"),
            }),
            service_account: var("MINKGW_DATAPLANE_SERVICE_ACCOUNT"),
            cpu_request: var("MINKGW_DATAPLANE_CPU_REQUEST").unwrap_or_else(|| "250m".into()),
            memory_request: var("MINKGW_DATAPLANE_MEMORY_REQUEST")
                .unwrap_or_else(|| "256Mi".into()),
            memory_limit: var("MINKGW_DATAPLANE_MEMORY_LIMIT").unwrap_or_else(|| "512Mi".into()),
            stale_config_grace_secs: parse_stale_config_grace_secs(
                std::env::var("MINKGW_DATAPLANE_STALE_CONFIG_GRACE_SECS")
                    .ok()
                    .as_deref(),
            ),
            pre_stop_seconds: parse_u64_with_default(
                "MINKGW_DATAPLANE_PRE_STOP_SECONDS",
                std::env::var("MINKGW_DATAPLANE_PRE_STOP_SECONDS")
                    .ok()
                    .as_deref(),
                5,
            ),
            drain_seconds: parse_u64_with_default(
                "MINKGW_DATAPLANE_DRAIN_SECONDS",
                std::env::var("MINKGW_DATAPLANE_DRAIN_SECONDS")
                    .ok()
                    .as_deref(),
                25,
            ),
            pdb_enabled: parse_bool_with_default(
                "MINKGW_DATAPLANE_PDB_ENABLED",
                std::env::var("MINKGW_DATAPLANE_PDB_ENABLED")
                    .ok()
                    .as_deref(),
                true,
            ),
            pdb_max_unavailable: parse_pdb_max_unavailable(
                std::env::var("MINKGW_DATAPLANE_PDB_MAX_UNAVAILABLE")
                    .ok()
                    .as_deref(),
            ),
            topology_spread: parse_topology_spread(
                std::env::var("MINKGW_DATAPLANE_TOPOLOGY_SPREAD_ENABLED")
                    .ok()
                    .as_deref(),
                std::env::var("MINKGW_DATAPLANE_TOPOLOGY_SPREAD_WHEN_UNSATISFIABLE")
                    .ok()
                    .as_deref(),
                std::env::var("MINKGW_DATAPLANE_TOPOLOGY_SPREAD_CONSTRAINTS")
                    .ok()
                    .as_deref(),
            ),
            node_selector: parse_node_selector(
                std::env::var("MINKGW_DATAPLANE_NODE_SELECTOR")
                    .ok()
                    .as_deref(),
            ),
            tolerations: parse_tolerations(
                std::env::var("MINKGW_DATAPLANE_TOLERATIONS")
                    .ok()
                    .as_deref(),
            ),
            priority_class_name: var("MINKGW_DATAPLANE_PRIORITY_CLASS_NAME"),
            manage_replicas: parse_bool_with_default(
                "MINKGW_DATAPLANE_MANAGE_REPLICAS",
                std::env::var("MINKGW_DATAPLANE_MANAGE_REPLICAS")
                    .ok()
                    .as_deref(),
                true,
            ),
            autoscaling: parse_autoscaling(
                std::env::var("MINKGW_DATAPLANE_AUTOSCALING_ENABLED")
                    .ok()
                    .as_deref(),
                std::env::var("MINKGW_DATAPLANE_AUTOSCALING_MIN_REPLICAS")
                    .ok()
                    .as_deref(),
                std::env::var("MINKGW_DATAPLANE_AUTOSCALING_MAX_REPLICAS")
                    .ok()
                    .as_deref(),
                std::env::var("MINKGW_DATAPLANE_AUTOSCALING_TARGET_CPU_UTILIZATION")
                    .ok()
                    .as_deref(),
                std::env::var("MINKGW_DATAPLANE_AUTOSCALING_TARGET_MEMORY_UTILIZATION")
                    .ok()
                    .as_deref(),
            ),
        }
    }

    /// True when the provisioner directly reconciles `Deployment.spec.replicas`.
    pub fn manages_deployment_replicas(&self) -> bool {
        self.manage_replicas && self.autoscaling.is_none()
    }

    /// Initial replica count when creating a new Deployment (before delegating `spec.replicas`).
    pub fn initial_replicas(&self) -> i32 {
        self.autoscaling
            .as_ref()
            .map_or(self.replicas, |hpa| hpa.min_replicas)
    }

    /// Whether the Secret `namespace/name` is the gRPC TLS material every
    /// Gateway's dataplane runs with; a change to it re-provisions them all.
    pub fn is_grpc_tls_source(&self, namespace: &str, name: &str) -> bool {
        self.grpc_tls_secret.as_deref() == Some(name) && self.controller_namespace == namespace
    }
}

/// The TLS Secret keys the config stream needs, copied verbatim per Gateway.
const GRPC_TLS_KEYS: [&str; 3] = ["ca.crt", "tls.crt", "tls.key"];

/// Why a Gateway could not be provisioned.
#[derive(Debug, thiserror::Error)]
pub enum ProvisionError {
    #[error("{0}")]
    Kube(#[from] kube::Error),
    #[error("gRPC TLS Secret {namespace}/{name} has no `{key}` key")]
    TlsSecretKeyMissing {
        namespace: String,
        name: String,
        key: &'static str,
    },
    #[error("dataplane PDB {namespace}/{name} is missing uid or resourceVersion preconditions")]
    MissingPdbPreconditions { namespace: String, name: String },
    #[error("dataplane HPA {namespace}/{name} is missing uid or resourceVersion preconditions")]
    MissingHpaPreconditions { namespace: String, name: String },
    #[error(
        "dataplane Deployment {namespace}/{name} is missing resourceVersion for replicas handoff"
    )]
    MissingDeploymentResourceVersion { namespace: String, name: String },
    #[error("dataplane Service {namespace}/{name} is missing uid or resourceVersion preconditions")]
    MissingServicePreconditions { namespace: String, name: String },
    #[error("{message}")]
    AddressNotUsable { message: String, retryable: bool },
    #[error("{message}")]
    ServiceNotOwned { message: String },
    #[error("dataplane Service {namespace}/{name} is still terminating and cannot be replaced yet")]
    ServiceTerminating { namespace: String, name: String },
    #[error("{message}")]
    ServiceReplacementDeferred {
        reason: &'static str,
        message: String,
        requeue_after: std::time::Duration,
        wake_on_service_event: bool,
    },
}

fn service_replacement_backoff(attempts: u32) -> std::time::Duration {
    let shift = attempts.saturating_sub(1).min(1);
    SERVICE_REPLACEMENT_BACKOFF_BASE
        .saturating_mul(1u32 << shift)
        .min(SERVICE_REPLACEMENT_BACKOFF_MAX)
}

/// The Gateway-owned copy of the controller's gRPC TLS Secret: only the three
/// keys the dataplane mounts, so unrelated data in the source never spreads.
pub fn desired_tls_secret(gw: &GatewayRef, source: &Secret) -> Result<Secret, ProvisionError> {
    let data = source.data.as_ref();
    let mut copied = BTreeMap::new();
    for key in GRPC_TLS_KEYS {
        let value =
            data.and_then(|d| d.get(key))
                .ok_or_else(|| ProvisionError::TlsSecretKeyMissing {
                    namespace: source.metadata.namespace.clone().unwrap_or_default(),
                    name: source.metadata.name.clone().unwrap_or_default(),
                    key,
                })?;
        copied.insert(key.to_string(), value.clone());
    }
    Ok(Secret {
        metadata: metadata(gw, BTreeMap::new()),
        type_: Some("kubernetes.io/tls".into()),
        data: Some(copied),
        ..Default::default()
    })
}

/// Transport of a listener port on the Service and the pod.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum L4Protocol {
    Tcp,
    Udp,
}

impl L4Protocol {
    /// Kubernetes `protocol` value.
    pub fn as_str(self) -> &'static str {
        match self {
            L4Protocol::Tcp => "TCP",
            L4Protocol::Udp => "UDP",
        }
    }

    /// From a Gateway listener protocol: UDP listeners are UDP, everything
    /// else (HTTP, HTTPS, TLS, TCP) is a TCP port.
    pub fn of_listener(protocol: &str) -> Self {
        if protocol == "UDP" {
            L4Protocol::Udp
        } else {
            L4Protocol::Tcp
        }
    }
}

/// One port a Gateway listens on. The same number may appear once per
/// transport (a UDP and a TCP listener on 5300 are two Service ports).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ListenerPort {
    pub port: u16,
    pub protocol: L4Protocol,
}

/// A parsed, valid static IP address requested in `Gateway.spec.addresses`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestedStaticAddress {
    /// Exact `value` string from `Gateway.spec.addresses` (preserved for `status.addresses`).
    pub value: String,
    /// Parsed canonical IP address for equality checks and Service config.
    pub ip: std::net::IpAddr,
}

/// The Gateway facts the builders need.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayRef {
    pub namespace: String,
    pub name: String,
    pub uid: String,
    /// Listener ports (Gateway listeners plus attached ListenerSets).
    pub ports: Vec<ListenerPort>,
    /// `spec.infrastructure.labels` / `annotations` to propagate.
    pub infra_labels: BTreeMap<String, String>,
    pub infra_annotations: BTreeMap<String, String>,
    /// Static IP addresses requested via `Gateway.spec.addresses`.
    pub static_addresses: Vec<RequestedStaticAddress>,
}

/// Validate non-empty entries in `Gateway.spec.addresses` against the configured
/// Service provisioning mode (`ClusterIP`, `LoadBalancer`, or LB IP annotation).
pub fn resolve_static_addresses(
    addresses: &[GatewayAddress],
    tpl: &DataplaneTemplate,
) -> Result<Vec<RequestedStaticAddress>, String> {
    let mut out: Vec<RequestedStaticAddress> = Vec::new();
    for addr in addresses {
        if addr.value.is_empty() {
            continue;
        }
        let ty = addr.type_.as_deref().unwrap_or("IPAddress");
        if ty == "Hostname" {
            return Err(format!(
                "static Hostname address '{}' cannot be assigned; only static IPAddress values are supported",
                addr.value
            ));
        }
        if ty != "IPAddress" {
            return Err(format!("unsupported address type '{}'", ty));
        }
        let ip = addr.value.parse::<std::net::IpAddr>().map_err(|_| {
            format!(
                "static IPAddress '{}' is not a valid IP address",
                addr.value
            )
        })?;
        if !out.iter().any(|existing| existing.ip == ip) {
            out.push(RequestedStaticAddress {
                value: addr.value.clone(),
                ip,
            });
        }
    }
    if out.len() > 1 {
        let supports_multi_lb = tpl.service_type == "LoadBalancer"
            && tpl
                .load_balancer_ip_annotation
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
        if !supports_multi_lb {
            let ips = out
                .iter()
                .map(|a| a.value.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            return Err(format!(
                "multiple static IPAddresses ({ips}) cannot be assigned to a {} Service without dataplane.service.loadBalancerIpAnnotation",
                tpl.service_type
            ));
        }
    }
    Ok(out)
}

/// Deterministic 64-bit FNV-1a hash used to derive stable, Kubernetes-safe
/// label suffixes for Gateway names longer than 63 characters. Unlike
/// `DefaultHasher`, FNV-1a is guaranteed identical across Rust releases and
/// controller restarts, which is required because `Deployment.spec.selector`
/// is immutable once created.
fn fnv1a_64(bytes: &[u8]) -> u64 {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = OFFSET_BASIS;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

/// Label value for a Gateway name (max 63 characters, Kubernetes label value
/// syntax `(([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9])?`).
///
/// Names up to 63 characters are returned verbatim (preserving exact matching
/// for `GatewayInfrastructureMetadata` label selectors). Longer names (Gateway
/// names are RFC 1123 DNS subdomains up to 253 characters, which cannot contain
/// `_`) are truncated and suffixed with `_<16-hex FNV-1a hash>`. Because `_` is
/// allowed inside Kubernetes label values but forbidden in Gateway names,
/// encoded long-name selectors can never collide with a literal short Gateway
/// name in the same namespace.
pub fn label_gateway_name(name: &str) -> String {
    const MAX_LABEL_LEN: usize = 63;
    const HASH_HEX_LEN: usize = 16;
    if name.len() <= MAX_LABEL_LEN {
        return name.to_string();
    }
    let hash = fnv1a_64(name.as_bytes());
    let max_prefix = MAX_LABEL_LEN - 1 - HASH_HEX_LEN; // 46
    let prefix_raw: String = name
        .chars()
        .take(max_prefix)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let prefix = prefix_raw
        .trim_start_matches(|c: char| !c.is_ascii_alphanumeric())
        .trim_end_matches(|c: char| !c.is_ascii_alphanumeric());
    if prefix.is_empty() {
        format!("gw_{hash:016x}")
    } else {
        format!("{prefix}_{hash:016x}")
    }
}

/// True when `label` was produced by [`label_gateway_name`] for a >63-char
/// Gateway name (uses `_`, which is forbidden in Gateway DNS subdomain names).
pub fn is_encoded_gateway_label(label: &str) -> bool {
    label.contains('_')
}

/// Name of the generated Secret, Deployment, and PodDisruptionBudget for a
/// Gateway: `minkgw-<name>-<uid prefix>`.
///
/// The UID suffix makes a deleted-and-recreated Gateway get fresh object
/// names. Bounded to 63 chars and valid as an RFC 1123 DNS subdomain, preserving
/// dots in existing Gateway names so upgrading from earlier versions reuses
/// already-provisioned Secrets, Deployments, and PDBs without creating
/// duplicates. Services require RFC 1035 DNS labels (no dots) and use
/// [`service_object_name`].
pub fn object_name(gateway_name: &str, uid: &str) -> String {
    let suffix: String = uid
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(8)
        .collect();
    let suffix = if suffix.is_empty() {
        "nouid".to_string()
    } else {
        suffix.to_ascii_lowercase()
    };
    let max_base = 63 - suffix.len() - 1;
    let mut base = format!("minkgw-{}", gateway_name.to_ascii_lowercase());
    if base.len() > max_base {
        base.truncate(max_base);
    }
    format!("{}-{}", base.trim_end_matches(['-', '.']), suffix)
}

/// Name of the generated Service for a Gateway: RFC 1035 DNS label (<= 63
/// chars, lowercase alphanumeric and `-`, replacing `.` with `-` so dotted
/// Gateway names produce valid Kubernetes Service names). Identical to
/// [`object_name`] for non-dotted Gateway names.
pub fn service_object_name(gateway_name: &str, uid: &str) -> String {
    let suffix: String = uid
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(8)
        .collect();
    let suffix = if suffix.is_empty() {
        "nouid".to_string()
    } else {
        suffix.to_ascii_lowercase()
    };
    let max_base = 63 - suffix.len() - 1;
    let sanitized: String = gateway_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let mut base = format!("minkgw-{sanitized}");
    if base.len() > max_base {
        base.truncate(max_base);
    }
    format!("{}-{}", base.trim_end_matches('-'), suffix)
}

fn owner_reference(gw: &GatewayRef) -> OwnerReference {
    OwnerReference {
        api_version: "gateway.networking.k8s.io/v1".into(),
        kind: "Gateway".into(),
        name: gw.name.clone(),
        uid: gw.uid.clone(),
        controller: Some(true),
        block_owner_deletion: Some(true),
    }
}

/// Labels on every generated object. `infra_labels` first so the Gateway
/// cannot override the identity labels.
pub fn common_labels(gw: &GatewayRef) -> BTreeMap<String, String> {
    let mut labels = gw.infra_labels.clone();
    let gw_label = label_gateway_name(&gw.name);
    labels.insert(LABEL_MANAGED_BY.into(), "minkgw".into());
    labels.insert(LABEL_COMPONENT.into(), "dataplane".into());
    labels.insert(LABEL_GATEWAY_NAME.into(), gw_label.clone());
    labels.insert(LABEL_GATEWAY_NAMESPACE.into(), gw.namespace.clone());
    labels.insert(LABEL_GATEWAY_API_NAME.into(), gw_label);
    labels
}

/// The pod selector: the dedicated dataplane pods of this Gateway.
pub fn pod_selector(gw: &GatewayRef) -> BTreeMap<String, String> {
    BTreeMap::from([
        (LABEL_MANAGED_BY.to_string(), "minkgw".to_string()),
        (LABEL_COMPONENT.to_string(), "dataplane".to_string()),
        (LABEL_GATEWAY_NAME.to_string(), label_gateway_name(&gw.name)),
        (LABEL_GATEWAY_NAMESPACE.to_string(), gw.namespace.clone()),
    ])
}

fn metadata_with_name(
    gw: &GatewayRef,
    name: String,
    annotations: BTreeMap<String, String>,
) -> ObjectMeta {
    ObjectMeta {
        name: Some(name),
        namespace: Some(gw.namespace.clone()),
        labels: Some(common_labels(gw)),
        annotations: if annotations.is_empty() {
            None
        } else {
            Some(annotations)
        },
        owner_references: Some(vec![owner_reference(gw)]),
        ..Default::default()
    }
}

fn metadata(gw: &GatewayRef, annotations: BTreeMap<String, String>) -> ObjectMeta {
    metadata_with_name(gw, object_name(&gw.name, &gw.uid), annotations)
}

/// Sorted, de-duplicated listener ports; health/metrics are never exposed.
fn service_ports(gw: &GatewayRef) -> Vec<ListenerPort> {
    let mut ports: Vec<ListenerPort> = gw
        .ports
        .iter()
        .copied()
        .filter(|p| {
            p.port != 0 && i32::from(p.port) != HEALTH_PORT && i32::from(p.port) != METRICS_PORT
        })
        .collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

/// Service/container port name: `tcp-80`, `udp-5300`.
fn port_name(p: ListenerPort) -> String {
    format!("{}-{}", p.protocol.as_str().to_ascii_lowercase(), p.port)
}

/// The per-Gateway Service: one port per listener port, selecting the
/// Gateway's dataplane pods.
pub fn desired_service(gw: &GatewayRef, tpl: &DataplaneTemplate) -> Service {
    let mut annotations = gw.infra_annotations.clone();
    annotations.extend(tpl.service_annotations.clone());
    let (cluster_ip, load_balancer_ip) = if !gw.static_addresses.is_empty() {
        if tpl.service_type == "LoadBalancer" {
            if let Some(key) = tpl
                .load_balancer_ip_annotation
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let ips = gw
                    .static_addresses
                    .iter()
                    .map(|a| a.ip.to_string())
                    .collect::<Vec<_>>()
                    .join(",");
                annotations.insert(key.to_string(), ips);
                (None, None)
            } else {
                (None, gw.static_addresses.first().map(|a| a.ip.to_string()))
            }
        } else {
            (gw.static_addresses.first().map(|a| a.ip.to_string()), None)
        }
    } else {
        (None, None)
    };
    let ports = service_ports(gw)
        .into_iter()
        .map(|p| ServicePort {
            name: Some(port_name(p)),
            port: i32::from(p.port),
            target_port: Some(IntOrString::Int(i32::from(p.port))),
            protocol: Some(p.protocol.as_str().into()),
            ..Default::default()
        })
        .collect::<Vec<_>>();
    Service {
        metadata: metadata_with_name(gw, service_object_name(&gw.name, &gw.uid), annotations),
        spec: Some(ServiceSpec {
            type_: Some(tpl.service_type.clone()),
            cluster_ip,
            load_balancer_ip,
            selector: Some(pod_selector(gw)),
            // A Service with no ports is invalid; a Gateway with no accepted
            // listeners still gets an address via a placeholder port so status
            // can be reported. Nothing listens on it.
            ports: Some(if ports.is_empty() {
                vec![ServicePort {
                    name: Some("placeholder".into()),
                    port: 65535,
                    target_port: Some(IntOrString::Int(65535)),
                    protocol: Some("TCP".into()),
                    ..Default::default()
                }]
            } else {
                ports
            }),
            ..Default::default()
        }),
        status: None,
    }
}

/// Kubernetes-style boolean from the chart (`"true"`, `"1"`, `"yes"`, `"on"`).
pub fn parse_bool(v: &str) -> bool {
    matches!(
        v.trim().to_ascii_lowercase().as_str(),
        "true" | "1" | "yes" | "on"
    )
}

fn env(name: &str, value: &str) -> EnvVar {
    EnvVar {
        name: name.into(),
        value: Some(value.into()),
        value_from: None,
    }
}

fn http_probe(path: &str, initial: i32, period: i32) -> Probe {
    Probe {
        http_get: Some(HTTPGetAction {
            path: Some(path.into()),
            port: IntOrString::Int(HEALTH_PORT),
            ..Default::default()
        }),
        initial_delay_seconds: Some(initial),
        period_seconds: Some(period),
        timeout_seconds: Some(1),
        ..Default::default()
    }
}

/// The dedicated dataplane Deployment for a Gateway.
pub fn desired_deployment(gw: &GatewayRef, tpl: &DataplaneTemplate) -> Deployment {
    let selector = pod_selector(gw);
    let mut pod_labels = common_labels(gw);
    pod_labels.extend(selector.clone());

    let mut envs = vec![
        env("RUST_LOG", &tpl.log_level),
        env(
            "MINKGW_ACCESS_LOG",
            if tpl.access_log { "true" } else { "false" },
        ),
        env(
            "MINKGW_STALE_CONFIG_GRACE_SECS",
            &tpl.stale_config_grace_secs.to_string(),
        ),
        env("MINKGW_DRAIN_SECONDS", &tpl.drain_seconds.to_string()),
        env("CONTROLLER_ADDR", &tpl.controller_addr),
        env("GATEWAY_NAMESPACE", &gw.namespace),
        env("GATEWAY_NAME", &gw.name),
    ];
    if let Some(threads) = tpl.threads {
        envs.push(env("DATAPLANE_THREADS", &threads.to_string()));
    }
    if let Some(tracing) = &tpl.tracing {
        envs.push(env("OTEL_EXPORTER_OTLP_ENDPOINT", &tracing.endpoint));
        envs.push(env("OTEL_SERVICE_NAME", "minkgw-dataplane"));
        envs.push(env(
            "OTEL_RESOURCE_ATTRIBUTES",
            &format!(
                "k8s.namespace.name={},gateway.name={}",
                gw.namespace, gw.name
            ),
        ));
        if let Some(sampler) = &tracing.sampler {
            envs.push(env("OTEL_TRACES_SAMPLER", sampler));
        }
        if let Some(arg) = &tracing.sampler_arg {
            envs.push(env("OTEL_TRACES_SAMPLER_ARG", arg));
        }
    }
    let mut volumes = Vec::new();
    let mut mounts = Vec::new();
    if tpl.grpc_tls_secret.is_some() {
        envs.push(env("GRPC_TLS_CA", "/etc/grpc-tls/ca.crt"));
        envs.push(env("GRPC_TLS_CERT", "/etc/grpc-tls/tls.crt"));
        envs.push(env("GRPC_TLS_KEY", "/etc/grpc-tls/tls.key"));
        // The Gateway-owned copy `apply` writes next to the Deployment.
        volumes.push(Volume {
            name: "grpc-tls".into(),
            secret: Some(SecretVolumeSource {
                secret_name: Some(object_name(&gw.name, &gw.uid)),
                ..Default::default()
            }),
            ..Default::default()
        });
        mounts.push(VolumeMount {
            name: "grpc-tls".into(),
            mount_path: "/etc/grpc-tls".into(),
            read_only: Some(true),
            ..Default::default()
        });
    } else {
        envs.push(env("GRPC_TLS_INSECURE", "true"));
    }

    let mut container_ports: Vec<ContainerPort> = service_ports(gw)
        .into_iter()
        .map(|p| ContainerPort {
            name: Some(port_name(p)),
            container_port: i32::from(p.port),
            protocol: Some(p.protocol.as_str().into()),
            ..Default::default()
        })
        .collect();
    container_ports.push(ContainerPort {
        name: Some("health".into()),
        container_port: HEALTH_PORT,
        protocol: Some("TCP".into()),
        ..Default::default()
    });
    container_ports.push(ContainerPort {
        name: Some("metrics".into()),
        container_port: METRICS_PORT,
        protocol: Some("TCP".into()),
        ..Default::default()
    });

    let container = Container {
        name: "dataplane".into(),
        image: Some(tpl.image.clone()),
        image_pull_policy: Some(tpl.image_pull_policy.clone()),
        ports: Some(container_ports),
        env: Some(envs),
        volume_mounts: if mounts.is_empty() {
            None
        } else {
            Some(mounts)
        },
        // Poll readiness once a second from one second in. A dataplane serves
        // traffic within ~1 s of its first config, and the conformance suite
        // gates every test on *all* pods in the Gateway's namespace being
        // Ready, so a slow probe on one Gateway's pod stalls every other test
        // in that namespace. Fast probes also shorten rollouts in production.
        readiness_probe: Some(http_probe("/readyz", 1, 1)),
        liveness_probe: Some(http_probe("/healthz", 10, 10)),
        resources: Some(ResourceRequirements {
            requests: Some(BTreeMap::from([
                ("cpu".to_string(), Quantity(tpl.cpu_request.clone())),
                ("memory".to_string(), Quantity(tpl.memory_request.clone())),
            ])),
            limits: Some(BTreeMap::from([(
                "memory".to_string(),
                Quantity(tpl.memory_limit.clone()),
            )])),
            ..Default::default()
        }),
        security_context: Some(SecurityContext {
            allow_privilege_escalation: Some(false),
            read_only_root_filesystem: Some(true),
            capabilities: Some(Capabilities {
                drop: Some(vec!["ALL".into()]),
                // Binding 80/443 as UID 1000 needs the capability on kernels
                // without unprivileged-port sysctls.
                add: Some(vec!["NET_BIND_SERVICE".into()]),
            }),
            ..Default::default()
        }),
        lifecycle: (tpl.pre_stop_seconds > 0).then(|| Lifecycle {
            pre_stop: Some(LifecycleHandler {
                sleep: Some(SleepAction {
                    seconds: i64::try_from(tpl.pre_stop_seconds).unwrap_or(i64::MAX),
                }),
                ..Default::default()
            }),
            ..Default::default()
        }),
        ..Default::default()
    };

    let mut pod_annotations = gw.infra_annotations.clone();
    pod_annotations.insert("prometheus.io/scrape".into(), "true".into());
    pod_annotations.insert("prometheus.io/port".into(), METRICS_PORT.to_string());

    let default_selector = LabelSelector {
        match_labels: Some(selector.clone()),
        ..Default::default()
    };
    let topology_spread_constraints = match &tpl.topology_spread {
        TopologySpreadMode::Disabled => None,
        TopologySpreadMode::Default { when_unsatisfiable } => Some(vec![
            TopologySpreadConstraint {
                max_skew: 1,
                topology_key: "topology.kubernetes.io/zone".into(),
                when_unsatisfiable: when_unsatisfiable.clone(),
                label_selector: Some(default_selector.clone()),
                ..Default::default()
            },
            TopologySpreadConstraint {
                max_skew: 1,
                topology_key: "kubernetes.io/hostname".into(),
                when_unsatisfiable: when_unsatisfiable.clone(),
                label_selector: Some(default_selector),
                ..Default::default()
            },
        ]),
        TopologySpreadMode::Custom(constraints) => {
            if constraints.is_empty() {
                None
            } else {
                Some(
                    constraints
                        .iter()
                        .cloned()
                        .map(|mut c| {
                            if c.label_selector.is_none() {
                                c.label_selector = Some(default_selector.clone());
                            }
                            c
                        })
                        .collect(),
                )
            }
        }
    };

    let grace = tpl
        .pre_stop_seconds
        .saturating_add(tpl.drain_seconds)
        .saturating_add(5);
    let termination_grace_period_seconds = Some(i64::try_from(grace).unwrap_or(i64::MAX));

    Deployment {
        metadata: metadata(gw, gw.infra_annotations.clone()),
        spec: Some(DeploymentSpec {
            replicas: tpl.manages_deployment_replicas().then_some(tpl.replicas),
            selector: LabelSelector {
                match_labels: Some(selector),
                ..Default::default()
            },
            strategy: Some(DeploymentStrategy {
                type_: Some("RollingUpdate".into()),
                rolling_update: Some(RollingUpdateDeployment {
                    max_surge: Some(IntOrString::Int(1)),
                    max_unavailable: Some(IntOrString::Int(0)),
                }),
            }),
            template: PodTemplateSpec {
                metadata: Some(ObjectMeta {
                    labels: Some(pod_labels),
                    annotations: Some(pod_annotations),
                    ..Default::default()
                }),
                spec: Some(PodSpec {
                    // Long enough for preStop.sleep + in-flight request drain + buffer.
                    termination_grace_period_seconds,
                    service_account_name: tpl.service_account.clone(),
                    automount_service_account_token: Some(false),
                    security_context: Some(PodSecurityContext {
                        run_as_non_root: Some(true),
                        run_as_user: Some(1000),
                        fs_group: Some(1000),
                        ..Default::default()
                    }),
                    topology_spread_constraints,
                    node_selector: (!tpl.node_selector.is_empty())
                        .then(|| tpl.node_selector.clone()),
                    tolerations: (!tpl.tolerations.is_empty()).then(|| tpl.tolerations.clone()),
                    priority_class_name: tpl.priority_class_name.clone(),
                    containers: vec![container],
                    volumes: if volumes.is_empty() {
                        None
                    } else {
                        Some(volumes)
                    },
                    ..Default::default()
                }),
            },
            ..Default::default()
        }),
        status: None,
    }
}

/// Protect replicated Gateways with `maxUnavailable` during voluntary disruption,
/// keeping single-replica Gateways non-blocking (`minAvailable: 0`), or `None`
/// when PDB management is disabled.
pub fn desired_pdb(gw: &GatewayRef, tpl: &DataplaneTemplate) -> Option<PodDisruptionBudget> {
    if !tpl.pdb_enabled {
        return None;
    }
    let spec = if tpl.initial_replicas() >= 2 {
        PodDisruptionBudgetSpec {
            max_unavailable: Some(tpl.pdb_max_unavailable.clone()),
            min_available: None,
            selector: Some(LabelSelector {
                match_labels: Some(pod_selector(gw)),
                ..Default::default()
            }),
            ..Default::default()
        }
    } else {
        PodDisruptionBudgetSpec {
            min_available: Some(IntOrString::Int(0)),
            max_unavailable: None,
            selector: Some(LabelSelector {
                match_labels: Some(pod_selector(gw)),
                ..Default::default()
            }),
            ..Default::default()
        }
    };
    Some(PodDisruptionBudget {
        metadata: metadata(gw, BTreeMap::new()),
        spec: Some(spec),
        status: None,
    })
}

/// Optional `autoscaling/v2` HorizontalPodAutoscaler targeting the Gateway's dataplane Deployment.
pub fn desired_hpa(gw: &GatewayRef, tpl: &DataplaneTemplate) -> Option<HorizontalPodAutoscaler> {
    let hpa = tpl.autoscaling.as_ref()?;
    let mut metrics = Vec::new();
    if let Some(pct) = hpa.target_cpu_utilization_percentage {
        metrics.push(MetricSpec {
            type_: "Resource".into(),
            resource: Some(ResourceMetricSource {
                name: "cpu".into(),
                target: MetricTarget {
                    type_: "Utilization".into(),
                    average_utilization: Some(pct),
                    ..Default::default()
                },
            }),
            ..Default::default()
        });
    }
    if let Some(pct) = hpa.target_memory_utilization_percentage {
        metrics.push(MetricSpec {
            type_: "Resource".into(),
            resource: Some(ResourceMetricSource {
                name: "memory".into(),
                target: MetricTarget {
                    type_: "Utilization".into(),
                    average_utilization: Some(pct),
                    ..Default::default()
                },
            }),
            ..Default::default()
        });
    }
    Some(HorizontalPodAutoscaler {
        metadata: metadata(gw, BTreeMap::new()),
        spec: HorizontalPodAutoscalerSpec {
            scale_target_ref: CrossVersionObjectReference {
                api_version: Some("apps/v1".into()),
                kind: "Deployment".into(),
                name: object_name(&gw.name, &gw.uid),
            },
            min_replicas: Some(hpa.min_replicas),
            max_replicas: hpa.max_replicas,
            metrics: (!metrics.is_empty()).then_some(metrics),
            ..Default::default()
        },
        status: None,
    })
}

/// Addresses to report for a Gateway from its Service: LoadBalancer ingress
/// entries when present, otherwise the ClusterIP. Empty while neither exists.
pub fn addresses_from_service(svc: &Service) -> Vec<GatewayAddress> {
    let mut out = Vec::new();
    if let Some(ingress) = svc
        .status
        .as_ref()
        .and_then(|s| s.load_balancer.as_ref())
        .and_then(|lb| lb.ingress.as_ref())
    {
        for entry in ingress {
            if let Some(ip) = entry.ip.as_deref().filter(|s| !s.is_empty()) {
                out.push(GatewayAddress {
                    type_: Some("IPAddress".into()),
                    value: ip.to_string(),
                });
            } else if let Some(host) = entry.hostname.as_deref().filter(|s| !s.is_empty()) {
                out.push(GatewayAddress {
                    type_: Some("Hostname".into()),
                    value: host.to_string(),
                });
            }
        }
    }
    if out.is_empty()
        && let Some(ip) = svc
            .spec
            .as_ref()
            .and_then(|s| s.cluster_ip.as_deref())
            .filter(|ip| !ip.is_empty() && *ip != "None")
    {
        out.push(GatewayAddress {
            type_: Some("IPAddress".into()),
            value: ip.to_string(),
        });
    }
    out
}

/// Verify that every requested static IP address is actually assigned on `svc`.
///
/// For `LoadBalancer` Services this strictly inspects
/// `status.loadBalancer.ingress` (never falling back to `spec.clusterIP`) so a
/// pending or rejected bare-metal/cloud IP assignment reports
/// `AddressNotUsable` instead of advertising an internal `ClusterIP`.
pub fn match_static_addresses_on_service(
    svc: &Service,
    requested: &[RequestedStaticAddress],
    service_type: &str,
) -> Result<Vec<GatewayAddress>, String> {
    let ns = svc.metadata.namespace.as_deref().unwrap_or("");
    let name = svc.metadata.name.as_deref().unwrap_or("");

    if service_type == "LoadBalancer" {
        let assigned: Vec<std::net::IpAddr> = svc
            .status
            .as_ref()
            .and_then(|s| s.load_balancer.as_ref())
            .and_then(|lb| lb.ingress.as_ref())
            .into_iter()
            .flatten()
            .filter_map(|entry| entry.ip.as_deref())
            .filter_map(|ip| ip.parse::<std::net::IpAddr>().ok())
            .collect();
        let missing: Vec<&str> = requested
            .iter()
            .filter(|req| !assigned.contains(&req.ip))
            .map(|req| req.value.as_str())
            .collect();
        if !missing.is_empty() {
            return Err(format!(
                "requested static address(es) {} not assigned on LoadBalancer Service {ns}/{name}",
                missing.join(", ")
            ));
        }
    } else {
        let assigned = svc
            .spec
            .as_ref()
            .and_then(|s| s.cluster_ip.as_deref())
            .filter(|ip| !ip.is_empty() && *ip != "None")
            .and_then(|ip| ip.parse::<std::net::IpAddr>().ok());
        let missing: Vec<&str> = requested
            .iter()
            .filter(|req| assigned != Some(req.ip))
            .map(|req| req.value.as_str())
            .collect();
        if !missing.is_empty() {
            return Err(format!(
                "requested static address(es) {} not assigned as ClusterIP on Service {ns}/{name}",
                missing.join(", ")
            ));
        }
    }

    Ok(requested
        .iter()
        .map(|req| GatewayAddress {
            type_: Some("IPAddress".into()),
            value: req.value.clone(),
        })
        .collect())
}

/// Whether the Service is still waiting for a LoadBalancer address.
/// True once the store has seen at least one ready endpoint for `svc` (from
/// its EndpointSlices). Until then the Service's ClusterIP is not yet a usable
/// address: kube-proxy programs a new Service asynchronously, and a client
/// whose first SYN arrives before that pins a conntrack entry that is never
/// DNAT'd, so its connect blackholes for its whole timeout. The conformance
/// suite dials the instant `status.addresses` appears, which is how this
/// showed up as 30 s TCP/TLS connect hangs on freshly created Gateways.
pub fn service_has_ready_endpoints(store: &crate::store::ConfigStore, svc: &Service) -> bool {
    let (Some(ns), Some(name)) = (
        svc.metadata.namespace.as_deref(),
        svc.metadata.name.as_deref(),
    ) else {
        return false;
    };
    store
        .endpoints
        .iter()
        .any(|e| e.key().namespace == ns && e.key().name == name && !e.value().is_empty())
}

/// The ClusterIP and first TCP port a reachability probe should target, or
/// None when there is nothing to connect to: no usable ClusterIP (headless,
/// not yet allocated) or only UDP ports, which cannot be probed by connecting.
pub fn probe_target(svc: &Service) -> Option<std::net::SocketAddr> {
    let spec = svc.spec.as_ref()?;
    let ip = spec
        .cluster_ip
        .as_deref()
        .filter(|ip| !ip.is_empty() && *ip != "None")?;
    let ip: std::net::IpAddr = ip.parse().ok()?;
    let port = spec
        .ports
        .as_ref()?
        .iter()
        .find(|p| p.protocol.as_deref().unwrap_or("TCP") == "TCP")?
        .port;
    let port = u16::try_from(port).ok().filter(|p| *p > 0)?;
    Some(std::net::SocketAddr::new(ip, port))
}

/// True once a TCP connection to `addr` succeeds within `timeout`.
///
/// A ready endpoint in the API is not the same as a routable Service: kube-proxy
/// programs the ClusterIP asynchronously, and a client whose first SYN arrives
/// before that pins a conntrack entry that is never DNAT'd, so its connect hangs
/// for its whole timeout. Connecting from the controller before publishing the
/// address is the only signal that covers the dataplane, the endpoints *and*
/// the node's packet path. Refused (REJECT rule, endpoint gone) and timeouts
/// (blackhole) both count as unreachable.
pub async fn tcp_reachable(addr: std::net::SocketAddr, timeout: std::time::Duration) -> bool {
    matches!(
        tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr)).await,
        Ok(Ok(_))
    )
}

/// True when `status.addresses` must be rewritten: a different set of
/// (type, value) pairs than the Gateway currently reports.
pub fn addresses_changed(current: &[GatewayAddress], desired: &[(String, String)]) -> bool {
    if current.len() != desired.len() {
        return true;
    }
    let mut cur: Vec<(String, String)> = current
        .iter()
        .map(|a| {
            (
                a.type_.clone().unwrap_or_else(|| "IPAddress".into()),
                a.value.clone(),
            )
        })
        .collect();
    let mut want: Vec<(String, String)> = desired.to_vec();
    cur.sort();
    want.sort();
    cur != want
}

pub fn load_balancer_pending(svc: &Service) -> bool {
    let is_lb = svc
        .spec
        .as_ref()
        .and_then(|s| s.type_.as_deref())
        .is_some_and(|t| t == "LoadBalancer");
    is_lb
        && svc
            .status
            .as_ref()
            .and_then(|s| s.load_balancer.as_ref())
            .and_then(|lb| lb.ingress.as_ref())
            .is_none_or(|i| i.is_empty())
}

pub(crate) fn manager_owns_spec_replicas(meta: &ObjectMeta, manager: &str) -> bool {
    meta.managed_fields.as_ref().is_some_and(|entries| {
        entries.iter().any(|entry| {
            entry.manager.as_deref() == Some(manager)
                && entry.subresource.as_deref().unwrap_or("").is_empty()
                && entry
                    .fields_v1
                    .as_ref()
                    .is_some_and(|fv1| fv1.0.pointer("/f:spec/f:replicas").is_some())
        })
    })
}

async fn apply_deployment(
    deployments: &Api<Deployment>,
    ns: &str,
    name: &str,
    gw: &GatewayRef,
    tpl: &DataplaneTemplate,
    pp: &PatchParams,
) -> Result<(), ProvisionError> {
    if tpl.manages_deployment_replicas() {
        with_write_timeout(
            "dataplane Deployment apply",
            deployments.patch(name, pp, &Patch::Apply(desired_deployment(gw, tpl))),
        )
        .await?;
        return Ok(());
    }

    for attempt in 0..MAX_REPLICAS_HANDOFF_ATTEMPTS {
        let existing =
            with_write_timeout("dataplane Deployment get", deployments.get_opt(name)).await?;
        let Some(existing) = existing else {
            let mut initial = desired_deployment(gw, tpl);
            if let Some(spec) = initial.spec.as_mut() {
                spec.replicas = Some(tpl.initial_replicas());
            }
            let create_pp = PostParams {
                field_manager: Some(REPLICAS_HANDOFF_FIELD_MANAGER.into()),
                ..Default::default()
            };
            match with_write_timeout(
                "dataplane Deployment create",
                deployments.create(&create_pp, &initial),
            )
            .await
            {
                Ok(_) => {
                    with_write_timeout(
                        "dataplane Deployment template apply",
                        deployments.patch(name, pp, &Patch::Apply(desired_deployment(gw, tpl))),
                    )
                    .await?;
                    return Ok(());
                }
                Err(e)
                    if api_code(&e) == Some(409) && attempt + 1 < MAX_REPLICAS_HANDOFF_ATTEMPTS =>
                {
                    continue;
                }
                Err(e) => return Err(e.into()),
            }
        };

        if manager_owns_spec_replicas(&existing.metadata, FIELD_MANAGER)
            && let Some(live_replicas) = existing.spec.as_ref().and_then(|s| s.replicas)
        {
            let rv = existing
                .metadata
                .resource_version
                .as_deref()
                .filter(|v| !v.is_empty())
                .ok_or_else(|| ProvisionError::MissingDeploymentResourceVersion {
                    namespace: ns.to_string(),
                    name: name.to_string(),
                })?;
            // Step A: Non-forced SSA claim by handoff manager preserves live spec.replicas
            // and aborts with 409 Conflict if resourceVersion changed concurrently.
            let handoff_pp = PatchParams::apply(REPLICAS_HANDOFF_FIELD_MANAGER);
            let handoff_patch = serde_json::json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {
                    "name": name,
                    "namespace": ns,
                    "resourceVersion": rv
                },
                "spec": {
                    "replicas": live_replicas
                }
            });
            match with_write_timeout(
                "dataplane Deployment replicas handoff",
                deployments.patch(name, &handoff_pp, &Patch::Apply(handoff_patch)),
            )
            .await
            {
                Ok(_) => {}
                Err(e)
                    if api_code(&e) == Some(409) && attempt + 1 < MAX_REPLICAS_HANDOFF_ATTEMPTS =>
                {
                    continue;
                }
                Err(e) => return Err(e.into()),
            }
        }

        // Step B: Drop minkgw-provisioner's f:spec.f:replicas field ownership while
        // co-ownership keeps live spec.replicas intact on the server.
        with_write_timeout(
            "dataplane Deployment apply",
            deployments.patch(name, pp, &Patch::Apply(desired_deployment(gw, tpl))),
        )
        .await?;
        return Ok(());
    }

    unreachable!("apply_deployment loop returns on success or final error")
}

struct StaticAddressRejection {
    message: String,
    retryable: bool,
}

fn is_static_address_api_rejection(err: &kube::Error) -> Option<StaticAddressRejection> {
    match err {
        kube::Error::Api(ae) if ae.code == 422 => {
            let lower = ae.message.to_ascii_lowercase();
            if lower.contains("clusterip") || lower.contains("loadbalancerip") {
                let retryable = lower.contains("already allocated")
                    || lower.contains("already in use")
                    || lower.contains("in use");
                Some(StaticAddressRejection {
                    message: ae.message.clone(),
                    retryable,
                })
            } else {
                None
            }
        }
        _ => None,
    }
}

fn is_node_port_api_rejection(err: &kube::Error) -> bool {
    matches!(
        err,
        kube::Error::Api(ae)
            if ae.code == 422 && ae.message.to_ascii_lowercase().contains("nodeport")
    )
}

fn existing_node_ports(svc: &Service) -> BTreeMap<(i32, String), i32> {
    let mut preserved = BTreeMap::new();
    let Some(spec) = svc.spec.as_ref() else {
        return preserved;
    };
    if spec.type_.as_deref() != Some("NodePort") {
        return preserved;
    }
    for port in spec.ports.iter().flatten() {
        if let Some(np) = port.node_port.filter(|&n| n > 0) {
            let proto = port.protocol.as_deref().unwrap_or("TCP").to_string();
            preserved.insert((port.port, proto), np);
        }
    }
    preserved
}

fn with_preserved_node_ports(svc: &Service, preserved: &BTreeMap<(i32, String), i32>) -> Service {
    let mut out = svc.clone();
    if preserved.is_empty() {
        return out;
    }
    if let Some(spec) = out.spec.as_mut()
        && spec.type_.as_deref() == Some("NodePort")
    {
        for port in spec.ports.iter_mut().flatten() {
            if port.node_port.is_none() {
                let proto = port.protocol.as_deref().unwrap_or("TCP").to_string();
                if let Some(&np) = preserved.get(&(port.port, proto)) {
                    port.node_port = Some(np);
                }
            }
        }
    }
    out
}

#[derive(Debug, Clone)]
pub struct PreviousStaticService {
    cluster_ip: String,
    node_ports: BTreeMap<(i32, String), i32>,
    create_svc: Service,
    ssa_svc: Service,
}

#[derive(Debug, Clone)]
pub enum ServiceReplacementState {
    PendingDeletion {
        gateway_uid: String,
        desired_key: Vec<u8>,
        deleted_uid: String,
        node_ports: BTreeMap<(i32, String), i32>,
        previous: Option<Box<PreviousStaticService>>,
    },
    RestoredBackoff {
        gateway_uid: String,
        service_namespace: String,
        service_name: String,
        desired_key: Vec<u8>,
        restored_uid: String,
        condition_reason: &'static str,
        message: String,
        attempts: u32,
        retry_after: std::time::Instant,
        wake_on_service_event: bool,
    },
}

impl ServiceReplacementState {
    fn gateway_uid(&self) -> &str {
        match self {
            Self::PendingDeletion { gateway_uid, .. }
            | Self::RestoredBackoff { gateway_uid, .. } => gateway_uid,
        }
    }

    pub fn should_clear_on_service_delete(&self, namespace: &str, name: &str) -> bool {
        match self {
            Self::RestoredBackoff {
                service_namespace,
                service_name,
                wake_on_service_event: true,
                ..
            } => service_namespace != namespace || service_name != name,
            _ => false,
        }
    }
}

impl PreviousStaticService {
    fn from_existing(ns: &str, svc_name: &str, existing: &Service) -> Option<Self> {
        let existing_spec = existing.spec.as_ref()?;
        let cluster_ip = existing_spec
            .cluster_ip
            .as_deref()
            .filter(|ip| !ip.is_empty() && *ip != "None")?
            .to_string();
        let node_ports = existing_node_ports(existing);
        let clean_meta = ObjectMeta {
            name: Some(svc_name.to_string()),
            namespace: Some(ns.to_string()),
            labels: existing.metadata.labels.clone(),
            annotations: existing.metadata.annotations.clone(),
            owner_references: existing.metadata.owner_references.clone(),
            ..Default::default()
        };
        let mut create_spec = existing_spec.clone();
        create_spec.cluster_ip = Some(cluster_ip.clone());
        create_spec.cluster_ips = None;
        create_spec.health_check_node_port = None;
        let create_svc = Service {
            metadata: clean_meta.clone(),
            spec: Some(create_spec),
            status: None,
        };
        let ssa_ports = existing_spec.ports.as_ref().map(|ports| {
            ports
                .iter()
                .cloned()
                .map(|mut p| {
                    p.node_port = None;
                    p
                })
                .collect()
        });
        let ssa_svc = Service {
            metadata: clean_meta,
            spec: Some(ServiceSpec {
                type_: existing_spec.type_.clone(),
                cluster_ip: None,
                load_balancer_ip: existing_spec.load_balancer_ip.clone(),
                selector: existing_spec.selector.clone(),
                ports: ssa_ports,
                ..Default::default()
            }),
            status: None,
        };
        Some(Self {
            cluster_ip,
            node_ports,
            create_svc,
            ssa_svc,
        })
    }

    fn create_svc_without_node_ports(&self) -> Service {
        let mut out = self.create_svc.clone();
        if let Some(spec) = out.spec.as_mut() {
            for port in spec.ports.iter_mut().flatten() {
                port.node_port = None;
            }
        }
        out
    }
}

fn service_holds_cluster_ip(svc: &Service, wanted: std::net::IpAddr) -> bool {
    let Some(spec) = svc.spec.as_ref() else {
        return false;
    };
    if spec
        .cluster_ip
        .as_deref()
        .filter(|ip| !ip.is_empty() && *ip != "None")
        .and_then(|ip| ip.parse::<std::net::IpAddr>().ok())
        == Some(wanted)
    {
        return true;
    }
    spec.cluster_ips.as_ref().is_some_and(|ips| {
        ips.iter().any(|raw| {
            !raw.is_empty() && raw != "None" && raw.parse::<std::net::IpAddr>().ok() == Some(wanted)
        })
    })
}

fn has_service_create_manager(meta: &ObjectMeta) -> bool {
    meta.managed_fields.as_ref().is_some_and(|entries| {
        entries
            .iter()
            .any(|entry| entry.manager.as_deref() == Some(SERVICE_CREATE_FIELD_MANAGER))
    })
}

fn has_apply_manager(meta: &ObjectMeta, manager: &str) -> bool {
    meta.managed_fields.as_ref().is_some_and(|entries| {
        entries.iter().any(|entry| {
            entry.manager.as_deref() == Some(manager)
                && entry.operation.as_deref() == Some("Apply")
                && entry.subresource.as_deref().unwrap_or("").is_empty()
        })
    })
}

fn required_service_rv<'a>(
    meta: &'a ObjectMeta,
    ns: &str,
    svc_name: &str,
) -> Result<&'a str, ProvisionError> {
    meta.resource_version
        .as_deref()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| ProvisionError::MissingServicePreconditions {
            namespace: ns.to_string(),
            name: svc_name.to_string(),
        })
}

fn required_service_preconditions(
    meta: &ObjectMeta,
    ns: &str,
    svc_name: &str,
) -> Result<(String, String), ProvisionError> {
    let uid = meta.uid.clone().filter(|v| !v.is_empty()).ok_or_else(|| {
        ProvisionError::MissingServicePreconditions {
            namespace: ns.to_string(),
            name: svc_name.to_string(),
        }
    })?;
    let rv = meta
        .resource_version
        .clone()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| ProvisionError::MissingServicePreconditions {
            namespace: ns.to_string(),
            name: svc_name.to_string(),
        })?;
    Ok((uid, rv))
}

async fn apply_ssa_with_rv(
    services: &Api<Service>,
    svc_name: &str,
    ssa_svc: &Service,
    rv: &str,
    pp: &PatchParams,
) -> Result<Service, kube::Error> {
    let mut patch_obj = ssa_svc.clone();
    patch_obj.metadata.resource_version = Some(rv.to_string());
    with_write_timeout(
        "Gateway Service apply",
        services.patch(svc_name, pp, &Patch::Apply(patch_obj)),
    )
    .await
}

async fn drop_service_create_manager(
    services: &Api<Service>,
    ns: &str,
    svc_name: &str,
    live: &Service,
) -> Result<Service, ProvisionError> {
    if !has_service_create_manager(&live.metadata) {
        return Ok(live.clone());
    }
    let rv = required_service_rv(&live.metadata, ns, svc_name)?;
    let kept: Vec<_> = live
        .metadata
        .managed_fields
        .iter()
        .flatten()
        .filter(|entry| entry.manager.as_deref() != Some(SERVICE_CREATE_FIELD_MANAGER))
        .cloned()
        .collect();
    let patch = serde_json::json!({
        "metadata": {
            "resourceVersion": rv,
            "managedFields": kept,
        }
    });
    let merge_pp = PatchParams::default();
    Ok(with_write_timeout(
        "Gateway Service managedFields prune",
        services.patch(svc_name, &merge_pp, &Patch::Merge(patch)),
    )
    .await?)
}

async fn handoff_existing_service_and_patch(
    services: &Api<Service>,
    ns: &str,
    svc_name: &str,
    ssa_svc: &Service,
    existing: &Service,
    rv: &str,
    pp: &PatchParams,
) -> Result<Service, ProvisionError> {
    if !has_service_create_manager(&existing.metadata) {
        return Ok(apply_ssa_with_rv(services, svc_name, ssa_svc, rv, pp).await?);
    }
    if has_apply_manager(&existing.metadata, FIELD_MANAGER) {
        let dropped = drop_service_create_manager(services, ns, svc_name, existing).await?;
        let dropped_rv = required_service_rv(&dropped.metadata, ns, svc_name)?;
        return Ok(apply_ssa_with_rv(services, svc_name, ssa_svc, dropped_rv, pp).await?);
    }
    let applied = apply_ssa_with_rv(services, svc_name, ssa_svc, rv, pp).await?;
    let dropped = drop_service_create_manager(services, ns, svc_name, &applied).await?;
    let dropped_rv = required_service_rv(&dropped.metadata, ns, svc_name)?;
    Ok(apply_ssa_with_rv(services, svc_name, ssa_svc, dropped_rv, pp).await?)
}

enum CreateServiceOutcome {
    Ready(Box<Service>),
    Retryable(ProvisionError),
    CreateFailed(ProvisionError),
}

async fn create_and_handoff_service(
    services: &Api<Service>,
    ns: &str,
    svc_name: &str,
    desired: &Service,
    ssa_svc: &Service,
    pp: &PatchParams,
    map_static_422: bool,
) -> Result<CreateServiceOutcome, ProvisionError> {
    let create_pp = PostParams {
        field_manager: Some(SERVICE_CREATE_FIELD_MANAGER.into()),
        ..Default::default()
    };
    let created = match with_write_timeout(
        "Gateway Service create",
        services.create(&create_pp, desired),
    )
    .await
    {
        Ok(svc) => svc,
        Err(e) if api_code(&e) == Some(409) => {
            return Ok(CreateServiceOutcome::Retryable(e.into()));
        }
        Err(e) => {
            if map_static_422 && let Some(rej) = is_static_address_api_rejection(&e) {
                return Ok(CreateServiceOutcome::CreateFailed(
                    ProvisionError::AddressNotUsable {
                        message: rej.message,
                        retryable: rej.retryable,
                    },
                ));
            }
            return Ok(CreateServiceOutcome::CreateFailed(e.into()));
        }
    };

    let rv1 = required_service_rv(&created.metadata, ns, svc_name)?;
    let applied = match apply_ssa_with_rv(services, svc_name, ssa_svc, rv1, pp).await {
        Ok(svc) => svc,
        Err(e) if matches!(api_code(&e), Some(404 | 409 | 412)) => {
            return Ok(CreateServiceOutcome::Retryable(e.into()));
        }
        Err(e) if map_static_422 => {
            if let Some(rej) = is_static_address_api_rejection(&e) {
                return Err(ProvisionError::AddressNotUsable {
                    message: rej.message,
                    retryable: rej.retryable,
                });
            }
            return Err(e.into());
        }
        Err(e) => return Err(e.into()),
    };
    let dropped = match drop_service_create_manager(services, ns, svc_name, &applied).await {
        Ok(svc) => svc,
        Err(ProvisionError::Kube(e)) if matches!(api_code(&e), Some(404 | 409 | 412)) => {
            return Ok(CreateServiceOutcome::Retryable(e.into()));
        }
        Err(e) => return Err(e),
    };
    Ok(CreateServiceOutcome::Ready(Box::new(dropped)))
}

async fn restore_previous_static_service(
    services: &Api<Service>,
    ns: &str,
    svc_name: &str,
    gw: &GatewayRef,
    prev: &PreviousStaticService,
    pp: &PatchParams,
) -> Option<Service> {
    let mut outcome = create_and_handoff_service(
        services,
        ns,
        svc_name,
        &prev.create_svc,
        &prev.ssa_svc,
        pp,
        true,
    )
    .await;
    if !prev.node_ports.is_empty()
        && matches!(
            &outcome,
            Ok(CreateServiceOutcome::CreateFailed(ProvisionError::Kube(e)))
                if is_node_port_api_rejection(e)
        )
    {
        log::warn!(
            "Gateway {}/{}: preserved nodePort conflicted while restoring ClusterIP {} on Service {ns}/{svc_name}; retrying with auto-assigned nodePort",
            gw.namespace,
            gw.name,
            prev.cluster_ip
        );
        let fallback_create = prev.create_svc_without_node_ports();
        outcome = create_and_handoff_service(
            services,
            ns,
            svc_name,
            &fallback_create,
            &prev.ssa_svc,
            pp,
            true,
        )
        .await;
    }

    match outcome {
        Ok(CreateServiceOutcome::Ready(svc)) => {
            log::info!(
                "Gateway {}/{}: restored previous static ClusterIP {} on Service {ns}/{svc_name} after failed replacement",
                gw.namespace,
                gw.name,
                prev.cluster_ip
            );
            Some(*svc)
        }
        Ok(CreateServiceOutcome::Retryable(err) | CreateServiceOutcome::CreateFailed(err)) => {
            log::warn!(
                "Gateway {}/{}: failed to restore previous static ClusterIP {} on Service {ns}/{svc_name}: {err}",
                gw.namespace,
                gw.name,
                prev.cluster_ip
            );
            None
        }
        Err(restore_err) => {
            log::warn!(
                "Gateway {}/{}: failed to restore previous static ClusterIP {} on Service {ns}/{svc_name}: {restore_err}",
                gw.namespace,
                gw.name,
                prev.cluster_ip
            );
            None
        }
    }
}

enum ServiceGoneStatus {
    AlreadyGone,
    DisappearedAfterWait,
    Replaced,
    StillTerminating,
}

async fn wait_for_service_uid_gone(
    services: &Api<Service>,
    svc_name: &str,
    deleted_uid: &str,
    timeout: std::time::Duration,
    poll_interval: std::time::Duration,
) -> Result<ServiceGoneStatus, ProvisionError> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut waited = false;
    loop {
        match with_write_timeout("Gateway Service deletion check", services.get_opt(svc_name))
            .await?
        {
            None => {
                return Ok(if waited {
                    ServiceGoneStatus::DisappearedAfterWait
                } else {
                    ServiceGoneStatus::AlreadyGone
                });
            }
            Some(svc) if svc.metadata.uid.as_deref() != Some(deleted_uid) => {
                return Ok(ServiceGoneStatus::Replaced);
            }
            Some(_) => {
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    return Ok(ServiceGoneStatus::StillTerminating);
                }
                waited = true;
                let delay = if poll_interval.is_zero() {
                    deadline.saturating_duration_since(now)
                } else {
                    poll_interval.min(deadline.saturating_duration_since(now))
                };
                tokio::time::sleep(delay).await;
            }
        }
    }
}

async fn ensure_static_cluster_ip_allocatable(
    client: &kube::Client,
    services: &Api<Service>,
    ns: &str,
    svc_name: &str,
    gw: &GatewayRef,
    desired: &Service,
    wanted_ip_str: &str,
) -> Result<(), ProvisionError> {
    if let Ok(wanted_ip) = wanted_ip_str.parse::<std::net::IpAddr>() {
        let all_services: Api<Service> = Api::all(client.clone());
        match with_write_timeout(
            "Cluster Services list",
            all_services.list(&ListParams::default()),
        )
        .await
        {
            Ok(list) => {
                for other in &list.items {
                    let other_ns = other.metadata.namespace.as_deref().unwrap_or("");
                    let other_name = other.metadata.name.as_deref().unwrap_or("");
                    if other_ns == ns && other_name == svc_name {
                        continue;
                    }
                    if service_holds_cluster_ip(other, wanted_ip) {
                        return Err(ProvisionError::AddressNotUsable {
                            message: format!(
                                "static ClusterIP {wanted_ip_str} is already allocated to Service {other_ns}/{other_name}"
                            ),
                            retryable: true,
                        });
                    }
                }
            }
            Err(e) if api_code(&e) == Some(403) => {
                log::warn!(
                    "Gateway {}/{}: cluster Service list forbidden ({e}); proceeding with dry-run preflight",
                    gw.namespace,
                    gw.name
                );
            }
            Err(e) => return Err(e.into()),
        }
    }

    let mut probe = desired.clone();
    probe.metadata.name = None;
    probe.metadata.generate_name = Some("minkgw-ip-probe-".into());
    probe.metadata.resource_version = None;
    probe.metadata.uid = None;
    if let Some(spec) = probe.spec.as_mut() {
        spec.cluster_ip = Some(wanted_ip_str.to_string());
        for port in spec.ports.iter_mut().flatten() {
            port.node_port = None;
        }
    }
    let dry_pp = PostParams {
        dry_run: true,
        field_manager: Some(SERVICE_CREATE_FIELD_MANAGER.into()),
    };
    match with_write_timeout(
        "Gateway Service static IP preflight",
        services.create(&dry_pp, &probe),
    )
    .await
    {
        Ok(_) => Ok(()),
        Err(e) => {
            if let Some(rej) = is_static_address_api_rejection(&e) {
                return Err(ProvisionError::AddressNotUsable {
                    message: rej.message,
                    retryable: rej.retryable,
                });
            }
            Err(e.into())
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn apply_service_with_delete_wait(
    client: &kube::Client,
    services: &Api<Service>,
    ns: &str,
    svc_name: &str,
    gw: &GatewayRef,
    tpl: &DataplaneTemplate,
    pp: &PatchParams,
    replacements: Option<&dashmap::DashMap<crate::store::NamespacedName, ServiceReplacementState>>,
    delete_wait_timeout: std::time::Duration,
    delete_poll_interval: std::time::Duration,
) -> Result<Service, ProvisionError> {
    let desired = desired_service(gw, tpl);
    let desired_key = serde_json::to_vec(&desired).unwrap_or_default();
    let gw_key = crate::store::NamespacedName {
        namespace: gw.namespace.clone(),
        name: gw.name.clone(),
    };
    let desired_cluster_ip = desired.spec.as_ref().and_then(|s| s.cluster_ip.clone());
    let wanted_ip = desired_cluster_ip
        .as_deref()
        .and_then(|ip| ip.parse::<std::net::IpAddr>().ok());
    let map_static_422 = !gw.static_addresses.is_empty();
    let mut ssa_svc = desired.clone();
    if let Some(spec) = ssa_svc.spec.as_mut() {
        spec.cluster_ip = None;
    }

    let mut saved_previous: Option<Box<PreviousStaticService>> = None;
    let mut saved_node_ports: BTreeMap<(i32, String), i32> = BTreeMap::new();
    let mut deleted_uid: Option<String> = None;
    let mut prior_backoff_attempts: u32 = 0;

    let initial_state = replacements.and_then(|map| map.get(&gw_key).map(|e| e.value().clone()));
    if let Some(state) = initial_state {
        if state.gateway_uid() != gw.uid {
            if let Some(map) = replacements {
                map.remove(&gw_key);
            }
        } else {
            match state {
                ServiceReplacementState::RestoredBackoff {
                    desired_key: failed_key,
                    restored_uid,
                    condition_reason,
                    message,
                    attempts,
                    retry_after,
                    wake_on_service_event,
                    ..
                } => {
                    if failed_key != desired_key {
                        if let Some(map) = replacements {
                            map.remove(&gw_key);
                        }
                    } else {
                        prior_backoff_attempts = attempts;
                        let now = std::time::Instant::now();
                        if now < retry_after {
                            let live = with_write_timeout(
                                "Gateway Service get",
                                services.get_opt(svc_name),
                            )
                            .await?;
                            let matches_restored = live.as_ref().is_some_and(|svc| {
                                is_controlled_by_gateway(&svc.metadata, gw)
                                    && svc.metadata.uid.as_deref() == Some(restored_uid.as_str())
                                    && svc.metadata.deletion_timestamp.is_none()
                            });
                            if matches_restored {
                                return Err(ProvisionError::ServiceReplacementDeferred {
                                    reason: condition_reason,
                                    message,
                                    requeue_after: retry_after
                                        .saturating_duration_since(now)
                                        .max(std::time::Duration::from_millis(100)),
                                    wake_on_service_event,
                                });
                            }
                        }
                        if let Some(map) = replacements {
                            map.remove(&gw_key);
                        }
                    }
                }
                ServiceReplacementState::PendingDeletion {
                    desired_key: pending_key,
                    deleted_uid: prev_uid,
                    node_ports,
                    previous,
                    ..
                } => {
                    if pending_key == desired_key {
                        saved_node_ports = node_ports;
                        saved_previous = previous;
                        deleted_uid = Some(prev_uid);
                    } else if let Some(map) = replacements {
                        map.remove(&gw_key);
                    }
                }
            }
        }
    }

    for attempt in 0..MAX_SERVICE_APPLY_ATTEMPTS {
        let can_retry = attempt + 1 < MAX_SERVICE_APPLY_ATTEMPTS;
        let existing =
            with_write_timeout("Gateway Service get", services.get_opt(svc_name)).await?;

        if let Some(existing) = existing {
            if !is_controlled_by_gateway(&existing.metadata, gw) {
                if let Some(map) = replacements {
                    map.remove(&gw_key);
                }
                if let Some(wanted_ip_str) = desired_cluster_ip.as_deref() {
                    return Err(ProvisionError::AddressNotUsable {
                        message: format!(
                            "Service {ns}/{svc_name} is not owned by Gateway {}/{} and cannot be managed for static ClusterIP {wanted_ip_str}",
                            gw.namespace, gw.name
                        ),
                        retryable: true,
                    });
                }
                return Err(ProvisionError::ServiceNotOwned {
                    message: format!(
                        "Service {ns}/{svc_name} is not owned by Gateway {}/{}",
                        gw.namespace, gw.name
                    ),
                });
            }
            let (uid, rv) = required_service_preconditions(&existing.metadata, ns, svc_name)?;
            let existing_ip_str = existing
                .spec
                .as_ref()
                .and_then(|s| s.cluster_ip.as_deref())
                .filter(|ip| !ip.is_empty() && *ip != "None")
                .map(ToOwned::to_owned);
            let existing_ip = existing_ip_str
                .as_deref()
                .and_then(|ip| ip.parse::<std::net::IpAddr>().ok());
            let needs_replace = desired_cluster_ip.is_some()
                && !(existing_ip.is_some() && existing_ip == wanted_ip);

            if existing.metadata.deletion_timestamp.is_some() {
                if let Some(wanted_ip_str) = desired_cluster_ip.as_deref()
                    && !(existing_ip.is_some() && existing_ip == wanted_ip)
                {
                    ensure_static_cluster_ip_allocatable(
                        client,
                        services,
                        ns,
                        svc_name,
                        gw,
                        &desired,
                        wanted_ip_str,
                    )
                    .await?;
                }
                if saved_node_ports.is_empty() {
                    saved_node_ports = existing_node_ports(&existing);
                }
                if desired_cluster_ip.is_some() && saved_previous.is_none() {
                    saved_previous =
                        PreviousStaticService::from_existing(ns, svc_name, &existing).map(Box::new);
                }
                if let Some(map) = replacements {
                    map.insert(
                        gw_key.clone(),
                        ServiceReplacementState::PendingDeletion {
                            gateway_uid: gw.uid.clone(),
                            desired_key: desired_key.clone(),
                            deleted_uid: uid.clone(),
                            node_ports: saved_node_ports.clone(),
                            previous: saved_previous.clone(),
                        },
                    );
                }
                match wait_for_service_uid_gone(
                    services,
                    svc_name,
                    &uid,
                    delete_wait_timeout,
                    delete_poll_interval,
                )
                .await?
                {
                    ServiceGoneStatus::AlreadyGone | ServiceGoneStatus::DisappearedAfterWait => {
                        deleted_uid = Some(uid);
                    }
                    ServiceGoneStatus::Replaced => {
                        if can_retry {
                            continue;
                        }
                        return Err(ProvisionError::ServiceTerminating {
                            namespace: ns.to_string(),
                            name: svc_name.to_string(),
                        });
                    }
                    ServiceGoneStatus::StillTerminating => {
                        return Err(ProvisionError::ServiceTerminating {
                            namespace: ns.to_string(),
                            name: svc_name.to_string(),
                        });
                    }
                }
            } else if !needs_replace {
                match handoff_existing_service_and_patch(
                    services, ns, svc_name, &ssa_svc, &existing, &rv, pp,
                )
                .await
                {
                    Ok(svc) => {
                        if let Some(map) = replacements {
                            map.remove(&gw_key);
                        }
                        return Ok(svc);
                    }
                    Err(ProvisionError::Kube(ref e))
                        if can_retry && matches!(api_code(e), Some(404 | 409 | 412)) =>
                    {
                        continue;
                    }
                    Err(ProvisionError::Kube(e)) if map_static_422 => {
                        if let Some(rej) = is_static_address_api_rejection(&e) {
                            return Err(ProvisionError::AddressNotUsable {
                                message: rej.message,
                                retryable: rej.retryable,
                            });
                        }
                        return Err(e.into());
                    }
                    Err(e) => return Err(e),
                }
            } else {
                if let Some(wanted_ip_str) = desired_cluster_ip.as_deref() {
                    match ensure_static_cluster_ip_allocatable(
                        client,
                        services,
                        ns,
                        svc_name,
                        gw,
                        &desired,
                        wanted_ip_str,
                    )
                    .await
                    {
                        Ok(()) => {}
                        Err(ProvisionError::Kube(e)) if api_code(&e) == Some(403) => {
                            if let Some(map) = replacements {
                                let attempts = prior_backoff_attempts.saturating_add(1);
                                let backoff = service_replacement_backoff(attempts);
                                let message = e.to_string();
                                map.insert(
                                    gw_key.clone(),
                                    ServiceReplacementState::RestoredBackoff {
                                        gateway_uid: gw.uid.clone(),
                                        service_namespace: ns.to_string(),
                                        service_name: svc_name.to_string(),
                                        desired_key: desired_key.clone(),
                                        restored_uid: uid,
                                        condition_reason: "NoResources",
                                        message: message.clone(),
                                        attempts,
                                        retry_after: std::time::Instant::now() + backoff,
                                        wake_on_service_event: false,
                                    },
                                );
                                return Err(ProvisionError::ServiceReplacementDeferred {
                                    reason: "NoResources",
                                    message,
                                    requeue_after: backoff,
                                    wake_on_service_event: false,
                                });
                            }
                            return Err(e.into());
                        }
                        Err(e) => return Err(e),
                    }
                }

                saved_node_ports = existing_node_ports(&existing);
                saved_previous =
                    PreviousStaticService::from_existing(ns, svc_name, &existing).map(Box::new);
                if let Some(map) = replacements {
                    map.insert(
                        gw_key.clone(),
                        ServiceReplacementState::PendingDeletion {
                            gateway_uid: gw.uid.clone(),
                            desired_key: desired_key.clone(),
                            deleted_uid: uid.clone(),
                            node_ports: saved_node_ports.clone(),
                            previous: saved_previous.clone(),
                        },
                    );
                }
                let had_finalizers = existing
                    .metadata
                    .finalizers
                    .as_ref()
                    .is_some_and(|f| !f.is_empty());
                let dp = DeleteParams::default().preconditions(Preconditions {
                    uid: Some(uid.clone()),
                    resource_version: Some(rv),
                });
                let mut needs_wait_gone = had_finalizers;
                match with_write_timeout("Gateway Service delete", services.delete(svc_name, &dp))
                    .await
                {
                    Ok(either) => {
                        if let Some(del_svc) = either.left()
                            && (del_svc.metadata.deletion_timestamp.is_some()
                                || del_svc
                                    .metadata
                                    .finalizers
                                    .as_ref()
                                    .is_some_and(|f| !f.is_empty()))
                        {
                            needs_wait_gone = true;
                        }
                    }
                    Err(e) if api_code(&e) == Some(404) => {
                        needs_wait_gone = false;
                    }
                    Err(e) if can_retry && matches!(api_code(&e), Some(409 | 412)) => {
                        continue;
                    }
                    Err(e) => {
                        if let Some(map) = replacements {
                            map.remove(&gw_key);
                        }
                        return Err(e.into());
                    }
                }

                deleted_uid = Some(uid.clone());
                if needs_wait_gone {
                    match wait_for_service_uid_gone(
                        services,
                        svc_name,
                        &uid,
                        delete_wait_timeout,
                        delete_poll_interval,
                    )
                    .await?
                    {
                        ServiceGoneStatus::AlreadyGone
                        | ServiceGoneStatus::DisappearedAfterWait => {}
                        ServiceGoneStatus::Replaced => {
                            if can_retry {
                                continue;
                            }
                            return Err(ProvisionError::ServiceTerminating {
                                namespace: ns.to_string(),
                                name: svc_name.to_string(),
                            });
                        }
                        ServiceGoneStatus::StillTerminating => {
                            return Err(ProvisionError::ServiceTerminating {
                                namespace: ns.to_string(),
                                name: svc_name.to_string(),
                            });
                        }
                    }
                }
            }
        }

        let create_desired = with_preserved_node_ports(&desired, &saved_node_ports);
        let mut outcome = create_and_handoff_service(
            services,
            ns,
            svc_name,
            &create_desired,
            &ssa_svc,
            pp,
            map_static_422,
        )
        .await?;

        if !saved_node_ports.is_empty()
            && matches!(
                &outcome,
                CreateServiceOutcome::CreateFailed(ProvisionError::Kube(e))
                    if is_node_port_api_rejection(e)
            )
        {
            let try_fallback = if let Some(ref old_uid) = deleted_uid {
                match wait_for_service_uid_gone(
                    services,
                    svc_name,
                    old_uid,
                    delete_wait_timeout,
                    delete_poll_interval,
                )
                .await?
                {
                    ServiceGoneStatus::DisappearedAfterWait => {
                        outcome = create_and_handoff_service(
                            services,
                            ns,
                            svc_name,
                            &create_desired,
                            &ssa_svc,
                            pp,
                            map_static_422,
                        )
                        .await?;
                        matches!(
                            &outcome,
                            CreateServiceOutcome::CreateFailed(ProvisionError::Kube(e))
                                if is_node_port_api_rejection(e)
                        )
                    }
                    ServiceGoneStatus::AlreadyGone => true,
                    ServiceGoneStatus::Replaced => {
                        if can_retry {
                            continue;
                        }
                        return Err(ProvisionError::ServiceTerminating {
                            namespace: ns.to_string(),
                            name: svc_name.to_string(),
                        });
                    }
                    ServiceGoneStatus::StillTerminating => {
                        return Err(ProvisionError::ServiceTerminating {
                            namespace: ns.to_string(),
                            name: svc_name.to_string(),
                        });
                    }
                }
            } else {
                true
            };

            if try_fallback {
                log::warn!(
                    "Gateway {}/{}: preserved nodePort conflicted on replacement Service {ns}/{svc_name}; retrying with auto-assigned nodePort",
                    gw.namespace,
                    gw.name
                );
                outcome = create_and_handoff_service(
                    services,
                    ns,
                    svc_name,
                    &desired,
                    &ssa_svc,
                    pp,
                    map_static_422,
                )
                .await?;
            }
        }

        match outcome {
            CreateServiceOutcome::Ready(svc) => {
                if let Some(map) = replacements {
                    map.remove(&gw_key);
                }
                return Ok(*svc);
            }
            CreateServiceOutcome::Retryable(err) => {
                if can_retry {
                    continue;
                }
                if let Some(map) = replacements {
                    map.remove(&gw_key);
                }
                return Err(err);
            }
            CreateServiceOutcome::CreateFailed(err) => {
                let restored = if let Some(prev) = saved_previous.as_deref() {
                    Box::pin(restore_previous_static_service(
                        services, ns, svc_name, gw, prev, pp,
                    ))
                    .await
                } else {
                    None
                };
                if let Some(map) = replacements {
                    if let Some(restored_svc) = restored
                        && let Some(restored_uid) =
                            restored_svc.metadata.uid.clone().filter(|u| !u.is_empty())
                    {
                        let (reason, wake_on_service_event) = match &err {
                            ProvisionError::AddressNotUsable { retryable, .. } => {
                                ("AddressNotUsable", *retryable)
                            }
                            _ => ("NoResources", false),
                        };
                        let attempts = prior_backoff_attempts.saturating_add(1);
                        let backoff = if wake_on_service_event {
                            std::time::Duration::from_secs(2)
                        } else {
                            service_replacement_backoff(attempts)
                        };
                        let message = err.to_string();
                        map.insert(
                            gw_key.clone(),
                            ServiceReplacementState::RestoredBackoff {
                                gateway_uid: gw.uid.clone(),
                                service_namespace: ns.to_string(),
                                service_name: svc_name.to_string(),
                                desired_key,
                                restored_uid,
                                condition_reason: reason,
                                message: message.clone(),
                                attempts,
                                retry_after: std::time::Instant::now() + backoff,
                                wake_on_service_event,
                            },
                        );
                        return Err(ProvisionError::ServiceReplacementDeferred {
                            reason,
                            message,
                            requeue_after: backoff,
                            wake_on_service_event,
                        });
                    }
                    map.remove(&gw_key);
                }
                return Err(err);
            }
        }
    }

    unreachable!("apply_service loop returns on success or final error")
}

/// Server-side-apply the generated objects for a Gateway using controller store
/// replacement tracking so failed replacements suppress thrashing watch loops and
/// terminating `NodePort` deletions preserve ports across reconciles.
pub async fn apply_with_store(
    client: &kube::Client,
    store: &crate::store::ConfigStore,
    gw: &GatewayRef,
    tpl: &DataplaneTemplate,
) -> Result<Service, ProvisionError> {
    apply_inner(
        client,
        Some(&store.service_replacements),
        gw,
        tpl,
        SERVICE_DELETE_WAIT_TIMEOUT,
        SERVICE_DELETE_POLL_INTERVAL,
    )
    .await
}

#[cfg(test)]
pub(crate) async fn apply_with_store_delete_wait(
    client: &kube::Client,
    store: &crate::store::ConfigStore,
    gw: &GatewayRef,
    tpl: &DataplaneTemplate,
    delete_wait_timeout: std::time::Duration,
    delete_poll_interval: std::time::Duration,
) -> Result<Service, ProvisionError> {
    apply_inner(
        client,
        Some(&store.service_replacements),
        gw,
        tpl,
        delete_wait_timeout,
        delete_poll_interval,
    )
    .await
}

/// Server-side-apply the generated objects for a Gateway and return the
/// Service as the API server now has it (for address reporting). The Service is
/// applied first so an unusable static ClusterIP fails fast without creating
/// unused dataplane workloads, and the TLS Secret copy is written before the
/// Deployment so the pods never start against a missing volume.
pub async fn apply(
    client: &kube::Client,
    gw: &GatewayRef,
    tpl: &DataplaneTemplate,
) -> Result<Service, ProvisionError> {
    apply_inner(
        client,
        None,
        gw,
        tpl,
        SERVICE_DELETE_WAIT_TIMEOUT,
        SERVICE_DELETE_POLL_INTERVAL,
    )
    .await
}

async fn apply_inner(
    client: &kube::Client,
    replacements: Option<&dashmap::DashMap<crate::store::NamespacedName, ServiceReplacementState>>,
    gw: &GatewayRef,
    tpl: &DataplaneTemplate,
    delete_wait_timeout: std::time::Duration,
    delete_poll_interval: std::time::Duration,
) -> Result<Service, ProvisionError> {
    let pp = PatchParams::apply(FIELD_MANAGER).force();
    let ns = gw.namespace.as_str();
    let name = object_name(&gw.name, &gw.uid);

    let svc_name = service_object_name(&gw.name, &gw.uid);
    let services: Api<Service> = Api::namespaced(client.clone(), ns);
    let svc = Box::pin(apply_service_with_delete_wait(
        client,
        &services,
        ns,
        &svc_name,
        gw,
        tpl,
        &pp,
        replacements,
        delete_wait_timeout,
        delete_poll_interval,
    ))
    .await?;

    if let Some(source_name) = &tpl.grpc_tls_secret {
        let source: Api<Secret> = Api::namespaced(client.clone(), &tpl.controller_namespace);
        let source = with_write_timeout("gRPC TLS Secret get", source.get(source_name)).await?;
        let copy = desired_tls_secret(gw, &source)?;
        let secrets: Api<Secret> = Api::namespaced(client.clone(), ns);
        with_write_timeout(
            "gRPC TLS Secret apply",
            secrets.patch(&name, &pp, &Patch::Apply(copy)),
        )
        .await?;
    }

    let deployments: Api<Deployment> = Api::namespaced(client.clone(), ns);
    apply_deployment(&deployments, ns, &name, gw, tpl, &pp).await?;

    let pdbs: Api<PodDisruptionBudget> = Api::namespaced(client.clone(), ns);
    if let Some(pdb) = desired_pdb(gw, tpl) {
        with_write_timeout(
            "dataplane PDB apply",
            pdbs.patch(&name, &pp, &Patch::Apply(pdb)),
        )
        .await?;
    } else {
        cleanup_owned_pdb(&pdbs, ns, &name, gw).await?;
    }

    let hpas: Api<HorizontalPodAutoscaler> = Api::namespaced(client.clone(), ns);
    if let Some(hpa) = desired_hpa(gw, tpl) {
        with_write_timeout(
            "dataplane HPA apply",
            hpas.patch(&name, &pp, &Patch::Apply(hpa)),
        )
        .await?;
    } else {
        cleanup_owned_hpa(&hpas, ns, &name, gw).await?;
    }

    Ok(svc)
}

const MAX_PDB_CLEANUP_ATTEMPTS: usize = 3;

fn is_controlled_by_gateway(meta: &ObjectMeta, gw: &GatewayRef) -> bool {
    meta.owner_references.as_ref().is_some_and(|refs| {
        refs.iter().any(|o| {
            o.controller == Some(true)
                && o.uid == gw.uid
                && o.kind == "Gateway"
                && o.api_version == "gateway.networking.k8s.io/v1"
        })
    })
}

async fn cleanup_owned_resource<K, FMeta, FErr>(
    api: &Api<K>,
    name: &str,
    gw: &GatewayRef,
    get_label: &'static str,
    delete_label: &'static str,
    meta_fn: FMeta,
    missing_preconditions_err: FErr,
) -> Result<(), ProvisionError>
where
    K: kube::Resource<DynamicType = ()> + Clone + std::fmt::Debug + serde::de::DeserializeOwned,
    FMeta: Fn(&K) -> &ObjectMeta,
    FErr: Fn() -> ProvisionError,
{
    for attempt in 0..MAX_PDB_CLEANUP_ATTEMPTS {
        let Some(existing) = with_write_timeout(get_label, api.get_opt(name)).await? else {
            return Ok(());
        };
        let meta = meta_fn(&existing);
        if !is_controlled_by_gateway(meta, gw) {
            return Ok(());
        }
        let uid = meta
            .uid
            .clone()
            .filter(|v| !v.is_empty())
            .ok_or_else(&missing_preconditions_err)?;
        let resource_version = meta
            .resource_version
            .clone()
            .filter(|v| !v.is_empty())
            .ok_or_else(&missing_preconditions_err)?;
        let dp = DeleteParams::default().preconditions(Preconditions {
            uid: Some(uid),
            resource_version: Some(resource_version),
        });
        match with_write_timeout(delete_label, api.delete(name, &dp)).await {
            Ok(_) => return Ok(()),
            Err(err) if api_code(&err) == Some(404) => return Ok(()),
            Err(err) if matches!(api_code(&err), Some(409 | 412)) => {
                if attempt + 1 == MAX_PDB_CLEANUP_ATTEMPTS {
                    return Err(err.into());
                }
            }
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

async fn cleanup_owned_pdb(
    pdbs: &Api<PodDisruptionBudget>,
    ns: &str,
    name: &str,
    gw: &GatewayRef,
) -> Result<(), ProvisionError> {
    cleanup_owned_resource(
        pdbs,
        name,
        gw,
        "dataplane PDB get",
        "dataplane PDB delete",
        |pdb| &pdb.metadata,
        || ProvisionError::MissingPdbPreconditions {
            namespace: ns.to_string(),
            name: name.to_string(),
        },
    )
    .await
}

async fn cleanup_owned_hpa(
    hpas: &Api<HorizontalPodAutoscaler>,
    ns: &str,
    name: &str,
    gw: &GatewayRef,
) -> Result<(), ProvisionError> {
    cleanup_owned_resource(
        hpas,
        name,
        gw,
        "dataplane HPA get",
        "dataplane HPA delete",
        |hpa| &hpa.metadata,
        || ProvisionError::MissingHpaPreconditions {
            namespace: ns.to_string(),
            name: name.to_string(),
        },
    )
    .await
}

/// `GatewayRef` from a live Gateway object plus the ports the store knows
/// about (Gateway listeners and attached ListenerSets).
pub fn gateway_ref(gw: &Gateway, ports: Vec<ListenerPort>) -> Option<GatewayRef> {
    let infra = gw.spec.infrastructure.as_ref();
    Some(GatewayRef {
        namespace: gw.metadata.namespace.clone()?,
        name: gw.metadata.name.clone()?,
        uid: gw.metadata.uid.clone()?,
        ports,
        infra_labels: infra.and_then(|i| i.labels.clone()).unwrap_or_default(),
        infra_annotations: infra
            .and_then(|i| i.annotations.clone())
            .unwrap_or_default(),
        static_addresses: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tpl() -> DataplaneTemplate {
        DataplaneTemplate {
            image: "minkgw/dataplane:test".into(),
            image_pull_policy: "Never".into(),
            replicas: 2,
            service_type: "LoadBalancer".into(),
            service_annotations: BTreeMap::from([("lb/type".to_string(), "nlb".to_string())]),
            load_balancer_ip_annotation: None,
            controller_addr: "minkgw-controller.minkgw:50051".into(),
            controller_namespace: "minkgw".into(),
            grpc_tls_secret: Some("minkgw-grpc-tls".into()),
            log_level: "info".into(),
            access_log: false,
            tracing: None,
            threads: None,
            service_account: Some("minkgw-dataplane".into()),
            cpu_request: "250m".into(),
            memory_request: "256Mi".into(),
            memory_limit: "512Mi".into(),
            stale_config_grace_secs: 0,
            pre_stop_seconds: 5,
            drain_seconds: 25,
            pdb_enabled: true,
            pdb_max_unavailable: IntOrString::Int(1),
            topology_spread: TopologySpreadMode::Default {
                when_unsatisfiable: "ScheduleAnyway".into(),
            },
            node_selector: BTreeMap::new(),
            tolerations: Vec::new(),
            priority_class_name: None,
            manage_replicas: true,
            autoscaling: None,
        }
    }

    fn tcp(port: u16) -> ListenerPort {
        ListenerPort {
            port,
            protocol: L4Protocol::Tcp,
        }
    }

    fn udp(port: u16) -> ListenerPort {
        ListenerPort {
            port,
            protocol: L4Protocol::Udp,
        }
    }

    fn gw() -> GatewayRef {
        GatewayRef {
            namespace: "infra".into(),
            name: "same-namespace".into(),
            uid: "uid-123".into(),
            ports: [443, 80, 443, 8080, 0, 9090].into_iter().map(tcp).collect(),
            infra_labels: BTreeMap::from([("team".to_string(), "edge".to_string())]),
            infra_annotations: BTreeMap::from([("note".to_string(), "x".to_string())]),
            static_addresses: Vec::new(),
        }
    }

    #[test]
    fn service_exposes_each_listener_port_once_and_is_owned_by_the_gateway() {
        let svc = desired_service(&gw(), &tpl());
        let spec = svc.spec.unwrap();
        let ports: Vec<i32> = spec.ports.unwrap().iter().map(|p| p.port).collect();
        assert_eq!(
            ports,
            vec![80, 443, 8080],
            "sorted, deduplicated, no port 0, metrics port excluded"
        );
        assert_eq!(spec.type_.as_deref(), Some("LoadBalancer"));
        let sel = spec.selector.unwrap();
        assert_eq!(
            sel.get(LABEL_GATEWAY_NAME).map(String::as_str),
            Some("same-namespace")
        );
        assert_eq!(
            sel.get(LABEL_GATEWAY_NAMESPACE).map(String::as_str),
            Some("infra")
        );
        let meta = svc.metadata;
        assert_eq!(meta.name.as_deref(), Some("minkgw-same-namespace-uid123"));
        let owner = &meta.owner_references.unwrap()[0];
        assert_eq!(owner.kind, "Gateway");
        assert_eq!(owner.uid, "uid-123");
        assert_eq!(owner.controller, Some(true));
        let ann = meta.annotations.unwrap();
        assert_eq!(ann.get("lb/type").map(String::as_str), Some("nlb"));
        assert_eq!(
            ann.get("note").map(String::as_str),
            Some("x"),
            "infrastructure annotations propagate"
        );
        let labels = meta.labels.unwrap();
        assert_eq!(labels.get("team").map(String::as_str), Some("edge"));
        assert_eq!(
            labels.get(LABEL_GATEWAY_API_NAME).map(String::as_str),
            Some("same-namespace"),
            "Gateway API standard gateway-name label (GatewayInfrastructure conformance)"
        );
    }

    #[test]
    fn udp_listeners_become_udp_ports_next_to_tcp_ports_with_the_same_number() {
        // udproute-simple (UDP 5300) next to a TCP listener on 5300: two Service
        // ports, two container ports, distinct names.
        let mut g = gw();
        g.ports = vec![udp(5300), tcp(5300), udp(5300), udp(53)];
        let svc = desired_service(&g, &tpl());
        let ports: Vec<(String, i32, String)> = svc
            .spec
            .unwrap()
            .ports
            .unwrap()
            .into_iter()
            .map(|p| (p.name.unwrap(), p.port, p.protocol.unwrap()))
            .collect();
        assert_eq!(
            ports,
            vec![
                ("udp-53".to_string(), 53, "UDP".to_string()),
                ("tcp-5300".to_string(), 5300, "TCP".to_string()),
                ("udp-5300".to_string(), 5300, "UDP".to_string()),
            ]
        );
        let dep = desired_deployment(&g, &tpl());
        let c = &dep.spec.unwrap().template.spec.unwrap().containers[0];
        let cports: Vec<(String, String)> = c
            .ports
            .clone()
            .unwrap()
            .into_iter()
            .map(|p| (p.name.unwrap(), p.protocol.unwrap()))
            .collect();
        assert!(cports.contains(&("udp-5300".to_string(), "UDP".to_string())));
        assert!(cports.contains(&("tcp-5300".to_string(), "TCP".to_string())));
        assert_eq!(L4Protocol::of_listener("UDP"), L4Protocol::Udp);
        for proto in ["HTTP", "HTTPS", "TLS", "TCP"] {
            assert_eq!(L4Protocol::of_listener(proto), L4Protocol::Tcp, "{proto}");
        }
    }

    #[test]
    fn probe_target_uses_the_first_tcp_port_and_skips_udp_only_services() {
        let mut g = gw();
        g.ports = vec![udp(5300), tcp(8080)];
        let mut svc = desired_service(&g, &tpl());
        svc.spec.as_mut().unwrap().cluster_ip = Some("10.43.0.9".into());
        assert_eq!(
            probe_target(&svc),
            Some("10.43.0.9:8080".parse().unwrap()),
            "a UDP port cannot be connected to"
        );
        g.ports = vec![udp(5300)];
        let mut svc = desired_service(&g, &tpl());
        svc.spec.as_mut().unwrap().cluster_ip = Some("10.43.0.9".into());
        assert_eq!(
            probe_target(&svc),
            None,
            "UDP-only Gateways publish on ready endpoints alone"
        );
    }

    #[test]
    fn service_with_no_listeners_still_has_a_valid_port() {
        let mut g = gw();
        g.ports.clear();
        let svc = desired_service(&g, &tpl());
        let ports = svc.spec.unwrap().ports.unwrap();
        assert_eq!(ports.len(), 1);
        assert_eq!(ports[0].port, 65535);
    }

    #[test]
    fn deployment_pins_the_gateway_and_talks_tls_to_the_controller() {
        let dep = desired_deployment(&gw(), &tpl());
        let spec = dep.spec.unwrap();
        assert_eq!(spec.replicas, Some(2));
        let ru = spec.strategy.unwrap().rolling_update.unwrap();
        assert_eq!(ru.max_unavailable, Some(IntOrString::Int(0)));
        let pod = spec.template.spec.unwrap();
        assert_eq!(pod.automount_service_account_token, Some(false));
        assert_eq!(pod.termination_grace_period_seconds, Some(35));
        assert_eq!(
            pod.service_account_name.as_deref(),
            Some("minkgw-dataplane")
        );
        let c = &pod.containers[0];
        let readiness = c.readiness_probe.as_ref().unwrap();
        assert_eq!(readiness.initial_delay_seconds, Some(1));
        assert_eq!(
            readiness.period_seconds,
            Some(1),
            "the suite gates on all pods in the namespace being Ready"
        );
        let envs: BTreeMap<String, String> = c
            .env
            .clone()
            .unwrap()
            .into_iter()
            .map(|e| (e.name, e.value.unwrap_or_default()))
            .collect();
        assert_eq!(envs["GATEWAY_NAMESPACE"], "infra");
        assert_eq!(envs["GATEWAY_NAME"], "same-namespace");
        assert_eq!(envs["CONTROLLER_ADDR"], "minkgw-controller.minkgw:50051");
        assert!(
            !envs.contains_key("BOUND_PORTS"),
            "listener ports come from the config stream, not env"
        );
        assert!(
            !envs.contains_key("DATAPLANE_THREADS"),
            "threads are sized by the dataplane unless the chart sets them"
        );
        assert_eq!(
            envs["MINKGW_ACCESS_LOG"], "false",
            "access log off by default"
        );
        assert_eq!(envs["GRPC_TLS_CA"], "/etc/grpc-tls/ca.crt");
        assert!(!envs.contains_key("GRPC_TLS_INSECURE"));
        assert_eq!(
            pod.volumes.unwrap()[0]
                .secret
                .as_ref()
                .unwrap()
                .secret_name
                .as_deref(),
            Some("minkgw-same-namespace-uid123"),
            "mounts the Gateway-owned copy in its own namespace, not the controller's Secret"
        );
        let names: Vec<String> = c
            .ports
            .clone()
            .unwrap()
            .into_iter()
            .filter_map(|p| p.name)
            .collect();
        assert_eq!(
            names,
            vec!["tcp-80", "tcp-443", "tcp-8080", "health", "metrics"]
        );
        let sc = c.security_context.as_ref().unwrap();
        assert_eq!(sc.read_only_root_filesystem, Some(true));
        assert_eq!(
            sc.capabilities.as_ref().unwrap().add.as_ref().unwrap(),
            &vec!["NET_BIND_SERVICE".to_string()]
        );
        // Selector labels are a subset of pod labels.
        let pod_labels = spec.template.metadata.unwrap().labels.unwrap();
        for (k, v) in spec.selector.match_labels.unwrap() {
            assert_eq!(pod_labels.get(&k), Some(&v));
        }
    }

    #[test]
    fn deployment_without_tls_secret_opts_into_plaintext_explicitly() {
        let mut t = tpl();
        t.grpc_tls_secret = None;
        let dep = desired_deployment(&gw(), &t);
        let pod = dep.spec.unwrap().template.spec.unwrap();
        let envs: Vec<String> = pod.containers[0]
            .env
            .clone()
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert!(envs.contains(&"GRPC_TLS_INSECURE".to_string()));
        assert!(!envs.contains(&"GRPC_TLS_CA".to_string()));
        assert!(pod.volumes.is_none());
    }

    fn source_secret(data: &[(&str, &str)]) -> Secret {
        Secret {
            metadata: ObjectMeta {
                name: Some("minkgw-grpc-tls".into()),
                namespace: Some("minkgw".into()),
                ..Default::default()
            },
            type_: Some("Opaque".into()),
            data: Some(
                data.iter()
                    .map(|(k, v)| {
                        (
                            k.to_string(),
                            k8s_openapi::ByteString(v.as_bytes().to_vec()),
                        )
                    })
                    .collect(),
            ),
            ..Default::default()
        }
    }

    #[test]
    fn tls_secret_copy_carries_only_the_stream_material_and_is_owned_by_the_gateway() {
        let src = source_secret(&[
            ("ca.crt", "CA"),
            ("tls.crt", "CERT"),
            ("tls.key", "KEY"),
            ("unrelated", "x"),
        ]);
        let copy = desired_tls_secret(&gw(), &src).unwrap();
        assert_eq!(
            copy.metadata.name.as_deref(),
            Some("minkgw-same-namespace-uid123"),
            "same name as the Deployment it feeds"
        );
        assert_eq!(
            copy.metadata.namespace.as_deref(),
            Some("infra"),
            "lives where the dataplane pods run"
        );
        assert_eq!(copy.metadata.owner_references.unwrap()[0].uid, "uid-123");
        assert_eq!(copy.type_.as_deref(), Some("kubernetes.io/tls"));
        let data = copy.data.unwrap();
        assert_eq!(
            data.len(),
            3,
            "unrelated keys are not spread into other namespaces"
        );
        assert_eq!(data["tls.key"].0, b"KEY");
        assert_eq!(copy.metadata.labels.unwrap()[LABEL_COMPONENT], "dataplane");
    }

    #[test]
    fn tls_secret_copy_refuses_a_source_missing_a_key() {
        let src = source_secret(&[("ca.crt", "CA"), ("tls.crt", "CERT")]);
        let err = desired_tls_secret(&gw(), &src).unwrap_err().to_string();
        assert_eq!(
            err,
            "gRPC TLS Secret minkgw/minkgw-grpc-tls has no `tls.key` key"
        );
    }

    #[test]
    fn only_the_configured_secret_in_the_controller_namespace_is_the_tls_source() {
        let t = tpl();
        assert!(t.is_grpc_tls_source("minkgw", "minkgw-grpc-tls"));
        assert!(
            !t.is_grpc_tls_source("infra", "minkgw-grpc-tls"),
            "a same-named Secret elsewhere is not ours"
        );
        assert!(!t.is_grpc_tls_source("minkgw", "other"));
        let mut plain = tpl();
        plain.grpc_tls_secret = None;
        assert!(!plain.is_grpc_tls_source("minkgw", "minkgw-grpc-tls"));
    }

    #[test]
    fn pdb_keeps_one_pod_when_replicated() {
        let pdb = desired_pdb(&gw(), &tpl()).unwrap();
        let spec = pdb.spec.unwrap();
        assert_eq!(spec.max_unavailable, Some(IntOrString::Int(1)));
        assert_eq!(spec.min_available, None);

        let mut t = tpl();
        t.replicas = 1;
        let pdb = desired_pdb(&gw(), &t).unwrap();
        let spec = pdb.spec.unwrap();
        assert_eq!(spec.min_available, Some(IntOrString::Int(0)));
        assert_eq!(spec.max_unavailable, None);
    }

    #[test]
    fn explicit_threads_and_access_log_reach_the_pod_env() {
        let mut t = tpl();
        t.threads = Some(8);
        t.access_log = true;
        let dep = desired_deployment(&gw(), &t);
        let envs: BTreeMap<String, String> = dep.spec.unwrap().template.spec.unwrap().containers[0]
            .env
            .clone()
            .unwrap()
            .into_iter()
            .map(|e| (e.name, e.value.unwrap_or_default()))
            .collect();
        assert_eq!(envs["DATAPLANE_THREADS"], "8");
        assert_eq!(envs["MINKGW_ACCESS_LOG"], "true");
    }

    fn pod_env(dep: Deployment) -> BTreeMap<String, String> {
        dep.spec.unwrap().template.spec.unwrap().containers[0]
            .env
            .clone()
            .unwrap()
            .into_iter()
            .map(|e| (e.name, e.value.unwrap_or_default()))
            .collect()
    }

    #[test]
    fn tracing_reaches_the_pod_env_only_when_an_endpoint_is_set() {
        let off = pod_env(desired_deployment(&gw(), &tpl()));
        assert!(
            off.keys().all(|k| !k.starts_with("OTEL_")),
            "no OTEL_* without an endpoint: {off:?}"
        );

        let mut t = tpl();
        t.tracing = Some(TracingTemplate {
            endpoint: "http://otel-collector.observability:4317".into(),
            sampler: Some("parentbased_traceidratio".into()),
            sampler_arg: Some("0.1".into()),
        });
        let on = pod_env(desired_deployment(&gw(), &t));
        assert_eq!(
            on["OTEL_EXPORTER_OTLP_ENDPOINT"],
            "http://otel-collector.observability:4317"
        );
        assert_eq!(on["OTEL_SERVICE_NAME"], "minkgw-dataplane");
        assert_eq!(
            on["OTEL_RESOURCE_ATTRIBUTES"],
            "k8s.namespace.name=infra,gateway.name=same-namespace"
        );
        assert_eq!(on["OTEL_TRACES_SAMPLER"], "parentbased_traceidratio");
        assert_eq!(on["OTEL_TRACES_SAMPLER_ARG"], "0.1");

        t.tracing.as_mut().unwrap().sampler = None;
        t.tracing.as_mut().unwrap().sampler_arg = None;
        let defaults = pod_env(desired_deployment(&gw(), &t));
        assert!(
            !defaults.contains_key("OTEL_TRACES_SAMPLER"),
            "the dataplane's default sampler applies"
        );
        assert!(!defaults.contains_key("OTEL_TRACES_SAMPLER_ARG"));
    }

    #[test]
    fn chart_booleans_parse_like_kubernetes() {
        for v in ["true", "True", "1", "yes", "on", " true "] {
            assert!(parse_bool(v), "{v}");
        }
        for v in ["false", "0", "no", "off", "", "nonsense"] {
            assert!(!parse_bool(v), "{v}");
        }
    }

    #[test]
    fn address_is_withheld_until_the_service_has_a_ready_endpoint() {
        use crate::store::{ConfigStore, ServiceKey};
        let store = ConfigStore::new();
        let svc = Service {
            metadata: ObjectMeta {
                name: Some("minkgw-gw-abcdef12".into()),
                namespace: Some("infra".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(
            !service_has_ready_endpoints(&store, &svc),
            "no EndpointSlice seen yet"
        );
        // A slice with zero ready addresses (pod still starting) is not enough.
        store.endpoints.insert(
            ServiceKey {
                namespace: "infra".into(),
                name: "minkgw-gw-abcdef12".into(),
                port: 443,
            },
            vec![],
        );
        assert!(!service_has_ready_endpoints(&store, &svc));
        store.endpoints.insert(
            ServiceKey {
                namespace: "infra".into(),
                name: "minkgw-gw-abcdef12".into(),
                port: 443,
            },
            vec![minkgw_types::BackendEndpoint {
                address: "10.42.0.9".into(),
                port: 443,
            }],
        );
        assert!(service_has_ready_endpoints(&store, &svc));
        // Another Service's endpoints do not count.
        let other = Service {
            metadata: ObjectMeta {
                name: Some("minkgw-other-00000000".into()),
                namespace: Some("infra".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(!service_has_ready_endpoints(&store, &other));
    }

    #[test]
    fn probe_target_uses_cluster_ip_and_first_port() {
        use k8s_openapi::api::core::v1::ServiceSpec;
        let mut svc = Service {
            spec: Some(ServiceSpec {
                cluster_ip: Some("10.43.0.5".into()),
                ports: Some(vec![
                    ServicePort {
                        port: 8883,
                        ..Default::default()
                    },
                    ServicePort {
                        port: 443,
                        ..Default::default()
                    },
                ]),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(probe_target(&svc), Some("10.43.0.5:8883".parse().unwrap()));
        svc.spec.as_mut().unwrap().cluster_ip = Some("None".into());
        assert_eq!(probe_target(&svc), None, "headless Services are not probed");
        svc.spec.as_mut().unwrap().cluster_ip = None;
        assert_eq!(probe_target(&svc), None, "no ClusterIP allocated yet");
        svc.spec = None;
        assert_eq!(probe_target(&svc), None);
    }

    #[tokio::test]
    async fn tcp_reachable_distinguishes_listening_refused_and_blackholed() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open = listener.local_addr().unwrap();
        let t = std::time::Duration::from_millis(500);
        assert!(tcp_reachable(open, t).await);
        drop(listener);
        // Nothing listening → refused → not reachable.
        assert!(!tcp_reachable(open, t).await);
        // A non-routable address behaves like a not-yet-programmed ClusterIP:
        // the SYN is never answered and the probe times out.
        let blackhole: std::net::SocketAddr = "10.255.255.1:9".parse().unwrap();
        let started = std::time::Instant::now();
        assert!(!tcp_reachable(blackhole, std::time::Duration::from_millis(300)).await);
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn addresses_changed_detects_appearance_and_value_changes() {
        let none: Vec<GatewayAddress> = vec![];
        assert!(!addresses_changed(&none, &[]));
        assert!(addresses_changed(
            &none,
            &[("IPAddress".into(), "10.43.0.5".into())]
        ));
        let current = vec![GatewayAddress {
            type_: Some("IPAddress".into()),
            value: "10.43.0.5".into(),
        }];
        assert!(!addresses_changed(
            &current,
            &[("IPAddress".into(), "10.43.0.5".into())]
        ));
        assert!(addresses_changed(
            &current,
            &[("IPAddress".into(), "10.43.0.6".into())]
        ));
        assert!(addresses_changed(&current, &[]));
        // Untyped current addresses default to IPAddress.
        let untyped = vec![GatewayAddress {
            type_: None,
            value: "10.43.0.5".into(),
        }];
        assert!(!addresses_changed(
            &untyped,
            &[("IPAddress".into(), "10.43.0.5".into())]
        ));
    }

    #[test]
    fn object_names_stay_dns_labels_and_change_with_the_gateway_uid() {
        assert_eq!(
            object_name("gw", "3f9c2d1e-aaaa-bbbb-cccc-000000000000"),
            "minkgw-gw-3f9c2d1e"
        );
        // A recreated Gateway (new UID) gets new object names: no clash with
        // stale Endpoints of the previous incarnation.
        assert_ne!(object_name("gw", "uid-one"), object_name("gw", "uid-two"));
        let long = "a".repeat(80);
        let n = object_name(&long, "0123456789abcdef");
        assert!(n.len() <= 63, "{n}");
        assert!(n.starts_with("minkgw-aaaa"));
        assert!(n.ends_with("-01234567"));
        assert_eq!(n, object_name(&long, "0123456789abcdef"), "stable");
        assert_eq!(object_name("gw", ""), "minkgw-gw-nouid");
    }

    #[test]
    fn addresses_prefer_load_balancer_ingress_then_cluster_ip() {
        use k8s_openapi::api::core::v1::{LoadBalancerIngress, LoadBalancerStatus, ServiceStatus};
        let mut svc = desired_service(&gw(), &tpl());
        svc.spec.as_mut().unwrap().cluster_ip = Some("10.43.0.7".into());
        assert!(load_balancer_pending(&svc));
        let addrs = addresses_from_service(&svc);
        assert_eq!(addrs.len(), 1);
        assert_eq!(addrs[0].value, "10.43.0.7");
        assert_eq!(addrs[0].type_.as_deref(), Some("IPAddress"));

        svc.status = Some(ServiceStatus {
            load_balancer: Some(LoadBalancerStatus {
                ingress: Some(vec![
                    LoadBalancerIngress {
                        ip: Some("203.0.113.9".into()),
                        ..Default::default()
                    },
                    LoadBalancerIngress {
                        hostname: Some("lb.example.net".into()),
                        ..Default::default()
                    },
                ]),
            }),
            ..Default::default()
        });
        assert!(!load_balancer_pending(&svc));
        let addrs = addresses_from_service(&svc);
        assert_eq!(addrs.len(), 2);
        assert_eq!(addrs[0].value, "203.0.113.9");
        assert_eq!(addrs[1].type_.as_deref(), Some("Hostname"));

        // ClusterIP services are never "pending".
        svc.spec.as_mut().unwrap().type_ = Some("ClusterIP".into());
        assert!(!load_balancer_pending(&svc));
    }

    fn is_valid_k8s_label_value(v: &str) -> bool {
        if v.is_empty() {
            return true;
        }
        if v.len() > 63 {
            return false;
        }
        let bytes = v.as_bytes();
        bytes.first().is_some_and(u8::is_ascii_alphanumeric)
            && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
            && bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    }

    fn is_valid_rfc1035_label(v: &str) -> bool {
        if v.is_empty() || v.len() > 63 {
            return false;
        }
        let bytes = v.as_bytes();
        bytes.first().is_some_and(|b| b.is_ascii_lowercase())
            && bytes
                .last()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && bytes
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    }

    fn is_valid_rfc1123_subdomain(v: &str) -> bool {
        if v.is_empty() || v.len() > 253 {
            return false;
        }
        v.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .as_bytes()
                    .first()
                    .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                && label
                    .as_bytes()
                    .last()
                    .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                && label
                    .as_bytes()
                    .iter()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        })
    }

    #[test]
    fn label_gateway_name_keeps_short_names_and_uses_disjoint_encoded_format_over_63_chars() {
        let exact_63 = "a".repeat(63);
        assert_eq!(label_gateway_name(&exact_63), exact_63);
        assert!(!is_encoded_gateway_label(&exact_63));

        let name_64_a = format!("{}a", "x".repeat(63));
        let name_64_b = format!("{}b", "x".repeat(63));
        let label_a = label_gateway_name(&name_64_a);
        let label_b = label_gateway_name(&name_64_b);
        assert!(
            is_valid_k8s_label_value(&label_a),
            "invalid label: {label_a}"
        );
        assert!(
            is_valid_k8s_label_value(&label_b),
            "invalid label: {label_b}"
        );
        assert!(
            is_encoded_gateway_label(&label_a),
            "encoded label must contain '_': {label_a}"
        );
        assert!(
            is_encoded_gateway_label(&label_b),
            "encoded label must contain '_': {label_b}"
        );
        assert_ne!(
            label_a, label_b,
            "names differing after char 63 must not collide"
        );
        assert_eq!(
            label_a,
            label_gateway_name(&name_64_a),
            "deterministic across calls"
        );

        // Encoded format uses `_` which is forbidden in Gateway names, so a literal
        // short Gateway using `-` in the same position has a distinct selector.
        let lookalike_short = label_a.replace('_', "-");
        assert!(lookalike_short.len() <= 63);
        assert_ne!(
            label_gateway_name(&lookalike_short),
            label_a,
            "encoded long-name selector must remain disjoint from any literal short Gateway name"
        );

        // Prefix ending in punctuation right at the truncation boundary still yields a valid label.
        let punctuated = format!("{}-.{}", "a".repeat(45), "b".repeat(30));
        let label_p = label_gateway_name(&punctuated);
        assert!(
            is_valid_k8s_label_value(&label_p),
            "invalid label: {label_p}"
        );
        assert!(is_encoded_gateway_label(&label_p));
        assert!(
            !label_p.contains("-_") && !label_p.contains("._"),
            "trailing punctuation trimmed before '_': {label_p}"
        );
    }

    #[test]
    fn max_length_253_char_gateway_name_produces_valid_k8s_objects() {
        // 253-char DNS subdomain with dots and dashes (mirrors GatewayNameMaximumLength).
        let label63 = format!("{}a", "g".repeat(62));
        let max_name = format!("{label63}.{label63}.{label63}.{}", "z".repeat(61));
        assert_eq!(max_name.len(), 253);

        let mut g = gw();
        g.name = max_name.clone();
        let mut t = tpl();
        t.tracing = Some(TracingTemplate {
            endpoint: "http://otel:4317".into(),
            sampler: None,
            sampler_arg: None,
        });

        let svc = desired_service(&g, &t);
        let dep = desired_deployment(&g, &t);
        let pdb = desired_pdb(&g, &t).unwrap();
        let src = source_secret(&[("ca.crt", "CA"), ("tls.crt", "CERT"), ("tls.key", "KEY")]);
        let secret = desired_tls_secret(&g, &src).unwrap();

        let expected_label = label_gateway_name(&max_name);
        assert!(is_valid_k8s_label_value(&expected_label));
        assert!(is_encoded_gateway_label(&expected_label));

        let svc_name = svc.metadata.name.as_deref().unwrap();
        assert!(
            is_valid_rfc1035_label(svc_name),
            "Service metadata.name must be a valid RFC 1035 DNS label: {svc_name}"
        );
        for (kind, meta) in [
            ("Deployment", &dep.metadata),
            ("PDB", &pdb.metadata),
            ("Secret", &secret.metadata),
        ] {
            let name = meta.name.as_deref().unwrap();
            assert!(
                name.len() <= 63 && is_valid_rfc1123_subdomain(name),
                "{kind} metadata.name must be a valid RFC 1123 subdomain <= 63 chars: {name}"
            );
        }

        for (kind, meta) in [
            ("Service", &svc.metadata),
            ("Deployment", &dep.metadata),
            ("PDB", &pdb.metadata),
            ("Secret", &secret.metadata),
        ] {
            let owner = &meta.owner_references.as_ref().unwrap()[0];
            assert_eq!(
                owner.name, max_name,
                "{kind} ownerReference.name must retain full untruncated Gateway name"
            );
            let labels = meta.labels.as_ref().unwrap();
            for (k, v) in labels {
                assert!(
                    is_valid_k8s_label_value(v),
                    "{kind} label {k}={v} must be a valid K8s label value"
                );
            }
            assert_eq!(labels[LABEL_GATEWAY_NAME], expected_label);
            assert_eq!(labels[LABEL_GATEWAY_API_NAME], expected_label);
        }

        // Selectors match pod template labels and stay valid.
        let dep_spec = dep.spec.as_ref().unwrap();
        let pod_labels = dep_spec
            .template
            .metadata
            .as_ref()
            .unwrap()
            .labels
            .as_ref()
            .unwrap();
        for (k, v) in pod_labels {
            assert!(
                is_valid_k8s_label_value(v),
                "pod label {k}={v} must be valid"
            );
        }
        for (k, v) in dep_spec.selector.match_labels.as_ref().unwrap() {
            assert_eq!(pod_labels.get(k), Some(v));
        }
        for (k, v) in svc.spec.as_ref().unwrap().selector.as_ref().unwrap() {
            assert_eq!(pod_labels.get(k), Some(v));
        }
        for (k, v) in pdb
            .spec
            .as_ref()
            .unwrap()
            .selector
            .as_ref()
            .unwrap()
            .match_labels
            .as_ref()
            .unwrap()
        {
            assert_eq!(pod_labels.get(k), Some(v));
        }

        // Dataplane env vars retain the full untruncated Gateway name so gRPC
        // ConfigRequest and compiler::scope_config match the Gateway object.
        let envs = pod_env(dep);
        assert_eq!(envs["GATEWAY_NAME"], max_name);
        assert_eq!(
            envs["OTEL_RESOURCE_ATTRIBUTES"],
            format!("k8s.namespace.name=infra,gateway.name={max_name}")
        );
    }

    #[test]
    fn dotted_gateway_upgrade_preserves_existing_secret_deployment_pdb_names_and_sanitizes_service()
    {
        // Earlier versions could already have created the Secret, Deployment, and PDB
        // for a dotted Gateway (e.g. `api.prod.example`) before the Service failed
        // RFC 1035 validation. Upgrading must reuse the existing Secret/Deployment/PDB
        // names (no duplicates) while giving the Service a valid RFC 1035 name.
        let mut g = gw();
        g.name = "api.prod.example".into();
        let t = tpl();

        let dep = desired_deployment(&g, &t);
        let pdb = desired_pdb(&g, &t).unwrap();
        let src = source_secret(&[("ca.crt", "CA"), ("tls.crt", "CERT"), ("tls.key", "KEY")]);
        let secret = desired_tls_secret(&g, &src).unwrap();
        let svc = desired_service(&g, &t);

        let expected_existing_name = "minkgw-api.prod.example-uid123";
        assert_eq!(
            secret.metadata.name.as_deref(),
            Some(expected_existing_name)
        );
        assert_eq!(dep.metadata.name.as_deref(), Some(expected_existing_name));
        assert_eq!(pdb.metadata.name.as_deref(), Some(expected_existing_name));
        assert!(is_valid_rfc1123_subdomain(expected_existing_name));

        // Deployment mounts the same preserved TLS Secret name.
        let volumes = dep
            .spec
            .as_ref()
            .unwrap()
            .template
            .spec
            .as_ref()
            .unwrap()
            .volumes
            .as_ref()
            .unwrap();
        assert_eq!(
            volumes[0].secret.as_ref().unwrap().secret_name.as_deref(),
            Some(expected_existing_name)
        );

        // Service name replaces dots with dashes and selects the exact same pods.
        let svc_name = svc.metadata.name.as_deref().unwrap();
        assert_eq!(svc_name, "minkgw-api-prod-example-uid123");
        assert!(is_valid_rfc1035_label(svc_name));
        assert_eq!(
            svc.spec.as_ref().unwrap().selector,
            dep.spec.as_ref().unwrap().selector.match_labels
        );
    }

    #[test]
    fn desired_deployment_sets_stale_config_grace_secs_default_and_override() {
        let g = gw();
        let dep_default = desired_deployment(&g, &tpl());
        assert_eq!(
            pod_env(dep_default)
                .get("MINKGW_STALE_CONFIG_GRACE_SECS")
                .map(String::as_str),
            Some("0"),
            "default stale-config grace must be 0 (unbounded)"
        );

        let mut custom = tpl();
        custom.stale_config_grace_secs = 300;
        let dep_custom = desired_deployment(&g, &custom);
        assert_eq!(
            pod_env(dep_custom)
                .get("MINKGW_STALE_CONFIG_GRACE_SECS")
                .map(String::as_str),
            Some("300")
        );

        assert_eq!(parse_stale_config_grace_secs(None), 0);
        assert_eq!(parse_stale_config_grace_secs(Some("")), 0);
        assert_eq!(parse_stale_config_grace_secs(Some("180")), 180);
        assert_eq!(parse_stale_config_grace_secs(Some("bad")), 0);
    }

    #[test]
    fn desired_deployment_sets_prestop_sleep_drain_and_grace_period() {
        let dep = desired_deployment(&gw(), &tpl());
        let envs = pod_env(dep.clone());
        assert_eq!(
            envs.get("MINKGW_DRAIN_SECONDS").map(String::as_str),
            Some("25")
        );

        let pod = dep.spec.unwrap().template.spec.unwrap();
        assert_eq!(pod.termination_grace_period_seconds, Some(35));
        let pre_stop = pod.containers[0]
            .lifecycle
            .as_ref()
            .and_then(|l| l.pre_stop.as_ref())
            .and_then(|h| h.sleep.as_ref());
        assert_eq!(pre_stop.map(|s| s.seconds), Some(5));

        let mut custom = tpl();
        custom.pre_stop_seconds = 12;
        custom.drain_seconds = 40;
        let custom_dep = desired_deployment(&gw(), &custom);
        let custom_envs = pod_env(custom_dep.clone());
        assert_eq!(
            custom_envs.get("MINKGW_DRAIN_SECONDS").map(String::as_str),
            Some("40")
        );
        let custom_pod = custom_dep.spec.unwrap().template.spec.unwrap();
        assert_eq!(custom_pod.termination_grace_period_seconds, Some(57));
        assert_eq!(
            custom_pod.containers[0]
                .lifecycle
                .as_ref()
                .and_then(|l| l.pre_stop.as_ref())
                .and_then(|h| h.sleep.as_ref())
                .map(|s| s.seconds),
            Some(12)
        );

        let mut no_hook = tpl();
        no_hook.pre_stop_seconds = 0;
        no_hook.drain_seconds = 15;
        let no_hook_dep = desired_deployment(&gw(), &no_hook);
        let no_hook_pod = no_hook_dep.spec.clone().unwrap().template.spec.unwrap();
        assert_eq!(no_hook_pod.termination_grace_period_seconds, Some(20));
        assert!(no_hook_pod.containers[0].lifecycle.is_none());
        let rendered = serde_json::to_value(&no_hook_dep).unwrap();
        assert!(
            rendered["spec"]["template"]["spec"]["containers"][0]
                .get("lifecycle")
                .is_none(),
            "preStopSeconds=0 must omit lifecycle completely from serialized JSON"
        );

        let mut clamped = tpl();
        clamped.pre_stop_seconds = u64::MAX;
        clamped.drain_seconds = 10;
        let clamped_dep = desired_deployment(&gw(), &clamped);
        let clamped_pod = clamped_dep.spec.unwrap().template.spec.unwrap();
        assert_eq!(clamped_pod.termination_grace_period_seconds, Some(i64::MAX));
        assert_eq!(
            clamped_pod.containers[0]
                .lifecycle
                .as_ref()
                .and_then(|l| l.pre_stop.as_ref())
                .and_then(|h| h.sleep.as_ref())
                .map(|s| s.seconds),
            Some(i64::MAX)
        );
    }

    #[test]
    fn desired_pdb_uses_max_unavailable_when_replicated_and_respects_disable() {
        let pdb = desired_pdb(&gw(), &tpl()).unwrap();
        let spec = pdb.spec.unwrap();
        assert_eq!(spec.max_unavailable, Some(IntOrString::Int(1)));
        assert_eq!(spec.min_available, None);

        let mut pct = tpl();
        pct.replicas = 4;
        pct.pdb_max_unavailable = IntOrString::String("25%".into());
        let pdb_pct = desired_pdb(&gw(), &pct).unwrap().spec.unwrap();
        assert_eq!(
            pdb_pct.max_unavailable,
            Some(IntOrString::String("25%".into()))
        );
        assert_eq!(pdb_pct.min_available, None);

        let mut two = tpl();
        two.replicas = 5;
        two.pdb_max_unavailable = IntOrString::Int(2);
        let pdb_two = desired_pdb(&gw(), &two).unwrap().spec.unwrap();
        assert_eq!(pdb_two.max_unavailable, Some(IntOrString::Int(2)));
        assert_eq!(pdb_two.min_available, None);

        let mut single = tpl();
        single.replicas = 1;
        let pdb_single = desired_pdb(&gw(), &single).unwrap().spec.unwrap();
        assert_eq!(pdb_single.min_available, Some(IntOrString::Int(0)));
        assert_eq!(pdb_single.max_unavailable, None);

        let mut disabled = tpl();
        disabled.pdb_enabled = false;
        assert!(desired_pdb(&gw(), &disabled).is_none());
    }

    #[test]
    fn desired_deployment_sets_topology_spread_and_placement_knobs() {
        let g = gw();
        let expected_selector = LabelSelector {
            match_labels: Some(pod_selector(&g)),
            ..Default::default()
        };

        let def_pod = desired_deployment(&g, &tpl())
            .spec
            .unwrap()
            .template
            .spec
            .unwrap();
        let spread = def_pod.topology_spread_constraints.unwrap();
        assert_eq!(spread.len(), 2);
        assert_eq!(spread[0].topology_key, "topology.kubernetes.io/zone");
        assert_eq!(spread[0].max_skew, 1);
        assert_eq!(spread[0].when_unsatisfiable, "ScheduleAnyway");
        assert_eq!(spread[0].label_selector, Some(expected_selector.clone()));
        assert_eq!(spread[1].topology_key, "kubernetes.io/hostname");
        assert_eq!(spread[1].max_skew, 1);
        assert_eq!(spread[1].when_unsatisfiable, "ScheduleAnyway");
        assert_eq!(spread[1].label_selector, Some(expected_selector.clone()));
        assert!(def_pod.node_selector.is_none());
        assert!(def_pod.tolerations.is_none());
        assert!(def_pod.priority_class_name.is_none());

        let mut strict = tpl();
        strict.topology_spread = TopologySpreadMode::Default {
            when_unsatisfiable: "DoNotSchedule".into(),
        };
        let strict_spread = desired_deployment(&g, &strict)
            .spec
            .unwrap()
            .template
            .spec
            .unwrap()
            .topology_spread_constraints
            .unwrap();
        assert!(
            strict_spread
                .iter()
                .all(|c| c.when_unsatisfiable == "DoNotSchedule")
        );

        let mut disabled = tpl();
        disabled.topology_spread = TopologySpreadMode::Disabled;
        let disabled_pod = desired_deployment(&g, &disabled)
            .spec
            .unwrap()
            .template
            .spec
            .unwrap();
        assert!(disabled_pod.topology_spread_constraints.is_none());

        let custom_sel = LabelSelector {
            match_labels: Some(BTreeMap::from([("custom".into(), "true".into())])),
            ..Default::default()
        };
        let mut custom = tpl();
        custom.topology_spread = TopologySpreadMode::Custom(vec![
            TopologySpreadConstraint {
                max_skew: 2,
                topology_key: "topology.kubernetes.io/zone".into(),
                when_unsatisfiable: "DoNotSchedule".into(),
                label_selector: None,
                ..Default::default()
            },
            TopologySpreadConstraint {
                max_skew: 1,
                topology_key: "rack".into(),
                when_unsatisfiable: "ScheduleAnyway".into(),
                label_selector: Some(custom_sel.clone()),
                ..Default::default()
            },
        ]);
        custom.node_selector = BTreeMap::from([("workload".into(), "ingress".into())]);
        custom.tolerations = vec![Toleration {
            key: Some("dedicated".into()),
            operator: Some("Equal".into()),
            value: Some("ingress".into()),
            effect: Some("NoSchedule".into()),
            ..Default::default()
        }];
        custom.priority_class_name = Some("system-cluster-critical".into());

        let custom_pod = desired_deployment(&g, &custom)
            .spec
            .unwrap()
            .template
            .spec
            .unwrap();
        let custom_spread = custom_pod.topology_spread_constraints.unwrap();
        assert_eq!(custom_spread.len(), 2);
        assert_eq!(custom_spread[0].label_selector, Some(expected_selector));
        assert_eq!(custom_spread[1].label_selector, Some(custom_sel));
        assert_eq!(
            custom_pod.node_selector,
            Some(BTreeMap::from([("workload".into(), "ingress".into())]))
        );
        assert_eq!(custom_pod.tolerations.as_ref().map(Vec::len), Some(1));
        assert_eq!(
            custom_pod.priority_class_name.as_deref(),
            Some("system-cluster-critical")
        );
    }

    #[test]
    fn phase2_env_parsers_validate_and_fall_back_safely() {
        assert_eq!(
            parse_u64_with_default("MINKGW_DATAPLANE_PRE_STOP_SECONDS", None, 5),
            5
        );
        assert_eq!(
            parse_u64_with_default("MINKGW_DATAPLANE_PRE_STOP_SECONDS", Some("0"), 5),
            0
        );
        assert_eq!(
            parse_u64_with_default("MINKGW_DATAPLANE_PRE_STOP_SECONDS", Some("bad"), 5),
            5
        );
        assert_eq!(
            parse_u64_with_default("MINKGW_DATAPLANE_DRAIN_SECONDS", Some(" 30 "), 25),
            30
        );

        assert!(parse_bool_with_default("FLAG", None, true));
        assert!(!parse_bool_with_default("FLAG", Some("false"), true));
        assert!(!parse_bool_with_default("FLAG", Some("0"), true));
        assert!(parse_bool_with_default("FLAG", Some("yes"), false));
        assert!(parse_bool_with_default("FLAG", Some("bogus"), true));

        assert_eq!(parse_pdb_max_unavailable(None), IntOrString::Int(1));
        assert_eq!(parse_pdb_max_unavailable(Some("")), IntOrString::Int(1));
        assert_eq!(parse_pdb_max_unavailable(Some("2")), IntOrString::Int(2));
        assert_eq!(
            parse_pdb_max_unavailable(Some("25%")),
            IntOrString::String("25%".into())
        );
        assert_eq!(
            parse_pdb_max_unavailable(Some("100%")),
            IntOrString::String("100%".into())
        );
        assert_eq!(parse_pdb_max_unavailable(Some("0")), IntOrString::Int(1));
        assert_eq!(parse_pdb_max_unavailable(Some("-1")), IntOrString::Int(1));
        assert_eq!(parse_pdb_max_unavailable(Some("0%")), IntOrString::Int(1));
        assert_eq!(parse_pdb_max_unavailable(Some("101%")), IntOrString::Int(1));
        assert_eq!(parse_pdb_max_unavailable(Some("abc%")), IntOrString::Int(1));

        assert_eq!(
            parse_topology_spread(Some("false"), Some("DoNotSchedule"), Some("[{}]")),
            TopologySpreadMode::Disabled
        );
        assert_eq!(
            parse_topology_spread(None, Some("DoNotSchedule"), None),
            TopologySpreadMode::Default {
                when_unsatisfiable: "DoNotSchedule".into(),
            }
        );
        assert_eq!(
            parse_topology_spread(None, Some("BadPolicy"), None),
            TopologySpreadMode::Default {
                when_unsatisfiable: "ScheduleAnyway".into(),
            }
        );
        assert_eq!(
            parse_topology_spread(None, None, Some("not json")),
            TopologySpreadMode::Default {
                when_unsatisfiable: "ScheduleAnyway".into(),
            }
        );
        assert_eq!(
            parse_topology_spread(
                None,
                None,
                Some(r#"[{"maxSkew":0,"topologyKey":"k","whenUnsatisfiable":"ScheduleAnyway"}]"#)
            ),
            TopologySpreadMode::Default {
                when_unsatisfiable: "ScheduleAnyway".into(),
            }
        );
        assert_eq!(
            parse_topology_spread(
                None,
                None,
                Some(r#"[{"maxSkew":1,"topologyKey":"k","whenUnsatisfiable":"Invalid"}]"#)
            ),
            TopologySpreadMode::Default {
                when_unsatisfiable: "ScheduleAnyway".into(),
            }
        );
        match parse_topology_spread(
            None,
            None,
            Some(
                r#"[{"maxSkew":1,"topologyKey":"topology.kubernetes.io/zone","whenUnsatisfiable":"DoNotSchedule"}]"#,
            ),
        ) {
            TopologySpreadMode::Custom(v) => {
                assert_eq!(v.len(), 1);
                assert_eq!(v[0].topology_key, "topology.kubernetes.io/zone");
            }
            other => panic!("expected Custom topology spread, got {other:?}"),
        }

        assert_eq!(
            parse_node_selector(Some(r#"{"disk":"nvme"}"#)),
            BTreeMap::from([("disk".into(), "nvme".into())])
        );
        assert!(parse_node_selector(Some("not json")).is_empty());

        assert_eq!(
            parse_tolerations(Some(r#"[{"key":"dedicated","effect":"NoSchedule"}]"#)).len(),
            1
        );
        assert!(parse_tolerations(Some("not json")).is_empty());
    }

    #[tokio::test]
    async fn apply_manages_and_cleans_up_owned_pdb_when_disabled() {
        use kube::client::Body;
        use std::sync::{Arc, Mutex};

        let mut t = tpl();
        t.grpc_tls_secret = None;
        let g = gw();
        let pdb_name = object_name(&g.name, &g.uid);
        let mut svc_obj = desired_service(&g, &t);
        svc_obj.metadata.uid = Some("svc-uid-1".into());
        svc_obj.metadata.resource_version = Some("1".into());

        let controlled_pdb = |uid: &str, rv: &str| {
            let mut val = serde_json::to_value(desired_pdb(&g, &tpl()).unwrap()).unwrap();
            val["metadata"]["uid"] = serde_json::json!(uid);
            val["metadata"]["resourceVersion"] = serde_json::json!(rv);
            val
        };
        let foreign_pdb = |uid: &str, rv: &str| {
            serde_json::json!({
                "apiVersion": "policy/v1",
                "kind": "PodDisruptionBudget",
                "metadata": {
                    "name": pdb_name,
                    "namespace": "infra",
                    "uid": uid,
                    "resourceVersion": rv,
                    "ownerReferences": [{
                        "apiVersion": "v1",
                        "kind": "ConfigMap",
                        "name": "other",
                        "uid": "foreign-uid",
                        "controller": true
                    }]
                }
            })
        };

        #[derive(Clone, Debug)]
        enum PdbAction {
            Patch(serde_json::Value),
            Get,
            Delete(serde_json::Value),
        }

        #[derive(Clone, Debug, Default)]
        struct MockPdbState {
            live: Option<serde_json::Value>,
            next_delete_404: bool,
            mutate_after_next_get: Option<Option<serde_json::Value>>,
            bump_rv_on_every_get: bool,
            next_rv_counter: u64,
        }

        let actions = Arc::new(Mutex::new(Vec::<PdbAction>::new()));
        let state = Arc::new(Mutex::new(MockPdbState::default()));

        let actions_cb = Arc::clone(&actions);
        let state_cb = Arc::clone(&state);
        let expected_pdb_name = pdb_name.clone();
        let svc_json = serde_json::to_vec(&svc_obj).unwrap();

        let svc = tower::service_fn(move |req: http::Request<Body>| {
            let actions_cb = Arc::clone(&actions_cb);
            let state_cb = Arc::clone(&state_cb);
            let expected_pdb_name = expected_pdb_name.clone();
            let svc_json = svc_json.clone();
            async move {
                let method = req.method().clone();
                let path = req.uri().path().to_string();
                let body_bytes = req.into_body().collect_bytes().await.unwrap();

                if path.contains("/poddisruptionbudgets") {
                    if method == http::Method::PATCH {
                        let val: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
                        actions_cb
                            .lock()
                            .unwrap()
                            .push(PdbAction::Patch(val.clone()));
                        state_cb.lock().unwrap().live = Some(val);
                        return Ok::<_, std::convert::Infallible>(
                            http::Response::builder()
                                .status(200)
                                .header("content-type", "application/json")
                                .body(Body::from(body_bytes))
                                .unwrap(),
                        );
                    }
                    if method == http::Method::GET && path.ends_with(&expected_pdb_name) {
                        actions_cb.lock().unwrap().push(PdbAction::Get);
                        let mut guard = state_cb.lock().unwrap();
                        let current = guard.live.clone();
                        if let Some(replacement) = guard.mutate_after_next_get.take() {
                            guard.live = replacement;
                        } else if guard.bump_rv_on_every_get && guard.live.is_some() {
                            guard.next_rv_counter += 1;
                            let next_rv = format!("conflict-rv-{}", guard.next_rv_counter);
                            if let Some(ref mut live_obj) = guard.live {
                                live_obj["metadata"]["resourceVersion"] =
                                    serde_json::json!(next_rv);
                            }
                        }
                        return match current {
                            Some(obj) => Ok(http::Response::builder()
                                .status(200)
                                .header("content-type", "application/json")
                                .body(Body::from(serde_json::to_vec(&obj).unwrap()))
                                .unwrap()),
                            None => Ok(http::Response::builder()
                                .status(404)
                                .header("content-type", "application/json")
                                .body(Body::from(
                                    serde_json::to_vec(&serde_json::json!({
                                        "kind": "Status",
                                        "apiVersion": "v1",
                                        "status": "Failure",
                                        "reason": "NotFound",
                                        "code": 404
                                    }))
                                    .unwrap(),
                                ))
                                .unwrap()),
                        };
                    }
                    if method == http::Method::DELETE && path.ends_with(&expected_pdb_name) {
                        let dp_val: serde_json::Value = if body_bytes.is_empty() {
                            serde_json::json!({})
                        } else {
                            serde_json::from_slice(&body_bytes).unwrap()
                        };
                        actions_cb
                            .lock()
                            .unwrap()
                            .push(PdbAction::Delete(dp_val.clone()));

                        let mut guard = state_cb.lock().unwrap();
                        if guard.next_delete_404 {
                            guard.next_delete_404 = false;
                            guard.live = None;
                            return Ok(http::Response::builder()
                                .status(404)
                                .header("content-type", "application/json")
                                .body(Body::from(
                                    serde_json::to_vec(&serde_json::json!({
                                        "kind": "Status",
                                        "apiVersion": "v1",
                                        "status": "Failure",
                                        "reason": "NotFound",
                                        "code": 404
                                    }))
                                    .unwrap(),
                                ))
                                .unwrap());
                        }
                        let Some(ref live) = guard.live else {
                            return Ok(http::Response::builder()
                                .status(404)
                                .header("content-type", "application/json")
                                .body(Body::from(
                                    serde_json::to_vec(&serde_json::json!({
                                        "kind": "Status",
                                        "apiVersion": "v1",
                                        "status": "Failure",
                                        "reason": "NotFound",
                                        "code": 404
                                    }))
                                    .unwrap(),
                                ))
                                .unwrap());
                        };
                        let req_uid = dp_val
                            .pointer("/preconditions/uid")
                            .and_then(|v| v.as_str());
                        let req_rv = dp_val
                            .pointer("/preconditions/resourceVersion")
                            .and_then(|v| v.as_str());
                        let live_uid = live.pointer("/metadata/uid").and_then(|v| v.as_str());
                        let live_rv = live
                            .pointer("/metadata/resourceVersion")
                            .and_then(|v| v.as_str());
                        if req_uid.is_none()
                            || req_rv.is_none()
                            || req_uid != live_uid
                            || req_rv != live_rv
                        {
                            return Ok(http::Response::builder()
                                .status(409)
                                .header("content-type", "application/json")
                                .body(Body::from(
                                    serde_json::to_vec(&serde_json::json!({
                                        "kind": "Status",
                                        "apiVersion": "v1",
                                        "status": "Failure",
                                        "message": "precondition mismatch on PDB delete",
                                        "reason": "Conflict",
                                        "code": 409
                                    }))
                                    .unwrap(),
                                ))
                                .unwrap());
                        }
                        guard.live = None;
                        return Ok(http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                serde_json::to_vec(&serde_json::json!({
                                    "kind": "Status",
                                    "apiVersion": "v1",
                                    "status": "Success"
                                }))
                                .unwrap(),
                            ))
                            .unwrap());
                    }
                }

                if path.contains("/horizontalpodautoscalers") {
                    return Ok(http::Response::builder()
                        .status(404)
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&serde_json::json!({
                                "kind": "Status",
                                "apiVersion": "v1",
                                "status": "Failure",
                                "reason": "NotFound",
                                "code": 404
                            }))
                            .unwrap(),
                        ))
                        .unwrap());
                }

                if path.contains("/services") {
                    return Ok(http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(svc_json))
                        .unwrap());
                }

                // Deployments PATCH
                Ok(http::Response::builder()
                    .status(200)
                    .header("content-type", "application/json")
                    .body(Body::from(body_bytes.to_vec()))
                    .unwrap())
            }
        });

        let client = kube::Client::new(svc, "infra");

        // 1. pdb_enabled = true patches maxUnavailable: 1 and no minAvailable.
        apply(&client, &g, &t).await.unwrap();
        {
            let recorded = actions.lock().unwrap();
            assert_eq!(recorded.len(), 1);
            match &recorded[0] {
                PdbAction::Patch(val) => {
                    assert_eq!(val["spec"]["maxUnavailable"], serde_json::json!(1));
                    assert!(val["spec"].get("minAvailable").is_none());
                }
                other => panic!("expected PDB patch, got {other:?}"),
            }
        }
        actions.lock().unwrap().clear();

        // 2. pdb_enabled = false with controlled PDB deletes it with UID + RV preconditions.
        t.pdb_enabled = false;
        state.lock().unwrap().live = Some(controlled_pdb("pdb-uid-1", "10"));
        apply(&client, &g, &t).await.unwrap();
        {
            let recorded = actions.lock().unwrap();
            assert_eq!(recorded.len(), 2);
            assert!(matches!(recorded[0], PdbAction::Get));
            match &recorded[1] {
                PdbAction::Delete(dp) => {
                    assert_eq!(
                        dp["preconditions"],
                        serde_json::json!({"uid": "pdb-uid-1", "resourceVersion": "10"})
                    );
                }
                other => panic!("expected PDB delete, got {other:?}"),
            }
            assert!(state.lock().unwrap().live.is_none());
        }
        actions.lock().unwrap().clear();

        // 3. pdb_enabled = false when DELETE races 404 still sends preconditions and succeeds.
        {
            let mut st = state.lock().unwrap();
            st.live = Some(controlled_pdb("pdb-uid-1", "10"));
            st.next_delete_404 = true;
        }
        apply(&client, &g, &t).await.unwrap();
        {
            let recorded = actions.lock().unwrap();
            assert_eq!(recorded.len(), 2);
            assert!(matches!(recorded[0], PdbAction::Get));
            match &recorded[1] {
                PdbAction::Delete(dp) => {
                    assert_eq!(
                        dp["preconditions"],
                        serde_json::json!({"uid": "pdb-uid-1", "resourceVersion": "10"})
                    );
                }
                other => panic!("expected PDB delete, got {other:?}"),
            }
        }
        actions.lock().unwrap().clear();

        // 4. Foreign owner and non-controlling / mismatched-apiVersion Gateway refs are not deleted.
        let non_ctrl_false = {
            let mut obj = controlled_pdb("pdb-uid-nonctrl-1", "1");
            obj["metadata"]["ownerReferences"][0]["controller"] = serde_json::json!(false);
            obj
        };
        let non_ctrl_omitted = {
            let mut obj = controlled_pdb("pdb-uid-nonctrl-2", "2");
            obj["metadata"]["ownerReferences"][0]
                .as_object_mut()
                .unwrap()
                .remove("controller");
            obj
        };
        let wrong_api_version = {
            let mut obj = controlled_pdb("pdb-uid-wrongapi", "3");
            obj["metadata"]["ownerReferences"][0]["apiVersion"] =
                serde_json::json!("example.com/v1");
            obj
        };
        for preserved in [
            foreign_pdb("pdb-uid-foreign", "9"),
            non_ctrl_false,
            non_ctrl_omitted,
            wrong_api_version,
        ] {
            state.lock().unwrap().live = Some(preserved.clone());
            apply(&client, &g, &t).await.unwrap();
            let recorded = actions.lock().unwrap();
            assert!(
                matches!(recorded.as_slice(), [PdbAction::Get]),
                "unexpected actions for unowned/non-controlled PDB: {recorded:?}"
            );
            drop(recorded);
            assert_eq!(state.lock().unwrap().live.as_ref(), Some(&preserved));
            actions.lock().unwrap().clear();
        }

        // 5. Replacement race: controlled PDB is replaced by a foreign PDB between GET and DELETE.
        //    First DELETE carries original UID+RV, fails 409, re-reads foreign owner, and stops.
        let replacement = foreign_pdb("pdb-uid-2", "11");
        {
            let mut st = state.lock().unwrap();
            st.live = Some(controlled_pdb("pdb-uid-1", "10"));
            st.mutate_after_next_get = Some(Some(replacement.clone()));
        }
        apply(&client, &g, &t).await.unwrap();
        {
            let recorded = actions.lock().unwrap();
            assert_eq!(
                recorded.len(),
                3,
                "expected Get, Delete(409), Get: {recorded:?}"
            );
            assert!(matches!(recorded[0], PdbAction::Get));
            match &recorded[1] {
                PdbAction::Delete(dp) => assert_eq!(
                    dp["preconditions"],
                    serde_json::json!({"uid": "pdb-uid-1", "resourceVersion": "10"})
                ),
                other => panic!("expected first Delete, got {other:?}"),
            }
            assert!(matches!(recorded[2], PdbAction::Get));
            assert_eq!(state.lock().unwrap().live.as_ref(), Some(&replacement));
        }
        actions.lock().unwrap().clear();

        // 6. Same-owner RV conflict race: first DELETE gets 409, re-reads updated RV, second DELETE succeeds.
        {
            let mut st = state.lock().unwrap();
            st.live = Some(controlled_pdb("pdb-uid-3", "20"));
            st.mutate_after_next_get = Some(Some(controlled_pdb("pdb-uid-3", "21")));
        }
        apply(&client, &g, &t).await.unwrap();
        {
            let recorded = actions.lock().unwrap();
            assert_eq!(
                recorded.len(),
                4,
                "expected Get, Delete(rv20->409), Get, Delete(rv21->200): {recorded:?}"
            );
            assert!(matches!(recorded[0], PdbAction::Get));
            match &recorded[1] {
                PdbAction::Delete(dp) => assert_eq!(
                    dp["preconditions"],
                    serde_json::json!({"uid": "pdb-uid-3", "resourceVersion": "20"})
                ),
                other => panic!("expected first Delete, got {other:?}"),
            }
            assert!(matches!(recorded[2], PdbAction::Get));
            match &recorded[3] {
                PdbAction::Delete(dp) => assert_eq!(
                    dp["preconditions"],
                    serde_json::json!({"uid": "pdb-uid-3", "resourceVersion": "21"})
                ),
                other => panic!("expected retry Delete, got {other:?}"),
            }
            assert!(state.lock().unwrap().live.is_none());
        }
        actions.lock().unwrap().clear();

        // 7. Missing uid or resourceVersion refuses unconditional delete with MissingPdbPreconditions.
        let mut missing_uid = controlled_pdb("temp", "30");
        missing_uid["metadata"]
            .as_object_mut()
            .unwrap()
            .remove("uid");
        let mut missing_rv = controlled_pdb("pdb-uid-4", "temp");
        missing_rv["metadata"]
            .as_object_mut()
            .unwrap()
            .remove("resourceVersion");
        for incomplete in [missing_uid, missing_rv] {
            state.lock().unwrap().live = Some(incomplete.clone());
            let err = apply(&client, &g, &t).await.unwrap_err();
            assert!(
                matches!(err, ProvisionError::MissingPdbPreconditions { .. }),
                "expected MissingPdbPreconditions, got {err:?}"
            );
            assert!(matches!(
                actions.lock().unwrap().as_slice(),
                [PdbAction::Get]
            ));
            assert_eq!(state.lock().unwrap().live.as_ref(), Some(&incomplete));
            actions.lock().unwrap().clear();
        }

        // 8. Repeated 409 conflict exhaustion fails closed after MAX_PDB_CLEANUP_ATTEMPTS.
        {
            let mut st = state.lock().unwrap();
            st.live = Some(controlled_pdb("pdb-uid-5", "40"));
            st.bump_rv_on_every_get = true;
            st.next_rv_counter = 0;
        }
        let err = apply(&client, &g, &t).await.unwrap_err();
        match err {
            ProvisionError::Kube(kube::Error::Api(api_err)) => assert_eq!(api_err.code, 409),
            other => panic!("expected 409 API error on retry exhaustion, got {other:?}"),
        }
        {
            let recorded = actions.lock().unwrap();
            assert_eq!(recorded.len(), MAX_PDB_CLEANUP_ATTEMPTS * 2);
            assert!(state.lock().unwrap().live.is_some());
        }
    }

    #[test]
    fn parse_autoscaling_and_manages_deployment_replicas_behaviors() {
        assert!(parse_autoscaling(None, None, None, None, None).is_none());
        assert!(
            parse_autoscaling(Some("false"), Some("2"), Some("10"), Some("80"), None).is_none()
        );

        let hpa = parse_autoscaling(Some("true"), None, None, None, None).unwrap();
        assert_eq!(
            hpa,
            AutoscalingTemplate {
                min_replicas: 2,
                max_replicas: 10,
                target_cpu_utilization_percentage: Some(80),
                target_memory_utilization_percentage: None,
            }
        );

        let clamped =
            parse_autoscaling(Some("true"), Some("5"), Some("3"), None, Some("75")).unwrap();
        assert_eq!(
            clamped,
            AutoscalingTemplate {
                min_replicas: 5,
                max_replicas: 5,
                target_cpu_utilization_percentage: None,
                target_memory_utilization_percentage: Some(75),
            }
        );

        let mut t = tpl();
        assert!(t.manages_deployment_replicas());
        assert_eq!(t.initial_replicas(), 2);

        t.manage_replicas = false;
        assert!(!t.manages_deployment_replicas());
        assert!(
            desired_deployment(&gw(), &t)
                .spec
                .unwrap()
                .replicas
                .is_none()
        );

        // Autoscaling overrides manage_replicas: true and drives PDB minReplicas threshold.
        t.manage_replicas = true;
        t.replicas = 1;
        t.autoscaling = Some(AutoscalingTemplate {
            min_replicas: 2,
            max_replicas: 6,
            target_cpu_utilization_percentage: Some(70),
            target_memory_utilization_percentage: Some(85),
        });
        assert!(!t.manages_deployment_replicas());
        assert_eq!(t.initial_replicas(), 2);
        assert!(
            desired_deployment(&gw(), &t)
                .spec
                .unwrap()
                .replicas
                .is_none()
        );

        let pdb = desired_pdb(&gw(), &t).unwrap().spec.unwrap();
        assert_eq!(pdb.max_unavailable, Some(IntOrString::Int(1)));
        assert_eq!(pdb.min_available, None);

        let hpa_obj = desired_hpa(&gw(), &t).unwrap();
        assert_eq!(
            hpa_obj.metadata.name.as_deref(),
            Some("minkgw-same-namespace-uid123")
        );
        let hpa_spec = hpa_obj.spec;
        assert_eq!(hpa_spec.scale_target_ref.kind, "Deployment");
        assert_eq!(
            hpa_spec.scale_target_ref.api_version.as_deref(),
            Some("apps/v1")
        );
        assert_eq!(
            hpa_spec.scale_target_ref.name,
            "minkgw-same-namespace-uid123"
        );
        assert_eq!(hpa_spec.min_replicas, Some(2));
        assert_eq!(hpa_spec.max_replicas, 6);
        let metrics = hpa_spec.metrics.unwrap();
        assert_eq!(metrics.len(), 2);
        assert_eq!(metrics[0].resource.as_ref().unwrap().name, "cpu");
        assert_eq!(
            metrics[0]
                .resource
                .as_ref()
                .unwrap()
                .target
                .average_utilization,
            Some(70)
        );
        assert_eq!(metrics[1].resource.as_ref().unwrap().name, "memory");
        assert_eq!(
            metrics[1]
                .resource
                .as_ref()
                .unwrap()
                .target
                .average_utilization,
            Some(85)
        );

        // minReplicas=1 with autoscaling keeps PDB non-blocking (minAvailable: 0).
        t.autoscaling.as_mut().unwrap().min_replicas = 1;
        let pdb_single = desired_pdb(&gw(), &t).unwrap().spec.unwrap();
        assert_eq!(pdb_single.min_available, Some(IntOrString::Int(0)));
        assert_eq!(pdb_single.max_unavailable, None);
    }

    #[tokio::test]
    async fn apply_manage_replicas_false_creates_and_transfers_ssa_ownership_safely() {
        use kube::client::Body;
        use std::sync::{Arc, Mutex};

        let g = gw();
        let mut t = tpl();
        t.grpc_tls_secret = None;
        t.pdb_enabled = false;
        t.replicas = 5;
        let dep_name = object_name(&g.name, &g.uid);
        let mut svc_obj = desired_service(&g, &t);
        svc_obj.metadata.uid = Some("svc-uid-1".into());
        svc_obj.metadata.resource_version = Some("1".into());

        #[derive(Clone, Debug)]
        enum DepAction {
            Get,
            Create {
                manager: String,
                replicas: Option<i32>,
            },
            Apply {
                manager: String,
                force: bool,
                rv: Option<String>,
                replicas: Option<i32>,
            },
        }

        #[derive(Clone, Default)]
        struct MockState {
            live_dep: Option<serde_json::Value>,
            live_hpa: Option<serde_json::Value>,
            conflict_next_create: bool,
            step_a_conflicts: usize,
            bump_on_conflict_to_external_owner: bool,
            next_rv: u64,
        }

        let actions = Arc::new(Mutex::new(Vec::<DepAction>::new()));
        let state = Arc::new(Mutex::new(MockState::default()));

        fn make_dep(
            dep_name: &str,
            replicas: Option<i32>,
            rv: &str,
            owners: Vec<&str>,
        ) -> serde_json::Value {
            let entries: Vec<_> = owners
                .into_iter()
                .map(|m| {
                    serde_json::json!({
                        "manager": m,
                        "operation": "Apply",
                        "fieldsType": "FieldsV1",
                        "fieldsV1": { "f:spec": { "f:replicas": {} } }
                    })
                })
                .collect();
            let mut spec = serde_json::json!({});
            if let Some(r) = replicas {
                spec["replicas"] = serde_json::json!(r);
            }
            serde_json::json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {
                    "name": dep_name,
                    "namespace": "infra",
                    "uid": "dep-uid-1",
                    "resourceVersion": rv,
                    "managedFields": entries
                },
                "spec": spec
            })
        }

        let actions_cb = Arc::clone(&actions);
        let state_cb = Arc::clone(&state);
        let expected_name = dep_name.clone();
        let svc_json = serde_json::to_vec(&svc_obj).unwrap();

        let svc = tower::service_fn(move |req: http::Request<Body>| {
            let actions_cb = Arc::clone(&actions_cb);
            let state_cb = Arc::clone(&state_cb);
            let expected_name = expected_name.clone();
            let svc_json = svc_json.clone();
            async move {
                let method = req.method().clone();
                let uri = req.uri().clone();
                let path = uri.path().to_string();
                let query = uri.query().unwrap_or("").to_string();
                let body_bytes = req.into_body().collect_bytes().await.unwrap();

                let field_manager = query
                    .split('&')
                    .find_map(|kv| kv.strip_prefix("fieldManager="))
                    .unwrap_or("")
                    .to_string();
                let force = query.split('&').any(|kv| kv == "force=true");

                if path.contains("/horizontalpodautoscalers")
                    || path.contains("/poddisruptionbudgets")
                {
                    let mut st = state_cb.lock().unwrap();
                    if path.contains("/horizontalpodautoscalers") {
                        if method == http::Method::PATCH {
                            let val: serde_json::Value =
                                serde_json::from_slice(&body_bytes).unwrap();
                            st.live_hpa = Some(val.clone());
                            return Ok::<_, std::convert::Infallible>(
                                http::Response::builder()
                                    .status(200)
                                    .header("content-type", "application/json")
                                    .body(Body::from(body_bytes))
                                    .unwrap(),
                            );
                        }
                        if method == http::Method::DELETE {
                            st.live_hpa = None;
                            return Ok(http::Response::builder()
                                .status(200)
                                .header("content-type", "application/json")
                                .body(Body::from(
                                    serde_json::to_vec(&serde_json::json!({
                                        "kind": "Status",
                                        "apiVersion": "v1",
                                        "status": "Success"
                                    }))
                                    .unwrap(),
                                ))
                                .unwrap());
                        }
                        if let Some(ref hpa) = st.live_hpa {
                            return Ok(http::Response::builder()
                                .status(200)
                                .header("content-type", "application/json")
                                .body(Body::from(serde_json::to_vec(hpa).unwrap()))
                                .unwrap());
                        }
                    }
                    return Ok(http::Response::builder()
                        .status(404)
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&serde_json::json!({
                                "kind": "Status",
                                "apiVersion": "v1",
                                "status": "Failure",
                                "reason": "NotFound",
                                "code": 404
                            }))
                            .unwrap(),
                        ))
                        .unwrap());
                }

                if path.contains("/services") {
                    return Ok(http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(svc_json))
                        .unwrap());
                }

                // Deployments endpoints
                let mut st = state_cb.lock().unwrap();
                if method == http::Method::GET && path.ends_with(&expected_name) {
                    actions_cb.lock().unwrap().push(DepAction::Get);
                    return match st.live_dep {
                        Some(ref dep) => Ok(http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(dep).unwrap()))
                            .unwrap()),
                        None => Ok(http::Response::builder()
                            .status(404)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                serde_json::to_vec(&serde_json::json!({
                                    "kind": "Status",
                                    "apiVersion": "v1",
                                    "status": "Failure",
                                    "reason": "NotFound",
                                    "code": 404
                                }))
                                .unwrap(),
                            ))
                            .unwrap()),
                    };
                }

                if method == http::Method::POST {
                    let mut val: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
                    let replicas = val
                        .pointer("/spec/replicas")
                        .and_then(|v| v.as_i64())
                        .map(|v| v as i32);
                    actions_cb.lock().unwrap().push(DepAction::Create {
                        manager: field_manager.clone(),
                        replicas,
                    });
                    if st.conflict_next_create {
                        st.conflict_next_create = false;
                        st.live_dep = Some(serde_json::json!({
                            "apiVersion": "apps/v1",
                            "kind": "Deployment",
                            "metadata": {
                                "name": expected_name,
                                "namespace": "infra",
                                "resourceVersion": "35",
                                "managedFields": [{
                                    "manager": "kubectl-scale",
                                    "operation": "Apply",
                                    "fieldsType": "FieldsV1",
                                    "fieldsV1": { "f:spec": { "f:replicas": {} } }
                                }]
                            },
                            "spec": { "replicas": 9 }
                        }));
                        return Ok(http::Response::builder()
                            .status(409)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                serde_json::to_vec(&serde_json::json!({
                                    "kind": "Status",
                                    "apiVersion": "v1",
                                    "status": "Failure",
                                    "reason": "AlreadyExists",
                                    "code": 409
                                }))
                                .unwrap(),
                            ))
                            .unwrap());
                    }
                    st.next_rv += 1;
                    let rv = st.next_rv.to_string();
                    val["metadata"]["resourceVersion"] = serde_json::json!(rv);
                    val["metadata"]["managedFields"] = serde_json::json!([{
                        "manager": field_manager,
                        "operation": "Update",
                        "fieldsType": "FieldsV1",
                        "fieldsV1": { "f:spec": { "f:replicas": {} } }
                    }]);
                    st.live_dep = Some(val.clone());
                    return Ok(http::Response::builder()
                        .status(201)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&val).unwrap()))
                        .unwrap());
                }

                if method == http::Method::PATCH {
                    let val: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
                    let rv = val
                        .pointer("/metadata/resourceVersion")
                        .and_then(|v| v.as_str())
                        .map(str::to_string);
                    let replicas = val
                        .pointer("/spec/replicas")
                        .and_then(|v| v.as_i64())
                        .map(|v| v as i32);
                    actions_cb.lock().unwrap().push(DepAction::Apply {
                        manager: field_manager.clone(),
                        force,
                        rv: rv.clone(),
                        replicas,
                    });

                    if field_manager == REPLICAS_HANDOFF_FIELD_MANAGER && st.step_a_conflicts > 0 {
                        st.step_a_conflicts -= 1;
                        if st.bump_on_conflict_to_external_owner {
                            st.live_dep = Some(make_dep(
                                &expected_name,
                                Some(7),
                                "99",
                                vec!["kubectl-scale"],
                            ));
                        } else {
                            st.live_dep = Some(make_dep(
                                &expected_name,
                                Some(6),
                                "21",
                                vec![FIELD_MANAGER, "kubectl-scale"],
                            ));
                        }
                        return Ok(http::Response::builder()
                            .status(409)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                serde_json::to_vec(&serde_json::json!({
                                    "kind": "Status",
                                    "apiVersion": "v1",
                                    "status": "Failure",
                                    "reason": "Conflict",
                                    "code": 409
                                }))
                                .unwrap(),
                            ))
                            .unwrap());
                    }

                    // Emulate Kubernetes SSA: dropping `spec.replicas` preserves it ONLY if another manager holds it;
                    // otherwise SSA removes `.spec.replicas` (and server defaults to 1).
                    st.next_rv += 1;
                    let next_rv = st.next_rv.to_string();
                    if let Some(ref mut live) = st.live_dep {
                        let mut managers: Vec<String> = live["metadata"]["managedFields"]
                            .as_array()
                            .cloned()
                            .unwrap_or_default()
                            .into_iter()
                            .filter_map(|e| {
                                e.get("manager")
                                    .and_then(|v| v.as_str())
                                    .map(str::to_string)
                            })
                            .collect();
                        if let Some(r) = replicas {
                            if !managers.iter().any(|m| m == &field_manager) {
                                managers.push(field_manager.clone());
                            }
                            live["spec"]["replicas"] = serde_json::json!(r);
                        } else {
                            managers.retain(|m| m != &field_manager);
                            if managers.is_empty() {
                                live["spec"].as_object_mut().unwrap().remove("replicas");
                            }
                        }
                        live["metadata"]["managedFields"] = serde_json::Value::Array(
                            managers
                                .into_iter()
                                .map(|m| {
                                    serde_json::json!({
                                        "manager": m,
                                        "operation": "Apply",
                                        "fieldsType": "FieldsV1",
                                        "fieldsV1": { "f:spec": { "f:replicas": {} } }
                                    })
                                })
                                .collect(),
                        );
                        live["metadata"]["resourceVersion"] = serde_json::json!(next_rv);
                    } else {
                        st.live_dep = Some(make_dep(
                            &expected_name,
                            replicas,
                            &next_rv,
                            vec![&field_manager],
                        ));
                    }
                    let resp_obj = st.live_dep.clone().unwrap();
                    return Ok(http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&resp_obj).unwrap()))
                        .unwrap());
                }

                panic!("unexpected request: {method} {path}");
            }
        });

        let client = kube::Client::new(svc, "infra");

        // 1. Fresh cluster (404) with manage_replicas=false creates once as handoff manager then applies template without spec.replicas.
        t.manage_replicas = false;
        apply(&client, &g, &t).await.unwrap();
        {
            let recorded = actions.lock().unwrap();
            assert_eq!(
                recorded.len(),
                3,
                "expected Get(404), Create, Apply: {recorded:?}"
            );
            assert!(matches!(recorded[0], DepAction::Get));
            assert!(matches!(
                &recorded[1],
                DepAction::Create { manager, replicas: Some(5) } if manager == REPLICAS_HANDOFF_FIELD_MANAGER
            ));
            assert!(matches!(
                &recorded[2],
                DepAction::Apply { manager, force: true, replicas: None, .. } if manager == FIELD_MANAGER
            ));
            let live = state.lock().unwrap().live_dep.clone().unwrap();
            assert_eq!(live["spec"]["replicas"], serde_json::json!(5));
            assert!(!manager_owns_spec_replicas(
                &serde_json::from_value::<Deployment>(live).unwrap().metadata,
                FIELD_MANAGER
            ));
        }
        actions.lock().unwrap().clear();

        // 2. Existing 5-replica Deployment owned by minkgw-provisioner transitions manage_replicas true -> false safely.
        t.replicas = 2; // Chart default differs from live 5 replicas
        state.lock().unwrap().live_dep =
            Some(make_dep(&dep_name, Some(5), "10", vec![FIELD_MANAGER]));
        apply(&client, &g, &t).await.unwrap();
        {
            let recorded = actions.lock().unwrap();
            assert_eq!(
                recorded.len(),
                3,
                "expected Get, StepA, StepB: {recorded:?}"
            );
            assert!(matches!(recorded[0], DepAction::Get));
            assert!(matches!(
                &recorded[1],
                DepAction::Apply {
                    manager,
                    force: false,
                    rv: Some(rv),
                    replicas: Some(5)
                } if manager == REPLICAS_HANDOFF_FIELD_MANAGER && rv == "10"
            ));
            assert!(matches!(
                &recorded[2],
                DepAction::Apply {
                    manager,
                    force: true,
                    replicas: None,
                    ..
                } if manager == FIELD_MANAGER
            ));
            let live = state.lock().unwrap().live_dep.clone().unwrap();
            assert_eq!(
                live["spec"]["replicas"],
                serde_json::json!(5),
                "5 live replicas must be preserved after dropping minkgw-provisioner ownership"
            );
        }
        actions.lock().unwrap().clear();

        // 3. Steady state after handoff + kubectl scale=7 skips Step A and preserves 7.
        {
            let mut st = state.lock().unwrap();
            st.live_dep.as_mut().unwrap()["spec"]["replicas"] = serde_json::json!(7);
        }
        apply(&client, &g, &t).await.unwrap();
        {
            let recorded = actions.lock().unwrap();
            assert_eq!(recorded.len(), 2, "expected Get then StepB: {recorded:?}");
            assert!(matches!(recorded[0], DepAction::Get));
            assert!(matches!(
                &recorded[1],
                DepAction::Apply { manager, replicas: None, .. } if manager == FIELD_MANAGER
            ));
            assert_eq!(
                state.lock().unwrap().live_dep.as_ref().unwrap()["spec"]["replicas"],
                serde_json::json!(7)
            );
        }
        actions.lock().unwrap().clear();

        // 4a. Concurrent scaler 409 during Step A when external scaler took exclusive ownership skips Step A on retry.
        {
            let mut st = state.lock().unwrap();
            st.live_dep = Some(make_dep(&dep_name, Some(5), "20", vec![FIELD_MANAGER]));
            st.step_a_conflicts = 1;
            st.bump_on_conflict_to_external_owner = true;
        }
        apply(&client, &g, &t).await.unwrap();
        {
            let recorded = actions.lock().unwrap();
            assert_eq!(
                recorded.len(),
                4,
                "Get, StepA(409), Get, StepB: {recorded:?}"
            );
            assert!(
                matches!(recorded[3], DepAction::Apply { manager: ref m, replicas: None, .. } if m == FIELD_MANAGER)
            );
            assert_eq!(
                state.lock().unwrap().live_dep.as_ref().unwrap()["spec"]["replicas"],
                serde_json::json!(7)
            );
        }
        actions.lock().unwrap().clear();

        // 4b. Concurrent RV conflict where minkgw-provisioner still owns replicas retries Step A with new RV & replicas.
        {
            let mut st = state.lock().unwrap();
            st.live_dep = Some(make_dep(&dep_name, Some(5), "20", vec![FIELD_MANAGER]));
            st.step_a_conflicts = 1;
            st.bump_on_conflict_to_external_owner = false;
        }
        apply(&client, &g, &t).await.unwrap();
        {
            let recorded = actions.lock().unwrap();
            assert_eq!(
                recorded.len(),
                5,
                "Get, StepA(409), Get, StepA(21, r=6), StepB: {recorded:?}"
            );
            assert!(matches!(
                &recorded[3],
                DepAction::Apply {
                    manager,
                    force: false,
                    rv: Some(rv),
                    replicas: Some(6)
                } if manager == REPLICAS_HANDOFF_FIELD_MANAGER && rv == "21"
            ));
            assert_eq!(
                state.lock().unwrap().live_dep.as_ref().unwrap()["spec"]["replicas"],
                serde_json::json!(6)
            );
        }
        actions.lock().unwrap().clear();

        // 4c. Missing resourceVersion fails closed cleanly.
        {
            let mut dep = make_dep(&dep_name, Some(5), "22", vec![FIELD_MANAGER]);
            dep["metadata"]
                .as_object_mut()
                .unwrap()
                .remove("resourceVersion");
            state.lock().unwrap().live_dep = Some(dep);
        }
        let err = apply(&client, &g, &t).await.unwrap_err();
        assert!(matches!(
            err,
            ProvisionError::MissingDeploymentResourceVersion { .. }
        ));
        actions.lock().unwrap().clear();

        // 4d. 3 consecutive 409 conflicts fail closed.
        {
            let mut st = state.lock().unwrap();
            st.live_dep = Some(make_dep(&dep_name, Some(5), "30", vec![FIELD_MANAGER]));
            st.step_a_conflicts = MAX_REPLICAS_HANDOFF_ATTEMPTS;
            st.bump_on_conflict_to_external_owner = false;
        }
        let err = apply(&client, &g, &t).await.unwrap_err();
        assert!(matches!(err, ProvisionError::Kube(e) if api_code(&e) == Some(409)));
        actions.lock().unwrap().clear();

        // 5. 409 AlreadyExists on create falls back to existing-Deployment path on retry.
        {
            let mut st = state.lock().unwrap();
            st.live_dep = None;
            st.step_a_conflicts = 0;
            st.conflict_next_create = true;
        }
        apply(&client, &g, &t).await.unwrap();
        {
            let recorded = actions.lock().unwrap();
            assert_eq!(
                recorded.len(),
                4,
                "expected Get(404), Create(409), Get(peer), StepB: {recorded:?}"
            );
            assert!(matches!(recorded[0], DepAction::Get));
            assert!(matches!(recorded[1], DepAction::Create { .. }));
            assert!(matches!(recorded[2], DepAction::Get));
            assert!(matches!(
                &recorded[3],
                DepAction::Apply { manager, replicas: None, .. } if manager == FIELD_MANAGER
            ));
            assert_eq!(
                state.lock().unwrap().live_dep.as_ref().unwrap()["spec"]["replicas"],
                serde_json::json!(9)
            );
        }
        actions.lock().unwrap().clear();

        // 6. Enabling HPA hands off existing Deployment replicas and applies autoscaling/v2 HPA; disabling cleans up owned HPA.
        t.manage_replicas = true;
        t.autoscaling = Some(AutoscalingTemplate {
            min_replicas: 3,
            max_replicas: 8,
            target_cpu_utilization_percentage: Some(75),
            target_memory_utilization_percentage: None,
        });
        state.lock().unwrap().live_dep =
            Some(make_dep(&dep_name, Some(5), "40", vec![FIELD_MANAGER]));
        apply(&client, &g, &t).await.unwrap();
        assert!(state.lock().unwrap().live_hpa.is_some());
        assert_eq!(
            state.lock().unwrap().live_hpa.as_ref().unwrap()["spec"]["maxReplicas"],
            serde_json::json!(8)
        );
        assert_eq!(
            state.lock().unwrap().live_dep.as_ref().unwrap()["spec"]["replicas"],
            serde_json::json!(5),
            "enabling HPA must hand off existing Deployment replicas cleanly"
        );

        // Disabling HPA deletes owned HPA when UID+RV preconditions are present.
        {
            let mut st = state.lock().unwrap();
            let hpa = st.live_hpa.as_mut().unwrap();
            hpa["metadata"]["uid"] = serde_json::json!("hpa-uid-1");
            hpa["metadata"]["resourceVersion"] = serde_json::json!("50");
        }
        t.autoscaling = None;
        apply(&client, &g, &t).await.unwrap();
        assert!(state.lock().unwrap().live_hpa.is_none());

        // Foreign HPA (non-Gateway owner) is preserved.
        let foreign_hpa = serde_json::json!({
            "apiVersion": "autoscaling/v2",
            "kind": "HorizontalPodAutoscaler",
            "metadata": {
                "name": dep_name,
                "namespace": "infra",
                "uid": "foreign-hpa-uid",
                "resourceVersion": "51",
                "ownerReferences": [{
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "name": "other",
                    "uid": "other-uid",
                    "controller": true
                }]
            }
        });
        state.lock().unwrap().live_hpa = Some(foreign_hpa.clone());
        apply(&client, &g, &t).await.unwrap();
        assert_eq!(state.lock().unwrap().live_hpa.as_ref(), Some(&foreign_hpa));

        // Owned HPA missing UID fails closed with MissingHpaPreconditions.
        let mut owned_missing_uid = serde_json::to_value(
            desired_hpa(&g, &{
                let mut h = tpl();
                h.autoscaling = Some(AutoscalingTemplate {
                    min_replicas: 2,
                    max_replicas: 4,
                    target_cpu_utilization_percentage: Some(80),
                    target_memory_utilization_percentage: None,
                });
                h
            })
            .unwrap(),
        )
        .unwrap();
        owned_missing_uid["metadata"]["resourceVersion"] = serde_json::json!("52");
        state.lock().unwrap().live_hpa = Some(owned_missing_uid);
        let err = apply(&client, &g, &t).await.unwrap_err();
        assert!(matches!(
            err,
            ProvisionError::MissingHpaPreconditions { .. }
        ));
    }

    #[test]
    fn parse_load_balancer_ip_annotation_trims_and_ignores_empty() {
        assert_eq!(parse_load_balancer_ip_annotation(None), None);
        assert_eq!(parse_load_balancer_ip_annotation(Some("")), None);
        assert_eq!(parse_load_balancer_ip_annotation(Some("   ")), None);
        assert_eq!(
            parse_load_balancer_ip_annotation(Some("  metallb.io/loadBalancerIPs  ")),
            Some("metallb.io/loadBalancerIPs".to_string())
        );
    }

    #[test]
    fn resolve_static_addresses_matrix() {
        let mut lb_tpl = tpl();
        lb_tpl.service_type = "LoadBalancer".into();
        lb_tpl.load_balancer_ip_annotation = None;

        // Empty list and empty-value entries resolve to no static addresses.
        assert!(resolve_static_addresses(&[], &lb_tpl).unwrap().is_empty());
        assert!(
            resolve_static_addresses(
                &[
                    GatewayAddress {
                        type_: Some("IPAddress".into()),
                        value: String::new(),
                    },
                    GatewayAddress {
                        type_: Some("Hostname".into()),
                        value: String::new(),
                    },
                ],
                &lb_tpl,
            )
            .unwrap()
            .is_empty()
        );

        // Single valid IPv4 & uncanonical IPv6 preserve original `value`.
        let v4 = resolve_static_addresses(
            &[GatewayAddress {
                type_: None,
                value: "10.43.250.10".into(),
            }],
            &lb_tpl,
        )
        .unwrap();
        assert_eq!(v4.len(), 1);
        assert_eq!(v4[0].value, "10.43.250.10");
        assert_eq!(
            v4[0].ip,
            "10.43.250.10".parse::<std::net::IpAddr>().unwrap()
        );

        let v6_dedup = resolve_static_addresses(
            &[
                GatewayAddress {
                    type_: Some("IPAddress".into()),
                    value: "2001:0db8::1".into(),
                },
                GatewayAddress {
                    type_: Some("IPAddress".into()),
                    value: "2001:db8::1".into(),
                },
            ],
            &lb_tpl,
        )
        .unwrap();
        assert_eq!(v6_dedup.len(), 1);
        assert_eq!(v6_dedup[0].value, "2001:0db8::1");

        // Invalid IP, non-empty Hostname, and unsupported type are rejected.
        assert!(
            resolve_static_addresses(
                &[GatewayAddress {
                    type_: Some("IPAddress".into()),
                    value: "not-an-ip".into(),
                }],
                &lb_tpl,
            )
            .unwrap_err()
            .contains("not a valid IP")
        );
        assert!(
            resolve_static_addresses(
                &[GatewayAddress {
                    type_: Some("Hostname".into()),
                    value: "gw.example.com".into(),
                }],
                &lb_tpl,
            )
            .unwrap_err()
            .contains("Hostname")
        );
        assert!(
            resolve_static_addresses(
                &[GatewayAddress {
                    type_: Some("test/fake-invalid-type".into()),
                    value: "1.2.3.4".into(),
                }],
                &lb_tpl,
            )
            .unwrap_err()
            .contains("unsupported address type")
        );

        // Multiple distinct static IPs fail without LB annotation, under both ClusterIP and default LoadBalancer.
        let dual = [
            GatewayAddress {
                type_: Some("IPAddress".into()),
                value: "192.0.2.10".into(),
            },
            GatewayAddress {
                type_: Some("IPAddress".into()),
                value: "2001:db8::10".into(),
            },
        ];
        assert!(
            resolve_static_addresses(&dual, &lb_tpl)
                .unwrap_err()
                .contains("multiple static IPAddresses")
        );
        let mut cluster_tpl = tpl();
        cluster_tpl.service_type = "ClusterIP".into();
        assert!(
            resolve_static_addresses(&dual, &cluster_tpl)
                .unwrap_err()
                .contains("ClusterIP")
        );

        // Dual-stack succeeds when LoadBalancer IP annotation key is configured.
        lb_tpl.load_balancer_ip_annotation = Some("metallb.io/loadBalancerIPs".into());
        let resolved_dual = resolve_static_addresses(&dual, &lb_tpl).unwrap();
        assert_eq!(resolved_dual.len(), 2);
        assert_eq!(resolved_dual[0].value, "192.0.2.10");
        assert_eq!(resolved_dual[1].value, "2001:db8::10");
    }

    #[test]
    fn desired_service_static_address_modes() {
        let dyn_svc = desired_service(&gw(), &tpl());
        let dyn_spec = dyn_svc.spec.unwrap();
        assert_eq!(dyn_spec.cluster_ip, None);
        assert_eq!(dyn_spec.load_balancer_ip, None);

        // LoadBalancer default: sets spec.loadBalancerIP, leaves clusterIP None.
        let mut g = gw();
        g.static_addresses = vec![RequestedStaticAddress {
            value: "192.0.2.50".into(),
            ip: "192.0.2.50".parse().unwrap(),
        }];
        let lb_svc = desired_service(&g, &tpl());
        let lb_spec = lb_svc.spec.unwrap();
        assert_eq!(lb_spec.load_balancer_ip.as_deref(), Some("192.0.2.50"));
        assert_eq!(lb_spec.cluster_ip, None);

        // LoadBalancer with annotation: sets annotation with comma-separated IPs, clears spec.loadBalancerIP.
        let mut annot_tpl = tpl();
        annot_tpl.load_balancer_ip_annotation = Some("lbipam.cilium.io/ips".into());
        g.static_addresses.push(RequestedStaticAddress {
            value: "2001:0db8::50".into(),
            ip: "2001:db8::50".parse().unwrap(),
        });
        let annot_svc = desired_service(&g, &annot_tpl);
        let annot_spec = annot_svc.spec.unwrap();
        assert_eq!(annot_spec.load_balancer_ip, None);
        assert_eq!(annot_spec.cluster_ip, None);
        let annots = annot_svc.metadata.annotations.unwrap();
        assert_eq!(
            annots.get("lbipam.cilium.io/ips").map(String::as_str),
            Some("192.0.2.50,2001:db8::50")
        );
        assert_eq!(annots.get("lb/type").map(String::as_str), Some("nlb"));

        // ClusterIP and NodePort: sets spec.clusterIP, leaves loadBalancerIP None.
        for svc_type in ["ClusterIP", "NodePort"] {
            let mut cip_tpl = tpl();
            cip_tpl.service_type = svc_type.into();
            g.static_addresses.truncate(1);
            let cip_svc = desired_service(&g, &cip_tpl);
            let cip_spec = cip_svc.spec.unwrap();
            assert_eq!(cip_spec.cluster_ip.as_deref(), Some("192.0.2.50"));
            assert_eq!(cip_spec.load_balancer_ip, None);
        }
    }

    #[test]
    fn match_static_addresses_on_service_matrix() {
        use k8s_openapi::api::core::v1::{LoadBalancerIngress, LoadBalancerStatus, ServiceStatus};

        let req_v4 = RequestedStaticAddress {
            value: "192.0.2.50".into(),
            ip: "192.0.2.50".parse().unwrap(),
        };
        let req_v6 = RequestedStaticAddress {
            value: "2001:0db8::50".into(),
            ip: "2001:db8::50".parse().unwrap(),
        };

        // LoadBalancer with ClusterIP only (no LB ingress) must fail (never fall back to ClusterIP).
        let lb_no_ingress = Service {
            metadata: ObjectMeta {
                namespace: Some("infra".into()),
                name: Some("gw-svc".into()),
                ..Default::default()
            },
            spec: Some(ServiceSpec {
                type_: Some("LoadBalancer".into()),
                cluster_ip: Some("192.0.2.50".into()),
                ..Default::default()
            }),
            status: Some(ServiceStatus {
                load_balancer: Some(LoadBalancerStatus { ingress: None }),
                ..Default::default()
            }),
        };
        assert!(
            match_static_addresses_on_service(
                &lb_no_ingress,
                std::slice::from_ref(&req_v4),
                "LoadBalancer",
            )
            .is_err()
        );

        // LoadBalancer with matching ingress (including dual-stack and canonical IPv6 equality) succeeds.
        let lb_with_ingress = Service {
            status: Some(ServiceStatus {
                load_balancer: Some(LoadBalancerStatus {
                    ingress: Some(vec![
                        LoadBalancerIngress {
                            ip: Some("192.0.2.50".into()),
                            ..Default::default()
                        },
                        LoadBalancerIngress {
                            ip: Some("2001:db8::50".into()),
                            ..Default::default()
                        },
                    ]),
                }),
                ..Default::default()
            }),
            ..lb_no_ingress.clone()
        };
        let matched = match_static_addresses_on_service(
            &lb_with_ingress,
            &[req_v4.clone(), req_v6.clone()],
            "LoadBalancer",
        )
        .unwrap();
        assert_eq!(matched.len(), 2);
        assert_eq!(matched[0].value, "192.0.2.50");
        assert_eq!(matched[1].value, "2001:0db8::50");

        // Partial match on dual-stack fails.
        let req_missing = RequestedStaticAddress {
            value: "192.0.2.99".into(),
            ip: "192.0.2.99".parse().unwrap(),
        };
        assert!(
            match_static_addresses_on_service(
                &lb_with_ingress,
                &[req_v4.clone(), req_missing],
                "LoadBalancer",
            )
            .is_err()
        );

        // ClusterIP matching vs mismatching vs headless "None".
        let cip_svc = Service {
            metadata: ObjectMeta {
                namespace: Some("infra".into()),
                name: Some("gw-svc".into()),
                ..Default::default()
            },
            spec: Some(ServiceSpec {
                type_: Some("ClusterIP".into()),
                cluster_ip: Some("10.43.250.10".into()),
                ..Default::default()
            }),
            status: None,
        };
        let req_cip = RequestedStaticAddress {
            value: "10.43.250.10".into(),
            ip: "10.43.250.10".parse().unwrap(),
        };
        let matched_cip = match_static_addresses_on_service(
            &cip_svc,
            std::slice::from_ref(&req_cip),
            "ClusterIP",
        )
        .unwrap();
        assert_eq!(matched_cip[0].value, "10.43.250.10");
        assert!(match_static_addresses_on_service(&cip_svc, &[req_v4], "ClusterIP").is_err());
        let headless = Service {
            spec: Some(ServiceSpec {
                cluster_ip: Some("None".into()),
                ..Default::default()
            }),
            ..cip_svc
        };
        assert!(match_static_addresses_on_service(&headless, &[req_cip], "ClusterIP").is_err());
    }

    #[tokio::test]
    async fn apply_static_cluster_ip_lifecycle_and_errors() {
        use kube::client::Body;
        use std::sync::{Arc, Mutex};

        #[derive(Clone, Debug)]
        enum SvcAction {
            Get,
            ListAll,
            Create {
                field_manager: String,
                cluster_ip: Option<String>,
                dry_run: bool,
            },
            Patch {
                field_manager: String,
                rv: Option<String>,
                cluster_ip: Option<String>,
                load_balancer_ip: Option<String>,
            },
            MergeManagedFields {
                rv: Option<String>,
                managers: Vec<String>,
            },
            Delete {
                uid: Option<String>,
                rv: Option<String>,
            },
        }

        #[derive(Default)]
        struct MockState {
            live_svc: Option<serde_json::Value>,
            competing_svcs: Vec<serde_json::Value>,
            next_create_status_err: Option<(u16, String)>,
            next_dry_run_err: Option<(u16, String)>,
            next_patch_swap_svc: Option<serde_json::Value>,
            next_post_conflict_swap_svc: Option<serde_json::Value>,
            service_actions: Vec<SvcAction>,
            other_resource_writes: Vec<String>,
            next_rv: u64,
        }

        let mut t = tpl();
        t.service_type = "ClusterIP".into();
        t.grpc_tls_secret = None;
        t.pdb_enabled = false;

        let mut g = gw();
        g.static_addresses = vec![RequestedStaticAddress {
            value: "10.43.250.10".into(),
            ip: "10.43.250.10".parse().unwrap(),
        }];
        let expected_svc_name = service_object_name(&g.name, &g.uid);

        let state = Arc::new(Mutex::new(MockState::default()));
        let state_cb = Arc::clone(&state);
        let svc_name_cb = expected_svc_name.clone();

        let svc_fn = tower::service_fn(move |req: http::Request<Body>| {
            let state_cb = Arc::clone(&state_cb);
            let svc_name_cb = svc_name_cb.clone();
            async move {
                let method = req.method().clone();
                let uri = req.uri().clone();
                let path = uri.path().to_string();
                let query = uri.query().unwrap_or("").to_string();
                let is_merge_patch = req
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|ct| ct.contains("merge-patch"));
                let body_bytes = req.into_body().collect_bytes().await.unwrap();

                let field_manager = query
                    .split('&')
                    .find_map(|kv| kv.strip_prefix("fieldManager="))
                    .unwrap_or("")
                    .to_string();
                let dry_run = query.split('&').any(|kv| kv == "dryRun=All");

                if path == "/api/v1/services" && method == http::Method::GET {
                    let mut st = state_cb.lock().unwrap();
                    st.service_actions.push(SvcAction::ListAll);
                    let mut items = st.competing_svcs.clone();
                    if let Some(live) = st.live_svc.clone() {
                        items.push(live);
                    }
                    return Ok::<_, std::convert::Infallible>(
                        http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                serde_json::to_vec(&serde_json::json!({
                                    "apiVersion": "v1",
                                    "kind": "ServiceList",
                                    "items": items
                                }))
                                .unwrap(),
                            ))
                            .unwrap(),
                    );
                }

                if path.contains("/services") {
                    let mut st = state_cb.lock().unwrap();
                    if method == http::Method::GET && path.ends_with(&svc_name_cb) {
                        st.service_actions.push(SvcAction::Get);
                        return match st.live_svc.clone() {
                            Some(obj) => Ok::<_, std::convert::Infallible>(
                                http::Response::builder()
                                    .status(200)
                                    .header("content-type", "application/json")
                                    .body(Body::from(serde_json::to_vec(&obj).unwrap()))
                                    .unwrap(),
                            ),
                            None => Ok(http::Response::builder()
                                .status(404)
                                .header("content-type", "application/json")
                                .body(Body::from(
                                    serde_json::to_vec(&serde_json::json!({
                                        "kind": "Status",
                                        "apiVersion": "v1",
                                        "status": "Failure",
                                        "reason": "NotFound",
                                        "code": 404
                                    }))
                                    .unwrap(),
                                ))
                                .unwrap()),
                        };
                    }

                    if method == http::Method::POST {
                        let mut val: serde_json::Value =
                            serde_json::from_slice(&body_bytes).unwrap();
                        let cip = val
                            .pointer("/spec/clusterIP")
                            .and_then(|v| v.as_str())
                            .map(ToOwned::to_owned);
                        st.service_actions.push(SvcAction::Create {
                            field_manager: field_manager.clone(),
                            cluster_ip: cip,
                            dry_run,
                        });
                        if dry_run {
                            if let Some((code, msg)) = st.next_dry_run_err.take() {
                                return Ok(http::Response::builder()
                                    .status(code)
                                    .header("content-type", "application/json")
                                    .body(Body::from(
                                        serde_json::to_vec(&serde_json::json!({
                                            "kind": "Status",
                                            "apiVersion": "v1",
                                            "status": "Failure",
                                            "reason": "Invalid",
                                            "message": msg,
                                            "code": code
                                        }))
                                        .unwrap(),
                                    ))
                                    .unwrap());
                            }
                            val["metadata"]["name"] = serde_json::json!("minkgw-ip-probe-dryrun");
                            val["metadata"]["uid"] = serde_json::json!("dryrun-uid");
                            return Ok(http::Response::builder()
                                .status(201)
                                .header("content-type", "application/json")
                                .body(Body::from(serde_json::to_vec(&val).unwrap()))
                                .unwrap());
                        }
                        if let Some(swapped) = st.next_post_conflict_swap_svc.take() {
                            st.live_svc = Some(swapped);
                            return Ok(http::Response::builder()
                                .status(409)
                                .header("content-type", "application/json")
                                .body(Body::from(
                                    serde_json::to_vec(&serde_json::json!({
                                        "kind": "Status",
                                        "apiVersion": "v1",
                                        "status": "Failure",
                                        "reason": "AlreadyExists",
                                        "message": "services already exists",
                                        "code": 409
                                    }))
                                    .unwrap(),
                                ))
                                .unwrap());
                        }
                        if let Some((code, msg)) = st.next_create_status_err.take() {
                            return Ok(http::Response::builder()
                                .status(code)
                                .header("content-type", "application/json")
                                .body(Body::from(
                                    serde_json::to_vec(&serde_json::json!({
                                        "kind": "Status",
                                        "apiVersion": "v1",
                                        "status": "Failure",
                                        "reason": "Invalid",
                                        "message": msg,
                                        "code": code
                                    }))
                                    .unwrap(),
                                ))
                                .unwrap());
                        }
                        st.next_rv += 1;
                        val["metadata"]["uid"] = serde_json::json!("svc-uid-1");
                        val["metadata"]["resourceVersion"] =
                            serde_json::json!(st.next_rv.to_string());
                        val["metadata"]["managedFields"] = serde_json::json!([{
                            "manager": field_manager,
                            "operation": "Update",
                            "apiVersion": "v1"
                        }]);
                        st.live_svc = Some(val.clone());
                        return Ok(http::Response::builder()
                            .status(201)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&val).unwrap()))
                            .unwrap());
                    }

                    if method == http::Method::PATCH {
                        let val: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
                        let patch_rv = val
                            .pointer("/metadata/resourceVersion")
                            .and_then(|v| v.as_str())
                            .map(ToOwned::to_owned);

                        if let Some(swapped) = st.next_patch_swap_svc.take() {
                            st.live_svc = Some(swapped);
                            return Ok(http::Response::builder()
                                .status(409)
                                .header("content-type", "application/json")
                                .body(Body::from(
                                    serde_json::to_vec(&serde_json::json!({
                                        "kind": "Status",
                                        "apiVersion": "v1",
                                        "status": "Failure",
                                        "reason": "Conflict",
                                        "message": "Operation cannot be fulfilled on services: resourceVersion conflict",
                                        "code": 409
                                    }))
                                    .unwrap(),
                                ))
                                .unwrap());
                        }

                        if let Some(ref want_rv) = patch_rv {
                            let cur_rv = st
                                .live_svc
                                .as_ref()
                                .and_then(|o| o.pointer("/metadata/resourceVersion"))
                                .and_then(|v| v.as_str());
                            if cur_rv != Some(want_rv.as_str()) {
                                return Ok(http::Response::builder()
                                    .status(409)
                                    .header("content-type", "application/json")
                                    .body(Body::from(
                                        serde_json::to_vec(&serde_json::json!({
                                            "kind": "Status",
                                            "apiVersion": "v1",
                                            "status": "Failure",
                                            "reason": "Conflict",
                                            "message": "stale resourceVersion",
                                            "code": 409
                                        }))
                                        .unwrap(),
                                    ))
                                    .unwrap());
                            }
                        }

                        if is_merge_patch {
                            let mut resp_obj = st.live_svc.clone().unwrap_or_else(|| val.clone());
                            let mf = val
                                .pointer("/metadata/managedFields")
                                .cloned()
                                .unwrap_or_else(|| serde_json::json!([]));
                            let managers: Vec<String> = mf
                                .as_array()
                                .into_iter()
                                .flatten()
                                .filter_map(|e| {
                                    e.get("manager")
                                        .and_then(|m| m.as_str())
                                        .map(ToOwned::to_owned)
                                })
                                .collect();
                            st.service_actions.push(SvcAction::MergeManagedFields {
                                rv: patch_rv,
                                managers,
                            });
                            resp_obj["metadata"]["managedFields"] = mf;
                            st.next_rv += 1;
                            resp_obj["metadata"]["resourceVersion"] =
                                serde_json::json!(st.next_rv.to_string());
                            st.live_svc = Some(resp_obj.clone());
                            return Ok(http::Response::builder()
                                .status(200)
                                .header("content-type", "application/json")
                                .body(Body::from(serde_json::to_vec(&resp_obj).unwrap()))
                                .unwrap());
                        }

                        let cip = val
                            .pointer("/spec/clusterIP")
                            .and_then(|v| v.as_str())
                            .map(ToOwned::to_owned);
                        let lb_ip = val
                            .pointer("/spec/loadBalancerIP")
                            .and_then(|v| v.as_str())
                            .map(ToOwned::to_owned);
                        st.service_actions.push(SvcAction::Patch {
                            field_manager: field_manager.clone(),
                            rv: patch_rv,
                            cluster_ip: cip,
                            load_balancer_ip: lb_ip,
                        });
                        let mut resp_obj = st.live_svc.clone().unwrap_or_else(|| val.clone());
                        if let Some(ip) = val.pointer("/spec/clusterIP") {
                            resp_obj["spec"]["clusterIP"] = ip.clone();
                        }
                        if let Some(lb) = val.pointer("/spec/loadBalancerIP") {
                            resp_obj["spec"]["loadBalancerIP"] = lb.clone();
                        }
                        let mut mf = resp_obj
                            .pointer("/metadata/managedFields")
                            .and_then(|m| m.as_array())
                            .cloned()
                            .unwrap_or_default();
                        if !mf.iter().any(|e| {
                            e.get("manager").and_then(|m| m.as_str())
                                == Some(field_manager.as_str())
                                && e.get("operation").and_then(|o| o.as_str()) == Some("Apply")
                        }) {
                            mf.push(serde_json::json!({
                                "manager": field_manager,
                                "operation": "Apply",
                                "apiVersion": "v1"
                            }));
                        }
                        resp_obj["metadata"]["managedFields"] = serde_json::Value::Array(mf);
                        st.next_rv += 1;
                        resp_obj["metadata"]["resourceVersion"] =
                            serde_json::json!(st.next_rv.to_string());
                        st.live_svc = Some(resp_obj.clone());
                        return Ok(http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&resp_obj).unwrap()))
                            .unwrap());
                    }

                    if method == http::Method::DELETE {
                        let dp: serde_json::Value = if body_bytes.is_empty() {
                            serde_json::json!({})
                        } else {
                            serde_json::from_slice(&body_bytes).unwrap()
                        };
                        let uid = dp
                            .pointer("/preconditions/uid")
                            .and_then(|v| v.as_str())
                            .map(ToOwned::to_owned);
                        let rv = dp
                            .pointer("/preconditions/resourceVersion")
                            .and_then(|v| v.as_str())
                            .map(ToOwned::to_owned);
                        st.service_actions.push(SvcAction::Delete { uid, rv });
                        st.live_svc = None;
                        return Ok(http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                serde_json::to_vec(&serde_json::json!({
                                    "kind": "Status",
                                    "apiVersion": "v1",
                                    "status": "Success"
                                }))
                                .unwrap(),
                            ))
                            .unwrap());
                    }
                }

                if path.contains("/poddisruptionbudgets")
                    || path.contains("/horizontalpodautoscalers")
                {
                    if method == http::Method::GET {
                        return Ok(http::Response::builder()
                            .status(404)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                serde_json::to_vec(&serde_json::json!({
                                    "kind": "Status",
                                    "apiVersion": "v1",
                                    "status": "Failure",
                                    "reason": "NotFound",
                                    "code": 404
                                }))
                                .unwrap(),
                            ))
                            .unwrap());
                    }
                    state_cb
                        .lock()
                        .unwrap()
                        .other_resource_writes
                        .push(format!("{method} {path}"));
                    return Ok(http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(body_bytes))
                        .unwrap());
                }

                // Deployments PATCH
                state_cb
                    .lock()
                    .unwrap()
                    .other_resource_writes
                    .push(format!("{method} {path}"));
                Ok(http::Response::builder()
                    .status(200)
                    .header("content-type", "application/json")
                    .body(Body::from(body_bytes))
                    .unwrap())
            }
        });

        let client = kube::Client::new(svc_fn, "infra");

        // 1. 422 mentioning clusterIP out-of-range maps to non-retryable AddressNotUsable with no Deployment writes.
        state.lock().unwrap().next_create_status_err = Some((
            422,
            "Service \"gw\" is invalid: spec.clusterIPs[0]: Invalid value: \"198.51.100.1\": provided IP is not in the valid range".into(),
        ));
        let err = apply(&client, &g, &t).await.unwrap_err();
        assert!(matches!(
            err,
            ProvisionError::AddressNotUsable { ref message, retryable: false }
                if message.contains("clusterIP")
        ));
        assert!(
            state.lock().unwrap().other_resource_writes.is_empty(),
            "failed static Service apply must not provision Deployment/PDB/HPA"
        );
        state.lock().unwrap().service_actions.clear();

        // 2. 422 "already allocated" maps to retryable AddressNotUsable.
        state.lock().unwrap().next_create_status_err = Some((
            422,
            "Service \"gw\" is invalid: spec.clusterIPs: provided IP is already allocated".into(),
        ));
        let err = apply(&client, &g, &t).await.unwrap_err();
        assert!(matches!(
            err,
            ProvisionError::AddressNotUsable {
                retryable: true,
                ..
            }
        ));
        state.lock().unwrap().service_actions.clear();

        // 3. Unrelated 422 (not mentioning clusterIP/loadBalancerIP) remains ProvisionError::Kube.
        state.lock().unwrap().next_create_status_err = Some((
            422,
            "Service is invalid: spec.ports[0]: invalid port".into(),
        ));
        let err = apply(&client, &g, &t).await.unwrap_err();
        assert!(matches!(err, ProvisionError::Kube(_)));
        state.lock().unwrap().service_actions.clear();

        // 4. Initial create uses SERVICE_CREATE_FIELD_MANAGER, RV-guarded SSA PATCH with FIELD_MANAGER (cluster_ip == None),
        //    and RV-guarded merge patch dropping SERVICE_CREATE_FIELD_MANAGER from managedFields.
        let svc = apply(&client, &g, &t).await.unwrap();
        assert_eq!(
            svc.spec.as_ref().unwrap().cluster_ip.as_deref(),
            Some("10.43.250.10")
        );
        {
            let st = state.lock().unwrap();
            assert_eq!(st.service_actions.len(), 4);
            assert!(matches!(st.service_actions[0], SvcAction::Get));
            assert!(matches!(
                &st.service_actions[1],
                SvcAction::Create { field_manager, cluster_ip, dry_run: false }
                    if field_manager == SERVICE_CREATE_FIELD_MANAGER
                        && cluster_ip.as_deref() == Some("10.43.250.10")
            ));
            assert!(matches!(
                &st.service_actions[2],
                SvcAction::Patch { field_manager, rv, cluster_ip, .. }
                    if field_manager == FIELD_MANAGER && rv.is_some() && cluster_ip.is_none()
            ));
            assert!(matches!(
                &st.service_actions[3],
                SvcAction::MergeManagedFields { rv, managers }
                    if rv.is_some() && managers == &vec![FIELD_MANAGER.to_string()]
            ));
            assert!(!has_service_create_manager(&svc.metadata));
            assert!(has_apply_manager(&svc.metadata, FIELD_MANAGER));
            assert_eq!(st.other_resource_writes.len(), 1);
        }
        state.lock().unwrap().service_actions.clear();
        state.lock().unwrap().other_resource_writes.clear();

        // 5. Subsequent reconcile with matching ClusterIP skips create/delete/merge and uses RV-guarded SSA PATCH.
        apply(&client, &g, &t).await.unwrap();
        {
            let st = state.lock().unwrap();
            assert_eq!(st.service_actions.len(), 2);
            assert!(matches!(st.service_actions[0], SvcAction::Get));
            assert!(matches!(
                &st.service_actions[1],
                SvcAction::Patch { field_manager, rv, cluster_ip, .. }
                    if field_manager == FIELD_MANAGER && rv.is_some() && cluster_ip.is_none()
            ));
        }
        state.lock().unwrap().service_actions.clear();
        state.lock().unwrap().other_resource_writes.clear();

        // 6. Replacement to 10.43.250.11 when a competing Service already holds it:
        //    pre-flight catches the conflict WITHOUT deleting the working 10.43.250.10 Service.
        {
            let mut st = state.lock().unwrap();
            st.competing_svcs = vec![serde_json::json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": { "name": "other-svc", "namespace": "other-ns" },
                "spec": { "clusterIP": "10.43.250.11", "clusterIPs": ["10.43.250.11"] }
            })];
        }
        g.static_addresses = vec![RequestedStaticAddress {
            value: "10.43.250.11".into(),
            ip: "10.43.250.11".parse().unwrap(),
        }];
        let err = apply(&client, &g, &t).await.unwrap_err();
        assert!(matches!(
            err,
            ProvisionError::AddressNotUsable {
                retryable: true,
                ..
            }
        ));
        {
            let st = state.lock().unwrap();
            assert!(
                !st.service_actions
                    .iter()
                    .any(|a| matches!(a, SvcAction::Delete { .. }))
            );
            assert!(matches!(st.service_actions[0], SvcAction::Get));
            assert!(matches!(st.service_actions[1], SvcAction::ListAll));
            assert_eq!(
                st.live_svc
                    .as_ref()
                    .unwrap()
                    .pointer("/spec/clusterIP")
                    .and_then(|v| v.as_str()),
                Some("10.43.250.10")
            );
        }
        state.lock().unwrap().service_actions.clear();

        // 7. Out-of-range dry-run rejection before delete retains working 10.43.250.10 Service.
        state.lock().unwrap().competing_svcs.clear();
        state.lock().unwrap().next_dry_run_err = Some((
            422,
            "Service is invalid: spec.clusterIPs: provided IP is not in the valid range".into(),
        ));
        let err = apply(&client, &g, &t).await.unwrap_err();
        assert!(matches!(
            err,
            ProvisionError::AddressNotUsable {
                retryable: false,
                ..
            }
        ));
        {
            let st = state.lock().unwrap();
            assert!(
                !st.service_actions
                    .iter()
                    .any(|a| matches!(a, SvcAction::Delete { .. }))
            );
            assert_eq!(
                st.live_svc
                    .as_ref()
                    .unwrap()
                    .pointer("/spec/clusterIP")
                    .and_then(|v| v.as_str()),
                Some("10.43.250.10")
            );
        }
        state.lock().unwrap().service_actions.clear();

        // 7b. Admission-denied 403 on dry-run preflight fails BEFORE delete, preserving original UID, RV, and ClusterIP.
        let orig_uid = state
            .lock()
            .unwrap()
            .live_svc
            .as_ref()
            .and_then(|v| v.pointer("/metadata/uid"))
            .and_then(|v| v.as_str())
            .unwrap()
            .to_string();
        let orig_rv = state
            .lock()
            .unwrap()
            .live_svc
            .as_ref()
            .and_then(|v| v.pointer("/metadata/resourceVersion"))
            .and_then(|v| v.as_str())
            .unwrap()
            .to_string();
        state.lock().unwrap().next_dry_run_err = Some((
            403,
            "services \"minkgw-ip-probe\" is forbidden: ValidatingAdmissionPolicy denied IP 10.43.250.11".into(),
        ));
        let err = apply(&client, &g, &t).await.unwrap_err();
        assert!(matches!(
            err,
            ProvisionError::Kube(kube::Error::Api(ref ae)) if ae.code == 403
        ));
        {
            let st = state.lock().unwrap();
            assert!(
                !st.service_actions
                    .iter()
                    .any(|a| matches!(a, SvcAction::Delete { .. }))
            );
            assert_eq!(
                st.live_svc
                    .as_ref()
                    .unwrap()
                    .pointer("/metadata/uid")
                    .and_then(|v| v.as_str()),
                Some(orig_uid.as_str())
            );
            assert_eq!(
                st.live_svc
                    .as_ref()
                    .unwrap()
                    .pointer("/metadata/resourceVersion")
                    .and_then(|v| v.as_str()),
                Some(orig_rv.as_str())
            );
            assert_eq!(
                st.live_svc
                    .as_ref()
                    .unwrap()
                    .pointer("/spec/clusterIP")
                    .and_then(|v| v.as_str()),
                Some("10.43.250.10")
            );
        }
        state.lock().unwrap().service_actions.clear();

        // 8. TOCTOU race: pre-flight passes, then POST fails with 422 already allocated -> restores 10.43.250.10!
        state.lock().unwrap().next_create_status_err = Some((
            422,
            "Service is invalid: spec.clusterIPs: provided IP is already allocated".into(),
        ));
        let err = apply(&client, &g, &t).await.unwrap_err();
        assert!(matches!(
            err,
            ProvisionError::AddressNotUsable {
                retryable: true,
                ..
            }
        ));
        {
            let st = state.lock().unwrap();
            assert_eq!(
                st.live_svc
                    .as_ref()
                    .unwrap()
                    .pointer("/spec/clusterIP")
                    .and_then(|v| v.as_str()),
                Some("10.43.250.10")
            );
            assert!(matches!(
                st.service_actions.last().unwrap(),
                SvcAction::MergeManagedFields { managers, .. } if managers == &vec![FIELD_MANAGER.to_string()]
            ));
        }
        state.lock().unwrap().service_actions.clear();

        // 8b. TOCTOU 403 on real POST after DELETE also restores previous 10.43.250.10 Service.
        state.lock().unwrap().next_create_status_err = Some((
            403,
            "services \"gw\" is forbidden: policy activated during replacement".into(),
        ));
        let err = apply(&client, &g, &t).await.unwrap_err();
        assert!(matches!(
            err,
            ProvisionError::Kube(kube::Error::Api(ref ae)) if ae.code == 403
        ));
        {
            let st = state.lock().unwrap();
            assert_eq!(
                st.live_svc
                    .as_ref()
                    .unwrap()
                    .pointer("/spec/clusterIP")
                    .and_then(|v| v.as_str()),
                Some("10.43.250.10")
            );
        }
        state.lock().unwrap().service_actions.clear();

        // 9. Once conflict clears, changing static ClusterIP runs preflight, deletes owned Service with UID+RV, and recreates on 10.43.250.11.
        let recreated = apply(&client, &g, &t).await.unwrap();
        assert_eq!(
            recreated.spec.unwrap().cluster_ip.as_deref(),
            Some("10.43.250.11")
        );
        {
            let st = state.lock().unwrap();
            assert!(
                st.service_actions
                    .iter()
                    .any(|a| matches!(a, SvcAction::ListAll))
            );
            assert!(
                st.service_actions
                    .iter()
                    .any(|a| matches!(a, SvcAction::Create { dry_run: true, .. }))
            );
            assert!(st.service_actions.iter().any(|a| matches!(
                a,
                SvcAction::Delete { uid, rv } if uid.as_deref() == Some("svc-uid-1") && rv.is_some()
            )));
            assert!(st.service_actions.iter().any(|a| matches!(
                a,
                SvcAction::Create { cluster_ip, dry_run: false, .. }
                    if cluster_ip.as_deref() == Some("10.43.250.11")
            )));
        }
        state.lock().unwrap().service_actions.clear();
        state.lock().unwrap().other_resource_writes.clear();

        // 10. Race between GET and PATCH when live Service is swapped to a foreign Service:
        //     409 Conflict triggers retry GET which catches foreign ownership and aborts without mutation.
        let foreign_same_ip = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": expected_svc_name,
                "namespace": "infra",
                "uid": "foreign-svc-uid",
                "resourceVersion": "901"
            },
            "spec": {
                "clusterIP": "10.43.250.11",
                "selector": { "app": "foreign" },
                "ports": [{ "port": 9000, "protocol": "TCP" }]
            }
        });
        state.lock().unwrap().next_patch_swap_svc = Some(foreign_same_ip.clone());
        let err = apply(&client, &g, &t).await.unwrap_err();
        assert!(matches!(
            err,
            ProvisionError::AddressNotUsable {
                retryable: true,
                ..
            }
        ));
        {
            let st = state.lock().unwrap();
            assert_eq!(
                st.live_svc
                    .as_ref()
                    .unwrap()
                    .pointer("/metadata/ownerReferences"),
                None,
                "foreign Service must never receive Gateway ownerReferences"
            );
            assert_eq!(
                st.live_svc
                    .as_ref()
                    .unwrap()
                    .pointer("/spec/ports/0/port")
                    .and_then(|v| v.as_i64()),
                Some(9000)
            );
            assert_eq!(
                st.live_svc
                    .as_ref()
                    .unwrap()
                    .pointer("/spec/selector/app")
                    .and_then(|v| v.as_str()),
                Some("foreign")
            );
        }
        state.lock().unwrap().service_actions.clear();

        // 11. Unowned foreign Service at the generated name WITH matching IP returns AddressNotUsable with ONLY a GET.
        let err = apply(&client, &g, &t).await.unwrap_err();
        assert!(matches!(
            err,
            ProvisionError::AddressNotUsable {
                retryable: true,
                ..
            }
        ));
        {
            let st = state.lock().unwrap();
            assert_eq!(st.service_actions.len(), 1);
            assert!(matches!(st.service_actions[0], SvcAction::Get));
            assert_eq!(
                st.live_svc
                    .as_ref()
                    .unwrap()
                    .pointer("/spec/ports/0/port")
                    .and_then(|v| v.as_i64()),
                Some(9000)
            );
        }
        state.lock().unwrap().service_actions.clear();

        // 12. Foreign Service (not owned by Gateway) with mismatched ClusterIP returns AddressNotUsable without deleting.
        state.lock().unwrap().live_svc = Some(serde_json::json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": expected_svc_name,
                "namespace": "infra",
                "uid": "foreign-svc-uid",
                "resourceVersion": "99",
                "ownerReferences": [{
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "name": "other",
                    "uid": "other-uid",
                    "controller": true
                }]
            },
            "spec": { "clusterIP": "10.43.0.77" }
        }));
        let err = apply(&client, &g, &t).await.unwrap_err();
        assert!(matches!(
            err,
            ProvisionError::AddressNotUsable {
                retryable: true,
                ..
            }
        ));
        {
            let st = state.lock().unwrap();
            assert_eq!(st.service_actions.len(), 1);
            assert!(matches!(st.service_actions[0], SvcAction::Get));
            assert!(st.live_svc.is_some());
        }
        state.lock().unwrap().service_actions.clear();

        // 12b. Finding #2: clearing static_addresses on a foreign Service keeps ownership check,
        // returns ServiceNotOwned with ONLY a GET, and never mutates the foreign Service.
        let unowned_service = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": expected_svc_name,
                "namespace": "infra",
                "uid": "foreign-svc-uid-2",
                "resourceVersion": "101"
            },
            "spec": {
                "clusterIP": "10.43.250.11",
                "selector": { "owner": "elsewhere" },
                "ports": [{ "port": 9000, "protocol": "TCP" }]
            }
        });
        state.lock().unwrap().live_svc = Some(unowned_service.clone());
        let err = apply(&client, &g, &t).await.unwrap_err();
        assert!(matches!(
            err,
            ProvisionError::AddressNotUsable {
                retryable: true,
                ..
            }
        ));
        state.lock().unwrap().service_actions.clear();

        g.static_addresses.clear();
        let err = apply(&client, &g, &t).await.unwrap_err();
        assert!(matches!(err, ProvisionError::ServiceNotOwned { .. }));
        {
            let st = state.lock().unwrap();
            assert_eq!(st.service_actions.len(), 1);
            assert!(matches!(st.service_actions[0], SvcAction::Get));
            assert_eq!(st.live_svc.as_ref(), Some(&unowned_service));
        }
        state.lock().unwrap().service_actions.clear();

        // 12c. Dynamic mode when Service is absent uses create-only POST -> RV-guarded SSA PATCH -> MERGE;
        // and a POST 409 race with a concurrent foreign Service returns ServiceNotOwned cleanly.
        state.lock().unwrap().live_svc = None;
        let dyn_created = apply(&client, &g, &t).await.unwrap();
        assert!(!has_service_create_manager(&dyn_created.metadata));
        assert!(has_apply_manager(&dyn_created.metadata, FIELD_MANAGER));
        {
            let st = state.lock().unwrap();
            assert_eq!(st.service_actions.len(), 4);
            assert!(matches!(st.service_actions[0], SvcAction::Get));
            assert!(matches!(
                &st.service_actions[1],
                SvcAction::Create { field_manager, cluster_ip, dry_run: false }
                    if field_manager == SERVICE_CREATE_FIELD_MANAGER && cluster_ip.is_none()
            ));
            assert!(matches!(
                &st.service_actions[2],
                SvcAction::Patch { field_manager, rv, cluster_ip, .. }
                    if field_manager == FIELD_MANAGER && rv.is_some() && cluster_ip.is_none()
            ));
            assert!(matches!(
                &st.service_actions[3],
                SvcAction::MergeManagedFields { rv, managers }
                    if rv.is_some() && managers == &vec![FIELD_MANAGER.to_string()]
            ));
        }
        state.lock().unwrap().service_actions.clear();

        state.lock().unwrap().live_svc = None;
        state.lock().unwrap().next_post_conflict_swap_svc = Some(unowned_service.clone());
        let race_err = apply(&client, &g, &t).await.unwrap_err();
        assert!(matches!(race_err, ProvisionError::ServiceNotOwned { .. }));
        assert_eq!(
            state.lock().unwrap().live_svc.as_ref(),
            Some(&unowned_service)
        );
        state.lock().unwrap().service_actions.clear();

        // 13. Crash recovery: owned Service with leftover SERVICE_CREATE_FIELD_MANAGER drops it before returning.
        g.static_addresses = vec![RequestedStaticAddress {
            value: "10.43.250.11".into(),
            ip: "10.43.250.11".parse().unwrap(),
        }];
        state.lock().unwrap().live_svc = Some(serde_json::json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": expected_svc_name,
                "namespace": "infra",
                "uid": "svc-uid-1",
                "resourceVersion": "100",
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "Gateway",
                    "name": g.name,
                    "uid": g.uid,
                    "controller": true
                }],
                "managedFields": [
                    { "manager": SERVICE_CREATE_FIELD_MANAGER, "operation": "Update" },
                    { "manager": FIELD_MANAGER, "operation": "Apply" }
                ]
            },
            "spec": { "clusterIP": "10.43.250.11" }
        }));
        let recovered = apply(&client, &g, &t).await.unwrap();
        assert!(!has_service_create_manager(&recovered.metadata));
        assert!(has_apply_manager(&recovered.metadata, FIELD_MANAGER));
        state.lock().unwrap().service_actions.clear();
        state.lock().unwrap().other_resource_writes.clear();

        // 14. Static -> dynamic transition checks ownership via GET, preserves ClusterIP, and completes with RV-guarded SSA PATCH.
        g.static_addresses.clear();
        let dyn_svc = apply(&client, &g, &t).await.unwrap();
        assert_eq!(
            dyn_svc.spec.unwrap().cluster_ip.as_deref(),
            Some("10.43.250.11")
        );
        {
            let st = state.lock().unwrap();
            assert_eq!(st.service_actions.len(), 2);
            assert!(matches!(st.service_actions[0], SvcAction::Get));
            assert!(matches!(
                &st.service_actions[1],
                SvcAction::Patch { field_manager, rv, cluster_ip, .. }
                    if field_manager == FIELD_MANAGER && rv.is_some() && cluster_ip.is_none()
            ));
        }
        state.lock().unwrap().service_actions.clear();

        // 15. LoadBalancer static IP checks ownership via GET and uses RV-guarded SSA PATCH without DELETE;
        // a 422 mentioning loadBalancerIP maps to AddressNotUsable.
        t.service_type = "LoadBalancer".into();
        g.static_addresses = vec![RequestedStaticAddress {
            value: "192.0.2.50".into(),
            ip: "192.0.2.50".parse().unwrap(),
        }];
        apply(&client, &g, &t).await.unwrap();
        {
            let st = state.lock().unwrap();
            assert_eq!(st.service_actions.len(), 2);
            assert!(matches!(st.service_actions[0], SvcAction::Get));
            assert!(matches!(
                &st.service_actions[1],
                SvcAction::Patch { field_manager, rv, cluster_ip, load_balancer_ip }
                    if field_manager == FIELD_MANAGER
                        && rv.is_some()
                        && cluster_ip.is_none()
                        && load_balancer_ip.as_deref() == Some("192.0.2.50")
            ));
        }
    }

    #[tokio::test]
    async fn apply_service_exhausted_handoff_retries_returns_error_without_panic() {
        use kube::client::Body;
        use std::sync::{Arc, Mutex};

        #[derive(Clone, Copy)]
        enum FinalAttemptMode {
            Patch,
            Merge,
            Post,
        }

        for mode in [
            FinalAttemptMode::Patch,
            FinalAttemptMode::Merge,
            FinalAttemptMode::Post,
        ] {
            let mut t = tpl();
            t.service_type = "ClusterIP".into();
            t.grpc_tls_secret = None;
            t.pdb_enabled = false;
            let mut g = gw();
            g.static_addresses = vec![RequestedStaticAddress {
                value: "10.43.250.20".into(),
                ip: "10.43.250.20".parse().unwrap(),
            }];
            let svc_name = service_object_name(&g.name, &g.uid);

            let post_attempts = Arc::new(Mutex::new(0usize));
            let post_attempts_cb = Arc::clone(&post_attempts);
            let svc_name_cb = svc_name.clone();

            let svc_fn = tower::service_fn(move |req: http::Request<Body>| {
                let post_attempts_cb = Arc::clone(&post_attempts_cb);
                let svc_name_cb = svc_name_cb.clone();
                async move {
                    let method = req.method().clone();
                    let path = req.uri().path().to_string();
                    let query = req.uri().query().unwrap_or("").to_string();
                    let is_merge_patch = req
                        .headers()
                        .get("content-type")
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|ct| ct.contains("merge-patch"));
                    let field_manager = query
                        .split('&')
                        .find_map(|kv| kv.strip_prefix("fieldManager="))
                        .unwrap_or("")
                        .to_string();
                    let body_bytes = req.into_body().collect_bytes().await.unwrap();

                    if method == http::Method::GET && path.ends_with(&svc_name_cb) {
                        return Ok::<_, std::convert::Infallible>(
                            http::Response::builder()
                                .status(404)
                                .header("content-type", "application/json")
                                .body(Body::from(
                                    serde_json::to_vec(&serde_json::json!({
                                        "kind": "Status",
                                        "apiVersion": "v1",
                                        "status": "Failure",
                                        "reason": "NotFound",
                                        "code": 404
                                    }))
                                    .unwrap(),
                                ))
                                .unwrap(),
                        );
                    }

                    if method == http::Method::POST {
                        let mut attempt = post_attempts_cb.lock().unwrap();
                        *attempt += 1;
                        let current = *attempt;
                        drop(attempt);
                        if current < MAX_SERVICE_APPLY_ATTEMPTS
                            || matches!(mode, FinalAttemptMode::Post)
                        {
                            return Ok(http::Response::builder()
                                .status(409)
                                .header("content-type", "application/json")
                                .body(Body::from(
                                    serde_json::to_vec(&serde_json::json!({
                                        "kind": "Status",
                                        "apiVersion": "v1",
                                        "status": "Failure",
                                        "reason": "AlreadyExists",
                                        "message": "services already exists",
                                        "code": 409
                                    }))
                                    .unwrap(),
                                ))
                                .unwrap());
                        }
                        let mut val: serde_json::Value =
                            serde_json::from_slice(&body_bytes).unwrap();
                        val["metadata"]["uid"] = serde_json::json!("svc-uid-final");
                        val["metadata"]["resourceVersion"] = serde_json::json!("50");
                        val["metadata"]["managedFields"] = serde_json::json!([{
                            "manager": field_manager,
                            "operation": "Update",
                            "apiVersion": "v1"
                        }]);
                        return Ok(http::Response::builder()
                            .status(201)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&val).unwrap()))
                            .unwrap());
                    }

                    if method == http::Method::PATCH {
                        if (!is_merge_patch && matches!(mode, FinalAttemptMode::Patch))
                            || (is_merge_patch && matches!(mode, FinalAttemptMode::Merge))
                        {
                            return Ok(http::Response::builder()
                                .status(409)
                                .header("content-type", "application/json")
                                .body(Body::from(
                                    serde_json::to_vec(&serde_json::json!({
                                        "kind": "Status",
                                        "apiVersion": "v1",
                                        "status": "Failure",
                                        "reason": "Conflict",
                                        "message": "final attempt conflict",
                                        "code": 409
                                    }))
                                    .unwrap(),
                                ))
                                .unwrap());
                        }
                        let mut val: serde_json::Value =
                            serde_json::from_slice(&body_bytes).unwrap();
                        val["metadata"]["uid"] = serde_json::json!("svc-uid-final");
                        val["metadata"]["resourceVersion"] = serde_json::json!("51");
                        val["metadata"]["managedFields"] = serde_json::json!([
                            { "manager": SERVICE_CREATE_FIELD_MANAGER, "operation": "Update", "apiVersion": "v1" },
                            { "manager": FIELD_MANAGER, "operation": "Apply", "apiVersion": "v1" }
                        ]);
                        return Ok(http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&val).unwrap()))
                            .unwrap());
                    }

                    unreachable!("unexpected request {method} {path}")
                }
            });

            let client = kube::Client::new(svc_fn, "infra");
            let err = apply(&client, &g, &t).await.unwrap_err();
            assert!(
                matches!(err, ProvisionError::Kube(ref e) if api_code(e) == Some(409)),
                "exhausted retry budget must return 409 Kube error instead of panicking, got {err:?}"
            );
            assert_eq!(*post_attempts.lock().unwrap(), MAX_SERVICE_APPLY_ATTEMPTS);
        }
    }

    #[tokio::test]
    async fn apply_static_node_port_preserves_allocated_node_ports_on_replace_and_rollback() {
        use kube::client::Body;
        use std::sync::{Arc, Mutex};

        #[derive(Clone, Debug)]
        struct CreatePortLog {
            dry_run: bool,
            cluster_ip: Option<String>,
            node_ports: Vec<(i32, Option<i32>)>,
        }

        #[derive(Default)]
        struct NpState {
            live_svc: Option<serde_json::Value>,
            creates: Vec<CreatePortLog>,
            next_create_err: Option<(u16, String)>,
            reject_explicit_node_port_once: bool,
            next_rv: u64,
            next_auto_base: i32,
        }

        let mut t = tpl();
        t.service_type = "NodePort".into();
        t.grpc_tls_secret = None;
        t.pdb_enabled = false;
        let mut g = gw();
        g.ports = vec![
            ListenerPort {
                port: 80,
                protocol: L4Protocol::Tcp,
            },
            ListenerPort {
                port: 82,
                protocol: L4Protocol::Tcp,
            },
        ];
        g.static_addresses = vec![RequestedStaticAddress {
            value: "10.43.250.30".into(),
            ip: "10.43.250.30".parse().unwrap(),
        }];
        let svc_name = service_object_name(&g.name, &g.uid);

        let state = Arc::new(Mutex::new(NpState {
            next_auto_base: 31956,
            ..Default::default()
        }));
        let state_cb = Arc::clone(&state);
        let svc_name_cb = svc_name.clone();

        let svc_fn = tower::service_fn(move |req: http::Request<Body>| {
            let state_cb = Arc::clone(&state_cb);
            let svc_name_cb = svc_name_cb.clone();
            async move {
                let method = req.method().clone();
                let uri = req.uri().clone();
                let path = uri.path().to_string();
                let query = uri.query().unwrap_or("").to_string();
                let is_merge_patch = req
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|ct| ct.contains("merge-patch"));
                let field_manager = query
                    .split('&')
                    .find_map(|kv| kv.strip_prefix("fieldManager="))
                    .unwrap_or("")
                    .to_string();
                let dry_run = query.split('&').any(|kv| kv == "dryRun=All");
                let body_bytes = req.into_body().collect_bytes().await.unwrap();

                if path == "/api/v1/services" && method == http::Method::GET {
                    let items = state_cb
                        .lock()
                        .unwrap()
                        .live_svc
                        .clone()
                        .into_iter()
                        .collect::<Vec<_>>();
                    return Ok::<_, std::convert::Infallible>(
                        http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                serde_json::to_vec(&serde_json::json!({
                                    "apiVersion": "v1",
                                    "kind": "ServiceList",
                                    "items": items
                                }))
                                .unwrap(),
                            ))
                            .unwrap(),
                    );
                }

                if path.contains("/services") {
                    let mut st = state_cb.lock().unwrap();
                    if method == http::Method::GET && path.ends_with(&svc_name_cb) {
                        return match st.live_svc.clone() {
                            Some(obj) => Ok(http::Response::builder()
                                .status(200)
                                .header("content-type", "application/json")
                                .body(Body::from(serde_json::to_vec(&obj).unwrap()))
                                .unwrap()),
                            None => Ok(http::Response::builder()
                                .status(404)
                                .header("content-type", "application/json")
                                .body(Body::from(
                                    serde_json::to_vec(&serde_json::json!({
                                        "kind": "Status",
                                        "apiVersion": "v1",
                                        "status": "Failure",
                                        "reason": "NotFound",
                                        "code": 404
                                    }))
                                    .unwrap(),
                                ))
                                .unwrap()),
                        };
                    }

                    if method == http::Method::POST {
                        let mut val: serde_json::Value =
                            serde_json::from_slice(&body_bytes).unwrap();
                        let cluster_ip = val
                            .pointer("/spec/clusterIP")
                            .and_then(|v| v.as_str())
                            .map(ToOwned::to_owned);
                        let node_ports: Vec<(i32, Option<i32>)> = val
                            .pointer("/spec/ports")
                            .and_then(|v| v.as_array())
                            .into_iter()
                            .flatten()
                            .map(|p| {
                                (
                                    p.get("port").and_then(|x| x.as_i64()).unwrap_or(0) as i32,
                                    p.get("nodePort").and_then(|x| x.as_i64()).map(|x| x as i32),
                                )
                            })
                            .collect();
                        st.creates.push(CreatePortLog {
                            dry_run,
                            cluster_ip,
                            node_ports: node_ports.clone(),
                        });
                        if dry_run {
                            val["metadata"]["name"] = serde_json::json!("minkgw-ip-probe-dryrun");
                            val["metadata"]["uid"] = serde_json::json!("dryrun-uid");
                            return Ok(http::Response::builder()
                                .status(201)
                                .header("content-type", "application/json")
                                .body(Body::from(serde_json::to_vec(&val).unwrap()))
                                .unwrap());
                        }
                        if st.reject_explicit_node_port_once
                            && node_ports.iter().any(|(_, np)| np.is_some())
                        {
                            st.reject_explicit_node_port_once = false;
                            return Ok(http::Response::builder()
                                .status(422)
                                .header("content-type", "application/json")
                                .body(Body::from(
                                    serde_json::to_vec(&serde_json::json!({
                                        "kind": "Status",
                                        "apiVersion": "v1",
                                        "status": "Failure",
                                        "reason": "Invalid",
                                        "message": "Service \"gw\" is invalid: spec.ports[0].nodePort: Invalid value: 31956: provided port is already allocated",
                                        "code": 422
                                    }))
                                    .unwrap(),
                                ))
                                .unwrap());
                        }
                        if let Some((code, msg)) = st.next_create_err.take() {
                            return Ok(http::Response::builder()
                                .status(code)
                                .header("content-type", "application/json")
                                .body(Body::from(
                                    serde_json::to_vec(&serde_json::json!({
                                        "kind": "Status",
                                        "apiVersion": "v1",
                                        "status": "Failure",
                                        "reason": "Invalid",
                                        "message": msg,
                                        "code": code
                                    }))
                                    .unwrap(),
                                ))
                                .unwrap());
                        }
                        let mut auto_base = st.next_auto_base;
                        let mut allocated_any = false;
                        if let Some(ports) = val
                            .pointer_mut("/spec/ports")
                            .and_then(|p| p.as_array_mut())
                        {
                            for p in ports.iter_mut() {
                                if p.get("nodePort").is_none_or(|x| x.is_null()) {
                                    p["nodePort"] = serde_json::json!(auto_base);
                                    auto_base += 1;
                                    allocated_any = true;
                                }
                            }
                        }
                        if allocated_any {
                            st.next_auto_base = 32100;
                        }
                        st.next_rv += 1;
                        val["metadata"]["uid"] = serde_json::json!("svc-uid-np");
                        val["metadata"]["resourceVersion"] =
                            serde_json::json!(st.next_rv.to_string());
                        val["metadata"]["managedFields"] = serde_json::json!([{
                            "manager": field_manager,
                            "operation": "Update",
                            "apiVersion": "v1"
                        }]);
                        st.live_svc = Some(val.clone());
                        return Ok(http::Response::builder()
                            .status(201)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&val).unwrap()))
                            .unwrap());
                    }

                    if method == http::Method::PATCH {
                        let val: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
                        let mut resp_obj = st.live_svc.clone().unwrap_or_else(|| val.clone());
                        if is_merge_patch {
                            resp_obj["metadata"]["managedFields"] = val
                                .pointer("/metadata/managedFields")
                                .cloned()
                                .unwrap_or_else(|| serde_json::json!([]));
                        } else {
                            let mut mf = resp_obj
                                .pointer("/metadata/managedFields")
                                .and_then(|m| m.as_array())
                                .cloned()
                                .unwrap_or_default();
                            if !mf.iter().any(|e| {
                                e.get("manager").and_then(|m| m.as_str())
                                    == Some(field_manager.as_str())
                            }) {
                                mf.push(serde_json::json!({
                                    "manager": field_manager,
                                    "operation": "Apply",
                                    "apiVersion": "v1"
                                }));
                            }
                            resp_obj["metadata"]["managedFields"] = serde_json::Value::Array(mf);
                        }
                        st.next_rv += 1;
                        resp_obj["metadata"]["resourceVersion"] =
                            serde_json::json!(st.next_rv.to_string());
                        st.live_svc = Some(resp_obj.clone());
                        return Ok(http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&resp_obj).unwrap()))
                            .unwrap());
                    }

                    if method == http::Method::DELETE {
                        st.live_svc = None;
                        return Ok(http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                serde_json::to_vec(&serde_json::json!({
                                    "kind": "Status",
                                    "apiVersion": "v1",
                                    "status": "Success"
                                }))
                                .unwrap(),
                            ))
                            .unwrap());
                    }
                }

                if path.contains("/poddisruptionbudgets")
                    || path.contains("/horizontalpodautoscalers")
                {
                    if method == http::Method::GET {
                        return Ok(http::Response::builder()
                            .status(404)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                serde_json::to_vec(&serde_json::json!({
                                    "kind": "Status",
                                    "apiVersion": "v1",
                                    "status": "Failure",
                                    "reason": "NotFound",
                                    "code": 404
                                }))
                                .unwrap(),
                            ))
                            .unwrap());
                    }
                    return Ok(http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(body_bytes))
                        .unwrap());
                }

                Ok(http::Response::builder()
                    .status(200)
                    .header("content-type", "application/json")
                    .body(Body::from(body_bytes))
                    .unwrap())
            }
        });

        let client = kube::Client::new(svc_fn, "infra");

        // 1. Initial NodePort create allocates 31956 (port 80) and 31957 (port 82).
        let init = apply(&client, &g, &t).await.unwrap();
        let init_nps: Vec<(i32, Option<i32>)> = init
            .spec
            .as_ref()
            .unwrap()
            .ports
            .as_ref()
            .unwrap()
            .iter()
            .map(|p| (p.port, p.node_port))
            .collect();
        assert_eq!(init_nps, vec![(80, Some(31956)), (82, Some(31957))]);
        state.lock().unwrap().creates.clear();

        // 2. Replacing static IP .30 -> .31 strips nodePort on dry-run probe and preserves 31956/31957 on replacement.
        g.static_addresses = vec![RequestedStaticAddress {
            value: "10.43.250.31".into(),
            ip: "10.43.250.31".parse().unwrap(),
        }];
        let swapped = apply(&client, &g, &t).await.unwrap();
        assert_eq!(
            swapped.spec.as_ref().unwrap().cluster_ip.as_deref(),
            Some("10.43.250.31")
        );
        let swapped_nps: Vec<(i32, Option<i32>)> = swapped
            .spec
            .as_ref()
            .unwrap()
            .ports
            .as_ref()
            .unwrap()
            .iter()
            .map(|p| (p.port, p.node_port))
            .collect();
        assert_eq!(swapped_nps, vec![(80, Some(31956)), (82, Some(31957))]);
        {
            let st = state.lock().unwrap();
            assert_eq!(st.creates.len(), 2);
            assert!(st.creates[0].dry_run);
            assert_eq!(st.creates[0].node_ports, vec![(80, None), (82, None)]);
            assert!(!st.creates[1].dry_run);
            assert_eq!(st.creates[1].cluster_ip.as_deref(), Some("10.43.250.31"));
            assert_eq!(
                st.creates[1].node_ports,
                vec![(80, Some(31956)), (82, Some(31957))]
            );
        }
        state.lock().unwrap().creates.clear();

        // 3. Failed TOCTOU replacement (.31 -> .32) restores both previous clusterIP .31 AND nodePorts 31956/31957.
        g.static_addresses = vec![RequestedStaticAddress {
            value: "10.43.250.32".into(),
            ip: "10.43.250.32".parse().unwrap(),
        }];
        state.lock().unwrap().next_create_err = Some((
            422,
            "Service is invalid: spec.clusterIPs: provided IP is already allocated".into(),
        ));
        let err = apply(&client, &g, &t).await.unwrap_err();
        assert!(matches!(err, ProvisionError::AddressNotUsable { .. }));
        {
            let st = state.lock().unwrap();
            let restored = st.creates.last().unwrap();
            assert!(!restored.dry_run);
            assert_eq!(restored.cluster_ip.as_deref(), Some("10.43.250.31"));
            assert_eq!(
                restored.node_ports,
                vec![(80, Some(31956)), (82, Some(31957))]
            );
        }
        state.lock().unwrap().creates.clear();

        // 4. If a concurrent Service grabs a preserved nodePort (422 mentioning nodePort), fallback retries cleanly without explicit nodePorts.
        state.lock().unwrap().reject_explicit_node_port_once = true;
        let fallback = apply(&client, &g, &t).await.unwrap();
        let fallback_nps: Vec<(i32, Option<i32>)> = fallback
            .spec
            .as_ref()
            .unwrap()
            .ports
            .as_ref()
            .unwrap()
            .iter()
            .map(|p| (p.port, p.node_port))
            .collect();
        assert_eq!(fallback_nps, vec![(80, Some(32100)), (82, Some(32101))]);
        {
            let st = state.lock().unwrap();
            assert_eq!(st.creates.len(), 3);
            assert_eq!(st.creates[2].node_ports, vec![(80, None), (82, None)]);
        }
    }

    #[tokio::test]
    async fn apply_static_cluster_ip_rollback_restores_prior_service_spec_and_metadata() {
        use kube::client::Body;
        use std::sync::{Arc, Mutex};

        #[derive(Default)]
        struct RbState {
            live_svc: Option<serde_json::Value>,
            posts: Vec<(bool, serde_json::Value)>,
            patches: Vec<(bool, serde_json::Value)>,
            next_rv: u64,
            next_uid: u64,
        }

        let mut t = tpl();
        t.service_type = "ClusterIP".into();
        t.grpc_tls_secret = None;
        t.pdb_enabled = false;

        let mut g = gw();
        g.ports = vec![
            ListenerPort {
                port: 80,
                protocol: L4Protocol::Tcp,
            },
            ListenerPort {
                port: 81,
                protocol: L4Protocol::Tcp,
            },
        ];
        g.infra_annotations = BTreeMap::from([("example.com/old".into(), "yes".into())]);
        g.static_addresses = vec![RequestedStaticAddress {
            value: "10.43.250.10".into(),
            ip: "10.43.250.10".parse().unwrap(),
        }];
        let svc_name = service_object_name(&g.name, &g.uid);

        let state = Arc::new(Mutex::new(RbState::default()));
        let state_cb = Arc::clone(&state);
        let svc_name_cb = svc_name.clone();

        let svc_fn = tower::service_fn(move |req: http::Request<Body>| {
            let state_cb = Arc::clone(&state_cb);
            let svc_name_cb = svc_name_cb.clone();
            async move {
                let method = req.method().clone();
                let uri = req.uri().clone();
                let path = uri.path().to_string();
                let query = uri.query().unwrap_or("").to_string();
                let is_merge_patch = req
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|ct| ct.contains("merge-patch"));
                let field_manager = query
                    .split('&')
                    .find_map(|kv| kv.strip_prefix("fieldManager="))
                    .unwrap_or("")
                    .to_string();
                let dry_run = query.split('&').any(|kv| kv == "dryRun=All");
                let body_bytes = req.into_body().collect_bytes().await.unwrap();

                if path == "/api/v1/services" && method == http::Method::GET {
                    let items = state_cb
                        .lock()
                        .unwrap()
                        .live_svc
                        .clone()
                        .into_iter()
                        .collect::<Vec<_>>();
                    return Ok::<_, std::convert::Infallible>(
                        http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                serde_json::to_vec(&serde_json::json!({
                                    "apiVersion": "v1",
                                    "kind": "ServiceList",
                                    "items": items
                                }))
                                .unwrap(),
                            ))
                            .unwrap(),
                    );
                }

                if path.contains("/services") {
                    let mut st = state_cb.lock().unwrap();
                    if method == http::Method::GET && path.ends_with(&svc_name_cb) {
                        return match st.live_svc.clone() {
                            Some(obj) => Ok(http::Response::builder()
                                .status(200)
                                .header("content-type", "application/json")
                                .body(Body::from(serde_json::to_vec(&obj).unwrap()))
                                .unwrap()),
                            None => Ok(http::Response::builder()
                                .status(404)
                                .header("content-type", "application/json")
                                .body(Body::from(
                                    serde_json::to_vec(&serde_json::json!({
                                        "kind": "Status",
                                        "apiVersion": "v1",
                                        "status": "Failure",
                                        "reason": "NotFound",
                                        "code": 404
                                    }))
                                    .unwrap(),
                                ))
                                .unwrap()),
                        };
                    }

                    if method == http::Method::POST {
                        let mut val: serde_json::Value =
                            serde_json::from_slice(&body_bytes).unwrap();
                        st.posts.push((dry_run, val.clone()));
                        if dry_run {
                            val["metadata"]["name"] = serde_json::json!("minkgw-ip-probe-dryrun");
                            val["metadata"]["uid"] = serde_json::json!("dryrun-uid");
                            return Ok(http::Response::builder()
                                .status(201)
                                .header("content-type", "application/json")
                                .body(Body::from(serde_json::to_vec(&val).unwrap()))
                                .unwrap());
                        }
                        let has_port_82 = val
                            .pointer("/spec/ports")
                            .and_then(|v| v.as_array())
                            .is_some_and(|ports| {
                                ports
                                    .iter()
                                    .any(|p| p.get("port").and_then(|x| x.as_i64()) == Some(82))
                            });
                        if val.pointer("/metadata/name").and_then(|v| v.as_str())
                            == Some(&svc_name_cb)
                            && has_port_82
                        {
                            return Ok(http::Response::builder()
                                .status(403)
                                .header("content-type", "application/json")
                                .body(Body::from(
                                    serde_json::to_vec(&serde_json::json!({
                                        "kind": "Status",
                                        "apiVersion": "v1",
                                        "status": "Failure",
                                        "reason": "Forbidden",
                                        "message": "services forbidden: port 82 denied for generated service name",
                                        "code": 403
                                    }))
                                    .unwrap(),
                                ))
                                .unwrap());
                        }
                        st.next_rv += 1;
                        st.next_uid += 1;
                        let cip = val
                            .pointer("/spec/clusterIP")
                            .and_then(|v| v.as_str())
                            .map(ToOwned::to_owned);
                        if let Some(ip) = cip {
                            val["spec"]["clusterIPs"] = serde_json::json!([ip]);
                        }
                        val["metadata"]["uid"] =
                            serde_json::json!(format!("svc-uid-{}", st.next_uid));
                        val["metadata"]["resourceVersion"] =
                            serde_json::json!(st.next_rv.to_string());
                        val["metadata"]["managedFields"] = serde_json::json!([{
                            "manager": field_manager,
                            "operation": "Update",
                            "apiVersion": "v1"
                        }]);
                        st.live_svc = Some(val.clone());
                        return Ok(http::Response::builder()
                            .status(201)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&val).unwrap()))
                            .unwrap());
                    }

                    if method == http::Method::PATCH {
                        let val: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
                        st.patches.push((is_merge_patch, val.clone()));
                        let mut resp_obj = st.live_svc.clone().unwrap_or_else(|| val.clone());
                        if is_merge_patch {
                            resp_obj["metadata"]["managedFields"] = val
                                .pointer("/metadata/managedFields")
                                .cloned()
                                .unwrap_or_else(|| serde_json::json!([]));
                        } else {
                            if let Some(ann) = val.pointer("/metadata/annotations") {
                                resp_obj["metadata"]["annotations"] = ann.clone();
                            }
                            if let Some(ports) = val.pointer("/spec/ports") {
                                resp_obj["spec"]["ports"] = ports.clone();
                            }
                            if let Some(sel) = val.pointer("/spec/selector") {
                                resp_obj["spec"]["selector"] = sel.clone();
                            }
                            let mut mf = resp_obj
                                .pointer("/metadata/managedFields")
                                .and_then(|m| m.as_array())
                                .cloned()
                                .unwrap_or_default();
                            if !mf.iter().any(|e| {
                                e.get("manager").and_then(|m| m.as_str())
                                    == Some(field_manager.as_str())
                            }) {
                                mf.push(serde_json::json!({
                                    "manager": field_manager,
                                    "operation": "Apply",
                                    "apiVersion": "v1"
                                }));
                            }
                            resp_obj["metadata"]["managedFields"] = serde_json::Value::Array(mf);
                        }
                        st.next_rv += 1;
                        resp_obj["metadata"]["resourceVersion"] =
                            serde_json::json!(st.next_rv.to_string());
                        st.live_svc = Some(resp_obj.clone());
                        return Ok(http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&resp_obj).unwrap()))
                            .unwrap());
                    }

                    if method == http::Method::DELETE {
                        st.live_svc = None;
                        return Ok(http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                serde_json::to_vec(&serde_json::json!({
                                    "kind": "Status",
                                    "apiVersion": "v1",
                                    "status": "Success"
                                }))
                                .unwrap(),
                            ))
                            .unwrap());
                    }
                }

                if path.contains("/poddisruptionbudgets")
                    || path.contains("/horizontalpodautoscalers")
                {
                    if method == http::Method::GET {
                        return Ok(http::Response::builder()
                            .status(404)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                serde_json::to_vec(&serde_json::json!({
                                    "kind": "Status",
                                    "apiVersion": "v1",
                                    "status": "Failure",
                                    "reason": "NotFound",
                                    "code": 404
                                }))
                                .unwrap(),
                            ))
                            .unwrap());
                    }
                    return Ok(http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(body_bytes))
                        .unwrap());
                }

                Ok(http::Response::builder()
                    .status(200)
                    .header("content-type", "application/json")
                    .body(Body::from(body_bytes))
                    .unwrap())
            }
        });

        let client = kube::Client::new(svc_fn, "infra");

        // 1. Provision initial Service on 10.43.250.10 with ports [80, 81] and old annotation.
        let init = apply(&client, &g, &t).await.unwrap();
        assert_eq!(
            init.spec.as_ref().unwrap().cluster_ip.as_deref(),
            Some("10.43.250.10")
        );
        {
            let mut st = state.lock().unwrap();
            st.posts.clear();
            st.patches.clear();
        }

        // 2. Simultaneously update static IP (.10 -> .11), ports ([80, 81] -> [80, 82]), and annotations.
        //    Dry-run passes on generateName, real POST gets 403 -> rollback must use the PRIOR snapshot ([80, 81], old annotation).
        g.static_addresses = vec![RequestedStaticAddress {
            value: "10.43.250.11".into(),
            ip: "10.43.250.11".parse().unwrap(),
        }];
        g.ports = vec![
            ListenerPort {
                port: 80,
                protocol: L4Protocol::Tcp,
            },
            ListenerPort {
                port: 82,
                protocol: L4Protocol::Tcp,
            },
        ];
        g.infra_annotations = BTreeMap::from([("example.com/new".into(), "yes".into())]);

        let err = apply(&client, &g, &t).await.unwrap_err();
        assert!(matches!(
            err,
            ProvisionError::Kube(kube::Error::Api(ref ae)) if ae.code == 403
        ));

        let st = state.lock().unwrap();
        let live_json = st
            .live_svc
            .as_ref()
            .expect("prior Service must be restored after 403 on real create");
        let live: Service = serde_json::from_value(live_json.clone()).unwrap();
        assert_eq!(
            live.spec.as_ref().unwrap().cluster_ip.as_deref(),
            Some("10.43.250.10")
        );
        let live_ports: Vec<i32> = live
            .spec
            .as_ref()
            .unwrap()
            .ports
            .as_ref()
            .unwrap()
            .iter()
            .map(|p| p.port)
            .collect();
        assert_eq!(live_ports, vec![80, 81]);
        assert_eq!(
            live.spec.as_ref().unwrap().selector.as_ref(),
            Some(&pod_selector(&g))
        );
        assert_eq!(
            live.metadata
                .annotations
                .as_ref()
                .and_then(|a| a.get("example.com/old"))
                .map(String::as_str),
            Some("yes")
        );
        assert!(
            live.metadata
                .annotations
                .as_ref()
                .is_none_or(|a| !a.contains_key("example.com/new"))
        );
        assert!(!has_service_create_manager(&live.metadata));
        assert!(has_apply_manager(&live.metadata, FIELD_MANAGER));

        let rollback_post = &st.posts.last().unwrap().1;
        assert!(rollback_post.pointer("/metadata/uid").is_none());
        assert!(rollback_post.pointer("/metadata/resourceVersion").is_none());
        assert!(rollback_post.pointer("/metadata/managedFields").is_none());
        assert!(rollback_post.pointer("/spec/clusterIPs").is_none());
    }

    #[tokio::test]
    async fn apply_static_node_port_waits_for_delayed_deletion_and_preserves_node_ports() {
        use kube::client::Body;
        use std::sync::{Arc, Mutex};

        type RecordedPost = (Option<String>, Vec<(i32, Option<i32>)>);

        #[derive(Default)]
        struct DelayState {
            live_svc: Option<serde_json::Value>,
            remaining_terminating_gets: Option<usize>,
            real_posts: Vec<RecordedPost>,
            deletes: usize,
            next_rv: u64,
        }

        let mut t = tpl();
        t.service_type = "NodePort".into();
        t.grpc_tls_secret = None;
        t.pdb_enabled = false;

        let mut g = gw();
        g.ports = vec![
            ListenerPort {
                port: 80,
                protocol: L4Protocol::Tcp,
            },
            ListenerPort {
                port: 81,
                protocol: L4Protocol::Tcp,
            },
        ];
        g.static_addresses = vec![RequestedStaticAddress {
            value: "10.43.250.30".into(),
            ip: "10.43.250.30".parse().unwrap(),
        }];
        let svc_name = service_object_name(&g.name, &g.uid);

        let initial_svc = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": svc_name,
                "namespace": "infra",
                "uid": "svc-uid-delay-1",
                "resourceVersion": "1",
                "finalizers": ["example.com/hold"],
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "Gateway",
                    "name": g.name,
                    "uid": g.uid,
                    "controller": true
                }],
                "managedFields": [{
                    "manager": FIELD_MANAGER,
                    "operation": "Apply",
                    "apiVersion": "v1"
                }]
            },
            "spec": {
                "type": "NodePort",
                "clusterIP": "10.43.250.30",
                "selector": pod_selector(&g),
                "ports": [
                    { "name": "tcp-80", "port": 80, "targetPort": 80, "protocol": "TCP", "nodePort": 30866 },
                    { "name": "tcp-81", "port": 81, "targetPort": 81, "protocol": "TCP", "nodePort": 32464 }
                ]
            }
        });

        let state = Arc::new(Mutex::new(DelayState {
            live_svc: Some(initial_svc),
            remaining_terminating_gets: Some(2),
            next_rv: 2,
            ..Default::default()
        }));
        let state_cb = Arc::clone(&state);
        let svc_name_cb = svc_name.clone();

        let svc_fn = tower::service_fn(move |req: http::Request<Body>| {
            let state_cb = Arc::clone(&state_cb);
            let svc_name_cb = svc_name_cb.clone();
            async move {
                let method = req.method().clone();
                let uri = req.uri().clone();
                let path = uri.path().to_string();
                let query = uri.query().unwrap_or("").to_string();
                let is_merge_patch = req
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|ct| ct.contains("merge-patch"));
                let field_manager = query
                    .split('&')
                    .find_map(|kv| kv.strip_prefix("fieldManager="))
                    .unwrap_or("")
                    .to_string();
                let dry_run = query.split('&').any(|kv| kv == "dryRun=All");
                let body_bytes = req.into_body().collect_bytes().await.unwrap();

                if path == "/api/v1/services" && method == http::Method::GET {
                    let items = state_cb
                        .lock()
                        .unwrap()
                        .live_svc
                        .clone()
                        .into_iter()
                        .collect::<Vec<_>>();
                    return Ok::<_, std::convert::Infallible>(
                        http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                serde_json::to_vec(&serde_json::json!({
                                    "apiVersion": "v1",
                                    "kind": "ServiceList",
                                    "items": items
                                }))
                                .unwrap(),
                            ))
                            .unwrap(),
                    );
                }

                if path.contains("/services") {
                    let mut st = state_cb.lock().unwrap();
                    if method == http::Method::GET && path.ends_with(&svc_name_cb) {
                        if let Some(ref svc) = st.live_svc
                            && svc.pointer("/metadata/deletionTimestamp").is_some()
                            && let Some(rem) = st.remaining_terminating_gets.as_mut()
                        {
                            if *rem > 0 {
                                *rem -= 1;
                            } else {
                                st.live_svc = None;
                            }
                        }
                        return match st.live_svc.clone() {
                            Some(obj) => Ok(http::Response::builder()
                                .status(200)
                                .header("content-type", "application/json")
                                .body(Body::from(serde_json::to_vec(&obj).unwrap()))
                                .unwrap()),
                            None => Ok(http::Response::builder()
                                .status(404)
                                .header("content-type", "application/json")
                                .body(Body::from(
                                    serde_json::to_vec(&serde_json::json!({
                                        "kind": "Status",
                                        "apiVersion": "v1",
                                        "status": "Failure",
                                        "reason": "NotFound",
                                        "code": 404
                                    }))
                                    .unwrap(),
                                ))
                                .unwrap()),
                        };
                    }

                    if method == http::Method::POST {
                        let mut val: serde_json::Value =
                            serde_json::from_slice(&body_bytes).unwrap();
                        if dry_run {
                            val["metadata"]["name"] = serde_json::json!("minkgw-ip-probe-dryrun");
                            val["metadata"]["uid"] = serde_json::json!("dryrun-uid");
                            return Ok(http::Response::builder()
                                .status(201)
                                .header("content-type", "application/json")
                                .body(Body::from(serde_json::to_vec(&val).unwrap()))
                                .unwrap());
                        }
                        let cluster_ip = val
                            .pointer("/spec/clusterIP")
                            .and_then(|v| v.as_str())
                            .map(ToOwned::to_owned);
                        let node_ports: Vec<(i32, Option<i32>)> = val
                            .pointer("/spec/ports")
                            .and_then(|v| v.as_array())
                            .into_iter()
                            .flatten()
                            .map(|p| {
                                (
                                    p.get("port").and_then(|x| x.as_i64()).unwrap_or(0) as i32,
                                    p.get("nodePort").and_then(|x| x.as_i64()).map(|x| x as i32),
                                )
                            })
                            .collect();
                        st.real_posts.push((cluster_ip, node_ports));
                        if st.live_svc.is_some() {
                            return Ok(http::Response::builder()
                                .status(422)
                                .header("content-type", "application/json")
                                .body(Body::from(
                                    serde_json::to_vec(&serde_json::json!({
                                        "kind": "Status",
                                        "apiVersion": "v1",
                                        "status": "Failure",
                                        "reason": "Invalid",
                                        "message": "spec.ports[0].nodePort: provided port is already allocated",
                                        "code": 422
                                    }))
                                    .unwrap(),
                                ))
                                .unwrap());
                        }
                        st.next_rv += 1;
                        val["metadata"]["uid"] = serde_json::json!("svc-uid-delay-new");
                        val["metadata"]["resourceVersion"] =
                            serde_json::json!(st.next_rv.to_string());
                        val["metadata"]["managedFields"] = serde_json::json!([{
                            "manager": field_manager,
                            "operation": "Update",
                            "apiVersion": "v1"
                        }]);
                        st.live_svc = Some(val.clone());
                        return Ok(http::Response::builder()
                            .status(201)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&val).unwrap()))
                            .unwrap());
                    }

                    if method == http::Method::PATCH {
                        let val: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
                        let mut resp_obj = st.live_svc.clone().unwrap_or_else(|| val.clone());
                        if is_merge_patch {
                            resp_obj["metadata"]["managedFields"] = val
                                .pointer("/metadata/managedFields")
                                .cloned()
                                .unwrap_or_else(|| serde_json::json!([]));
                        } else {
                            let mut mf = resp_obj
                                .pointer("/metadata/managedFields")
                                .and_then(|m| m.as_array())
                                .cloned()
                                .unwrap_or_default();
                            if !mf.iter().any(|e| {
                                e.get("manager").and_then(|m| m.as_str())
                                    == Some(field_manager.as_str())
                            }) {
                                mf.push(serde_json::json!({
                                    "manager": field_manager,
                                    "operation": "Apply",
                                    "apiVersion": "v1"
                                }));
                            }
                            resp_obj["metadata"]["managedFields"] = serde_json::Value::Array(mf);
                        }
                        st.next_rv += 1;
                        resp_obj["metadata"]["resourceVersion"] =
                            serde_json::json!(st.next_rv.to_string());
                        st.live_svc = Some(resp_obj.clone());
                        return Ok(http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&resp_obj).unwrap()))
                            .unwrap());
                    }

                    if method == http::Method::DELETE {
                        st.deletes += 1;
                        let mut terminating = st.live_svc.clone().unwrap();
                        st.next_rv += 1;
                        terminating["metadata"]["resourceVersion"] =
                            serde_json::json!(st.next_rv.to_string());
                        terminating["metadata"]["deletionTimestamp"] =
                            serde_json::json!("2026-12-13T00:00:00Z");
                        st.live_svc = Some(terminating.clone());
                        return Ok(http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&terminating).unwrap()))
                            .unwrap());
                    }
                }

                unreachable!("unexpected path {method} {path}");
            }
        });

        let client = kube::Client::new(svc_fn, "infra");
        let services: Api<Service> = Api::namespaced(client.clone(), "infra");
        let pp = PatchParams::apply(FIELD_MANAGER).force();

        // Part A: Delayed deletion clears after 2 terminating GETs -> waits for UID gone, preserves 30866/32464 with zero wasted POSTs.
        g.static_addresses = vec![RequestedStaticAddress {
            value: "10.43.250.31".into(),
            ip: "10.43.250.31".parse().unwrap(),
        }];
        let swapped = apply_service_with_delete_wait(
            &client,
            &services,
            "infra",
            &svc_name,
            &g,
            &t,
            &pp,
            None,
            std::time::Duration::from_millis(500),
            std::time::Duration::from_millis(10),
        )
        .await
        .unwrap();
        assert_eq!(
            swapped.spec.as_ref().unwrap().cluster_ip.as_deref(),
            Some("10.43.250.31")
        );
        let nps: Vec<(i32, Option<i32>)> = swapped
            .spec
            .as_ref()
            .unwrap()
            .ports
            .as_ref()
            .unwrap()
            .iter()
            .map(|p| (p.port, p.node_port))
            .collect();
        assert_eq!(nps, vec![(80, Some(30866)), (81, Some(32464))]);
        assert_eq!(state.lock().unwrap().real_posts.len(), 1);

        // Part B: Lingering finalizer that stays past timeout returns ServiceTerminating without sending POST or discarding nodePorts.
        {
            let mut st = state.lock().unwrap();
            st.real_posts.clear();
            st.deletes = 0;
            st.remaining_terminating_gets = None;
            let live = st.live_svc.as_mut().unwrap();
            live["metadata"]["finalizers"] = serde_json::json!(["example.com/hold"]);
        }
        g.static_addresses = vec![RequestedStaticAddress {
            value: "10.43.250.32".into(),
            ip: "10.43.250.32".parse().unwrap(),
        }];
        let term_err = apply_service_with_delete_wait(
            &client,
            &services,
            "infra",
            &svc_name,
            &g,
            &t,
            &pp,
            None,
            std::time::Duration::from_millis(50),
            std::time::Duration::from_millis(10),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            term_err,
            ProvisionError::ServiceTerminating { .. }
        ));
        assert!(state.lock().unwrap().real_posts.is_empty());

        // Part C: Next reconcile sees Service already terminating (deletionTimestamp set), skips DELETE, waits for UID gone, and preserves 30866/32464.
        {
            let mut st = state.lock().unwrap();
            st.deletes = 0;
            st.remaining_terminating_gets = Some(1);
        }
        let recovered = apply_service_with_delete_wait(
            &client,
            &services,
            "infra",
            &svc_name,
            &g,
            &t,
            &pp,
            None,
            std::time::Duration::from_millis(500),
            std::time::Duration::from_millis(10),
        )
        .await
        .unwrap();
        assert_eq!(
            recovered.spec.as_ref().unwrap().cluster_ip.as_deref(),
            Some("10.43.250.32")
        );
        let recovered_nps: Vec<(i32, Option<i32>)> = recovered
            .spec
            .as_ref()
            .unwrap()
            .ports
            .as_ref()
            .unwrap()
            .iter()
            .map(|p| (p.port, p.node_port))
            .collect();
        assert_eq!(recovered_nps, vec![(80, Some(30866)), (81, Some(32464))]);
        assert_eq!(state.lock().unwrap().deletes, 0);

        // Part D (Finding #2 cross-reconcile 404): With store.service_replacements,
        // two reconciles hit ServiceTerminating while finalizer holds .32 (30866/32464),
        // then deletion finishes completely BEFORE Reconcile 3 (first GET returns 404).
        // Reconcile 3 MUST recover 30866/32464 from PendingDeletion and clear the entry.
        let store = crate::store::ConfigStore::new();
        {
            let mut st = state.lock().unwrap();
            st.real_posts.clear();
            st.deletes = 0;
            st.remaining_terminating_gets = None;
            let live = st.live_svc.as_mut().unwrap();
            live["metadata"]["finalizers"] = serde_json::json!(["example.com/hold"]);
        }
        g.static_addresses = vec![RequestedStaticAddress {
            value: "10.43.250.33".into(),
            ip: "10.43.250.33".parse().unwrap(),
        }];
        for _ in 0..2 {
            let err = apply_service_with_delete_wait(
                &client,
                &services,
                "infra",
                &svc_name,
                &g,
                &t,
                &pp,
                Some(&store.service_replacements),
                std::time::Duration::from_millis(40),
                std::time::Duration::from_millis(10),
            )
            .await
            .unwrap_err();
            assert!(matches!(err, ProvisionError::ServiceTerminating { .. }));
            assert!(!store.service_replacements.is_empty());
        }

        // Deletion completes between reconciles -> next GET returns 404 NotFound.
        state.lock().unwrap().live_svc = None;
        let recovered_after_404 = apply_service_with_delete_wait(
            &client,
            &services,
            "infra",
            &svc_name,
            &g,
            &t,
            &pp,
            Some(&store.service_replacements),
            std::time::Duration::from_millis(500),
            std::time::Duration::from_millis(10),
        )
        .await
        .unwrap();
        assert_eq!(
            recovered_after_404
                .spec
                .as_ref()
                .unwrap()
                .cluster_ip
                .as_deref(),
            Some("10.43.250.33")
        );
        let recovered_404_nps: Vec<(i32, Option<i32>)> = recovered_after_404
            .spec
            .as_ref()
            .unwrap()
            .ports
            .as_ref()
            .unwrap()
            .iter()
            .map(|p| (p.port, p.node_port))
            .collect();
        assert_eq!(
            recovered_404_nps,
            vec![(80, Some(30866)), (81, Some(32464))]
        );
        assert!(store.service_replacements.is_empty());

        // Part E: Superseding target clears stale PendingDeletion after prior Service finished deleting.
        {
            let mut st = state.lock().unwrap();
            st.remaining_terminating_gets = None;
            let live = st.live_svc.as_mut().unwrap();
            live["metadata"]["finalizers"] = serde_json::json!(["example.com/hold"]);
        }
        g.static_addresses = vec![RequestedStaticAddress {
            value: "10.43.250.34".into(),
            ip: "10.43.250.34".parse().unwrap(),
        }];
        let err = apply_service_with_delete_wait(
            &client,
            &services,
            "infra",
            &svc_name,
            &g,
            &t,
            &pp,
            Some(&store.service_replacements),
            std::time::Duration::from_millis(40),
            std::time::Duration::from_millis(10),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, ProvisionError::ServiceTerminating { .. }));
        assert!(!store.service_replacements.is_empty());

        state.lock().unwrap().live_svc = None;
        g.static_addresses = vec![RequestedStaticAddress {
            value: "10.43.250.35".into(),
            ip: "10.43.250.35".parse().unwrap(),
        }];
        let superseded = apply_service_with_delete_wait(
            &client,
            &services,
            "infra",
            &svc_name,
            &g,
            &t,
            &pp,
            Some(&store.service_replacements),
            std::time::Duration::from_millis(500),
            std::time::Duration::from_millis(10),
        )
        .await
        .unwrap();
        assert_eq!(
            superseded.spec.as_ref().unwrap().cluster_ip.as_deref(),
            Some("10.43.250.35")
        );
        let superseded_nps: Vec<(i32, Option<i32>)> = superseded
            .spec
            .as_ref()
            .unwrap()
            .ports
            .as_ref()
            .unwrap()
            .iter()
            .map(|p| (p.port, p.node_port))
            .collect();
        assert_eq!(superseded_nps, vec![(80, None), (81, None)]);
        assert!(store.service_replacements.is_empty());
    }

    #[tokio::test]
    async fn apply_with_store_suppresses_repeat_delete_during_backoff_and_recovers_on_spec_change()
    {
        use kube::client::Body;
        use std::sync::{Arc, Mutex};

        #[derive(Default)]
        struct WatchLoopState {
            live_svc: Option<serde_json::Value>,
            deletes: usize,
            real_posts: usize,
            next_rv: u64,
            next_uid: u64,
        }

        let mut t = tpl();
        t.service_type = "ClusterIP".into();
        t.grpc_tls_secret = None;
        t.pdb_enabled = false;

        let mut g = gw();
        g.ports = vec![
            ListenerPort {
                port: 80,
                protocol: L4Protocol::Tcp,
            },
            ListenerPort {
                port: 81,
                protocol: L4Protocol::Tcp,
            },
        ];
        g.static_addresses = vec![RequestedStaticAddress {
            value: "10.43.250.10".into(),
            ip: "10.43.250.10".parse().unwrap(),
        }];
        let svc_name = service_object_name(&g.name, &g.uid);

        let state = Arc::new(Mutex::new(WatchLoopState::default()));
        let state_cb = Arc::clone(&state);
        let svc_name_cb = svc_name.clone();

        let svc_fn = tower::service_fn(move |req: http::Request<Body>| {
            let state_cb = Arc::clone(&state_cb);
            let svc_name_cb = svc_name_cb.clone();
            async move {
                let method = req.method().clone();
                let uri = req.uri().clone();
                let path = uri.path().to_string();
                let query = uri.query().unwrap_or("").to_string();
                let is_merge_patch = req
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|ct| ct.contains("merge-patch"));
                let field_manager = query
                    .split('&')
                    .find_map(|kv| kv.strip_prefix("fieldManager="))
                    .unwrap_or("")
                    .to_string();
                let dry_run = query.split('&').any(|kv| kv == "dryRun=All");
                let body_bytes = req.into_body().collect_bytes().await.unwrap();

                if path == "/api/v1/services" && method == http::Method::GET {
                    let items = state_cb
                        .lock()
                        .unwrap()
                        .live_svc
                        .clone()
                        .into_iter()
                        .collect::<Vec<_>>();
                    return Ok::<_, std::convert::Infallible>(
                        http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                serde_json::to_vec(&serde_json::json!({
                                    "apiVersion": "v1",
                                    "kind": "ServiceList",
                                    "items": items
                                }))
                                .unwrap(),
                            ))
                            .unwrap(),
                    );
                }

                if path.contains("/services") {
                    let mut st = state_cb.lock().unwrap();
                    if method == http::Method::GET && path.ends_with(&svc_name_cb) {
                        return match st.live_svc.clone() {
                            Some(obj) => Ok(http::Response::builder()
                                .status(200)
                                .header("content-type", "application/json")
                                .body(Body::from(serde_json::to_vec(&obj).unwrap()))
                                .unwrap()),
                            None => Ok(http::Response::builder()
                                .status(404)
                                .header("content-type", "application/json")
                                .body(Body::from(
                                    serde_json::to_vec(&serde_json::json!({
                                        "kind": "Status",
                                        "apiVersion": "v1",
                                        "status": "Failure",
                                        "reason": "NotFound",
                                        "code": 404
                                    }))
                                    .unwrap(),
                                ))
                                .unwrap()),
                        };
                    }

                    if method == http::Method::POST {
                        let mut val: serde_json::Value =
                            serde_json::from_slice(&body_bytes).unwrap();
                        if dry_run {
                            val["metadata"]["name"] = serde_json::json!("minkgw-ip-probe-dryrun");
                            val["metadata"]["uid"] = serde_json::json!("dryrun-uid");
                            return Ok(http::Response::builder()
                                .status(201)
                                .header("content-type", "application/json")
                                .body(Body::from(serde_json::to_vec(&val).unwrap()))
                                .unwrap());
                        }
                        st.real_posts += 1;
                        let has_port_82 = val
                            .pointer("/spec/ports")
                            .and_then(|v| v.as_array())
                            .is_some_and(|ports| {
                                ports
                                    .iter()
                                    .any(|p| p.get("port").and_then(|x| x.as_i64()) == Some(82))
                            });
                        if val.pointer("/metadata/name").and_then(|v| v.as_str())
                            == Some(&svc_name_cb)
                            && has_port_82
                        {
                            return Ok(http::Response::builder()
                                .status(403)
                                .header("content-type", "application/json")
                                .body(Body::from(
                                    serde_json::to_vec(&serde_json::json!({
                                        "kind": "Status",
                                        "apiVersion": "v1",
                                        "status": "Failure",
                                        "reason": "Forbidden",
                                        "message": "services forbidden: port 82 denied",
                                        "code": 403
                                    }))
                                    .unwrap(),
                                ))
                                .unwrap());
                        }
                        st.next_rv += 1;
                        st.next_uid += 1;
                        val["metadata"]["uid"] =
                            serde_json::json!(format!("svc-uid-wl-{}", st.next_uid));
                        val["metadata"]["resourceVersion"] =
                            serde_json::json!(st.next_rv.to_string());
                        val["metadata"]["managedFields"] = serde_json::json!([{
                            "manager": field_manager,
                            "operation": "Update",
                            "apiVersion": "v1"
                        }]);
                        st.live_svc = Some(val.clone());
                        return Ok(http::Response::builder()
                            .status(201)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&val).unwrap()))
                            .unwrap());
                    }

                    if method == http::Method::PATCH {
                        let val: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
                        let mut resp_obj = st.live_svc.clone().unwrap_or_else(|| val.clone());
                        if is_merge_patch {
                            resp_obj["metadata"]["managedFields"] = val
                                .pointer("/metadata/managedFields")
                                .cloned()
                                .unwrap_or_else(|| serde_json::json!([]));
                        } else {
                            if let Some(ports) = val.pointer("/spec/ports") {
                                resp_obj["spec"]["ports"] = ports.clone();
                            }
                            let mut mf = resp_obj
                                .pointer("/metadata/managedFields")
                                .and_then(|m| m.as_array())
                                .cloned()
                                .unwrap_or_default();
                            if !mf.iter().any(|e| {
                                e.get("manager").and_then(|m| m.as_str())
                                    == Some(field_manager.as_str())
                            }) {
                                mf.push(serde_json::json!({
                                    "manager": field_manager,
                                    "operation": "Apply",
                                    "apiVersion": "v1"
                                }));
                            }
                            resp_obj["metadata"]["managedFields"] = serde_json::Value::Array(mf);
                        }
                        st.next_rv += 1;
                        resp_obj["metadata"]["resourceVersion"] =
                            serde_json::json!(st.next_rv.to_string());
                        st.live_svc = Some(resp_obj.clone());
                        return Ok(http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&resp_obj).unwrap()))
                            .unwrap());
                    }

                    if method == http::Method::DELETE {
                        st.deletes += 1;
                        st.live_svc = None;
                        return Ok(http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                serde_json::to_vec(&serde_json::json!({
                                    "kind": "Status",
                                    "apiVersion": "v1",
                                    "status": "Success"
                                }))
                                .unwrap(),
                            ))
                            .unwrap());
                    }
                }

                if path.contains("/poddisruptionbudgets")
                    || path.contains("/horizontalpodautoscalers")
                {
                    if method == http::Method::GET {
                        return Ok(http::Response::builder()
                            .status(404)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                serde_json::to_vec(&serde_json::json!({
                                    "kind": "Status",
                                    "apiVersion": "v1",
                                    "status": "Failure",
                                    "reason": "NotFound",
                                    "code": 404
                                }))
                                .unwrap(),
                            ))
                            .unwrap());
                    }
                    return Ok(http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(body_bytes))
                        .unwrap());
                }

                Ok(http::Response::builder()
                    .status(200)
                    .header("content-type", "application/json")
                    .body(Body::from(body_bytes))
                    .unwrap())
            }
        });

        let client = kube::Client::new(svc_fn, "infra");
        let store = crate::store::ConfigStore::new();

        // 1. Initial apply creates svc-uid-wl-1 on 10.43.250.10 [80, 81].
        let init = apply_with_store(&client, &store, &g, &t).await.unwrap();
        assert_eq!(init.metadata.uid.as_deref(), Some("svc-uid-wl-1"));

        // 2. Request 10.43.250.11 + port 82 -> real POST 403, rollback restores .10 [80, 81] as svc-uid-wl-2
        //    and returns ServiceReplacementDeferred while recording RestoredBackoff.
        g.static_addresses = vec![RequestedStaticAddress {
            value: "10.43.250.11".into(),
            ip: "10.43.250.11".parse().unwrap(),
        }];
        g.ports = vec![
            ListenerPort {
                port: 80,
                protocol: L4Protocol::Tcp,
            },
            ListenerPort {
                port: 82,
                protocol: L4Protocol::Tcp,
            },
        ];
        let err = apply_with_store(&client, &store, &g, &t).await.unwrap_err();
        assert!(matches!(
            err,
            ProvisionError::ServiceReplacementDeferred {
                reason: "NoResources",
                wake_on_service_event: false,
                ..
            }
        ));
        let restored_uid = state
            .lock()
            .unwrap()
            .live_svc
            .as_ref()
            .unwrap()
            .pointer("/metadata/uid")
            .unwrap()
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(restored_uid, "svc-uid-wl-2");

        {
            let mut st = state.lock().unwrap();
            st.deletes = 0;
            st.real_posts = 0;
        }

        // 3. Reprocessing the restored Service 5 times (simulating .owns(Service) watch events)
        //    MUST leave UID identical to restored_uid with ZERO deletes or creates!
        for _ in 0..5 {
            let err = apply_with_store(&client, &store, &g, &t).await.unwrap_err();
            assert!(matches!(
                err,
                ProvisionError::ServiceReplacementDeferred {
                    reason: "NoResources",
                    ..
                }
            ));
        }
        {
            let st = state.lock().unwrap();
            assert_eq!(st.deletes, 0);
            assert_eq!(st.real_posts, 0);
            assert_eq!(
                st.live_svc
                    .as_ref()
                    .unwrap()
                    .pointer("/metadata/uid")
                    .and_then(|v| v.as_str()),
                Some(restored_uid.as_str())
            );
        }

        // 4. Correct the Gateway by removing denied port 82 -> clears suppression and switches cleanly to .11!
        g.ports = vec![ListenerPort {
            port: 80,
            protocol: L4Protocol::Tcp,
        }];
        let fixed = apply_with_store(&client, &store, &g, &t).await.unwrap();
        assert_eq!(
            fixed.spec.as_ref().unwrap().cluster_ip.as_deref(),
            Some("10.43.250.11")
        );
        assert!(store.service_replacements.is_empty());
    }
}
