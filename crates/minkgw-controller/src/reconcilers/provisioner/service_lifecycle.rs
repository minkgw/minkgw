//! Gateway dataplane `Service` lifecycle, static-IP preflight/rollback,
//! cross-reconcile delayed-deletion `NodePort` preservation, and watch-loop
//! backoff state.

use std::collections::BTreeMap;

use k8s_openapi::api::core::v1::{Service, ServiceSpec};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::api::{Api, DeleteParams, ListParams, Patch, PatchParams, PostParams, Preconditions};

use super::{
    DataplaneTemplate, FIELD_MANAGER, GatewayRef, ProvisionError, desired_service,
    is_controlled_by_gateway,
};
use crate::status::{api_code, with_write_timeout};

/// Field manager used when creating a Service with a static `spec.clusterIP` so
/// `FIELD_MANAGER` never takes SSA ownership of immutable `spec.clusterIP`.
pub const SERVICE_CREATE_FIELD_MANAGER: &str = "minkgw-provisioner-service-create";
const MAX_SERVICE_APPLY_ATTEMPTS: usize = 5;
pub(super) const SERVICE_DELETE_WAIT_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(10);
pub(super) const SERVICE_DELETE_POLL_INTERVAL: std::time::Duration =
    std::time::Duration::from_millis(100);
const SERVICE_REPLACEMENT_BACKOFF_BASE: std::time::Duration = std::time::Duration::from_secs(30);
const SERVICE_REPLACEMENT_BACKOFF_MAX: std::time::Duration = std::time::Duration::from_secs(60);

pub(super) type ReplacementMap =
    dashmap::DashMap<crate::store::NamespacedName, ServiceReplacementState>;

#[derive(Clone, Copy)]
pub(super) struct DeleteWaitConfig {
    pub timeout: std::time::Duration,
    pub poll_interval: std::time::Duration,
}

fn service_replacement_backoff(attempts: u32) -> std::time::Duration {
    let shift = attempts.saturating_sub(1).min(1);
    SERVICE_REPLACEMENT_BACKOFF_BASE
        .saturating_mul(1u32 << shift)
        .min(SERVICE_REPLACEMENT_BACKOFF_MAX)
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

    #[cfg(all(test, not(coverage)))]
    pub(crate) fn canonical_summary(&self) -> String {
        match self {
            Self::PendingDeletion {
                gateway_uid,
                desired_key,
                deleted_uid,
                node_ports,
                previous,
            } => format!(
                "PendingDeletion(gw={gateway_uid}, key={desired_key:?}, del={deleted_uid}, ports={node_ports:?}, prev={previous:?})"
            ),
            Self::RestoredBackoff {
                gateway_uid,
                service_namespace,
                service_name,
                desired_key,
                restored_uid,
                condition_reason,
                message,
                attempts,
                retry_after: _,
                wake_on_service_event,
            } => format!(
                "RestoredBackoff(gw={gateway_uid}, svc={service_namespace}/{service_name}, key={desired_key:?}, restored={restored_uid}, reason={condition_reason}, msg={message}, attempts={attempts}, wake={wake_on_service_event})"
            ),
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

enum DeleteWaitOutcome {
    AlreadyGone,
    DisappearedAfterWait,
    RetryLoop,
}

async fn wait_for_service_deletion(
    services: &Api<Service>,
    ns: &str,
    svc_name: &str,
    uid: &str,
    delete_wait: DeleteWaitConfig,
    can_retry: bool,
) -> Result<DeleteWaitOutcome, ProvisionError> {
    match wait_for_service_uid_gone(
        services,
        svc_name,
        uid,
        delete_wait.timeout,
        delete_wait.poll_interval,
    )
    .await?
    {
        ServiceGoneStatus::AlreadyGone => Ok(DeleteWaitOutcome::AlreadyGone),
        ServiceGoneStatus::DisappearedAfterWait => Ok(DeleteWaitOutcome::DisappearedAfterWait),
        ServiceGoneStatus::Replaced => {
            if can_retry {
                Ok(DeleteWaitOutcome::RetryLoop)
            } else {
                Err(ProvisionError::ServiceTerminating {
                    namespace: ns.to_string(),
                    name: svc_name.to_string(),
                })
            }
        }
        ServiceGoneStatus::StillTerminating => Err(ProvisionError::ServiceTerminating {
            namespace: ns.to_string(),
            name: svc_name.to_string(),
        }),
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

struct ServiceReplacementContext {
    gw_key: crate::store::NamespacedName,
    desired_key: Vec<u8>,
    saved_previous: Option<Box<PreviousStaticService>>,
    saved_node_ports: BTreeMap<(i32, String), i32>,
    deleted_uid: Option<String>,
    prior_backoff_attempts: u32,
}

impl ServiceReplacementContext {
    fn new(gw: &GatewayRef, desired: &Service) -> Self {
        Self {
            gw_key: crate::store::NamespacedName {
                namespace: gw.namespace.clone(),
                name: gw.name.clone(),
            },
            desired_key: serde_json::to_vec(desired).unwrap_or_default(),
            saved_previous: None,
            saved_node_ports: BTreeMap::new(),
            deleted_uid: None,
            prior_backoff_attempts: 0,
        }
    }

    fn clear(&self, replacements: Option<&ReplacementMap>) {
        if let Some(map) = replacements {
            map.remove(&self.gw_key);
        }
    }

    async fn load_or_defer(
        &mut self,
        services: &Api<Service>,
        svc_name: &str,
        gw: &GatewayRef,
        replacements: Option<&ReplacementMap>,
    ) -> Result<(), ProvisionError> {
        let initial_state =
            replacements.and_then(|map| map.get(&self.gw_key).map(|e| e.value().clone()));
        let Some(state) = initial_state else {
            return Ok(());
        };
        if state.gateway_uid() != gw.uid {
            self.clear(replacements);
            return Ok(());
        }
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
                if failed_key != self.desired_key {
                    self.clear(replacements);
                    return Ok(());
                }
                self.prior_backoff_attempts = attempts;
                let now = std::time::Instant::now();
                if now < retry_after {
                    let live =
                        with_write_timeout("Gateway Service get", services.get_opt(svc_name))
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
                self.clear(replacements);
            }
            ServiceReplacementState::PendingDeletion {
                desired_key: pending_key,
                deleted_uid: prev_uid,
                node_ports,
                previous,
                ..
            } => {
                if pending_key == self.desired_key {
                    self.saved_node_ports = node_ports;
                    self.saved_previous = previous;
                    self.deleted_uid = Some(prev_uid);
                } else {
                    self.clear(replacements);
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn save_pending_deletion(
        &mut self,
        replacements: Option<&ReplacementMap>,
        ns: &str,
        svc_name: &str,
        gw: &GatewayRef,
        existing: &Service,
        uid: &str,
        preserve_existing: bool,
        capture_previous: bool,
    ) {
        if !preserve_existing || self.saved_node_ports.is_empty() {
            self.saved_node_ports = existing_node_ports(existing);
        }
        if capture_previous && (!preserve_existing || self.saved_previous.is_none()) {
            self.saved_previous =
                PreviousStaticService::from_existing(ns, svc_name, existing).map(Box::new);
        }
        if let Some(map) = replacements {
            map.insert(
                self.gw_key.clone(),
                ServiceReplacementState::PendingDeletion {
                    gateway_uid: gw.uid.clone(),
                    desired_key: self.desired_key.clone(),
                    deleted_uid: uid.to_string(),
                    node_ports: self.saved_node_ports.clone(),
                    previous: self.saved_previous.clone(),
                },
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn defer_with_restored_backoff(
        &self,
        replacements: &ReplacementMap,
        gw: &GatewayRef,
        ns: &str,
        svc_name: &str,
        restored_uid: String,
        reason: &'static str,
        message: String,
        wake_on_service_event: bool,
    ) -> ProvisionError {
        let attempts = self.prior_backoff_attempts.saturating_add(1);
        let backoff = if wake_on_service_event {
            std::time::Duration::from_secs(2)
        } else {
            service_replacement_backoff(attempts)
        };
        replacements.insert(
            self.gw_key.clone(),
            ServiceReplacementState::RestoredBackoff {
                gateway_uid: gw.uid.clone(),
                service_namespace: ns.to_string(),
                service_name: svc_name.to_string(),
                desired_key: self.desired_key.clone(),
                restored_uid,
                condition_reason: reason,
                message: message.clone(),
                attempts,
                retry_after: std::time::Instant::now() + backoff,
                wake_on_service_event,
            },
        );
        ProvisionError::ServiceReplacementDeferred {
            reason,
            message,
            requeue_after: backoff,
            wake_on_service_event,
        }
    }
}

enum ExistingServiceStep {
    Ready(Box<Service>),
    ProceedToCreate,
    Retry,
}

#[allow(clippy::too_many_arguments)]
async fn reconcile_existing_service(
    client: &kube::Client,
    services: &Api<Service>,
    ns: &str,
    svc_name: &str,
    gw: &GatewayRef,
    desired: &Service,
    ssa_svc: &Service,
    pp: &PatchParams,
    replacements: Option<&ReplacementMap>,
    delete_wait: DeleteWaitConfig,
    ctx: &mut ServiceReplacementContext,
    existing: Service,
    can_retry: bool,
) -> Result<ExistingServiceStep, ProvisionError> {
    if !is_controlled_by_gateway(&existing.metadata, gw) {
        ctx.clear(replacements);
        if let Some(wanted_ip_str) = desired.spec.as_ref().and_then(|s| s.cluster_ip.as_deref()) {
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
    let desired_cluster_ip = desired.spec.as_ref().and_then(|s| s.cluster_ip.as_deref());
    let wanted_ip = desired_cluster_ip.and_then(|ip| ip.parse::<std::net::IpAddr>().ok());
    let existing_ip = existing
        .spec
        .as_ref()
        .and_then(|s| s.cluster_ip.as_deref())
        .filter(|ip| !ip.is_empty() && *ip != "None")
        .and_then(|ip| ip.parse::<std::net::IpAddr>().ok());
    let needs_replace =
        desired_cluster_ip.is_some() && !(existing_ip.is_some() && existing_ip == wanted_ip);
    let map_static_422 = !gw.static_addresses.is_empty();

    if existing.metadata.deletion_timestamp.is_some() {
        if let Some(wanted_ip_str) = desired_cluster_ip
            && !(existing_ip.is_some() && existing_ip == wanted_ip)
        {
            ensure_static_cluster_ip_allocatable(
                client,
                services,
                ns,
                svc_name,
                gw,
                desired,
                wanted_ip_str,
            )
            .await?;
        }
        ctx.save_pending_deletion(
            replacements,
            ns,
            svc_name,
            gw,
            &existing,
            &uid,
            true,
            desired_cluster_ip.is_some(),
        );
        match wait_for_service_deletion(services, ns, svc_name, &uid, delete_wait, can_retry)
            .await?
        {
            DeleteWaitOutcome::AlreadyGone | DeleteWaitOutcome::DisappearedAfterWait => {
                ctx.deleted_uid = Some(uid);
                return Ok(ExistingServiceStep::ProceedToCreate);
            }
            DeleteWaitOutcome::RetryLoop => return Ok(ExistingServiceStep::Retry),
        }
    }

    if !needs_replace {
        match handoff_existing_service_and_patch(
            services, ns, svc_name, ssa_svc, &existing, &rv, pp,
        )
        .await
        {
            Ok(svc) => {
                ctx.clear(replacements);
                return Ok(ExistingServiceStep::Ready(Box::new(svc)));
            }
            Err(ProvisionError::Kube(ref e))
                if can_retry && matches!(api_code(e), Some(404 | 409 | 412)) =>
            {
                return Ok(ExistingServiceStep::Retry);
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
    }

    if let Some(wanted_ip_str) = desired_cluster_ip {
        match ensure_static_cluster_ip_allocatable(
            client,
            services,
            ns,
            svc_name,
            gw,
            desired,
            wanted_ip_str,
        )
        .await
        {
            Ok(()) => {}
            Err(ProvisionError::Kube(e)) if api_code(&e) == Some(403) => {
                if let Some(map) = replacements {
                    return Err(ctx.defer_with_restored_backoff(
                        map,
                        gw,
                        ns,
                        svc_name,
                        uid,
                        "NoResources",
                        e.to_string(),
                        false,
                    ));
                }
                return Err(e.into());
            }
            Err(e) => return Err(e),
        }
    }

    ctx.save_pending_deletion(replacements, ns, svc_name, gw, &existing, &uid, false, true);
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
    match with_write_timeout("Gateway Service delete", services.delete(svc_name, &dp)).await {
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
            return Ok(ExistingServiceStep::Retry);
        }
        Err(e) => {
            ctx.clear(replacements);
            return Err(e.into());
        }
    }

    ctx.deleted_uid = Some(uid.clone());
    if needs_wait_gone
        && matches!(
            wait_for_service_deletion(services, ns, svc_name, &uid, delete_wait, can_retry).await?,
            DeleteWaitOutcome::RetryLoop
        )
    {
        return Ok(ExistingServiceStep::Retry);
    }

    Ok(ExistingServiceStep::ProceedToCreate)
}

enum CreateAttemptStep {
    Outcome(CreateServiceOutcome),
    RetryLoop,
}

#[allow(clippy::too_many_arguments)]
async fn create_service_with_node_port_fallback(
    services: &Api<Service>,
    ns: &str,
    svc_name: &str,
    gw: &GatewayRef,
    desired: &Service,
    ssa_svc: &Service,
    pp: &PatchParams,
    delete_wait: DeleteWaitConfig,
    ctx: &ServiceReplacementContext,
    can_retry: bool,
) -> Result<CreateAttemptStep, ProvisionError> {
    let map_static_422 = !gw.static_addresses.is_empty();
    let create_desired = with_preserved_node_ports(desired, &ctx.saved_node_ports);
    let mut outcome = create_and_handoff_service(
        services,
        ns,
        svc_name,
        &create_desired,
        ssa_svc,
        pp,
        map_static_422,
    )
    .await?;

    if !ctx.saved_node_ports.is_empty()
        && matches!(
            &outcome,
            CreateServiceOutcome::CreateFailed(ProvisionError::Kube(e))
                if is_node_port_api_rejection(e)
        )
    {
        let try_fallback = if let Some(ref old_uid) = ctx.deleted_uid {
            match wait_for_service_deletion(services, ns, svc_name, old_uid, delete_wait, can_retry)
                .await?
            {
                DeleteWaitOutcome::DisappearedAfterWait => {
                    outcome = create_and_handoff_service(
                        services,
                        ns,
                        svc_name,
                        &create_desired,
                        ssa_svc,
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
                DeleteWaitOutcome::AlreadyGone => true,
                DeleteWaitOutcome::RetryLoop => return Ok(CreateAttemptStep::RetryLoop),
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
                desired,
                ssa_svc,
                pp,
                map_static_422,
            )
            .await?;
        }
    }

    Ok(CreateAttemptStep::Outcome(outcome))
}

#[allow(clippy::too_many_arguments)]
async fn finalize_create_outcome(
    services: &Api<Service>,
    ns: &str,
    svc_name: &str,
    gw: &GatewayRef,
    pp: &PatchParams,
    replacements: Option<&ReplacementMap>,
    ctx: &ServiceReplacementContext,
    outcome: CreateServiceOutcome,
    can_retry: bool,
) -> Result<Option<Service>, ProvisionError> {
    match outcome {
        CreateServiceOutcome::Ready(svc) => {
            ctx.clear(replacements);
            Ok(Some(*svc))
        }
        CreateServiceOutcome::Retryable(err) => {
            if can_retry {
                return Ok(None);
            }
            ctx.clear(replacements);
            Err(err)
        }
        CreateServiceOutcome::CreateFailed(err) => {
            let restored = if let Some(prev) = ctx.saved_previous.as_deref() {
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
                    return Err(ctx.defer_with_restored_backoff(
                        map,
                        gw,
                        ns,
                        svc_name,
                        restored_uid,
                        reason,
                        err.to_string(),
                        wake_on_service_event,
                    ));
                }
                ctx.clear(replacements);
            }
            Err(err)
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn apply_service_with_delete_wait(
    client: &kube::Client,
    services: &Api<Service>,
    ns: &str,
    svc_name: &str,
    gw: &GatewayRef,
    tpl: &DataplaneTemplate,
    pp: &PatchParams,
    replacements: Option<&ReplacementMap>,
    delete_wait: DeleteWaitConfig,
) -> Result<Service, ProvisionError> {
    let desired = desired_service(gw, tpl);
    let mut ssa_svc = desired.clone();
    if let Some(spec) = ssa_svc.spec.as_mut() {
        spec.cluster_ip = None;
    }

    let mut ctx = ServiceReplacementContext::new(gw, &desired);
    ctx.load_or_defer(services, svc_name, gw, replacements)
        .await?;

    for attempt in 0..MAX_SERVICE_APPLY_ATTEMPTS {
        let can_retry = attempt + 1 < MAX_SERVICE_APPLY_ATTEMPTS;
        if let Some(existing) =
            with_write_timeout("Gateway Service get", services.get_opt(svc_name)).await?
        {
            match reconcile_existing_service(
                client,
                services,
                ns,
                svc_name,
                gw,
                &desired,
                &ssa_svc,
                pp,
                replacements,
                delete_wait,
                &mut ctx,
                existing,
                can_retry,
            )
            .await?
            {
                ExistingServiceStep::Ready(svc) => return Ok(*svc),
                ExistingServiceStep::ProceedToCreate => {}
                ExistingServiceStep::Retry => continue,
            }
        }

        let outcome = match create_service_with_node_port_fallback(
            services,
            ns,
            svc_name,
            gw,
            &desired,
            &ssa_svc,
            pp,
            delete_wait,
            &ctx,
            can_retry,
        )
        .await?
        {
            CreateAttemptStep::Outcome(outcome) => outcome,
            CreateAttemptStep::RetryLoop => continue,
        };

        if let Some(svc) = finalize_create_outcome(
            services,
            ns,
            svc_name,
            gw,
            pp,
            replacements,
            &ctx,
            outcome,
            can_retry,
        )
        .await?
        {
            return Ok(svc);
        }
    }

    unreachable!("apply_service loop returns on success or final error")
}

#[cfg(test)]
mod tests {
    use super::super::tests::{gw, tpl};
    use super::super::{
        L4Protocol, ListenerPort, RequestedStaticAddress, apply, apply_with_store, pod_selector,
        service_object_name,
    };
    use super::*;

    #[allow(clippy::too_many_arguments)]
    async fn apply_service_with_wait_for_test(
        client: &kube::Client,
        services: &Api<Service>,
        ns: &str,
        svc_name: &str,
        gw: &GatewayRef,
        tpl: &DataplaneTemplate,
        pp: &PatchParams,
        replacements: Option<&ReplacementMap>,
        timeout: std::time::Duration,
        poll_interval: std::time::Duration,
    ) -> Result<Service, ProvisionError> {
        apply_service_with_delete_wait(
            client,
            services,
            ns,
            svc_name,
            gw,
            tpl,
            pp,
            replacements,
            DeleteWaitConfig {
                timeout,
                poll_interval,
            },
        )
        .await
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
        let svc = apply(&client, &g, &t).await.unwrap().service;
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
        let recreated = apply(&client, &g, &t).await.unwrap().service;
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
        let dyn_created = apply(&client, &g, &t).await.unwrap().service;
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
        let recovered = apply(&client, &g, &t).await.unwrap().service;
        assert!(!has_service_create_manager(&recovered.metadata));
        assert!(has_apply_manager(&recovered.metadata, FIELD_MANAGER));
        state.lock().unwrap().service_actions.clear();
        state.lock().unwrap().other_resource_writes.clear();

        // 14. Static -> dynamic transition checks ownership via GET, preserves ClusterIP, and completes with RV-guarded SSA PATCH.
        g.static_addresses.clear();
        let dyn_svc = apply(&client, &g, &t).await.unwrap().service;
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
        let init = apply(&client, &g, &t).await.unwrap().service;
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
        let swapped = apply(&client, &g, &t).await.unwrap().service;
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
        let fallback = apply(&client, &g, &t).await.unwrap().service;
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
        let init = apply(&client, &g, &t).await.unwrap().service;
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
        let swapped = apply_service_with_wait_for_test(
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
        let term_err = apply_service_with_wait_for_test(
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
        let recovered = apply_service_with_wait_for_test(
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
            let err = apply_service_with_wait_for_test(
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
        let recovered_after_404 = apply_service_with_wait_for_test(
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
        let err = apply_service_with_wait_for_test(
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
        let superseded = apply_service_with_wait_for_test(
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
        let init = apply_with_store(&client, &store, &g, &t)
            .await
            .unwrap()
            .service;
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
        let fixed = apply_with_store(&client, &store, &g, &t)
            .await
            .unwrap()
            .service;
        assert_eq!(
            fixed.spec.as_ref().unwrap().cluster_ip.as_deref(),
            Some("10.43.250.11")
        );
        assert!(store.service_replacements.is_empty());
    }
}
