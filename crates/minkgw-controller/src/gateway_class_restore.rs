//! Puts back the GatewayClass of this install when it is missing.
//!
//! Gateways refer to the GatewayClass by name, so it keeps its name when minkgw
//! moves to another namespace, and the old and the new Helm release both contain
//! it. If the new one is installed first, uninstalling the old one can delete it.

use std::time::Duration;

use k8s_openapi::api::core::v1::ConfigMap;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ManagedFieldsEntry, ObjectMeta};
use kube::ResourceExt;
use kube::api::{Api, Patch, PatchParams, PostParams};
use serde_json::json;
use tokio_util::sync::CancellationToken;

use crate::gateway_types::GatewayClass;
use crate::status::{api_code, with_write_timeout};

/// Name of the chart's ConfigMap with the GatewayClass, in the namespace of the
/// controller. It is only read when needed, so it can change without a restart.
pub const CONFIG_MAP_ENV: &str = "MINKGW_GATEWAY_CLASS_CONFIG_MAP";
/// Its keys: the name of the GatewayClass, and all of it as JSON.
const NAME_KEY: &str = "name";
const MANIFEST_KEY: &str = "gatewayclass.json";
const HELM_FIELD_MANAGER: &str = "helm";
const HANDOVER_ATTEMPTS: u32 = 5;

const POLL_INTERVAL: Duration = Duration::from_secs(10);
/// How often in a row the class has to be missing. An uninstall of this install
/// also deletes it, shortly before it stops this controller.
const MISSING_POLLS: u32 = 4;

/// Create the GatewayClass whenever it stays missing, until `shutdown`. An
/// existing one is never changed.
pub async fn keep(
    client: kube::Client,
    namespace: String,
    config_map: String,
    shutdown: CancellationToken,
) {
    let mut missing = 0;
    loop {
        match look(&client, &namespace, &config_map).await {
            Ok(None) => missing = 0,
            Ok(Some(manifest)) => {
                missing += 1;
                if missing >= MISSING_POLLS && !shutdown.is_cancelled() {
                    match create(&client, &manifest).await {
                        Ok(()) => missing = 0,
                        Err(e) => log::error!("cannot create the missing GatewayClass: {e}"),
                    }
                }
            }
            Err(e) => log::warn!("cannot check that the GatewayClass exists: {e}"),
        }
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = tokio::time::sleep(POLL_INTERVAL) => {}
        }
    }
}

/// The manifest of the GatewayClass if that one is missing.
async fn look(
    client: &kube::Client,
    namespace: &str,
    config_map: &str,
) -> Result<Option<String>, String> {
    let at = || format!("ConfigMap {namespace}/{config_map}");
    let config_maps: Api<ConfigMap> = Api::namespaced(client.clone(), namespace);
    let read = with_write_timeout(
        "get the GatewayClass ConfigMap",
        config_maps.get(config_map),
    );
    let found = read.await.map_err(|e| format!("{}: {e}", at()))?;
    let mut data = found.data.unwrap_or_default();
    let mut take = |key| {
        data.remove(key)
            .ok_or(format!("{} has no key '{key}'", at()))
    };
    let (name, manifest) = (take(NAME_KEY)?, take(MANIFEST_KEY)?);

    let classes: Api<GatewayClass> = Api::all(client.clone());
    let class = with_write_timeout("get the GatewayClass", classes.get_metadata_opt(&name))
        .await
        .map_err(|e| format!("GatewayClass '{name}': {e}"))?;
    Ok(class.is_none().then_some(manifest))
}

/// Create the GatewayClass, but leave one alone that somebody else created since.
async fn create(client: &kube::Client, manifest: &str) -> Result<(), String> {
    let class: GatewayClass =
        serde_json::from_str(manifest).map_err(|e| format!("invalid {MANIFEST_KEY}: {e}"))?;
    let name = class.name_any();
    let classes: Api<GatewayClass> = Api::all(client.clone());
    let params = PostParams {
        field_manager: Some(HELM_FIELD_MANAGER.to_string()),
        ..Default::default()
    };
    match with_write_timeout("create the GatewayClass", classes.create(&params, &class)).await {
        Ok(created) => {
            log::warn!("GatewayClass '{name}' was missing; created it");
            if let Err(e) = hand_over_to_helm(&classes, created.metadata).await {
                log::warn!(
                    "cannot make Helm the owner of the fields of GatewayClass '{name}': {e}; \
                     an upgrade with Helm 4 may need --force-conflicts"
                );
            }
            Ok(())
        }
        Err(e) if api_code(&e) == Some(409) => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

/// Helm 4 uses server-side apply. It can only change the fields of the created
/// GatewayClass without a conflict if they count as applied by Helm.
async fn hand_over_to_helm(
    classes: &Api<GatewayClass>,
    created: ObjectMeta,
) -> Result<(), kube::Error> {
    let name = created.name.clone().unwrap_or_default();
    let uid = created.uid.clone();
    let mut current = created;
    let mut attempt = 1;
    loop {
        let mut fields = current.managed_fields.take().unwrap_or_default();
        let is_helm = |f: &ManagedFieldsEntry| {
            f.manager.as_deref() == Some(HELM_FIELD_MANAGER) && f.subresource.is_none()
        };
        let mut of_helm = fields.iter_mut().filter(|f| is_helm(f));
        // With two entries, or an applied one, Helm has already changed the class.
        let (Some(entry), None) = (of_helm.next(), of_helm.next()) else {
            return Ok(());
        };
        if entry.operation.as_deref() != Some("Update") {
            return Ok(());
        }
        entry.operation = Some("Apply".to_string());
        // The version makes this fail if the class has changed since.
        let patch = Patch::Merge(json!({ "metadata": {
            "resourceVersion": current.resource_version, "managedFields": fields
        }}));
        let params = PatchParams {
            field_manager: Some(HELM_FIELD_MANAGER.to_string()),
            ..Default::default()
        };
        let patched = classes.patch_metadata(&name, &params, &patch);
        match with_write_timeout("hand over the GatewayClass", patched).await {
            // Our own status update can come in between.
            Err(e) if api_code(&e) == Some(409) && attempt < HANDOVER_ATTEMPTS => attempt += 1,
            result => return result.map(|_| ()),
        }
        let read = classes.get_metadata_opt(&name);
        match with_write_timeout("get the GatewayClass", read).await? {
            Some(class) if class.metadata.uid == uid => current = class.metadata,
            _ => return Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{json_response, status_error};
    use kube::client::Body;
    use serde_json::Value;
    use std::sync::{Arc, Mutex};

    const CLASS: &str = r#"{
        "metadata": { "name": "minkgw", "labels": { "helm.sh/chart": "minkgw-1.0.0" } },
        "spec": { "controllerName": "github.com/minkgw/minkgw" }
    }"#;

    #[derive(Default)]
    struct Api {
        class: Option<Value>,
        created: u32,
        fail_reads: bool,
        /// Created by Helm right after the fourth look at the missing class.
        helm: Option<Value>,
        looks: u32,
        /// How many handoffs find a newer version of the class.
        conflicts: u32,
        handoffs: u32,
    }

    impl Api {
        fn answer(&mut self, method: &http::Method, query: &str, body: &[u8]) -> (u16, Value) {
            let conflict = (409, status_error(409, "Conflict", "changed"));
            match *method {
                http::Method::GET if self.fail_reads => {
                    return (403, status_error(403, "Forbidden", "no"));
                }
                http::Method::GET => {
                    self.looks += 1;
                    let missing = (404, status_error(404, "NotFound", "none"));
                    let found = self.class.clone().map_or(missing, |class| (200, class));
                    if self.looks == MISSING_POLLS && self.helm.is_some() {
                        self.class = self.helm.take();
                    }
                    return found;
                }
                http::Method::POST => {
                    assert!(query.contains("fieldManager=helm"));
                    if self.class.is_some() {
                        return (409, status_error(409, "AlreadyExists", "exists"));
                    }
                    let mut class: Value = serde_json::from_slice(body).unwrap();
                    class["metadata"]["uid"] = json!("uid");
                    class["metadata"]["resourceVersion"] = json!("1");
                    class["metadata"]["managedFields"] = json!([
                        { "manager": "helm", "operation": "Update", "fieldsV1": { "f:spec": {} } }
                    ]);
                    self.class = Some(class);
                    self.created += 1;
                }
                _ => {
                    let class = self.class.as_mut().unwrap();
                    self.handoffs += 1;
                    if self.handoffs <= self.conflicts {
                        let version = format!("1{}", self.handoffs);
                        class["metadata"]["resourceVersion"] = json!(version);
                    }
                    let patch: Value = serde_json::from_slice(body).unwrap();
                    let metadata = &patch["metadata"];
                    if metadata["resourceVersion"] != class["metadata"]["resourceVersion"] {
                        return conflict;
                    }
                    class["metadata"]["managedFields"] = metadata["managedFields"].clone();
                }
            }
            (200, self.class.clone().unwrap())
        }
    }

    fn start(api: &Arc<Mutex<Api>>) -> CancellationToken {
        let state = Arc::clone(api);
        let service = tower::service_fn(move |req: http::Request<Body>| {
            let state = Arc::clone(&state);
            async move {
                if req.uri().path() == "/api/v1/namespaces/own/configmaps/class" {
                    let data = json!({ "name": "minkgw", "gatewayclass.json": CLASS });
                    return json_response(200, &json!({ "metadata": {}, "data": data }));
                }
                let (method, uri) = (req.method().clone(), req.uri().clone());
                let body = req.into_body().collect_bytes().await.unwrap();
                let query = uri.query().unwrap_or_default();
                let answer = state.lock().unwrap().answer(&method, query, &body);
                json_response(answer.0, &answer.1)
            }
        });
        let shutdown = CancellationToken::new();
        let client = kube::Client::new(service, "default");
        tokio::spawn(keep(client, "own".into(), "class".into(), shutdown.clone()));
        shutdown
    }

    async fn seconds(n: u64) {
        tokio::time::sleep(Duration::from_secs(n)).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_missing_class_is_created_as_the_chart_has_it() {
        let api = Arc::new(Mutex::new(Api::default()));
        let shutdown = start(&api);
        seconds(25).await;
        assert_eq!(api.lock().unwrap().created, 0, "too early");
        seconds(10).await;
        {
            let mut api = api.lock().unwrap();
            let class = api.class.take().unwrap();
            assert_eq!(class["metadata"]["labels"]["helm.sh/chart"], "minkgw-1.0.0");
            assert_eq!(class["spec"]["controllerName"], "github.com/minkgw/minkgw");
        }
        seconds(20).await;
        assert_eq!(api.lock().unwrap().created, 1, "deleted again, too early");
        seconds(25).await;
        assert_eq!(api.lock().unwrap().created, 2, "deleted again");
        shutdown.cancel();
    }

    #[tokio::test(start_paused = true)]
    async fn helm_can_change_every_field_of_a_created_class() {
        for conflicts in [0, 2] {
            let api = Arc::new(Mutex::new(Api {
                conflicts,
                ..Default::default()
            }));
            let shutdown = start(&api);
            seconds(35).await;
            shutdown.cancel();
            let api = api.lock().unwrap();
            assert_eq!(api.handoffs, conflicts + 1);
            assert_eq!(
                api.class.as_ref().unwrap()["metadata"]["managedFields"],
                json!([{ "manager": "helm", "operation": "Apply", "fieldsV1": { "f:spec": {} } }]),
                "{conflicts} conflicts"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_class_that_helm_creates_at_the_same_time_is_left_alone() {
        let newer = json!({
            "metadata": {
                "name": "minkgw",
                "annotations": { "meta.helm.sh/release-namespace": "new" },
                "managedFields": [{ "manager": "helm", "operation": "Apply" }]
            },
            "spec": {
                "controllerName": "github.com/minkgw/minkgw",
                "parametersRef": { "group": "", "kind": "ConfigMap", "name": "new" }
            }
        });
        let api = Arc::new(Mutex::new(Api {
            helm: Some(newer.clone()),
            ..Default::default()
        }));
        let _shutdown = start(&api);
        seconds(120).await;
        let api = api.lock().unwrap();
        assert!(api.looks > MISSING_POLLS);
        assert_eq!((api.created, api.class.as_ref()), (0, Some(&newer)));
    }

    #[tokio::test(start_paused = true)]
    async fn an_existing_class_is_left_alone() {
        let other = json!({
            "metadata": { "name": "minkgw" }, "spec": { "controllerName": "example.com/other" }
        });
        let api = Arc::new(Mutex::new(Api {
            class: Some(other.clone()),
            ..Default::default()
        }));
        let _shutdown = start(&api);
        seconds(300).await;
        let api = api.lock().unwrap();
        assert_eq!((api.created, api.class.as_ref()), (0, Some(&other)));
    }

    #[tokio::test(start_paused = true)]
    async fn an_uninstall_or_a_failed_read_creates_nothing() {
        let api = Arc::new(Mutex::new(Api::default()));
        let shutdown = start(&api);
        seconds(15).await;
        shutdown.cancel();
        seconds(300).await;
        assert_eq!(api.lock().unwrap().created, 0, "uninstalled");

        api.lock().unwrap().fail_reads = true;
        let _shutdown = start(&api);
        seconds(300).await;
        assert_eq!(api.lock().unwrap().created, 0, "may not read");
    }
}
