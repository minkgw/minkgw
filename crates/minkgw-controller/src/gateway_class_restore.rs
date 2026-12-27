//! Puts back the GatewayClass of this install when it is missing.
//!
//! Gateways refer to the GatewayClass by name, so it keeps its name when minkgw
//! moves to another namespace, and the old and the new Helm release both contain
//! it. If the new one is installed first, uninstalling the old one can delete it.

use std::time::Duration;

use k8s_openapi::api::core::v1::ConfigMap;
use kube::ResourceExt;
use kube::api::{Api, Patch, PatchParams};
use tokio_util::sync::CancellationToken;

use crate::gateway_types::GatewayClass;
use crate::status::with_write_timeout;

/// Name of the chart's ConfigMap with the GatewayClass, in the namespace of the
/// controller. It is only read when needed, so it can change without a restart.
pub const CONFIG_MAP_ENV: &str = "MINKGW_GATEWAY_CLASS_CONFIG_MAP";
/// Its keys: the name of the GatewayClass, and all of it as JSON.
const NAME_KEY: &str = "name";
const MANIFEST_KEY: &str = "gatewayclass.json";
const HELM_FIELD_MANAGER: &str = "helm";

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
                        Ok(name) => {
                            missing = 0;
                            log::warn!("GatewayClass '{name}' was missing; created it");
                        }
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

/// Helm 4 uses server-side apply, too. With its field manager, the next upgrade
/// can change every field of this GatewayClass without a conflict.
async fn create(client: &kube::Client, manifest: &str) -> Result<String, String> {
    let class: GatewayClass =
        serde_json::from_str(manifest).map_err(|e| format!("invalid {MANIFEST_KEY}: {e}"))?;
    let name = class.name_any();
    let classes: Api<GatewayClass> = Api::all(client.clone());
    let (params, patch) = (PatchParams::apply(HELM_FIELD_MANAGER), Patch::Apply(&class));
    with_write_timeout(
        "create the GatewayClass",
        classes.patch(&name, &params, &patch),
    )
    .await
    .map(|_| name)
    .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{json_response, status_error};
    use kube::client::Body;
    use serde_json::{Value, json};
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
                let apply = req.method() == http::Method::PATCH;
                if apply {
                    assert_eq!(req.uri().query(), Some("&fieldManager=helm"));
                }
                let body = req.into_body().collect_bytes().await.unwrap();
                let mut api = state.lock().unwrap();
                if apply {
                    api.class = Some(serde_json::from_slice(&body).unwrap());
                    api.created += 1;
                } else if api.fail_reads {
                    return json_response(403, &status_error(403, "Forbidden", "no"));
                }
                match &api.class {
                    Some(class) => json_response(200, class),
                    None => json_response(404, &status_error(404, "NotFound", "none")),
                }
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
