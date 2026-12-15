use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex};

use kube::client::Body;
use serde_json::{Value, json};

use crate::reconcilers::CONTROLLER_NAME;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Kind {
    Gateway,
    TcpRoute,
    Service,
}

pub(crate) const KINDS: [Kind; 3] = [Kind::Gateway, Kind::TcpRoute, Kind::Service];

impl Kind {
    pub(crate) fn of_resource(resource: &str) -> Option<Kind> {
        match resource {
            "gateways" => Some(Kind::Gateway),
            "tcproutes" => Some(Kind::TcpRoute),
            "services" => Some(Kind::Service),
            _ => None,
        }
    }
}

/// (resource, namespace, name)
pub(crate) type ObjKey = (String, String, String);
/// (namespace, name)
pub(crate) type Key = (String, String);

pub(crate) type WatchEvent = (ObjKey, Option<Arc<Value>>);

/// Modelled Kubernetes API server: objects as JSON, monotonic `resourceVersion`
/// counter, per-kind watch streams, `409 Conflict` / `404 NotFound` / `409 AlreadyExists`,
/// synchronous garbage collection of owned objects, and faithful no-op detection
/// (dropping writes only when nothing beyond `resourceVersion` and `managedFields`
/// differs).
#[derive(Clone, Default)]
pub(crate) struct Cluster {
    pub(crate) objects: BTreeMap<ObjKey, Arc<Value>>,
    pub(crate) rv: u64,
    pub(crate) incarnations: BTreeMap<ObjKey, u32>,
    pub(crate) watch: BTreeMap<Kind, VecDeque<WatchEvent>>,
    /// REST writes issued during the most recent `Sim::apply` (not part of state digest).
    pub(crate) last_writes: Vec<(ObjKey, Option<String>)>,
}

/// Two independently seeded 64-bit hashers combined into a 128-bit digest.
pub(crate) struct TwinHasher(
    pub(crate) std::collections::hash_map::DefaultHasher,
    pub(crate) std::collections::hash_map::DefaultHasher,
);

impl Default for TwinHasher {
    fn default() -> Self {
        let mut second = std::collections::hash_map::DefaultHasher::new();
        second.write_u8(0x5a);
        Self(std::collections::hash_map::DefaultHasher::new(), second)
    }
}

impl Hasher for TwinHasher {
    fn write(&mut self, bytes: &[u8]) {
        self.0.write(bytes);
        self.1.write(bytes);
    }

    fn finish(&self) -> u64 {
        self.0.finish()
    }
}

impl TwinHasher {
    pub(crate) fn finish_u128(&self) -> u128 {
        (u128::from(self.0.finish()) << 64) | u128::from(self.1.finish())
    }
}

/// Equality ignoring ONLY `resourceVersion` and `managedFields` (preserving
/// `lastTransitionTime` so timestamp-only rewrites are never masked).
pub(crate) fn eq_without_rv_and_managed(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Object(ma), Value::Object(mb)) => {
            let is_ignored = |k: &str| matches!(k, "resourceVersion" | "managedFields");
            for (k, va) in ma {
                if is_ignored(k) {
                    continue;
                }
                match mb.get(k) {
                    Some(vb) if eq_without_rv_and_managed(va, vb) => {}
                    _ => return false,
                }
            }
            for k in mb.keys() {
                if !is_ignored(k) && !ma.contains_key(k) {
                    return false;
                }
            }
            true
        }
        (Value::Array(aa), Value::Array(ab)) => {
            aa.len() == ab.len()
                && aa
                    .iter()
                    .zip(ab.iter())
                    .all(|(va, vb)| eq_without_rv_and_managed(va, vb))
        }
        _ => a == b,
    }
}

/// An object normalized for observable comparison (removes fields that
/// legitimately vary across runs: `resourceVersion`, `managedFields`, `lastTransitionTime`).
pub(crate) fn canonical_observable(v: &Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(
            m.iter()
                .filter(|(k, _)| {
                    !matches!(
                        k.as_str(),
                        "resourceVersion" | "managedFields" | "lastTransitionTime"
                    )
                })
                .map(|(k, v)| (k.clone(), canonical_observable(v)))
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(canonical_observable).collect()),
        other => other.clone(),
    }
}

/// Status normalized for observable comparison: strips volatile metadata/timestamps
/// and collapses missing vs empty `status.parents` / `status.ancestors` lists (or an
/// empty `status` object) per MIP-0003 §8 decision 1, while preserving nested empty
/// lists (such as `conditions: []` or `listeners: []`).
pub(crate) fn canonical_observable_status(v: &Value) -> Value {
    let mut clean = canonical_observable(v);
    let Value::Object(map) = &mut clean else {
        return clean;
    };
    for field in ["parents", "ancestors"] {
        if map
            .get(field)
            .is_some_and(|val| val.is_null() || val.as_array().is_some_and(Vec::is_empty))
        {
            map.remove(field);
        }
    }
    if map.is_empty() { Value::Null } else { clean }
}

pub(crate) fn extract_rv(obj: &Value) -> Option<u64> {
    obj.pointer("/metadata/resourceVersion")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<u64>().ok())
}

pub(crate) fn record_rv(collected: &mut HashMap<ObjKey, Vec<u64>>, key: &ObjKey, rv: Option<u64>) {
    let Some(rv) = rv else { return };
    if let Some(rvs) = collected.get_mut(key) {
        rvs.push(rv);
    } else {
        collected.insert(key.clone(), vec![rv]);
    }
}

pub(crate) fn finalize_rv_ranks(
    mut collected: HashMap<ObjKey, Vec<u64>>,
) -> HashMap<ObjKey, Vec<u64>> {
    for rvs in collected.values_mut() {
        rvs.sort_unstable();
        rvs.dedup();
    }
    collected
}

pub(crate) fn rv_rank(
    rv_ranks: &HashMap<ObjKey, Vec<u64>>,
    key: &ObjKey,
    rv: u64,
) -> Option<usize> {
    rv_ranks
        .get(key)?
        .iter()
        .position(|&x| x == rv)
        .map(|i| i + 1)
}

/// Hash an object for state identity: skips `managedFields` and `lastTransitionTime`,
/// and hashes `metadata.resourceVersion` by its per-object rank in `rv_ranks` so
/// staleness/conflict relationships are preserved without absolute-RV state blowup.
pub(crate) fn hash_for_digest(
    obj_key: &ObjKey,
    v: &Value,
    rv_ranks: &HashMap<ObjKey, Vec<u64>>,
    h: &mut impl Hasher,
) {
    hash_value_inner(obj_key, v, false, rv_ranks, h);
}

fn hash_value_inner(
    obj_key: &ObjKey,
    v: &Value,
    in_metadata: bool,
    rv_ranks: &HashMap<ObjKey, Vec<u64>>,
    h: &mut impl Hasher,
) {
    match v {
        Value::Null => 0u8.hash(h),
        Value::Bool(b) => {
            1u8.hash(h);
            b.hash(h);
        }
        Value::Number(n) => {
            2u8.hash(h);
            if let Some(u) = n.as_u64() {
                (0u8, u).hash(h);
            } else if let Some(i) = n.as_i64() {
                (1u8, i).hash(h);
            } else if let Some(f) = n.as_f64() {
                (2u8, f.to_bits()).hash(h);
            }
        }
        Value::String(s) => {
            3u8.hash(h);
            s.hash(h);
        }
        Value::Array(a) => {
            4u8.hash(h);
            a.len().hash(h);
            for item in a {
                hash_value_inner(obj_key, item, false, rv_ranks, h);
            }
        }
        Value::Object(m) => {
            5u8.hash(h);
            for (k, val) in m {
                if matches!(k.as_str(), "managedFields" | "lastTransitionTime") {
                    continue;
                }
                k.hash(h);
                if in_metadata
                    && k == "resourceVersion"
                    && let Some(rank) = val
                        .as_str()
                        .and_then(|s| s.parse::<u64>().ok())
                        .and_then(|rv| rv_rank(rv_ranks, obj_key, rv))
                {
                    (6u8, rank).hash(h);
                } else {
                    hash_value_inner(obj_key, val, k == "metadata", rv_ranks, h);
                }
            }
            0xfeu8.hash(h);
        }
    }
}

pub(crate) fn is_reconciled_gateway_api_resource(resource: &str) -> bool {
    matches!(
        resource,
        "gatewayclasses"
            | "gateways"
            | "listenersets"
            | "httproutes"
            | "grpcroutes"
            | "tlsroutes"
            | "tcproutes"
            | "udproutes"
            | "backendtlspolicies"
    )
}

pub(crate) fn is_provisioned(obj: &Value) -> bool {
    let managed =
        obj["metadata"]["labels"]["app.kubernetes.io/managed-by"].as_str() == Some("minkgw");
    let owned_by_gw = obj["metadata"]["ownerReferences"]
        .as_array()
        .is_some_and(|refs| refs.iter().any(|r| r["kind"].as_str() == Some("Gateway")));
    managed && owned_by_gw
}

/// Remove controller outputs from `objects` to construct the oracle's initial
/// cluster inputs (MIP-0003 §2.3).
pub(crate) fn clean_for_oracle(
    objects: &BTreeMap<ObjKey, Arc<Value>>,
    managed_classes: &BTreeSet<String>,
    recovery_evidence: &BTreeSet<ObjKey>,
) -> BTreeMap<ObjKey, Arc<Value>> {
    let mut out = BTreeMap::new();
    for (key, obj) in objects {
        if is_provisioned(obj) {
            if recovery_evidence.contains(key) {
                let mut evidence = serde_json::Map::new();
                if let Some(av) = obj.get("apiVersion") {
                    evidence.insert("apiVersion".into(), av.clone());
                }
                if let Some(kind) = obj.get("kind") {
                    evidence.insert("kind".into(), kind.clone());
                }
                if let Some(meta) = obj.get("metadata").and_then(Value::as_object) {
                    let mut clean_meta = serde_json::Map::new();
                    for field in [
                        "name",
                        "namespace",
                        "uid",
                        "ownerReferences",
                        "labels",
                        "resourceVersion",
                        "deletionTimestamp",
                    ] {
                        if let Some(v) = meta.get(field) {
                            clean_meta.insert(field.into(), v.clone());
                        }
                    }
                    evidence.insert("metadata".into(), Value::Object(clean_meta));
                }
                if let Some(status) = obj.get("status") {
                    evidence.insert("status".into(), status.clone());
                }
                out.insert(key.clone(), Arc::new(Value::Object(evidence)));
            }
            continue;
        }

        let mut clean = (**obj).clone();
        match key.0.as_str() {
            "httproutes" | "grpcroutes" | "tlsroutes" | "tcproutes" | "udproutes" => {
                strip_own_status_list(&mut clean, "parents");
            }
            "backendtlspolicies" => {
                strip_own_status_list(&mut clean, "ancestors");
            }
            "gateways" => {
                let is_ours = clean["spec"]["gatewayClassName"]
                    .as_str()
                    .is_some_and(|c| managed_classes.contains(c));
                if is_ours && let Some(map) = clean.as_object_mut() {
                    map.remove("status");
                }
            }
            "gatewayclasses" => {
                if clean["spec"]["controllerName"].as_str() == Some(CONTROLLER_NAME)
                    && let Some(map) = clean.as_object_mut()
                {
                    map.remove("status");
                }
            }
            "listenersets" => {
                if let Some(map) = clean.as_object_mut() {
                    map.remove("status");
                }
            }
            _ => {}
        }
        out.insert(key.clone(), Arc::new(clean));
    }
    out
}

fn strip_own_status_list(obj: &mut Value, list_field: &str) {
    let Some(root) = obj.as_object_mut() else {
        return;
    };
    let Some(Value::Object(status)) = root.get_mut("status") else {
        return;
    };
    if let Some(Value::Array(items)) = status.get_mut(list_field) {
        items.retain(|item| item["controllerName"].as_str() != Some(CONTROLLER_NAME));
        if items.is_empty() {
            status.remove(list_field);
        }
    }
    if status.is_empty() {
        root.remove("status");
    }
}

pub(crate) fn deep_merge(base: &mut Value, patch: &Value) {
    match (base, patch) {
        (Value::Object(b), Value::Object(p)) => {
            for (k, v) in p {
                if v.is_null() {
                    b.remove(k);
                } else {
                    deep_merge(b.entry(k.clone()).or_insert(Value::Null), v);
                }
            }
        }
        (b, p) => *b = p.clone(),
    }
}

/// The UID the model assigns to the `n`th incarnation of `key`. The incarnation
/// leads, as eight hex digits, because `provisioner::object_name` keeps only the
/// first eight alphanumeric characters of the owner's UID: two incarnations of
/// one Gateway must provision differently named objects, as in a real cluster.
pub(crate) fn model_uid(key: &ObjKey, n: u32) -> String {
    format!("{n:08x}-{}-{}", key.0, key.2)
}

/// The incarnation encoded in a UID assigned by [`model_uid`] for `key`, if any.
pub(crate) fn incarnation_of(key: &ObjKey, uid: &str) -> Option<u32> {
    let (prefix, rest) = uid.split_once('-')?;
    let n = u32::from_str_radix(prefix, 16).ok()?;
    (prefix.len() == 8 && rest == format!("{}-{}", key.0, key.2)).then_some(n)
}

fn status_failure(code: u16, reason: &str) -> (u16, Value) {
    (
        code,
        json!({
            "kind": "Status",
            "apiVersion": "v1",
            "status": "Failure",
            "reason": reason,
            "message": reason,
            "code": code
        }),
    )
}

impl Cluster {
    pub(crate) fn put(&mut self, key: ObjKey, mut obj: Value) {
        if self
            .objects
            .get(&key)
            .is_some_and(|old| eq_without_rv_and_managed(old, &obj))
        {
            return;
        }
        self.rv += 1;
        if !self.objects.contains_key(&key) && obj["metadata"]["uid"].is_null() {
            let n = self.incarnations.entry(key.clone()).or_default();
            *n += 1;
            obj["metadata"]["uid"] = json!(model_uid(&key, *n));
        }
        obj["metadata"]["resourceVersion"] = json!(self.rv.to_string());
        let obj = Arc::new(obj);
        self.objects.insert(key.clone(), Arc::clone(&obj));
        if let Some(kind) = Kind::of_resource(&key.0) {
            self.watch
                .entry(kind)
                .or_default()
                .push_back((key, Some(obj)));
        }
    }

    pub(crate) fn remove(&mut self, key: &ObjKey) -> Option<Arc<Value>> {
        let gone = self.objects.remove(key)?;
        self.rv += 1;
        if let Some(kind) = Kind::of_resource(&key.0) {
            self.watch
                .entry(kind)
                .or_default()
                .push_back((key.clone(), None));
        }
        let uid = gone["metadata"]["uid"].clone();
        let owned: Vec<ObjKey> = self
            .objects
            .iter()
            .filter(|(_, o)| {
                o["metadata"]["ownerReferences"]
                    .as_array()
                    .is_some_and(|refs| refs.iter().any(|r| r["uid"] == uid))
            })
            .map(|(k, _)| k.clone())
            .collect();
        for k in owned {
            self.remove(&k);
        }
        Some(gone)
    }

    fn is_orphan(&self, obj: &Value) -> bool {
        let Some(refs) = obj["metadata"]["ownerReferences"]
            .as_array()
            .filter(|refs| !refs.is_empty())
        else {
            return false;
        };
        !refs.iter().any(|r| {
            r["uid"].as_str().is_some_and(|uid| {
                self.objects
                    .values()
                    .any(|o| o["metadata"]["uid"].as_str() == Some(uid))
            })
        })
    }

    pub(crate) fn has_orphans(&self) -> bool {
        self.objects.values().any(|o| self.is_orphan(o))
    }

    pub(crate) fn gc_orphans(&mut self) {
        loop {
            let orphans: Vec<ObjKey> = self
                .objects
                .iter()
                .filter(|(_, o)| self.is_orphan(o))
                .map(|(k, _)| k.clone())
                .collect();
            if orphans.is_empty() {
                break;
            }
            for k in orphans {
                self.remove(&k);
            }
        }
    }

    /// The REST surface the controller uses, over `objects`.
    pub(crate) fn handle(
        &mut self,
        method: &http::Method,
        path: &str,
        body: &[u8],
    ) -> (u16, Value) {
        let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        let rest = match segs.as_slice() {
            ["api", _, rest @ ..] => rest,
            ["apis", _, _, rest @ ..] => rest,
            _ => return status_failure(404, "NotFound"),
        };
        let (ns, resource, name, sub) = match rest {
            ["namespaces", ns, res] => (*ns, *res, None, None),
            ["namespaces", ns, res, name] => (*ns, *res, Some(*name), None),
            ["namespaces", ns, res, name, sub] => (*ns, *res, Some(*name), Some(*sub)),
            [res] => ("", *res, None, None),
            [res, name] => ("", *res, Some(*name), None),
            _ => return status_failure(404, "NotFound"),
        };
        let body: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        let name = name
            .map(str::to_string)
            .or_else(|| body["metadata"]["name"].as_str().map(str::to_string));
        let Some(name) = name else {
            let items: Vec<Value> = self
                .objects
                .iter()
                .filter(|(k, _)| k.0 == resource && (ns.is_empty() || k.1 == ns))
                .map(|(_, o)| (**o).clone())
                .collect();
            return (
                200,
                json!({"kind": "List", "apiVersion": "v1", "metadata": {}, "items": items}),
            );
        };
        let key: ObjKey = (resource.to_string(), ns.to_string(), name);
        let current = self.objects.get(&key).cloned();
        let stale = |cur: &Arc<Value>| {
            body["metadata"]["resourceVersion"]
                .as_str()
                .is_some_and(|rv| cur["metadata"]["resourceVersion"] != rv)
        };
        match method.as_str() {
            "GET" => current.map_or(status_failure(404, "NotFound"), |o| (200, (*o).clone())),
            "DELETE" => {
                self.last_writes
                    .push((key.clone(), sub.map(str::to_string)));
                self.remove(&key)
                    .map_or(status_failure(404, "NotFound"), |o| (200, (*o).clone()))
            }
            "POST" if current.is_some() => {
                self.last_writes.push((key, sub.map(str::to_string)));
                status_failure(409, "AlreadyExists")
            }
            "POST" => {
                self.last_writes
                    .push((key.clone(), sub.map(str::to_string)));
                self.put(key.clone(), body);
                (201, (*self.objects[&key]).clone())
            }
            "PUT" | "PATCH" => {
                self.last_writes
                    .push((key.clone(), sub.map(str::to_string)));
                if current.as_ref().is_some_and(stale) {
                    return status_failure(409, "Conflict");
                }
                let mut next = match (current, sub) {
                    (None, Some(_)) => return status_failure(404, "NotFound"),
                    (None, None) => json!({}),
                    (Some(cur), _) => (*cur).clone(),
                };
                match (sub, body.is_array()) {
                    // A JSON patch (managedFields surgery): nothing we model.
                    (_, true) => {}
                    (Some(sub), _) => next[sub] = body[sub].clone(),
                    (None, _) => deep_merge(&mut next, &body),
                }
                self.put(key.clone(), next);
                (200, (*self.objects[&key]).clone())
            }
            _ => status_failure(405, "MethodNotAllowed"),
        }
    }
}

/// One kube client for the whole exploration; the cluster it talks to is
/// whichever one the running step lent it.
pub(crate) fn client_for(slot: Arc<Mutex<Cluster>>) -> kube::Client {
    let svc = tower::service_fn(move |req: http::Request<Body>| {
        let slot = Arc::clone(&slot);
        async move {
            let method = req.method().clone();
            let path = req.uri().path().to_string();
            let body = req.into_body().collect_bytes().await?;
            let (code, val) = slot
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .handle(&method, &path, &body);
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                http::Response::builder()
                    .status(code)
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&val)?))?,
            )
        }
    });
    kube::Client::new(svc, "default")
}
