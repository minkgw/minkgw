use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex};

use kube::client::Body;
use serde_json::{Value, json};

use crate::reconcilers::CONTROLLER_NAME;

pub(crate) use crate::descriptors::ControllerKind as Kind;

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
    /// A failure the next request gets instead of being served (`Step::Fault`).
    pub(crate) fault: Option<ApiFault>,
}

/// A retryable failure of one API request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum ApiFault {
    /// `500 InternalError`.
    ServerError,
    /// `429 TooManyRequests`, with `Retry-After: 1`.
    Throttled,
}

impl ApiFault {
    fn response(self) -> (u16, Value) {
        match self {
            ApiFault::ServerError => status_failure(500, "InternalError"),
            ApiFault::Throttled => status_failure(429, "TooManyRequests"),
        }
    }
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
    // Objects that Kubernetes derives from our outputs (the EndpointSlice of
    // the dataplane Service) go with them.
    let dropped_uids: BTreeSet<&str> = objects
        .iter()
        .filter(|(key, obj)| is_provisioned(obj) && !recovery_evidence.contains(*key))
        .filter_map(|(_, obj)| obj["metadata"]["uid"].as_str())
        .collect();
    let mut out = BTreeMap::new();
    for (key, obj) in objects {
        let derived = obj["metadata"]["ownerReferences"]
            .as_array()
            .is_some_and(|refs| {
                !refs.is_empty()
                    && refs.iter().all(|r| {
                        r["uid"]
                            .as_str()
                            .is_some_and(|uid| dropped_uids.contains(uid))
                    })
            });
        if derived && !is_provisioned(obj) {
            continue;
        }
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

fn deep_merge(base: &mut Value, patch: &Value) {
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

/// The metadata fields whose change bumps `metadata.generation`, on kinds
/// whose registry strategy maintains it: every custom resource and
/// PodDisruptionBudget (none), Deployment (annotations, which it copies to its
/// ReplicaSets), and EndpointSlice (labels). Core kinds such as Service,
/// Secret, ConfigMap, and Namespace never set it (`None`), which is why they
/// run without `registry::spec_changes`.
fn generation_bumping_metadata(resource: &str) -> Option<&'static [&'static str]> {
    match resource {
        "deployments" => Some(&["annotations"]),
        "endpointslices" => Some(&["labels"]),
        "referencegrants" | "poddisruptionbudgets" => Some(&[]),
        r if is_reconciled_gateway_api_resource(r) => Some(&[]),
        _ => None,
    }
}

/// Kinds whose `.status` is written only through the `/status` subresource:
/// a main-resource write keeps the stored status and a create drops it.
fn has_status_subresource(resource: &str) -> bool {
    !matches!(
        resource,
        "referencegrants" | "secrets" | "configmaps" | "endpointslices"
    )
}

/// What the API server stores as `metadata.generation` after writing `new`
/// over `old`: 1 on create, one more on a change outside `metadata` and
/// `status` or to one of the kind's `bumping` metadata fields, or when a
/// deletion timestamp is first set (`rest.BeforeDelete`).
fn next_generation(bumping: &[&str], old: Option<&Value>, new: &Value) -> i64 {
    let Some(old) = old else { return 1 };
    let old_generation = old["metadata"]["generation"].as_i64().unwrap_or(1);
    let starts_deleting = old["metadata"]["deletionTimestamp"].is_null()
        && !new["metadata"]["deletionTimestamp"].is_null();
    let spec = |v: &Value| -> Vec<(String, Value)> {
        v.as_object()
            .into_iter()
            .flatten()
            .filter(|(k, _)| !matches!(k.as_str(), "metadata" | "status" | "apiVersion" | "kind"))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    };
    let metadata_bumps = bumping
        .iter()
        .any(|field| old["metadata"][*field] != new["metadata"][*field]);
    if starts_deleting || metadata_bumps || spec(old) != spec(new) {
        old_generation + 1
    } else {
        old_generation
    }
}

/// Replace `obj.status` with `status`, or remove it.
fn set_status(obj: &mut Value, status: Option<Value>) {
    let Some(map) = obj.as_object_mut() else {
        return;
    };
    match status {
        Some(status) => map.insert("status".into(), status),
        None => map.remove("status"),
    };
}

/// The UID the model assigns to the `n`th incarnation of `key`. The incarnation
/// leads, as eight hex digits, because `provisioner::object_name` keeps only the
/// first eight alphanumeric characters of the owner's UID: two incarnations of
/// one Gateway must provision differently named objects, as in a real cluster.
/// The rest is the whole key, `/`-separated: no resource, namespace, or name
/// contains a `/`, so objects with the same name in different namespaces (or
/// of different kinds) never share a UID.
pub(crate) fn model_uid(key: &ObjKey, n: u32) -> String {
    format!("{n:08x}-{}", uid_suffix(key))
}

/// The incarnation encoded in a UID assigned by [`model_uid`] for `key`, if any.
pub(crate) fn incarnation_of(key: &ObjKey, uid: &str) -> Option<u32> {
    let (prefix, rest) = uid.split_once('-')?;
    let n = u32::from_str_radix(prefix, 16).ok()?;
    (prefix.len() == 8 && rest == uid_suffix(key)).then_some(n)
}

fn uid_suffix((resource, ns, name): &ObjKey) -> String {
    format!("{resource}/{ns}/{name}")
}

pub(crate) fn status_failure_json(code: u16, reason: &str) -> (u16, Value) {
    status_failure(code, reason)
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
    /// A create through the main resource: a kind with a status subresource
    /// loses whatever status the object carries.
    pub(crate) fn create(&mut self, key: ObjKey, mut obj: Value) {
        if has_status_subresource(&key.0) {
            set_status(&mut obj, None);
        }
        self.put(key, obj);
    }

    /// A merge patch of the main resource, creating the object if it is
    /// absent: a kind with a status subresource keeps its stored status (or
    /// none) whatever the patch says about it.
    pub(crate) fn patch_main(&mut self, key: ObjKey, patch: &Value) {
        let current = self.objects.get(&key);
        let stored_status = current.and_then(|c| c.get("status").cloned());
        let mut next = current.map_or_else(|| json!({}), |c| (**c).clone());
        deep_merge(&mut next, patch);
        if has_status_subresource(&key.0) {
            set_status(&mut next, stored_status);
        }
        self.put(key, next);
    }

    /// Store `obj` as written, maintaining only what the API server always
    /// maintains (generation, UID, resource version). Fixtures use it
    /// directly; API writes go through [`Self::create`], [`Self::patch_main`],
    /// or the `/status` subresource.
    pub(crate) fn put(&mut self, key: ObjKey, mut obj: Value) {
        if let Some(bumping) = generation_bumping_metadata(&key.0) {
            let generation = next_generation(bumping, self.objects.get(&key).map(|o| &**o), &obj);
            obj["metadata"]["generation"] = json!(generation);
        }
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
        self.handle_with_content_type(method, path, body, None)
    }

    pub(crate) fn handle_with_content_type(
        &mut self,
        method: &http::Method,
        path: &str,
        body: &[u8],
        content_type: Option<&str>,
    ) -> (u16, Value) {
        if let Some(fault) = self.fault.take() {
            return fault.response();
        }
        let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        let rest = match segs.as_slice() {
            ["api", _, rest @ ..] => rest,
            ["apis", _, _, rest @ ..] => rest,
            _ => return status_failure(404, "NotFound"),
        };
        let (ns, resource, name, sub) = match rest {
            ["namespaces", name, "status"] => ("", "namespaces", Some(*name), Some("status")),
            ["namespaces", ns, res] => (*ns, *res, None, None),
            ["namespaces", ns, res, name] => (*ns, *res, Some(*name), None),
            ["namespaces", ns, res, name, sub] => (*ns, *res, Some(*name), Some(*sub)),
            [res] => ("", *res, None, None),
            [res, name] => ("", *res, Some(*name), None),
            [res, name, sub] => ("", *res, Some(*name), Some(*sub)),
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
        let is_non_apply_patch = method == http::Method::PATCH
            && content_type.is_some_and(|ct| {
                ct.contains("merge-patch+json") || ct.contains("strategic-merge-patch+json")
            });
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
                self.create(key.clone(), body);
                (201, (*self.objects[&key]).clone())
            }
            "PUT" | "PATCH" => {
                self.last_writes
                    .push((key.clone(), sub.map(str::to_string)));
                if current.as_ref().is_some_and(stale) {
                    return status_failure(409, "Conflict");
                }
                match (sub, current) {
                    (Some("status"), Some(cur)) if has_status_subresource(resource) => {
                        let mut next = (*cur).clone();
                        set_status(&mut next, body.get("status").cloned());
                        self.put(key.clone(), next);
                    }
                    // No such subresource on this kind, or no object to write.
                    (Some(_), _) => return status_failure(404, "NotFound"),
                    // A JSON patch (managedFields surgery): nothing we model.
                    (None, Some(_)) if body.is_array() => {}
                    (None, None) if body.is_array() => return status_failure(404, "NotFound"),
                    // Merge/strategic-merge PATCH requires the object to exist (unlike SSA).
                    (None, None) if is_non_apply_patch => {
                        return status_failure(404, "NotFound");
                    }
                    (None, _) => self.patch_main(key.clone(), &body),
                }
                (200, (*self.objects[&key]).clone())
            }
            _ => status_failure(405, "MethodNotAllowed"),
        }
    }
}

/// Recorded HTTP response replayed deterministically when stepping a reconcile
/// one API call at a time (MIP-0003 Phase 4, §8 Decision 3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RecordedResponse {
    pub(crate) status: u16,
    pub(crate) body: Value,
}

#[derive(Default)]
pub(crate) enum TransportMode {
    #[default]
    Atomic,
    Step {
        replay: Vec<RecordedResponse>,
        next_idx: usize,
        execute_next: bool,
        live_response: Option<RecordedResponse>,
        paused: bool,
        pause_notify: Arc<tokio::sync::Notify>,
    },
}

/// One kube client for the whole exploration; the cluster it talks to is
/// whichever one the running step lent it, with an optional replay-stepping
/// transport mode for per-API-call interleaving steps.
pub(crate) fn client_for_with_mode(
    slot: Arc<Mutex<Cluster>>,
    mode: Arc<Mutex<TransportMode>>,
) -> kube::Client {
    let svc = tower::service_fn(move |req: http::Request<Body>| {
        let slot = Arc::clone(&slot);
        let mode = Arc::clone(&mode);
        async move {
            let method = req.method().clone();
            let path = req.uri().path().to_string();
            let content_type = req
                .headers()
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let body = req.into_body().collect_bytes().await?;

            enum Action {
                Execute,
                Replay(RecordedResponse),
                ExecuteAndRecord,
                Pause(Arc<tokio::sync::Notify>),
            }

            let action = {
                let mut m = mode.lock().unwrap_or_else(|e| e.into_inner());
                match &mut *m {
                    TransportMode::Atomic => Action::Execute,
                    TransportMode::Step {
                        replay,
                        next_idx,
                        execute_next,
                        paused,
                        pause_notify,
                        ..
                    } => {
                        let idx = *next_idx;
                        *next_idx += 1;
                        if idx < replay.len() {
                            Action::Replay(replay[idx].clone())
                        } else if idx == replay.len() && *execute_next {
                            Action::ExecuteAndRecord
                        } else {
                            *paused = true;
                            Action::Pause(Arc::clone(pause_notify))
                        }
                    }
                }
            };

            let (code, val) = match action {
                Action::Replay(resp) => (resp.status, resp.body),
                Action::Pause(notify) => {
                    notify.notify_one();
                    std::future::pending::<()>().await;
                    unreachable!("pending never resolves");
                }
                Action::Execute => slot
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .handle_with_content_type(&method, &path, &body, content_type.as_deref()),
                Action::ExecuteAndRecord => {
                    let (code, val) = slot
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .handle_with_content_type(&method, &path, &body, content_type.as_deref());
                    let mut m = mode.lock().unwrap_or_else(|e| e.into_inner());
                    if let TransportMode::Step { live_response, .. } = &mut *m {
                        *live_response = Some(RecordedResponse {
                            status: code,
                            body: val.clone(),
                        });
                    }
                    (code, val)
                }
            };

            let mut response = http::Response::builder()
                .status(code)
                .header("content-type", "application/json");
            if code == 429 {
                response = response.header("retry-after", "1");
            }
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                response.body(Body::from(serde_json::to_vec(&val)?))?,
            )
        }
    });
    kube::Client::new(svc, "default")
}

#[cfg(test)]
mod tests {
    use super::*;

    const GW: &str = "/apis/gateway.networking.k8s.io/v1/namespaces/infra/gateways/gw";
    const SVC: &str = "/api/v1/namespaces/apps/services/backend";

    fn gw_key() -> ObjKey {
        ("gateways".into(), "infra".into(), "gw".into())
    }

    fn svc_key() -> ObjKey {
        ("services".into(), "apps".into(), "backend".into())
    }

    fn send(cluster: &mut Cluster, method: http::Method, path: &str, body: Value) -> Value {
        let (code, obj) = cluster.handle(&method, path, &serde_json::to_vec(&body).unwrap());
        assert!(code < 300, "{method} {path} failed: {obj}");
        obj
    }

    #[test]
    fn create_drops_status_on_kinds_with_a_status_subresource() {
        let mut cluster = Cluster::default();
        let gw = send(
            &mut cluster,
            http::Method::POST,
            "/apis/gateway.networking.k8s.io/v1/namespaces/infra/gateways",
            json!({"metadata": {"name": "gw", "generation": 7}, "spec": {"a": 1},
                   "status": {"addresses": []}}),
        );
        assert!(gw.get("status").is_none());
        assert_eq!(gw["metadata"]["generation"], 1, "create always starts at 1");

        let cm = send(
            &mut cluster,
            http::Method::POST,
            "/api/v1/namespaces/apps/configmaps",
            json!({"metadata": {"name": "c"}, "data": {"k": "v"}}),
        );
        assert!(cm["metadata"].get("generation").is_none());
    }

    #[test]
    fn main_resource_writes_keep_status_and_status_writes_keep_spec() {
        let mut cluster = Cluster::default();
        cluster.put(
            gw_key(),
            json!({"metadata": {"name": "gw", "namespace": "infra"}, "spec": {"a": 1},
                   "status": {"conditions": ["old"]}}),
        );

        let gw = send(
            &mut cluster,
            http::Method::PATCH,
            GW,
            json!({"spec": {"a": 2}, "status": {"conditions": ["from main"]}}),
        );
        assert_eq!(gw["spec"]["a"], 2);
        assert_eq!(gw["status"]["conditions"], json!(["old"]));
        assert_eq!(gw["metadata"]["generation"], 2);

        let gw = send(
            &mut cluster,
            http::Method::PATCH,
            &format!("{GW}/status"),
            json!({"spec": {"a": 3}, "status": {"conditions": ["new"]}}),
        );
        assert_eq!(gw["spec"]["a"], 2, "a status write never changes spec");
        assert_eq!(gw["status"]["conditions"], json!(["new"]));
        assert_eq!(
            gw["metadata"]["generation"], 2,
            "status writes keep generation"
        );
    }

    #[test]
    fn generation_tracks_spec_changes_only_on_kinds_that_maintain_it() {
        let mut cluster = Cluster::default();
        cluster.put(
            gw_key(),
            json!({"metadata": {"name": "gw", "namespace": "infra"}, "spec": {"a": 1}}),
        );
        let gw = send(
            &mut cluster,
            http::Method::PATCH,
            GW,
            json!({"metadata": {"labels": {"x": "y"}, "generation": 9}}),
        );
        assert_eq!(
            gw["metadata"]["generation"], 1,
            "metadata-only edits keep it"
        );

        let mut deleting = (*cluster.objects[&gw_key()]).clone();
        deleting["metadata"]["deletionTimestamp"] = json!("2026-01-01T00:00:00Z");
        cluster.put(gw_key(), deleting);
        assert_eq!(
            cluster.objects[&gw_key()]["metadata"]["generation"],
            2,
            "setting a deletion timestamp bumps it"
        );

        cluster.put(
            svc_key(),
            json!({"metadata": {"name": "backend", "namespace": "apps"}, "spec": {"p": 1}}),
        );
        let svc = send(
            &mut cluster,
            http::Method::PATCH,
            SVC,
            json!({"spec": {"p": 2}}),
        );
        assert_eq!(svc["spec"]["p"], 2);
        assert!(svc["metadata"].get("generation").is_none());
    }

    #[test]
    fn model_uids_lead_with_the_incarnation_and_parse_back() {
        let key = gw_key();
        let uid = model_uid(&key, 0x2a);
        assert_eq!(uid, "0000002a-gateways/infra/gw");
        assert_eq!(incarnation_of(&key, &uid), Some(0x2a));
        assert_eq!(incarnation_of(&svc_key(), &uid), None);
        let elsewhere: ObjKey = ("gateways".into(), "other".into(), "gw".into());
        assert_eq!(incarnation_of(&elsewhere, &uid), None);
        assert_eq!(incarnation_of(&key, "uid-foreign"), None);
    }

    /// Found in review of #55: with UIDs that left out the namespace, both
    /// Gateways below got `00000001-gateways-gw`, and deleting `infra/gw`
    /// collected the Deployment owned by `other/gw`.
    #[test]
    fn deleting_an_object_never_collects_children_of_a_same_named_object_elsewhere() {
        let mut cluster = Cluster::default();
        let other_gw: ObjKey = ("gateways".into(), "other".into(), "gw".into());
        let child: ObjKey = ("deployments".into(), "other".into(), "d".into());
        cluster.put(
            gw_key(),
            json!({"metadata": {"name": "gw", "namespace": "infra"}}),
        );
        cluster.put(
            other_gw.clone(),
            json!({"metadata": {"name": "gw", "namespace": "other"}}),
        );
        let uid = |cluster: &Cluster, key: &ObjKey| cluster.objects[key]["metadata"]["uid"].clone();
        assert_ne!(uid(&cluster, &gw_key()), uid(&cluster, &other_gw));
        let owner = uid(&cluster, &other_gw);
        cluster.put(
            child.clone(),
            json!({"metadata": {"name": "d", "namespace": "other",
                                "ownerReferences": [{"kind": "Gateway", "name": "gw", "uid": owner}]}}),
        );

        cluster.remove(&gw_key());
        assert!(
            cluster.objects.contains_key(&child),
            "the child's owner is still live"
        );
        cluster.remove(&other_gw);
        assert!(!cluster.objects.contains_key(&child));
    }

    #[test]
    fn status_writes_need_a_status_subresource() {
        let mut cluster = Cluster::default();
        let secret: ObjKey = ("secrets".into(), "apps".into(), "example".into());
        cluster.put(
            secret.clone(),
            json!({"metadata": {"name": "example", "namespace": "apps"}, "data": {"k": "dg=="}}),
        );
        cluster.put(
            gw_key(),
            json!({"metadata": {"name": "gw", "namespace": "infra"}}),
        );
        let before = cluster.objects.clone();
        for (path, body) in [
            (
                "/api/v1/namespaces/apps/secrets/example/status",
                json!({"status": {"x": 1}}),
            ),
            (
                &format!("{GW}/scale") as &str,
                json!({"spec": {"replicas": 2}}),
            ),
            (
                "/apis/gateway.networking.k8s.io/v1/namespaces/infra/gateways/absent/status",
                json!({"status": {"x": 1}}),
            ),
        ] {
            let (code, _) = cluster.handle(
                &http::Method::PATCH,
                path,
                &serde_json::to_vec(&body).unwrap(),
            );
            assert_eq!(code, 404, "PATCH {path}");
        }
        assert_eq!(cluster.objects, before);
    }

    /// Found in review of #55, against the v1.37.2 registry strategies.
    #[test]
    fn endpointslice_and_deployment_generation_follow_their_strategies() {
        const SLICE: &str = "/apis/discovery.k8s.io/v1/namespaces/apps/endpointslices/s";
        const DEPLOY: &str = "/apis/apps/v1/namespaces/apps/deployments/d";
        let mut cluster = Cluster::default();
        let slice = send(
            &mut cluster,
            http::Method::POST,
            "/apis/discovery.k8s.io/v1/namespaces/apps/endpointslices",
            json!({"metadata": {"name": "s"}, "addressType": "IPv4", "endpoints": []}),
        );
        assert_eq!(slice["metadata"]["generation"], 1, "created at 1");
        let slice = send(
            &mut cluster,
            http::Method::PATCH,
            SLICE,
            json!({"metadata": {"labels": {"x": "y"}}}),
        );
        assert_eq!(slice["metadata"]["generation"], 2, "labels bump it");
        let slice = send(
            &mut cluster,
            http::Method::PATCH,
            SLICE,
            json!({"metadata": {"annotations": {"x": "y"}}}),
        );
        assert_eq!(slice["metadata"]["generation"], 2, "annotations do not");

        send(
            &mut cluster,
            http::Method::POST,
            "/apis/apps/v1/namespaces/apps/deployments",
            json!({"metadata": {"name": "d"}, "spec": {"replicas": 1}}),
        );
        let deploy = send(
            &mut cluster,
            http::Method::PATCH,
            DEPLOY,
            json!({"metadata": {"annotations": {"x": "y"}}}),
        );
        assert_eq!(deploy["metadata"]["generation"], 2, "annotations bump it");
        let deploy = send(
            &mut cluster,
            http::Method::PATCH,
            DEPLOY,
            json!({"metadata": {"labels": {"x": "y"}}}),
        );
        assert_eq!(deploy["metadata"]["generation"], 2, "labels do not");
    }

    #[test]
    fn cluster_scoped_gatewayclass_status_patch_and_referencegrant_404() {
        let mut cluster = Cluster::default();
        let created = send(
            &mut cluster,
            http::Method::POST,
            "/apis/gateway.networking.k8s.io/v1/gatewayclasses",
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "GatewayClass",
                "metadata": {"name": "minkgw"},
                "spec": {"controllerName": CONTROLLER_NAME},
                "status": {"conditions": [{"type": "Accepted", "status": "True"}]}
            }),
        );
        assert!(created.get("status").is_none(), "create drops status");
        assert_eq!(created["metadata"]["generation"], 1);

        let (code, patched) = cluster.handle(
            &http::Method::PATCH,
            "/apis/gateway.networking.k8s.io/v1/gatewayclasses/minkgw/status",
            &serde_json::to_vec(&json!({
                "status": {"conditions": [{"type": "Accepted", "status": "True"}]}
            }))
            .unwrap(),
        );
        assert_eq!(code, 200, "cluster-scoped status PATCH must succeed");
        assert_eq!(patched["status"]["conditions"][0]["status"], "True");
        assert_eq!(patched["metadata"]["generation"], 1);

        let (code, _) = cluster.handle(
            &http::Method::POST,
            "/apis/gateway.networking.k8s.io/v1beta1/namespaces/backend/referencegrants",
            &serde_json::to_vec(&json!({
                "apiVersion": "gateway.networking.k8s.io/v1beta1",
                "kind": "ReferenceGrant",
                "metadata": {"name": "allow", "namespace": "backend"},
                "spec": {"from": [], "to": []}
            }))
            .unwrap(),
        );
        assert_eq!(code, 201);
        let (code, _) = cluster.handle(
            &http::Method::PATCH,
            "/apis/gateway.networking.k8s.io/v1beta1/namespaces/backend/referencegrants/allow/status",
            &serde_json::to_vec(&json!({"status": {}})).unwrap(),
        );
        assert_eq!(code, 404, "ReferenceGrant has no status subresource");
    }

    #[test]
    fn phase_2d_kinds_status_subresource_namespace_and_merge_patch_404() {
        let mut cluster = Cluster::default();

        // Cluster-scoped Namespace create/get/list and /status routing.
        let ns_created = send(
            &mut cluster,
            http::Method::POST,
            "/api/v1/namespaces",
            json!({
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {"name": "apps", "labels": {"env": "prod"}}
            }),
        );
        assert!(ns_created["metadata"].get("generation").is_none());
        let (code, ns_get) = cluster.handle(&http::Method::GET, "/api/v1/namespaces/apps", &[]);
        assert_eq!(code, 200);
        assert_eq!(ns_get["metadata"]["labels"]["env"], "prod");
        let (code, ns_status) = cluster.handle(
            &http::Method::PATCH,
            "/api/v1/namespaces/apps/status",
            &serde_json::to_vec(&json!({"status": {"phase": "Active"}})).unwrap(),
        );
        assert_eq!(code, 200);
        assert_eq!(ns_status["status"]["phase"], "Active");

        // Secret merge-patch returns 404 when absent, 200 after POST create, and /status is 404.
        let (code, _) = cluster.handle_with_content_type(
            &http::Method::PATCH,
            "/api/v1/namespaces/apps/secrets/tls",
            &serde_json::to_vec(&json!({"data": {"k": "dmFs"}})).unwrap(),
            Some("application/merge-patch+json"),
        );
        assert_eq!(code, 404, "merge-patch on missing Secret must return 404");

        let secret = send(
            &mut cluster,
            http::Method::POST,
            "/api/v1/namespaces/apps/secrets",
            json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": "tls", "namespace": "apps"},
                "data": {"k": "dmFs"}
            }),
        );
        assert!(secret["metadata"].get("generation").is_none());
        let (code, _) = cluster.handle(
            &http::Method::PATCH,
            "/api/v1/namespaces/apps/secrets/tls/status",
            &serde_json::to_vec(&json!({"status": {}})).unwrap(),
        );
        assert_eq!(code, 404, "Secret has no status subresource");

        // ConfigMap has no generation and /status is 404.
        let cm = send(
            &mut cluster,
            http::Method::POST,
            "/api/v1/namespaces/apps/configmaps",
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "ca", "namespace": "apps"},
                "data": {"ca.crt": "pem"}
            }),
        );
        assert!(cm["metadata"].get("generation").is_none());
        let (code, _) = cluster.handle(
            &http::Method::PATCH,
            "/api/v1/namespaces/apps/configmaps/ca/status",
            &serde_json::to_vec(&json!({"status": {}})).unwrap(),
        );
        assert_eq!(code, 404, "ConfigMap has no status subresource");

        // BackendTLSPolicy has generation and /status subresource.
        let btls = send(
            &mut cluster,
            http::Method::POST,
            "/apis/gateway.networking.k8s.io/v1/namespaces/apps/backendtlspolicies",
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "BackendTLSPolicy",
                "metadata": {"name": "pol", "namespace": "apps"},
                "spec": {"targetRefs": [], "validation": {"hostname": "svc.local"}},
                "status": {"ancestors": []}
            }),
        );
        assert!(btls.get("status").is_none(), "create drops status");
        assert_eq!(btls["metadata"]["generation"], 1);
        let (code, btls_patched) = cluster.handle(
            &http::Method::PATCH,
            "/apis/gateway.networking.k8s.io/v1/namespaces/apps/backendtlspolicies/pol/status",
            &serde_json::to_vec(&json!({
                "status": {"ancestors": [{"controllerName": CONTROLLER_NAME}]}
            }))
            .unwrap(),
        );
        assert_eq!(code, 200);
        assert_eq!(btls_patched["metadata"]["generation"], 1);
        assert_eq!(
            btls_patched["status"]["ancestors"][0]["controllerName"],
            CONTROLLER_NAME
        );
    }
}
