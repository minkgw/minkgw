//! Who may call the config stream.
//!
//! The stream carries the TLS private keys of one Gateway, so a data plane has
//! to prove that it serves the Gateway it asks for. The provisioner gives every
//! pod a projected ServiceAccount token whose audience names its Gateway
//! ([`gateway_audience`]). The pod sends it as a bearer token, and
//! [`DataPlaneAuthenticator`] has the API server review it.
//!
//! The namespace is the security boundary: whoever can create pods in a
//! Gateway's namespace can also mint tokens for that Gateway, but not for a
//! Gateway in another namespace.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use k8s_openapi::api::authentication::v1::{TokenReview, TokenReviewSpec, TokenReviewStatus};
use kube::Api;
use kube::api::PostParams;
use sha2::{Digest, Sha256};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use tonic::metadata::MetadataMap;
use tonic::{Request, Status};

#[cfg(all(test, not(coverage)))]
use crate::esr_model::identity::Mutation;
use crate::store::{NamespacedName, data_plane_node};

const POD_NAME: &str = "authentication.kubernetes.io/pod-name";
const POD_UID: &str = "authentication.kubernetes.io/pod-uid";

/// Longer bearer tokens are refused without a review.
const MAX_TOKEN_BYTES: usize = 16 * 1024;
/// Reviews in flight at once. Anyone who reaches the port can cause a review,
/// so this bounds what they can ask of the API server.
const MAX_CONCURRENT_REVIEWS: usize = 32;
/// The part of them that one address can have.
pub(crate) const MAX_REVIEWS_PER_ADDRESS: usize = 4;
/// How long a review that accepts nobody counts for its address, so that made-up
/// tokens cannot keep the reviews busy.
pub(crate) const FAILURE_PENALTY: Duration = Duration::from_secs(1);
/// Above this number, addresses without a review are forgotten.
const MAX_IDLE_ADDRESSES: usize = 1024;
/// How long a caller waits for its review, including the wait for its turn.
const REVIEW_TIMEOUT: Duration = Duration::from_secs(5);
/// How long an applied report may rely on an earlier review.
const REVIEW_TTL: Duration = Duration::from_secs(60);
/// Accepted reviews remembered at once. A data plane beyond that has each of its
/// reports reviewed.
const MAX_CACHED_REVIEWS: usize = 10_000;

/// Who makes a call, as far as the call itself tells.
pub struct Caller {
    metadata: MetadataMap,
    address: Option<IpAddr>,
}

impl Caller {
    pub fn of<T>(request: &Request<T>) -> Self {
        Self {
            metadata: request.metadata().clone(),
            address: request.remote_addr().map(|addr| addr.ip().to_canonical()),
        }
    }
}

/// What a later review says about a caller that was accepted before.
#[derive(Debug, PartialEq, Eq)]
pub enum Standing {
    Accepted,
    /// Its token has expired, or its pod is gone.
    Refused,
    /// The API server gave no answer.
    Unknown,
}

/// What a review is for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Purpose {
    NewStream,
    /// A review of the last minute will do.
    Report,
    /// The caller was accepted before, and is not at fault if its token expires.
    OpenStream,
}

/// A review's place in the limit of its address. It is given back late unless
/// the review accepts the caller, also if the caller hangs up before that.
struct Turn {
    permit: Option<OwnedSemaphorePermit>,
}

impl Turn {
    fn accepted(mut self) {
        self.permit = None;
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        if let Some(permit) = self.permit.take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            runtime.spawn(async move {
                tokio::time::sleep(FAILURE_PENALTY).await;
                drop(permit);
            });
        }
    }
}

/// The audience of the tokens for a Gateway's data planes. Kubernetes names
/// contain no `/`, so no two Gateways share one.
pub fn gateway_audience(namespace: &str, name: &str) -> String {
    format!("minkgw.dev/gateway/{namespace}/{name}")
}

/// Why a call was refused. The caller only learns the kind; the detail is for
/// the controller's log.
#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    Unauthenticated(String),
    Forbidden(String),
    Unavailable(String),
}

impl Refusal {
    fn into_status(self, gateway: &NamespacedName) -> Status {
        let (detail, status) = match self {
            Self::Unauthenticated(detail) => (
                detail,
                Status::unauthenticated("the data plane token was not accepted"),
            ),
            Self::Forbidden(detail) => (
                detail,
                Status::permission_denied("the data plane may not serve this Gateway"),
            ),
            Self::Unavailable(detail) => (
                detail,
                Status::unavailable("the data plane token cannot be checked right now"),
            ),
        };
        // `gateway` and parts of `detail` come from the caller: `{:?}` escapes them.
        log::warn!(
            "refused a data plane for Gateway {:?}/{:?}: {:?}",
            gateway.namespace,
            gateway.name,
            detail
        );
        status
    }
}

/// A token's hash and the Gateway it was reviewed for.
type ReviewKey = ([u8; 32], NamespacedName);

/// Checks the bearer tokens of data planes with the API server.
pub struct DataPlaneAuthenticator {
    reviews: Api<TokenReview>,
    permits: Semaphore,
    addresses: Mutex<HashMap<IpAddr, Arc<Semaphore>>>,
    /// The number of open streams of each node.
    streams: Mutex<HashMap<Arc<str>, usize>>,
    /// The node of each accepted review and when it stops counting.
    accepted: Mutex<HashMap<ReviewKey, (Arc<str>, Instant)>>,
}

impl DataPlaneAuthenticator {
    pub fn new(client: kube::Client) -> Self {
        Self {
            reviews: Api::all(client),
            permits: Semaphore::new(MAX_CONCURRENT_REVIEWS),
            addresses: Mutex::default(),
            streams: Mutex::default(),
            accepted: Mutex::default(),
        }
    }

    /// The node ([`data_plane_node`]) that calls for `gateway`, by a new review.
    pub async fn authenticate(
        &self,
        caller: &Caller,
        gateway: &NamespacedName,
    ) -> Result<Arc<str>, Status> {
        self.check(caller, gateway, Purpose::NewStream)
            .await
            .map_err(|refusal| refusal.into_status(gateway))
    }

    /// Like [`Self::authenticate`], but a review of the last minute will do.
    pub async fn authenticate_recent(
        &self,
        caller: &Caller,
        gateway: &NamespacedName,
    ) -> Result<Arc<str>, Status> {
        self.check(caller, gateway, Purpose::Report)
            .await
            .map_err(|refusal| refusal.into_status(gateway))
    }

    /// Count a new stream of `node`.
    pub fn stream_opened(&self, node: &Arc<str>) {
        let mut streams = self.streams.lock().unwrap_or_else(PoisonError::into_inner);
        *streams.entry(Arc::clone(node)).or_default() += 1;
    }

    /// Run `record` if `node` has an open stream. The end of its last stream
    /// removes what is recorded about a node, so a record needs one.
    pub fn while_streaming<T>(&self, node: &str, record: impl FnOnce() -> T) -> Option<T> {
        let streams = self.streams.lock().unwrap_or_else(PoisonError::into_inner);
        let streaming = streams.contains_key(node);
        #[cfg(all(test, not(coverage)))]
        let streaming = streaming || Mutation::RecordWithoutStream.is_active();
        // Under the lock, so that the stream cannot end in between.
        streaming.then(record)
    }

    /// Count a stream of `node` as closed and run `forget` if it was the last.
    pub fn stream_closed(&self, node: &str, forget: impl FnOnce()) {
        let mut streams = self.streams.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(open) = streams.get_mut(node) {
            *open -= 1;
            #[cfg(all(test, not(coverage)))]
            if Mutation::ForgetOnAnyClose.is_active() && *open > 0 {
                return forget();
            }
            if *open == 0 {
                streams.remove(node);
                // Under the lock, so that a stream opened now registers after it.
                forget();
            }
        }
    }

    /// The number of open streams of each node, for the model.
    #[cfg(all(test, not(coverage)))]
    pub(crate) fn open_streams(&self) -> std::collections::BTreeMap<String, usize> {
        let streams = self.streams.lock().unwrap_or_else(PoisonError::into_inner);
        streams
            .iter()
            .map(|(n, open)| (n.to_string(), *open))
            .collect()
    }

    /// How much longer a review of `token` for `gateway` counts, for the model.
    #[cfg(all(test, not(coverage)))]
    pub(crate) fn remembers(&self, token: &str, gateway: &NamespacedName) -> Option<Duration> {
        let key = (Sha256::digest(token.as_bytes()).into(), gateway.clone());
        let accepted = self.accepted.lock().unwrap_or_else(PoisonError::into_inner);
        let expires = accepted.get(&key)?.1;
        let left = expires.saturating_duration_since(Instant::now());
        (!left.is_zero()).then_some(left)
    }

    /// Whether a new review still accepts `caller`.
    pub async fn standing(&self, caller: &Caller, gateway: &NamespacedName) -> Standing {
        match self.check(caller, gateway, Purpose::OpenStream).await {
            Ok(_) => Standing::Accepted,
            Err(Refusal::Unavailable(detail)) => {
                log::warn!("cannot check the token of an open config stream again: {detail:?}");
                Standing::Unknown
            }
            Err(Refusal::Unauthenticated(_) | Refusal::Forbidden(_)) => Standing::Refused,
        }
    }

    async fn check(
        &self,
        caller: &Caller,
        gateway: &NamespacedName,
        purpose: Purpose,
    ) -> Result<Arc<str>, Refusal> {
        let token = bearer_token(&caller.metadata)?;
        let key = (Sha256::digest(token.as_bytes()).into(), gateway.clone());
        if purpose == Purpose::Report
            && let Some(node) = self.recent(&key)
        {
            return Ok(node);
        }
        let audience = gateway_audience(&gateway.namespace, &gateway.name);
        let review = async {
            let turn = self.turn(caller.address, purpose).await?;
            let status = self.review(token, &audience).await?;
            let node = reviewed_node(&status, gateway, &audience)?;
            turn.accepted();
            Ok(node)
        };
        let node = tokio::time::timeout(REVIEW_TIMEOUT, review)
            .await
            .map_err(|_| Refusal::Unavailable("the TokenReview timed out".into()))??;
        self.remember(key, Arc::clone(&node));
        Ok(node)
    }

    /// The addresses that have caused reviews.
    #[cfg(test)]
    pub(crate) fn addresses(&self) -> Vec<IpAddr> {
        self.addresses.lock().unwrap().keys().copied().collect()
    }

    /// Wait until `address` may cause another review. An open stream does not
    /// wait: its caller was accepted and it asks once per interval, and the
    /// holder of a stream could otherwise keep its review from being answered,
    /// and with it the stream open, by sending tokens that are refused.
    async fn turn(&self, address: Option<IpAddr>, purpose: Purpose) -> Result<Turn, Refusal> {
        let waits = purpose != Purpose::OpenStream;
        #[cfg(all(test, not(coverage)))]
        let waits = waits || Mutation::ReviewWaitsForItsAddress.is_active();
        let Some(address) = address.filter(|_| waits) else {
            return Ok(Turn { permit: None });
        };
        let limit = {
            let mut addresses = self
                .addresses
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if addresses.len() >= MAX_IDLE_ADDRESSES {
                // Each permit and each waiting caller holds a reference.
                addresses.retain(|_, limit| Arc::strong_count(limit) > 1);
            }
            let limit = addresses
                .entry(address)
                .or_insert_with(|| Arc::new(Semaphore::new(MAX_REVIEWS_PER_ADDRESS)));
            Arc::clone(limit)
        };
        let permit = limit
            .acquire_owned()
            .await
            .map_err(|e| Refusal::Unavailable(e.to_string()))?;
        Ok(Turn {
            permit: Some(permit),
        })
    }

    async fn review(&self, token: &str, audience: &str) -> Result<TokenReviewStatus, Refusal> {
        let _permit = self
            .permits
            .acquire()
            .await
            .map_err(|e| Refusal::Unavailable(e.to_string()))?;
        let review = TokenReview {
            spec: TokenReviewSpec {
                token: token.to_string(),
                audiences: Some(vec![audience.to_string()]),
            },
            ..Default::default()
        };
        self.reviews
            .create(&PostParams::default(), &review)
            .await
            .map_err(|e| Refusal::Unavailable(format!("the TokenReview failed: {e}")))?
            .status
            .ok_or_else(|| Refusal::Unavailable("the TokenReview has no status".into()))
    }

    fn recent(&self, key: &ReviewKey) -> Option<Arc<str>> {
        let accepted = self.accepted.lock().unwrap_or_else(PoisonError::into_inner);
        accepted
            .get(key)
            .filter(|(_, expires)| Instant::now() < *expires)
            .map(|(node, _)| Arc::clone(node))
    }

    fn remember(&self, key: ReviewKey, node: Arc<str>) {
        let now = Instant::now();
        let mut accepted = self.accepted.lock().unwrap_or_else(PoisonError::into_inner);
        let review = (node, now + REVIEW_TTL);
        if let Some(known) = accepted.get_mut(&key) {
            *known = review;
            return;
        }
        if accepted.len() >= MAX_CACHED_REVIEWS {
            accepted.retain(|_, (_, expires)| now < *expires);
        }
        if accepted.len() < MAX_CACHED_REVIEWS {
            accepted.insert(key, review);
        }
    }
}

/// The one bearer token of a call.
fn bearer_token(metadata: &MetadataMap) -> Result<&str, Refusal> {
    let refuse = |why: &str| Refusal::Unauthenticated(why.to_string());
    let mut values = metadata.get_all("authorization").iter();
    let value = values.next().ok_or_else(|| refuse("no bearer token"))?;
    if values.next().is_some() {
        return Err(refuse("more than one authorization value"));
    }
    let token = value
        .to_str()
        .ok()
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or_else(|| refuse("malformed authorization value"))?;
    if token.len() > MAX_TOKEN_BYTES {
        return Err(refuse("oversized bearer token"));
    }
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(refuse("malformed authorization value"));
    }
    Ok(token)
}

/// The pod a review vouches for, if it may serve `gateway`.
fn reviewed_node(
    status: &TokenReviewStatus,
    gateway: &NamespacedName,
    audience: &str,
) -> Result<Arc<str>, Refusal> {
    if status.authenticated != Some(true) {
        return Err(Refusal::Unauthenticated(
            status
                .error
                .clone()
                .unwrap_or_else(|| "the token is not authenticated".into()),
        ));
    }
    // An API server that knows nothing of audiences authenticates the token
    // for its own and returns none.
    if !status.audiences.iter().flatten().any(|a| a == audience) {
        return Err(Refusal::Unauthenticated(
            "the review does not confirm the audience".into(),
        ));
    }
    let user = status.user.as_ref();
    let username = user.and_then(|u| u.username.as_deref()).unwrap_or_default();
    let namespace = username
        .strip_prefix("system:serviceaccount:")
        .and_then(|account| account.split_once(':'))
        .map(|(namespace, _)| namespace);
    // Any pod can request any audience, so only the namespace of its
    // ServiceAccount keeps other namespaces out.
    let foreign = namespace != Some(gateway.namespace.as_str());
    #[cfg(all(test, not(coverage)))]
    let foreign = foreign && !Mutation::IgnoreNamespace.is_active();
    if foreign {
        return Err(Refusal::Forbidden(format!(
            "{username} is not a ServiceAccount of the Gateway's namespace"
        )));
    }
    let extra = |key: &str| {
        user.and_then(|u| u.extra.as_ref())
            .and_then(|extra| extra.get(key))
            .and_then(|values| values.first())
            .filter(|value| !value.is_empty())
    };
    // Only a token bound to a pod stops working when the pod is gone.
    let (Some(pod), Some(_)) = (extra(POD_NAME), extra(POD_UID)) else {
        return Err(Refusal::Forbidden(format!(
            "the token of {username} is not bound to a pod"
        )));
    };
    Ok(data_plane_node(&gateway.namespace, pod).into())
}

/// An API server that reviews made-up tokens, for tests.
#[cfg(any(test, feature = "test-support"))]
pub mod fake {
    use std::convert::Infallible;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use kube::client::Body;
    use minkgw_types::{AppliedReport, ConfigRequest};
    use serde_json::{Value, json};
    use tonic::Request;

    use super::{DataPlaneAuthenticator, POD_NAME, POD_UID, gateway_audience};

    /// A token of a pod in `namespace` for `audience`. Without a pod name it
    /// is not bound to one.
    pub fn token(namespace: &str, pod: &str, audience: &str) -> String {
        format!("{namespace}|{pod}|{audience}")
    }

    /// The request that the pod `node_id` of the named Gateway sends.
    pub fn stream(request: ConfigRequest) -> Request<ConfigRequest> {
        let audience = gateway_audience(&request.gateway_namespace, &request.gateway_name);
        let token = token(&request.gateway_namespace, &request.node_id, &audience);
        with_token(request, &token)
    }

    /// The report that the pod `node_id` of the named Gateway sends.
    pub fn report(report: AppliedReport) -> Request<AppliedReport> {
        let audience = gateway_audience(&report.gateway_namespace, &report.gateway_name);
        let token = token(&report.gateway_namespace, &report.node_id, &audience);
        with_token(report, &token)
    }

    pub fn with_token<T>(message: T, token: &str) -> Request<T> {
        let mut request = Request::new(message);
        let value = format!("Bearer {token}").parse().expect("an ASCII token");
        request.metadata_mut().insert("authorization", value);
        request
    }

    /// What the API server answers to a review of `token` for `audiences`.
    pub fn review(token: &str, audiences: &Value) -> Value {
        let parts: Vec<&str> = token.split('|').collect();
        let &[namespace, pod, audience] = parts.as_slice() else {
            return json!({"error": "invalid bearer token", "user": {}});
        };
        let asked = audiences.as_array().into_iter().flatten();
        if !asked.into_iter().any(|a| a == audience) {
            return json!({"error": "invalid audience", "user": {}});
        }
        let mut extra = json!({"authentication.kubernetes.io/credential-id": ["JTI=1"]});
        if !pod.is_empty() {
            extra[POD_NAME] = json!([pod]);
            extra[POD_UID] = json!([format!("uid-{pod}")]);
        }
        json!({
            "authenticated": true,
            "audiences": [audience],
            "user": {
                "username": format!("system:serviceaccount:{namespace}:default"),
                "extra": extra,
            },
        })
    }

    /// An authenticator whose API server is [`review`].
    pub fn authenticator() -> Arc<DataPlaneAuthenticator> {
        answering(|token, audiences| (201, review(token, audiences))).0
    }

    /// An authenticator whose API server answers a review with this HTTP
    /// status and review status, and the number of reviews so far.
    pub fn answering(
        answer: impl Fn(&str, &Value) -> (u16, Value) + Send + Sync + 'static,
    ) -> (Arc<DataPlaneAuthenticator>, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let (answer, counter) = (Arc::new(answer), Arc::clone(&calls));
        let api = tower::service_fn(move |request: http::Request<Body>| {
            let (answer, counter) = (Arc::clone(&answer), Arc::clone(&counter));
            async move {
                assert_eq!(request.method(), http::Method::POST);
                assert_eq!(
                    request.uri().path(),
                    "/apis/authentication.k8s.io/v1/tokenreviews"
                );
                counter.fetch_add(1, Ordering::SeqCst);
                let body = request.into_body().collect_bytes().await.expect("a body");
                let mut review: Value = serde_json::from_slice(&body).expect("a TokenReview");
                let token = review["spec"]["token"].as_str().unwrap_or_default();
                let (code, status) = answer(token, &review["spec"]["audiences"]);
                review["status"] = status;
                let body = if code == 201 {
                    review
                } else {
                    json!({"kind": "Status", "apiVersion": "v1", "status": "Failure",
                           "reason": "Fake", "message": "fake failure", "code": code})
                };
                let body = Body::from(serde_json::to_vec(&body).expect("JSON"));
                let response = http::Response::builder().status(code).body(body);
                Ok::<_, Infallible>(response.expect("a response"))
            }
        });
        let client = kube::Client::new(api, "default");
        (Arc::new(DataPlaneAuthenticator::new(client)), calls)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use serde_json::json;
    use tonic::Code;

    use super::fake::{answering, review, token, with_token};
    use super::*;

    fn gateway(namespace: &str, name: &str) -> NamespacedName {
        NamespacedName {
            namespace: namespace.into(),
            name: name.into(),
        }
    }

    fn caller(token: &str) -> Caller {
        Caller::of(&with_token((), token))
    }

    fn honest() -> (
        Arc<DataPlaneAuthenticator>,
        Arc<std::sync::atomic::AtomicUsize>,
    ) {
        answering(|token, audiences| (201, review(token, audiences)))
    }

    #[tokio::test]
    async fn a_pod_is_accepted_for_its_own_gateway_only() {
        let (auth, _) = honest();
        let own = caller(&token("a", "dp-1", &gateway_audience("a", "gw")));
        let node = auth.authenticate(&own, &gateway("a", "gw")).await.unwrap();
        assert_eq!(&*node, "a/dp-1");

        for other in [gateway("b", "gw"), gateway("a", "other")] {
            let refused = auth.authenticate(&own, &other).await.unwrap_err();
            assert_eq!(refused.code(), Code::Unauthenticated, "{other:?}");
        }
    }

    #[tokio::test]
    async fn another_namespace_cannot_mint_the_audience() {
        let (auth, _) = honest();
        let victim = gateway("b", "gw");
        let minted = caller(&token("a", "dp-1", &gateway_audience("b", "gw")));
        let refused = auth.authenticate(&minted, &victim).await.unwrap_err();
        assert_eq!(refused.code(), Code::PermissionDenied);
        // Nor does a refusal leave anything behind for a report.
        let refused = auth
            .authenticate_recent(&minted, &victim)
            .await
            .unwrap_err();
        assert_eq!(refused.code(), Code::PermissionDenied);
        assert!(!refused.message().contains("serviceaccount"));
    }

    #[tokio::test]
    async fn a_token_without_a_pod_is_refused() {
        let (auth, _) = honest();
        let unbound = caller(&token("a", "", &gateway_audience("a", "gw")));
        let refused = auth.authenticate(&unbound, &gateway("a", "gw")).await;
        assert_eq!(refused.unwrap_err().code(), Code::PermissionDenied);
    }

    /// Reviews that say "authenticated" and still prove nothing.
    #[tokio::test]
    async fn an_incomplete_review_is_refused() {
        let audience = gateway_audience("a", "gw");
        let good = review(&token("a", "dp-1", &audience), &json!([audience]));
        let without = |path: &str| {
            let mut status = good.clone();
            *status.pointer_mut(path).unwrap() = json!(null);
            status
        };
        let mut no_uid = good.clone();
        no_uid["user"]["extra"]
            .as_object_mut()
            .unwrap()
            .remove(POD_UID);
        let mut other_audience = good.clone();
        other_audience["audiences"] = json!(["https://kubernetes.default.svc"]);
        let mut person = good.clone();
        person["user"]["username"] = json!("a");
        for (case, status, code) in [
            ("no audiences", without("/audiences"), Code::Unauthenticated),
            ("other audience", other_audience, Code::Unauthenticated),
            ("not said", without("/authenticated"), Code::Unauthenticated),
            ("no user", without("/user"), Code::PermissionDenied),
            ("not an account", person, Code::PermissionDenied),
            ("no pod UID", no_uid, Code::PermissionDenied),
        ] {
            let (auth, _) = answering(move |_, _| (201, status.clone()));
            let refused = auth
                .authenticate(&caller("t"), &gateway("a", "gw"))
                .await
                .unwrap_err();
            assert_eq!(refused.code(), code, "{case}");
        }
    }

    #[tokio::test]
    async fn malformed_credentials_never_reach_the_api_server() {
        let (auth, reviews) = honest();
        let good = token("a", "dp-1", &gateway_audience("a", "gw"));
        let mut twice = caller(&good).metadata;
        twice.append("authorization", format!("Bearer {good}").parse().unwrap());
        let mut basic = MetadataMap::new();
        basic.insert("authorization", format!("Basic {good}").parse().unwrap());
        let bearer = |token: &str| caller(token).metadata;
        for (case, metadata) in [
            ("none", MetadataMap::new()),
            ("two", twice),
            ("another scheme", basic),
            ("empty", bearer("")),
            ("a space", bearer(&format!("{good} x"))),
            ("oversized", bearer(&"x".repeat(MAX_TOKEN_BYTES + 1))),
        ] {
            let caller = Caller {
                metadata,
                address: None,
            };
            let refused = auth.authenticate(&caller, &gateway("a", "gw")).await;
            assert_eq!(refused.unwrap_err().code(), Code::Unauthenticated, "{case}");
        }
        assert_eq!(reviews.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn an_api_failure_is_unavailable_and_not_remembered() {
        let healthy = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let is_healthy = Arc::clone(&healthy);
        let (auth, _) = answering(move |token, audiences| {
            let code = if is_healthy.load(Ordering::SeqCst) {
                201
            } else {
                403
            };
            (code, review(token, audiences))
        });
        let gw = gateway("a", "gw");
        let own = caller(&token("a", "dp-1", &gateway_audience("a", "gw")));
        let refused = auth.authenticate_recent(&own, &gw).await.unwrap_err();
        assert_eq!(refused.code(), Code::Unavailable);
        healthy.store(true, Ordering::SeqCst);
        auth.authenticate_recent(&own, &gw).await.unwrap();
    }

    /// Any pod can reach the port with tokens it makes up.
    #[tokio::test(start_paused = true)]
    async fn one_address_cannot_keep_the_reviews_busy() {
        let (auth, reviews) = honest();
        let (gw, count) = (gateway("a", "gw"), || reviews.load(Ordering::SeqCst));
        let from = |last: u8, token: &str| Caller {
            address: Some(IpAddr::from([10, 0, 0, last])),
            ..caller(token)
        };
        let good = token("a", "dp-1", &gateway_audience("a", "gw"));
        let started = Instant::now();

        let made_up = from(1, "made-up");
        let flood = futures::future::join_all((0..12).map(|_| auth.authenticate(&made_up, &gw)));
        let pod = from(2, &good);
        let honest = async {
            auth.authenticate(&pod, &gw).await.unwrap();
            assert_eq!(started.elapsed(), Duration::ZERO, "another address");
        };
        let (refused, ()) = tokio::join!(flood, honest);
        assert!(refused.iter().all(Result::is_err));
        assert_eq!(started.elapsed(), 2 * FAILURE_PENALTY, "4 a second");
        tokio::time::advance(FAILURE_PENALTY).await;

        // Nor does it help to hang up before the answer.
        let (started, before) = (Instant::now(), count());
        while started.elapsed() < FAILURE_PENALTY {
            let call = auth.authenticate(&made_up, &gw);
            let _ = tokio::time::timeout(Duration::from_millis(1), call).await;
        }
        assert!(count() - before <= MAX_REVIEWS_PER_ADDRESS + 1);

        // Accepted reviews do not count.
        let started = Instant::now();
        for _ in 0..20 {
            auth.authenticate(&pod, &gw).await.unwrap();
        }
        assert_eq!(started.elapsed(), Duration::ZERO);
    }

    /// Many pods can share an address, and their tokens can expire together.
    #[tokio::test(start_paused = true)]
    async fn expired_streams_do_not_delay_the_next_ones() {
        let (auth, _) = answering(|token, audiences| match token {
            "expired" => (201, json!({"error": "the token has expired"})),
            token => (201, review(token, audiences)),
        });
        let gw = gateway("a", "gw");
        let from = |token: &str| Caller {
            address: Some(IpAddr::from([10, 0, 0, 1])),
            ..caller(token)
        };
        let started = Instant::now();
        let old = from("expired");
        for _ in 0..3 * MAX_REVIEWS_PER_ADDRESS {
            assert_eq!(auth.standing(&old, &gw).await, Standing::Refused);
        }
        let renewed = from(&token("a", "dp-1", &gateway_audience("a", "gw")));
        auth.authenticate(&renewed, &gw).await.unwrap();
        assert_eq!(started.elapsed(), Duration::ZERO);
    }

    /// The holder of a stream whose token has stopped being valid can reach
    /// the port from the stream's address with tokens it makes up. That must
    /// not keep the stream's own review waiting: an unanswered review keeps
    /// the stream open.
    #[tokio::test(start_paused = true)]
    async fn a_flood_from_its_address_does_not_delay_the_review_of_an_open_stream() {
        let (auth, _) = answering(|token, audiences| match token {
            "expired" => (201, json!({"error": "the token has expired"})),
            token => (201, review(token, audiences)),
        });
        let gw = gateway("a", "gw");
        let from = |token: &str| Caller {
            address: Some(IpAddr::from([10, 0, 0, 1])),
            ..caller(token)
        };
        let started = Instant::now();

        let made_up = from("made-up");
        let flood = futures::future::join_all(
            (0..10 * MAX_REVIEWS_PER_ADDRESS).map(|_| auth.authenticate(&made_up, &gw)),
        );
        let stream = from("expired");
        let reviewed = async {
            assert_eq!(auth.standing(&stream, &gw).await, Standing::Refused);
            assert_eq!(started.elapsed(), Duration::ZERO);
        };
        let (refused, ()) = tokio::join!(flood, reviewed);
        assert!(refused.iter().all(Result::is_err));
    }

    #[tokio::test(start_paused = true)]
    async fn addresses_without_a_review_are_forgotten() {
        let (auth, _) = honest();
        let len = || auth.addresses.lock().unwrap().len();
        let held = auth
            .turn(Some(IpAddr::from([9, 9, 9, 9])), Purpose::NewStream)
            .await
            .unwrap();
        for n in 0..2 * MAX_IDLE_ADDRESSES as u32 {
            let address = IpAddr::from(std::net::Ipv4Addr::from_bits(n));
            auth.turn(Some(address), Purpose::NewStream)
                .await
                .unwrap()
                .accepted();
        }
        assert!(len() <= MAX_IDLE_ADDRESSES + 1);
        let held_address = IpAddr::from([9, 9, 9, 9]);
        assert!(auth.addresses.lock().unwrap().contains_key(&held_address));
        held.accepted();
    }

    #[tokio::test(start_paused = true)]
    async fn a_hanging_api_server_is_given_up_on() {
        let api = tower::service_fn(|_: http::Request<kube::client::Body>| {
            std::future::pending::<
                Result<http::Response<kube::client::Body>, std::convert::Infallible>,
            >()
        });
        let auth = DataPlaneAuthenticator::new(kube::Client::new(api, "default"));
        let own = caller(&token("a", "dp-1", &gateway_audience("a", "gw")));
        let gw = gateway("a", "gw");
        let started = Instant::now();
        // More callers than permits: those who wait for a turn give up as well.
        let calls = (0..=MAX_CONCURRENT_REVIEWS).map(|_| auth.authenticate(&own, &gw));
        for refused in futures::future::join_all(calls).await {
            assert_eq!(refused.unwrap_err().code(), Code::Unavailable);
        }
        assert_eq!(started.elapsed(), REVIEW_TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn only_reports_reuse_a_review_and_only_for_a_minute() {
        let (auth, reviews) = honest();
        let gw = gateway("a", "gw");
        let own = caller(&token("a", "dp-1", &gateway_audience("a", "gw")));
        let count = || reviews.load(Ordering::SeqCst);

        auth.authenticate(&own, &gw).await.unwrap();
        assert_eq!(
            &*auth.authenticate_recent(&own, &gw).await.unwrap(),
            "a/dp-1"
        );
        assert_eq!(count(), 1, "the report relies on the stream's review");
        auth.authenticate(&own, &gw).await.unwrap();
        assert_eq!(count(), 2, "a stream always gets its own review");

        // The remembered review answers for its token and its Gateway only.
        let other_pod = caller(&token("a", "dp-2", &gateway_audience("a", "gw")));
        assert_eq!(
            &*auth.authenticate_recent(&other_pod, &gw).await.unwrap(),
            "a/dp-2"
        );
        assert_eq!(count(), 3);
        let other = gateway("a", "other");
        auth.authenticate_recent(&own, &other).await.unwrap_err();
        assert_eq!(count(), 4);

        tokio::time::advance(REVIEW_TTL).await;
        auth.authenticate_recent(&own, &gw).await.unwrap();
        assert_eq!(count(), 5, "expired");
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_memory_still_renews_what_it_holds() {
        let (auth, calls) = honest();
        let (gw, audience) = (gateway("a", "gw"), gateway_audience("a", "gw"));
        for n in 0..MAX_CACHED_REVIEWS {
            let pod = caller(&token("a", &format!("dp-{n}"), &audience));
            auth.authenticate(&pod, &gw).await.unwrap();
        }
        let pod = caller(&token("a", "dp-0", &audience));
        tokio::time::advance(REVIEW_TTL - Duration::from_secs(1)).await;
        auth.authenticate(&pod, &gw).await.unwrap();

        tokio::time::advance(Duration::from_secs(2)).await;
        let reviews = calls.load(Ordering::SeqCst);
        auth.authenticate_recent(&pod, &gw).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), reviews);
    }

    #[tokio::test(start_paused = true)]
    async fn the_memory_of_reviews_is_bounded() {
        let (auth, _) = honest();
        let gw = gateway("a", "gw");
        let len = |auth: &DataPlaneAuthenticator| auth.accepted.lock().unwrap().len();
        for i in 0..MAX_CACHED_REVIEWS + 5 {
            auth.remember(([0; 32], gateway("a", &i.to_string())), "a/dp".into());
        }
        assert_eq!(len(&auth), MAX_CACHED_REVIEWS);
        tokio::time::advance(REVIEW_TTL).await;
        auth.remember(([1; 32], gw), "a/dp".into());
        assert_eq!(len(&auth), 1, "expired entries make room");
    }
}
