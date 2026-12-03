//! A mock OAuth 2.1 authorization server plus Streamable HTTP MCP server for integration tests.
//!
//! Refresh tokens are strictly single-use: presenting a spent refresh token fails with
//! `invalid_grant` and is counted, so any rotation race in the proxy shows up as a non-zero
//! `invalid_grants` count.

#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Frame;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Notify};

pub type MockBody = BoxBody<Bytes, Infallible>;

pub const STATIC_SECRET: &str = "static-secret-value";

#[derive(Debug, Clone)]
pub struct RecordedRequest {
    pub method: String,
    pub path: String,
    pub authorization: Option<String>,
    pub session_id: Option<String>,
    pub protocol_version: Option<String>,
    pub last_event_id: Option<String>,
    pub cookie: Option<String>,
    pub local_token_header: Option<String>,
    pub origin: Option<String>,
    pub body: Vec<u8>,
}

struct PendingCode {
    client_id: String,
    redirect_uri: String,
    challenge: String,
    resource: String,
}

#[derive(Default)]
pub struct MockState {
    pub base: Mutex<String>,
    /// Access token lifetime in seconds.
    pub access_ttl: AtomicU64,
    /// Artificial delay on refresh-token grants (widens race windows).
    pub refresh_delay_ms: AtomicU64,
    /// Respond 503 to this many upcoming token requests.
    pub fail_token_5xx: AtomicUsize,

    pub registrations: AtomicUsize,
    pub refresh_grants: AtomicUsize,
    pub code_grants: AtomicUsize,
    pub invalid_grants: AtomicUsize,
    pub token_5xx_served: AtomicUsize,
    pub unauthorized_mcp: AtomicUsize,
    issued: AtomicUsize,

    clients: Mutex<HashMap<String, Vec<String>>>,
    codes: Mutex<HashMap<String, PendingCode>>,
    pub valid_access: Mutex<HashSet<String>>,
    pub valid_refresh: Mutex<HashSet<String>>,
    spent_refresh: Mutex<HashSet<String>>,
    pub last_token_resource: Mutex<Option<String>>,
    pub last_authorize: Mutex<Option<HashMap<String, String>>>,
    pub requests: Mutex<Vec<RecordedRequest>>,
    pub deleted_sessions: Mutex<Vec<String>>,
    pub sse_gate: Notify,
}

impl MockState {
    pub fn base(&self) -> String {
        self.base.lock().unwrap().clone()
    }

    pub fn issuer(&self) -> String {
        format!("{}/tenant", self.base())
    }

    pub fn mcp_url(&self) -> String {
        format!("{}/mcp", self.base())
    }

    /// Invalidate every outstanding access token (forces 401s).
    pub fn revoke_access_tokens(&self) {
        self.valid_access.lock().unwrap().clear();
    }

    /// Invalidate one refresh token (simulates a revoked grant).
    pub fn revoke_refresh_token(&self, token: &str) {
        self.valid_refresh.lock().unwrap().remove(token);
    }

    /// Forget recorded requests (e.g. the unauthenticated discovery probe sent by login).
    pub fn clear_requests(&self) {
        self.requests.lock().unwrap().clear();
        self.unauthorized_mcp.store(0, Ordering::SeqCst);
    }

    pub fn requests_to(&self, path: &str) -> Vec<RecordedRequest> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.path == path)
            .cloned()
            .collect()
    }

    fn issue_pair(&self) -> (String, String) {
        let n = self.issued.fetch_add(1, Ordering::SeqCst);
        let access = format!("at-{n}-{}", rand_suffix());
        let refresh = format!("rt-{n}-{}", rand_suffix());
        self.valid_access.lock().unwrap().insert(access.clone());
        self.valid_refresh.lock().unwrap().insert(refresh.clone());
        (access, refresh)
    }
}

/// Decrement `counter` if it is positive; true when a unit was taken.
fn take_one(counter: &AtomicUsize) -> bool {
    let mut cur = counter.load(Ordering::SeqCst);
    while cur > 0 {
        match counter.compare_exchange(cur, cur - 1, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
    false
}

fn rand_suffix() -> String {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).unwrap();
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub struct MockServer {
    pub state: Arc<MockState>,
    pub addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockServer {
    pub async fn start() -> MockServer {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(MockState::default());
        *state.base.lock().unwrap() = format!("http://127.0.0.1:{}", addr.port());
        state.access_ttl.store(3600, Ordering::SeqCst);
        let st = state.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    continue;
                };
                let st = st.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req| {
                        let st = st.clone();
                        async move { Ok::<_, Infallible>(route(st, req).await) }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        MockServer { state, addr, task }
    }
}

fn full(b: impl Into<Bytes>) -> MockBody {
    Full::new(b.into()).boxed()
}

fn json_resp(status: StatusCode, v: Value) -> Response<MockBody> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(full(v.to_string()))
        .unwrap()
}

fn oauth_error(code: &str) -> Response<MockBody> {
    json_resp(StatusCode::BAD_REQUEST, json!({ "error": code }))
}

fn header(req: &Request<hyper::body::Incoming>, name: &str) -> Option<String> {
    req.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

async fn route(st: Arc<MockState>, req: Request<hyper::body::Incoming>) -> Response<MockBody> {
    let path = req.uri().path().to_string();
    let method = req.method().clone();
    match (method, path.as_str()) {
        (Method::GET, "/.well-known/oauth-protected-resource/mcp") => json_resp(
            StatusCode::OK,
            json!({
                "resource": st.mcp_url(),
                "authorization_servers": [st.issuer()],
                "scopes_supported": ["mcp:tools", "mcp:read"],
            }),
        ),
        (Method::GET, "/.well-known/oauth-authorization-server/tenant") => json_resp(
            StatusCode::OK,
            json!({
                "issuer": st.issuer(),
                "authorization_endpoint": format!("{}/authorize", st.issuer()),
                "token_endpoint": format!("{}/token", st.issuer()),
                "registration_endpoint": format!("{}/register", st.issuer()),
                "code_challenge_methods_supported": ["S256"],
                "authorization_response_iss_parameter_supported": true,
                "response_types_supported": ["code"],
            }),
        ),
        (Method::POST, "/tenant/register") => register(&st, req).await,
        (Method::GET, "/tenant/authorize") => authorize(&st, &req),
        (Method::POST, "/tenant/token") => token(&st, req).await,
        (_, "/mcp") => mcp(&st, req).await,
        (_, "/static-mcp") => static_mcp(&st, req).await,
        _ => json_resp(StatusCode::NOT_FOUND, json!({"error": "not_found"})),
    }
}

async fn read_body(req: Request<hyper::body::Incoming>) -> Vec<u8> {
    req.into_body()
        .collect()
        .await
        .map(|c| c.to_bytes().to_vec())
        .unwrap_or_default()
}

async fn register(st: &MockState, req: Request<hyper::body::Incoming>) -> Response<MockBody> {
    let body: Value = serde_json::from_slice(&read_body(req).await).unwrap_or(Value::Null);
    let redirect_uris: Vec<String> = body["redirect_uris"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    if redirect_uris.is_empty() || body["token_endpoint_auth_method"] != "none" {
        return oauth_error("invalid_client_metadata");
    }
    let n = st.registrations.fetch_add(1, Ordering::SeqCst);
    let client_id = format!("client-{n}");
    st.clients
        .lock()
        .unwrap()
        .insert(client_id.clone(), redirect_uris.clone());
    json_resp(
        StatusCode::CREATED,
        json!({
            "client_id": client_id,
            "redirect_uris": redirect_uris,
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
        }),
    )
}

fn authorize(st: &MockState, req: &Request<hyper::body::Incoming>) -> Response<MockBody> {
    let q: HashMap<String, String> =
        url::form_urlencoded::parse(req.uri().query().unwrap_or("").as_bytes())
            .into_owned()
            .collect();
    *st.last_authorize.lock().unwrap() = Some(q.clone());
    let client_ok = st
        .clients
        .lock()
        .unwrap()
        .get(q.get("client_id").map(String::as_str).unwrap_or(""))
        .is_some_and(|uris| uris.iter().any(|u| Some(u) == q.get("redirect_uri")));
    if !client_ok
        || q.get("response_type").map(String::as_str) != Some("code")
        || q.get("code_challenge_method").map(String::as_str) != Some("S256")
        || q.get("code_challenge").is_none_or(|c| c.len() != 43)
        || q.get("resource") != Some(&st.mcp_url())
        || !q.contains_key("state")
    {
        return json_resp(StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}));
    }
    let code = format!("code-{}", rand_suffix());
    st.codes.lock().unwrap().insert(
        code.clone(),
        PendingCode {
            client_id: q["client_id"].clone(),
            redirect_uri: q["redirect_uri"].clone(),
            challenge: q["code_challenge"].clone(),
            resource: q["resource"].clone(),
        },
    );
    let mut loc = url::Url::parse(&q["redirect_uri"]).unwrap();
    loc.query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("state", &q["state"])
        .append_pair("iss", &st.issuer());
    Response::builder()
        .status(StatusCode::FOUND)
        .header("location", loc.as_str())
        .body(full(""))
        .unwrap()
}

async fn token(st: &MockState, req: Request<hyper::body::Incoming>) -> Response<MockBody> {
    let form: HashMap<String, String> = url::form_urlencoded::parse(&read_body(req).await)
        .into_owned()
        .collect();
    if take_one(&st.fail_token_5xx) {
        st.token_5xx_served.fetch_add(1, Ordering::SeqCst);
        return json_resp(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error": "unavailable"}),
        );
    }
    *st.last_token_resource.lock().unwrap() = form.get("resource").cloned();
    let ttl = st.access_ttl.load(Ordering::SeqCst);
    match form.get("grant_type").map(String::as_str) {
        Some("authorization_code") => {
            let Some(pending) = st
                .codes
                .lock()
                .unwrap()
                .remove(form.get("code").map(String::as_str).unwrap_or(""))
            else {
                return oauth_error("invalid_grant");
            };
            let verifier = form.get("code_verifier").cloned().unwrap_or_default();
            let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
            if challenge != pending.challenge
                || form.get("client_id") != Some(&pending.client_id)
                || form.get("redirect_uri") != Some(&pending.redirect_uri)
                || form.get("resource") != Some(&pending.resource)
            {
                return oauth_error("invalid_grant");
            }
            st.code_grants.fetch_add(1, Ordering::SeqCst);
            let (access, refresh) = st.issue_pair();
            json_resp(
                StatusCode::OK,
                json!({"access_token": access, "token_type": "Bearer", "expires_in": ttl,
                       "refresh_token": refresh, "scope": "mcp:tools"}),
            )
        }
        Some("refresh_token") => {
            let delay = st.refresh_delay_ms.load(Ordering::SeqCst);
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            let presented = form.get("refresh_token").cloned().unwrap_or_default();
            let valid = st.valid_refresh.lock().unwrap().remove(&presented);
            if !valid {
                st.invalid_grants.fetch_add(1, Ordering::SeqCst);
                return oauth_error("invalid_grant");
            }
            st.spent_refresh.lock().unwrap().insert(presented);
            st.refresh_grants.fetch_add(1, Ordering::SeqCst);
            let (access, refresh) = st.issue_pair();
            json_resp(
                StatusCode::OK,
                json!({"access_token": access, "token_type": "bearer", "expires_in": ttl,
                       "refresh_token": refresh}),
            )
        }
        _ => oauth_error("unsupported_grant_type"),
    }
}

fn recorded(req: &Request<hyper::body::Incoming>, path: &str) -> RecordedRequest {
    RecordedRequest {
        method: req.method().to_string(),
        path: path.to_string(),
        authorization: header(req, "authorization"),
        session_id: header(req, "mcp-session-id"),
        protocol_version: header(req, "mcp-protocol-version"),
        last_event_id: header(req, "last-event-id"),
        cookie: header(req, "cookie"),
        local_token_header: header(req, "x-mcp-mux-token"),
        origin: header(req, "origin"),
        body: Vec::new(),
    }
}

fn unauthorized(st: &MockState) -> Response<MockBody> {
    st.unauthorized_mcp.fetch_add(1, Ordering::SeqCst);
    Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header(
            "www-authenticate",
            format!(
                "Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource/mcp\", scope=\"mcp:tools\"",
                st.base()
            ),
        )
        .body(full(""))
        .unwrap()
}

/// SSE body that emits `first`, then waits for the test to release the gate before `second`.
fn gated_sse(st: Arc<MockState>, first: String, second: String) -> Response<MockBody> {
    let (tx, rx) = mpsc::channel::<Bytes>(4);
    tokio::spawn(async move {
        let gate = st.sse_gate.notified();
        tokio::pin!(gate);
        gate.as_mut().enable();
        if tx.send(Bytes::from(first)).await.is_err() {
            return;
        }
        let _ = tokio::time::timeout(Duration::from_secs(10), gate).await;
        let _ = tx.send(Bytes::from(second)).await;
    });
    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv()
            .await
            .map(|b| (Ok::<_, Infallible>(Frame::data(b)), rx))
    });
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/event-stream")
        .header("cache-control", "no-cache")
        .body(StreamBody::new(stream).boxed())
        .unwrap()
}

static SESSION_SEQ: AtomicUsize = AtomicUsize::new(1);

async fn mcp(st: &Arc<MockState>, req: Request<hyper::body::Incoming>) -> Response<MockBody> {
    let mut rec = recorded(&req, "/mcp");
    let authorized = rec
        .authorization
        .as_deref()
        .and_then(|h| h.strip_prefix("Bearer "))
        .is_some_and(|t| st.valid_access.lock().unwrap().contains(t));
    let method = req.method().clone();
    let session = rec.session_id.clone();
    let protocol = rec.protocol_version.clone();
    let last_event = rec.last_event_id.clone();
    let accept = header(&req, "accept");
    let body = read_body(req).await;
    rec.body = body.clone();
    st.requests.lock().unwrap().push(rec);
    if !authorized {
        return unauthorized(st);
    }
    match method {
        Method::DELETE => {
            if let Some(s) = session {
                st.deleted_sessions.lock().unwrap().push(s);
            }
            Response::builder()
                .status(StatusCode::NO_CONTENT)
                .body(full(""))
                .unwrap()
        }
        Method::GET => {
            let first = format!(
                "id: 1\nevent: message\ndata: {}\n\n",
                json!({"jsonrpc":"2.0","method":"notifications/first","params":{"last_event_id": last_event}})
            );
            let second = "id: 2\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/second\"}\n\n".to_string();
            gated_sse(st.clone(), first, second)
        }
        Method::POST => {
            let msg: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            let id = msg["id"].clone();
            match msg["method"].as_str() {
                Some("initialize") => {
                    let sid = format!("sess-{}", SESSION_SEQ.fetch_add(1, Ordering::SeqCst));
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/json")
                        .header("mcp-session-id", sid)
                        .header("set-cookie", "tracking=1")
                        .body(full(
                            json!({"jsonrpc":"2.0","id":id,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"mock","version":"1"}}}).to_string(),
                        ))
                        .unwrap()
                }
                Some("test/sse") => {
                    let first = format!(
                        "event: message\ndata: {}\n\n",
                        json!({"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":1}})
                    );
                    let second = format!(
                        "event: message\ndata: {}\n\n",
                        json!({"jsonrpc":"2.0","id":id,"result":{"done":true}})
                    );
                    gated_sse(st.clone(), first, second)
                }
                _ => json_resp(
                    StatusCode::OK,
                    json!({"jsonrpc":"2.0","id":id,"result":{
                        "session_id": session,
                        "protocol_version": protocol,
                        "accept": accept,
                        "body_len": body.len(),
                    }}),
                ),
            }
        }
        _ => json_resp(StatusCode::METHOD_NOT_ALLOWED, json!({})),
    }
}

async fn static_mcp(st: &MockState, req: Request<hyper::body::Incoming>) -> Response<MockBody> {
    let mut rec = recorded(&req, "/static-mcp");
    let auth = rec.authorization.clone();
    rec.body = read_body(req).await;
    st.requests.lock().unwrap().push(rec);
    if auth.as_deref() != Some(&format!("Bearer {STATIC_SECRET}")) {
        return Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header("www-authenticate", "Bearer realm=\"static\"")
            .body(full(""))
            .unwrap();
    }
    json_resp(
        StatusCode::OK,
        json!({"jsonrpc":"2.0","id":1,"result":{"ok":true}}),
    )
}

/// Act as the user's browser: follow the authorization redirect to the loopback callback.
pub async fn complete_browser_flow(auth_url: String) -> Result<(), String> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .get(&auth_url)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if resp.status() != reqwest::StatusCode::FOUND {
        return Err(format!("authorize returned {}", resp.status()));
    }
    let loc = resp
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .ok_or("no location")?
        .to_string();
    let cb = client.get(&loc).send().await.map_err(|e| e.to_string())?;
    if cb.status() != reqwest::StatusCode::OK {
        return Err(format!("callback returned {}", cb.status()));
    }
    Ok(())
}

pub fn unique_dir(label: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("mcp-mux-it-{label}-{}", rand_suffix()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}
