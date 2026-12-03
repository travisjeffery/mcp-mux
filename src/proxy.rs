//! The localhost Streamable HTTP proxy: `/<name>/mcp` pass-through with OAuth token injection,
//! plus `/mcp-mux/status` and management endpoints.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::TryStreamExt;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use url::Url;

use crate::audit::{rpc_method_names, AuditLogger, AuditRecord};
use crate::auth::{configured_client, AuthError, Bearer, OAuthUpstream, RefreshTiming};
use crate::config::{redact_url, AuthMode, Config, ConfigError, RESERVED_NAME};
use crate::oauth::without_url;
use crate::security::validate_request;
use crate::store::CredentialStore;

pub type Body = BoxBody<Bytes, io::Error>;

/// Default cap on buffered request bodies (bodies are buffered so a 401 can be retried).
pub const DEFAULT_MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Request headers forwarded upstream (plus any `mcp-*` header). Everything else, including the
/// client's local `Authorization`, cookies, and `Origin`, is dropped.
const FORWARDED_REQUEST_HEADERS: &[&str] = &[
    "accept",
    "accept-language",
    "cache-control",
    "content-type",
    "last-event-id",
    "user-agent",
];

/// Response headers never passed back to local clients.
const DROPPED_RESPONSE_HEADERS: &[&str] = &[
    "alt-svc",
    "connection",
    "content-length",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "set-cookie",
    "strict-transport-security",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "www-authenticate",
];

/// Build the shared upstream HTTP client: no automatic decompression (bytes stream through
/// untouched) and redirects followed only within the same origin, so credentials never leave
/// the configured server.
pub fn build_http_client() -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .user_agent(concat!("mcp-mux/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(15))
        .pool_idle_timeout(Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 5 {
                return attempt.error("too many redirects");
            }
            let same_origin = attempt
                .previous()
                .first()
                .is_some_and(|first| first.origin() == attempt.url().origin());
            if same_origin {
                attempt.follow()
            } else {
                attempt.stop()
            }
        }))
        .build()
}

/// A configured upstream MCP server.
pub struct Upstream {
    pub name: String,
    pub url: Url,
    pub mode: AuthMode,
    pub oauth: Option<Arc<OAuthUpstream>>,
    pub static_headers: Vec<(HeaderName, HeaderValue)>,
}

/// Instantiate every configured upstream (resolving env/file header indirection).
pub fn build_upstreams(
    cfg: &Config,
    state_dir: &Path,
    http: &reqwest::Client,
    timing: &RefreshTiming,
) -> Result<Vec<Arc<Upstream>>, ConfigError> {
    let mut out = Vec::new();
    for (name, up) in &cfg.upstreams {
        let mut static_headers = Vec::new();
        for (k, v) in up
            .resolve_headers()
            .map_err(|e| ConfigError::new(format!("upstreams.{name}: {e}")))?
        {
            let hn = HeaderName::from_bytes(k.as_bytes())
                .map_err(|e| ConfigError::new(format!("upstreams.{name}: header {k}: {e}")))?;
            let mut hv = HeaderValue::from_str(&v).map_err(|_| {
                ConfigError::new(format!("upstreams.{name}: invalid value for {k}"))
            })?;
            hv.set_sensitive(true);
            static_headers.push((hn, hv));
        }
        let oauth = match up.auth {
            AuthMode::Oauth => {
                let client = configured_client(up)
                    .map_err(|e| ConfigError::new(format!("upstreams.{name}: {e}")))?;
                Some(Arc::new(OAuthUpstream::new(
                    name,
                    &up.server_key(),
                    CredentialStore::new(state_dir, name),
                    http.clone(),
                    timing.clone(),
                    client,
                )))
            }
            _ => None,
        };
        out.push(Arc::new(Upstream {
            name: name.clone(),
            url: up.parsed_url(),
            mode: up.auth,
            oauth,
            static_headers,
        }));
    }
    Ok(out)
}

pub struct ServerConfig {
    /// Loopback port (0 picks an ephemeral port).
    pub port: u16,
    /// Local bearer token clients must present (`None` disables the check).
    pub token: Option<String>,
    pub audit: Arc<AuditLogger>,
    pub upstreams: Vec<Arc<Upstream>>,
    pub http: reqwest::Client,
    pub max_body_bytes: usize,
}

struct App {
    port: u16,
    token: Option<String>,
    audit: Arc<AuditLogger>,
    upstreams: BTreeMap<String, Arc<Upstream>>,
    http: reqwest::Client,
    max_body_bytes: usize,
    started: Instant,
}

pub struct RunningServer {
    addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    accept_task: JoinHandle<()>,
    refresh_tasks: Vec<JoinHandle<()>>,
    app: Arc<App>,
}

impl RunningServer {
    /// Bind `127.0.0.1:<port>` and start serving plus one proactive refresh loop per OAuth upstream.
    pub async fn start(cfg: ServerConfig) -> io::Result<RunningServer> {
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], cfg.port))).await?;
        let addr = listener.local_addr()?;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let app = Arc::new(App {
            port: addr.port(),
            token: cfg.token,
            audit: cfg.audit,
            upstreams: cfg
                .upstreams
                .into_iter()
                .map(|u| (u.name.clone(), u))
                .collect(),
            http: cfg.http,
            max_body_bytes: cfg.max_body_bytes,
            started: Instant::now(),
        });

        let refresh_tasks = app
            .upstreams
            .values()
            .filter_map(|u| u.oauth.clone())
            .map(|auth| {
                let rx = shutdown_rx.clone();
                tokio::spawn(async move { auth.run_refresh_loop(rx).await })
            })
            .collect();

        let accept_app = app.clone();
        let mut accept_shutdown = shutdown_rx;
        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = accept_shutdown.changed() => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _peer)) = accepted else {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        };
                        let _ = stream.set_nodelay(true);
                        let conn_app = accept_app.clone();
                        tokio::spawn(async move {
                            let svc = service_fn(move |req| {
                                let app = conn_app.clone();
                                async move { Ok::<_, Infallible>(handle(app, req).await) }
                            });
                            let _ = http1::Builder::new()
                                .timer(TokioTimer::new())
                                .header_read_timeout(Duration::from_secs(30))
                                .serve_connection(TokioIo::new(stream), svc)
                                .await;
                        });
                    }
                }
            }
        });

        Ok(RunningServer {
            addr,
            shutdown_tx,
            accept_task,
            refresh_tasks,
            app,
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn token(&self) -> Option<&str> {
        self.app.token.as_deref()
    }

    pub fn upstream(&self, name: &str) -> Option<Arc<Upstream>> {
        self.app.upstreams.get(name).cloned()
    }

    pub fn shutdown_trigger(&self) -> watch::Sender<bool> {
        self.shutdown_tx.clone()
    }

    /// Stop accepting connections and background refreshes.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        self.wait().await;
    }

    /// Wait until shutdown is triggered and any in-flight token refresh has been persisted.
    pub async fn wait(self) {
        let _ = self.accept_task.await;
        for t in self.refresh_tasks {
            let _ = t.await;
        }
        for auth in self.app.upstreams.values().filter_map(|u| u.oauth.as_ref()) {
            auth.quiesce().await;
        }
    }
}

fn full(body: impl Into<Bytes>) -> Body {
    Full::new(body.into())
        .map_err(|never| match never {})
        .boxed()
}

fn json_response(status: StatusCode, value: &serde_json::Value) -> Response<Body> {
    let mut resp = Response::new(full(value.to_string()));
    *resp.status_mut() = status;
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn error_response(status: StatusCode, code: &str, message: &str) -> Response<Body> {
    json_response(status, &json!({ "error": code, "message": message }))
}

async fn handle(app: Arc<App>, req: Request<Incoming>) -> Response<Body> {
    let headers = req
        .headers()
        .iter()
        .map(|(k, v)| (k.as_str(), v.to_str().ok()));
    if let Err(e) = validate_request(app.token.as_deref(), headers) {
        let status = StatusCode::from_u16(e.status_code()).unwrap_or(StatusCode::FORBIDDEN);
        return error_response(status, e.code(), e.message());
    }

    let path = req.uri().path().to_string();
    let segments: Vec<&str> = path
        .trim_start_matches('/')
        .trim_end_matches('/')
        .split('/')
        .collect();
    match segments.as_slice() {
        [RESERVED_NAME, "status"] => match *req.method() {
            Method::GET => status_response(&app),
            _ => method_not_allowed("GET"),
        },
        [RESERVED_NAME, "upstreams", name, action @ ("refresh" | "reload")] => {
            if req.method() != Method::POST {
                return method_not_allowed("POST");
            }
            manage(&app, name, action).await
        }
        [name, "mcp"] if *name != RESERVED_NAME => match app.upstreams.get(*name) {
            Some(up) => match *req.method() {
                Method::POST | Method::GET | Method::DELETE => proxy(&app, up.clone(), req).await,
                _ => method_not_allowed("GET, POST, DELETE"),
            },
            None => error_response(
                StatusCode::NOT_FOUND,
                "unknown_upstream",
                "no such upstream",
            ),
        },
        _ => error_response(StatusCode::NOT_FOUND, "not_found", "not found"),
    }
}

fn method_not_allowed(allow: &'static str) -> Response<Body> {
    let mut resp = error_response(
        StatusCode::METHOD_NOT_ALLOWED,
        "method_not_allowed",
        "method not allowed",
    );
    resp.headers_mut()
        .insert(header::ALLOW, HeaderValue::from_static(allow));
    resp
}

fn upstream_status(app: &App, up: &Upstream) -> serde_json::Value {
    let mut v = json!({
        "url": redact_url(&up.url),
        "endpoint": format!("http://127.0.0.1:{}/{}/mcp", app.port, up.name),
        "auth": up.mode.as_str(),
    });
    match &up.oauth {
        Some(auth) => {
            if let (Some(obj), Ok(serde_json::Value::Object(st))) =
                (v.as_object_mut(), serde_json::to_value(auth.status()))
            {
                obj.extend(st);
            }
        }
        None => {
            v["state"] = json!(if up.mode == AuthMode::Headers {
                "static"
            } else {
                "ready"
            });
        }
    }
    v
}

fn status_response(app: &App) -> Response<Body> {
    let upstreams: serde_json::Map<String, serde_json::Value> = app
        .upstreams
        .values()
        .map(|u| (u.name.clone(), upstream_status(app, u)))
        .collect();
    json_response(
        StatusCode::OK,
        &json!({
            "pid": std::process::id(),
            "port": app.port,
            "version": env!("CARGO_PKG_VERSION"),
            "uptime_secs": app.started.elapsed().as_secs(),
            "auth_enabled": app.token.is_some(),
            "upstreams": upstreams,
        }),
    )
}

async fn manage(app: &App, name: &str, action: &str) -> Response<Body> {
    let Some(up) = app.upstreams.get(name) else {
        return error_response(
            StatusCode::NOT_FOUND,
            "unknown_upstream",
            "no such upstream",
        );
    };
    let Some(auth) = &up.oauth else {
        return error_response(
            StatusCode::CONFLICT,
            "not_oauth",
            "upstream does not use OAuth",
        );
    };
    let result = match action {
        "refresh" => auth.force_refresh().await.map(|_| ()),
        _ => auth.reload().await.map(|_| ()),
    };
    match result {
        Ok(()) => json_response(StatusCode::OK, &upstream_status(app, up)),
        Err(e) => auth_error_response(&up.name, &e),
    }
}

fn auth_error_response(name: &str, e: &AuthError) -> Response<Body> {
    match e {
        AuthError::NeedsLogin(reason) => error_response(
            StatusCode::BAD_GATEWAY,
            "upstream_needs_login",
            &format!(
                "mcp-mux: upstream {name:?} needs login ({reason}); run `mcp-mux login {name}`"
            ),
        ),
        AuthError::Unavailable(reason) => {
            let mut resp = error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "upstream_auth_unavailable",
                &format!("mcp-mux: refreshing credentials for {name:?} failed: {reason}"),
            );
            resp.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
            resp
        }
    }
}

fn forwarded_headers(incoming: &HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::new();
    for (k, v) in incoming {
        let name = k.as_str();
        if FORWARDED_REQUEST_HEADERS.contains(&name) || name.starts_with("mcp-") {
            out.append(k.clone(), v.clone());
        }
    }
    out
}

fn target_url(base: &Url, query: Option<&str>) -> Url {
    let mut u = base.clone();
    if let Some(q) = query.filter(|q| !q.is_empty()) {
        let merged = match base.query() {
            Some(existing) if !existing.is_empty() => format!("{existing}&{q}"),
            _ => q.to_string(),
        };
        u.set_query(Some(&merged));
    }
    u
}

async fn proxy(app: &App, up: Arc<Upstream>, req: Request<Incoming>) -> Response<Body> {
    let started = Instant::now();
    let (parts, body) = req.into_parts();
    let method = parts.method.clone();

    let too_large = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .is_some_and(|len| len > app.max_body_bytes as u64);
    let body = if too_large {
        Err(true)
    } else {
        match Limited::new(body, app.max_body_bytes).collect().await {
            Ok(c) => Ok(c.to_bytes()),
            Err(e) => Err(e.is::<http_body_util::LengthLimitError>()),
        }
    };
    let body = match body {
        Ok(b) => b,
        Err(true) => {
            return error_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                "request body exceeds the mcp-mux limit",
            )
        }
        Err(false) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "bad_request",
                "failed to read body",
            )
        }
    };

    let rpc_method = if app.audit.enabled() {
        rpc_method_names(&body)
    } else {
        None
    };
    let audit = |status: u16, retried: bool, err: Option<&str>| {
        app.audit.log(&AuditRecord {
            upstream: &up.name,
            http_method: method.as_str(),
            rpc_method: rpc_method.as_deref(),
            status,
            retried,
            duration_ms: started.elapsed().as_millis() as u64,
            err,
        });
    };

    let target = target_url(&up.url, parts.uri.query());
    let fwd_headers = forwarded_headers(&parts.headers);

    let mut bearer: Option<Bearer> = match &up.oauth {
        Some(auth) => match auth.access_token().await {
            Ok(b) => Some(b),
            Err(e) => {
                let resp = auth_error_response(&up.name, &e);
                audit(resp.status().as_u16(), false, Some("auth"));
                return resp;
            }
        },
        None => None,
    };

    let mut retried = false;
    loop {
        let mut headers = fwd_headers.clone();
        for (k, v) in &up.static_headers {
            headers.insert(k.clone(), v.clone());
        }
        if let Some(b) = &bearer {
            match HeaderValue::from_str(&format!("Bearer {}", b.token)) {
                Ok(mut hv) => {
                    hv.set_sensitive(true);
                    headers.insert(header::AUTHORIZATION, hv);
                }
                Err(_) => {
                    audit(502, retried, Some("invalid token"));
                    return error_response(
                        StatusCode::BAD_GATEWAY,
                        "invalid_access_token",
                        "stored access token is not a valid header value",
                    );
                }
            }
        }
        let mut rb = app
            .http
            .request(method.clone(), target.clone())
            .headers(headers);
        if !body.is_empty() || method == Method::POST {
            rb = rb.body(body.clone());
        }

        let resp = match rb.send().await {
            Ok(r) => r,
            Err(e) => {
                let msg = without_url(&e);
                audit(502, retried, Some(&msg));
                return error_response(
                    StatusCode::BAD_GATEWAY,
                    "upstream_unreachable",
                    &format!("mcp-mux: upstream {:?} request failed: {msg}", up.name),
                );
            }
        };

        if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
            drop(resp);
            if let (Some(auth), Some(b), false) = (&up.oauth, &bearer, retried) {
                match auth.handle_unauthorized(b.generation).await {
                    Ok(next) => {
                        bearer = Some(next);
                        retried = true;
                        continue;
                    }
                    Err(e) => {
                        let resp = auth_error_response(&up.name, &e);
                        audit(resp.status().as_u16(), retried, Some("auth"));
                        return resp;
                    }
                }
            }
            audit(502, retried, Some("upstream 401"));
            return error_response(
                StatusCode::BAD_GATEWAY,
                "upstream_unauthorized",
                &format!(
                    "mcp-mux: upstream {:?} rejected the credentials (HTTP 401){}",
                    up.name,
                    if up.oauth.is_some() {
                        format!("; try `mcp-mux login {}`", up.name)
                    } else {
                        String::new()
                    }
                ),
            );
        }

        audit(resp.status().as_u16(), retried, None);
        return stream_response(resp);
    }
}

/// Pass the upstream response through, streaming the body chunk by chunk (no buffering, so
/// `text/event-stream` events reach the client as soon as they arrive).
fn stream_response(resp: reqwest::Response) -> Response<Body> {
    let mut out = Response::builder().status(resp.status().as_u16());
    if let Some(h) = out.headers_mut() {
        for (k, v) in resp.headers() {
            if !DROPPED_RESPONSE_HEADERS.contains(&k.as_str()) {
                h.append(k.clone(), v.clone());
            }
        }
    }
    let stream = resp
        .bytes_stream()
        .map_ok(Frame::data)
        .map_err(|e| io::Error::other(without_url(&e)));
    out.body(BodyExt::boxed(StreamBody::new(stream)))
        .unwrap_or_else(|_| {
            error_response(
                StatusCode::BAD_GATEWAY,
                "bad_upstream_response",
                "invalid upstream response",
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwards_only_allowlisted_request_headers() {
        let mut h = HeaderMap::new();
        h.insert(
            "accept",
            HeaderValue::from_static("application/json, text/event-stream"),
        );
        h.insert("content-type", HeaderValue::from_static("application/json"));
        h.insert("mcp-session-id", HeaderValue::from_static("s1"));
        h.insert(
            "mcp-protocol-version",
            HeaderValue::from_static("2025-06-18"),
        );
        h.insert("last-event-id", HeaderValue::from_static("7"));
        h.insert("authorization", HeaderValue::from_static("Bearer local"));
        h.insert("x-mcp-mux-token", HeaderValue::from_static("local"));
        h.insert("cookie", HeaderValue::from_static("a=b"));
        h.insert("host", HeaderValue::from_static("127.0.0.1:9444"));
        let out = forwarded_headers(&h);
        for keep in [
            "accept",
            "content-type",
            "mcp-session-id",
            "mcp-protocol-version",
            "last-event-id",
        ] {
            assert!(out.contains_key(keep), "{keep}");
        }
        for drop in ["authorization", "x-mcp-mux-token", "cookie", "host"] {
            assert!(!out.contains_key(drop), "{drop}");
        }
    }

    #[test]
    fn merges_query_strings() {
        let base = Url::parse("https://e.example/mcp?a=1").unwrap();
        assert_eq!(
            target_url(&base, Some("b=2")).as_str(),
            "https://e.example/mcp?a=1&b=2"
        );
        let base = Url::parse("https://e.example/mcp").unwrap();
        assert_eq!(
            target_url(&base, Some("b=2")).as_str(),
            "https://e.example/mcp?b=2"
        );
        assert_eq!(target_url(&base, None).as_str(), "https://e.example/mcp");
    }
}
