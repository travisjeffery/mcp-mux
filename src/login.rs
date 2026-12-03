//! Interactive `mcp-mux login`: discovery, dynamic client registration, and the Authorization
//! Code + PKCE flow on a loopback callback port.

use std::collections::HashMap;
use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use url::Url;

use crate::discovery::{discover, Discovered};
use crate::oauth::{
    self, exchange_code, register_client, ClientCredentials, OAuthError, Pkce, TokenSet,
};
use crate::security::{constant_time_eq, random_urlsafe, sanitize_message};
use crate::store::{CredentialStore, UpstreamCredentials};

pub const CALLBACK_PATH: &str = "/callback";

pub struct LoginOptions {
    pub name: String,
    pub server_url: Url,
    /// Explicit scopes (default: the server's suggestion).
    pub scopes: Option<Vec<String>>,
    pub client_name: String,
    /// Pre-registered client from config (skips registration).
    pub configured_client: Option<ClientCredentials>,
    /// Fixed callback port from config.
    pub callback_port: Option<u16>,
    pub timeout: Duration,
}

#[derive(Debug)]
pub struct LoginOutcome {
    pub registered_client: bool,
    pub expires_in_secs: Option<i64>,
    pub has_refresh_token: bool,
    pub scope: Option<String>,
}

#[derive(Debug)]
pub enum LoginError {
    OAuth(OAuthError),
    Io(io::Error),
    Callback(String),
    Timeout,
}

impl std::fmt::Display for LoginError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LoginError::OAuth(e) => write!(f, "{e}"),
            LoginError::Io(e) => write!(f, "{e}"),
            LoginError::Callback(m) => write!(f, "authorization failed: {m}"),
            LoginError::Timeout => write!(f, "timed out waiting for the browser to complete login"),
        }
    }
}

impl std::error::Error for LoginError {}

impl From<OAuthError> for LoginError {
    fn from(e: OAuthError) -> Self {
        LoginError::OAuth(e)
    }
}

impl From<io::Error> for LoginError {
    fn from(e: io::Error) -> Self {
        LoginError::Io(e)
    }
}

struct CallbackListener {
    listener: TcpListener,
    redirect_uri: String,
    port: u16,
}

async fn bind_callback(port: u16) -> io::Result<CallbackListener> {
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).await?;
    let port = listener.local_addr()?.port();
    Ok(CallbackListener {
        listener,
        redirect_uri: format!("http://127.0.0.1:{port}{CALLBACK_PATH}"),
        port,
    })
}

/// Pick the client and callback listener: configured client, else the cached registration for
/// this issuer (reusing its redirect port), else a fresh dynamic registration.
async fn select_client(
    http: &reqwest::Client,
    opts: &LoginOptions,
    discovered: &Discovered,
    stored: Option<&UpstreamCredentials>,
    scope: Option<&str>,
) -> Result<(ClientCredentials, CallbackListener, bool), LoginError> {
    if let Some(client) = &opts.configured_client {
        let cb = bind_callback(opts.callback_port.unwrap_or(0)).await?;
        return Ok((client.clone(), cb, false));
    }

    let cached = stored
        .filter(|s| {
            s.metadata
                .as_ref()
                .is_some_and(|m| m.issuer == discovered.metadata.issuer)
        })
        .and_then(|s| s.client.clone())
        .filter(|c| !c.secret_expired());

    if let Some(client) = cached {
        let want = opts.callback_port.or(client.redirect_port());
        match want {
            Some(port) => match bind_callback(port).await {
                Ok(cb) if Some(cb.redirect_uri.as_str()) == client.redirect_uri.as_deref() => {
                    return Ok((client, cb, false))
                }
                Ok(cb) if discovered.metadata.registration_endpoint.is_none() => {
                    return Ok((client, cb, false))
                }
                Ok(_) => {}
                Err(e) if opts.callback_port.is_some() => return Err(e.into()),
                Err(_) => eprintln!(
                    "mcp-mux: registered callback port {port} is busy; registering a new client"
                ),
            },
            None => {
                let cb = bind_callback(0).await?;
                return Ok((client, cb, false));
            }
        }
    }

    let Some(reg) = discovered.metadata.registration_endpoint.as_deref() else {
        return Err(LoginError::OAuth(OAuthError::Discovery(
            "the authorization server does not support dynamic client registration; set client_id in the upstream config".into(),
        )));
    };
    let cb = bind_callback(opts.callback_port.unwrap_or(0)).await?;
    let client = register_client(http, reg, &opts.client_name, &cb.redirect_uri, scope).await?;
    Ok((client, cb, true))
}

pub fn authorization_url(
    endpoint: &str,
    client_id: &str,
    redirect_uri: &str,
    challenge: &str,
    state: &str,
    scope: Option<&str>,
    resource: &str,
) -> Result<Url, OAuthError> {
    let mut u = Url::parse(endpoint)
        .map_err(|e| OAuthError::Discovery(format!("invalid authorization_endpoint: {e}")))?;
    {
        let mut q = u.query_pairs_mut();
        q.append_pair("response_type", "code")
            .append_pair("client_id", client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("code_challenge", challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("state", state)
            .append_pair("resource", resource);
        if let Some(s) = scope {
            q.append_pair("scope", s);
        }
    }
    Ok(u)
}

const DONE_HTML: &str = "<!doctype html><meta charset=utf-8><title>mcp-mux</title><body style=\"font-family:sans-serif\"><h3>mcp-mux: login complete.</h3><p>You can close this window.</p>";
const FAIL_HTML: &str = "<!doctype html><meta charset=utf-8><title>mcp-mux</title><body style=\"font-family:sans-serif\"><h3>mcp-mux: login failed.</h3><p>Return to the terminal for details.</p>";

/// Serve the loopback callback until a response with the expected `state` arrives.
async fn wait_for_callback(
    cb: CallbackListener,
    expected_state: String,
    timeout: Duration,
) -> Result<HashMap<String, String>, LoginError> {
    let (tx, mut rx) = mpsc::channel::<HashMap<String, String>>(1);
    let expected = Arc::new(expected_state);
    let done = Arc::new(Mutex::new(false));
    let accept = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = cb.listener.accept().await else {
                // Back off on persistent accept errors (e.g. EMFILE) instead of spinning.
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            };
            let tx = tx.clone();
            let expected = expected.clone();
            let done = done.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let tx = tx.clone();
                    let expected = expected.clone();
                    let done = done.clone();
                    async move {
                        let (status, body) = if req.uri().path() != CALLBACK_PATH {
                            (StatusCode::NOT_FOUND, "not found")
                        } else {
                            let params: HashMap<String, String> = url::form_urlencoded::parse(
                                req.uri().query().unwrap_or("").as_bytes(),
                            )
                            .into_owned()
                            .collect();
                            let state_ok = params.get("state").is_some_and(|s| {
                                constant_time_eq(s.as_bytes(), expected.as_bytes())
                            });
                            let mut d = done.lock().unwrap_or_else(|e| e.into_inner());
                            if !state_ok || *d {
                                (StatusCode::BAD_REQUEST, FAIL_HTML)
                            } else {
                                *d = true;
                                let failed = params.contains_key("error");
                                let _ = tx.try_send(params);
                                if failed {
                                    (StatusCode::OK, FAIL_HTML)
                                } else {
                                    (StatusCode::OK, DONE_HTML)
                                }
                            }
                        };
                        let mut resp =
                            Response::new(Full::new(Bytes::from_static(body.as_bytes())));
                        *resp.status_mut() = status;
                        resp.headers_mut().insert(
                            hyper::header::CONTENT_TYPE,
                            hyper::header::HeaderValue::from_static("text/html; charset=utf-8"),
                        );
                        resp.headers_mut().insert(
                            hyper::header::CACHE_CONTROL,
                            hyper::header::HeaderValue::from_static("no-store"),
                        );
                        Ok::<_, Infallible>(resp)
                    }
                });
                let _ = http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    let _ = cb.port;
    let result = tokio::time::timeout(timeout, rx.recv()).await;
    // Give the browser a moment to receive the response page before the listener goes away.
    tokio::time::sleep(Duration::from_millis(100)).await;
    accept.abort();
    match result {
        Ok(Some(params)) => Ok(params),
        Ok(None) => Err(LoginError::Callback("callback listener stopped".into())),
        Err(_) => Err(LoginError::Timeout),
    }
}

/// Run the full login flow. `open_browser` receives the authorization URL; it must not block.
pub async fn login(
    http: &reqwest::Client,
    store: &CredentialStore,
    opts: &LoginOptions,
    open_browser: impl FnOnce(&Url),
) -> Result<LoginOutcome, LoginError> {
    let server_key = opts.server_url.as_str().to_string();
    let discovered = discover(http, &opts.server_url).await?;
    let scope = match &opts.scopes {
        Some(s) if !s.is_empty() => Some(s.join(" ")),
        Some(_) => None,
        None => discovered.suggested_scope.clone(),
    };

    let stored = store.load()?;
    let stored_same = stored.as_ref().filter(|s| s.matches_server(&server_key));
    let (client, cb, registered) =
        select_client(http, opts, &discovered, stored_same, scope.as_deref()).await?;

    if registered {
        // Persist the registration right away so an abandoned login never re-registers.
        let _lock = store.lock().await?;
        let mut creds = store
            .load_for(&server_key)?
            .unwrap_or_else(|| UpstreamCredentials::new(&server_key));
        creds.metadata = Some(discovered.metadata.clone());
        creds.resource = Some(discovered.resource.clone());
        creds.client = Some(client.clone());
        store.save(&creds)?;
    }

    let pkce = Pkce::generate()?;
    let state = random_urlsafe::<32>()?;
    let redirect_uri = cb.redirect_uri.clone();
    let auth_url = authorization_url(
        &discovered.metadata.authorization_endpoint,
        &client.client_id,
        &redirect_uri,
        &pkce.challenge,
        &state,
        scope.as_deref(),
        &discovered.resource,
    )?;

    let waiter = tokio::spawn(wait_for_callback(cb, state, opts.timeout));
    open_browser(&auth_url);
    let params = waiter
        .await
        .map_err(|e| LoginError::Callback(format!("callback task failed: {e}")))??;

    if let Some(err) = params.get("error") {
        let desc = params
            .get("error_description")
            .map(|d| format!(": {}", sanitize_message(d, 200)))
            .unwrap_or_default();
        return Err(LoginError::Callback(format!(
            "{}{desc}",
            sanitize_message(err, 64)
        )));
    }
    match params.get("iss") {
        Some(iss)
            if iss.trim_end_matches('/') != discovered.metadata.issuer.trim_end_matches('/') =>
        {
            return Err(LoginError::Callback(
                "authorization response issuer does not match (possible mix-up attack)".into(),
            ))
        }
        None if discovered
            .metadata
            .authorization_response_iss_parameter_supported =>
        {
            return Err(LoginError::Callback(
                "authorization response is missing the iss parameter".into(),
            ))
        }
        _ => {}
    }
    let code = params
        .get("code")
        .filter(|c| !c.is_empty())
        .ok_or_else(|| LoginError::Callback("callback did not include a code".into()))?;

    let tokens: TokenSet = exchange_code(
        http,
        &discovered.metadata.token_endpoint,
        &client,
        code,
        &redirect_uri,
        &pkce.verifier,
        &discovered.resource,
    )
    .await?;

    let outcome = LoginOutcome {
        registered_client: registered,
        expires_in_secs: tokens
            .expires_at
            .map(|e| e as i64 - oauth::now_unix() as i64),
        has_refresh_token: tokens.refresh_token.is_some(),
        scope: tokens.scope.clone().or(scope.clone()),
    };

    let _lock = store.lock().await?;
    let mut creds = store
        .load_for(&server_key)?
        .unwrap_or_else(|| UpstreamCredentials::new(&server_key));
    creds.metadata = Some(discovered.metadata);
    creds.resource = Some(discovered.resource);
    creds.scope = scope;
    if opts.configured_client.is_none() {
        creds.client = Some(client);
    }
    creds.tokens = Some(tokens);
    creds.needs_login_reason = None;
    store.save(&creds)?;
    Ok(outcome)
}

/// Clear stored tokens for an upstream (keeping its client registration).
pub async fn logout(store: &CredentialStore) -> io::Result<bool> {
    let _lock = store.lock().await?;
    let Some(mut creds) = store.load()? else {
        return Ok(false);
    };
    let had = creds.tokens.is_some();
    creds.tokens = None;
    creds.needs_login_reason = None;
    store.save(&creds)?;
    Ok(had)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_authorization_url() {
        let u = authorization_url(
            "https://auth.example.com/authorize?tenant=a",
            "cid",
            "http://127.0.0.1:5000/callback",
            "chal",
            "st",
            Some("default extra"),
            "https://mcp.example.com/mcp",
        )
        .unwrap();
        let q: HashMap<String, String> = u.query_pairs().into_owned().collect();
        assert_eq!(q["tenant"], "a");
        assert_eq!(q["response_type"], "code");
        assert_eq!(q["code_challenge_method"], "S256");
        assert_eq!(q["redirect_uri"], "http://127.0.0.1:5000/callback");
        assert_eq!(q["scope"], "default extra");
        assert_eq!(q["resource"], "https://mcp.example.com/mcp");
    }
}
