mod support;

use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use mcp_mux::audit::AuditLogger;
use mcp_mux::auth::{OAuthUpstream, RefreshTiming};
use mcp_mux::config::Config;
use mcp_mux::login::{self, LoginOptions};
use mcp_mux::proxy::{build_http_client, build_upstreams, RunningServer, ServerConfig};
use mcp_mux::store::CredentialStore;

use support::{complete_browser_flow, unique_dir, MockServer, STATIC_SECRET};

const LOCAL_TOKEN: &str = "local-test-token-0123456789abcdef";

fn fast_timing() -> RefreshTiming {
    RefreshTiming {
        backoff_initial: Duration::from_millis(100),
        backoff_max: Duration::from_millis(800),
        ..RefreshTiming::default()
    }
}

fn oauth_config(mock: &MockServer, names: &[&str]) -> Config {
    let mut raw = String::new();
    for n in names {
        raw.push_str(&format!(
            "[upstreams.{n}]\nurl = \"{}\"\n\n",
            mock.state.mcp_url()
        ));
    }
    Config::parse(&raw).expect("config")
}

async fn do_login(mock: &MockServer, state_dir: &Path, name: &str) -> login::LoginOutcome {
    let http = build_http_client().unwrap();
    let store = CredentialStore::new(state_dir, name);
    let opts = LoginOptions {
        name: name.into(),
        server_url: url::Url::parse(&mock.state.mcp_url()).unwrap(),
        scopes: None,
        client_name: "mcp-mux-test".into(),
        configured_client: None,
        callback_port: None,
        timeout: Duration::from_secs(10),
    };
    let outcome = login::login(&http, &store, &opts, |u| {
        let u = u.to_string();
        tokio::spawn(async move { complete_browser_flow(u).await.expect("browser flow") });
    })
    .await
    .expect("login");
    // Login probes the MCP endpoint unauthenticated (for its WWW-Authenticate challenge).
    assert!(mock.state.unauthorized_mcp.load(Ordering::SeqCst) >= 1);
    mock.state.clear_requests();
    outcome
}

async fn start_proxy(
    cfg: &Config,
    state_dir: &Path,
    token: Option<&str>,
    timing: RefreshTiming,
) -> RunningServer {
    start_proxy_with_audit(
        cfg,
        state_dir,
        token,
        timing,
        Arc::new(AuditLogger::disabled()),
    )
    .await
}

async fn start_proxy_with_audit(
    cfg: &Config,
    state_dir: &Path,
    token: Option<&str>,
    timing: RefreshTiming,
    audit: Arc<AuditLogger>,
) -> RunningServer {
    let http = build_http_client().unwrap();
    let upstreams = build_upstreams(cfg, state_dir, &http, &timing).expect("upstreams");
    RunningServer::start(ServerConfig {
        port: 0,
        token: token.map(str::to_string),
        audit,
        upstreams,
        http,
        max_body_bytes: 1024 * 1024,
    })
    .await
    .expect("start proxy")
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

fn endpoint(server: &RunningServer, name: &str) -> String {
    format!("http://{}/{name}/mcp", server.addr())
}

async fn post_rpc(
    server: &RunningServer,
    name: &str,
    msg: Value,
    extra: &[(&str, &str)],
) -> reqwest::Response {
    let mut req = client()
        .post(endpoint(server, name))
        .bearer_auth(LOCAL_TOKEN)
        .header("Accept", "application/json, text/event-stream")
        .header("Content-Type", "application/json")
        .body(msg.to_string());
    for (k, v) in extra {
        req = req.header(*k, *v);
    }
    req.send().await.expect("send")
}

async fn status(server: &RunningServer) -> Value {
    client()
        .get(format!("http://{}/mcp-mux/status", server.addr()))
        .bearer_auth(LOCAL_TOKEN)
        .send()
        .await
        .map(to_json)
        .unwrap()
        .await
}

async fn to_json(resp: reqwest::Response) -> Value {
    serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap()
}

fn stored_refresh_token(state_dir: &Path, name: &str) -> String {
    CredentialStore::new(state_dir, name)
        .load()
        .unwrap()
        .unwrap()
        .tokens
        .unwrap()
        .refresh_token
        .unwrap()
}

async fn wait_until(what: &str, timeout: Duration, mut f: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + timeout;
    while !f() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Send a raw HTTP/1.1 request and return (status, lowercase head, body).
async fn raw_request(addr: std::net::SocketAddr, request: &str) -> (u16, String, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(request.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut buf)).await;
    let text = String::from_utf8_lossy(&buf).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, head.to_ascii_lowercase(), body.to_string())
}

#[tokio::test]
async fn login_discovers_registers_once_and_uses_pkce() {
    let mock = MockServer::start().await;
    let dir = unique_dir("login");

    let outcome = do_login(&mock, &dir, "a").await;
    assert!(outcome.registered_client);
    assert!(outcome.has_refresh_token);
    assert_eq!(mock.state.registrations.load(Ordering::SeqCst), 1);
    assert_eq!(mock.state.code_grants.load(Ordering::SeqCst), 1);

    let q = mock.state.last_authorize.lock().unwrap().clone().unwrap();
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(q["resource"], mock.state.mcp_url());
    // Scope comes from the server's WWW-Authenticate challenge.
    assert_eq!(q["scope"], "mcp:tools");
    assert!(q["redirect_uri"].starts_with("http://127.0.0.1:"));
    assert_eq!(
        mock.state.last_token_resource.lock().unwrap().as_deref(),
        Some(mock.state.mcp_url().as_str())
    );

    let store = CredentialStore::new(&dir, "a");
    let creds = store.load().unwrap().unwrap();
    let client = creds.client.clone().unwrap();
    assert_eq!(creds.metadata.unwrap().issuer, mock.state.issuer());
    assert!(creds.tokens.is_some());
    #[cfg(unix)]
    {
        assert_eq!(mcp_mux::fsutil::mode_of(&store.path()).unwrap(), 0o600);
        assert_eq!(
            mcp_mux::fsutil::mode_of(&dir.join("upstreams")).unwrap(),
            0o700
        );
    }

    // A second login (e.g. after restart or logout) reuses the cached registration and port.
    let again = do_login(&mock, &dir, "a").await;
    assert!(!again.registered_client);
    assert_eq!(mock.state.registrations.load(Ordering::SeqCst), 1);
    assert_eq!(mock.state.code_grants.load(Ordering::SeqCst), 2);
    let reloaded = store.load().unwrap().unwrap().client.unwrap();
    assert_eq!(reloaded, client);

    // Logout clears tokens but keeps the registration.
    assert!(login::logout(&store).await.unwrap());
    let after = store.load().unwrap().unwrap();
    assert!(after.tokens.is_none());
    assert_eq!(after.client.unwrap(), client);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn proxies_with_upstream_token_and_passes_session_headers() {
    let mock = MockServer::start().await;
    let dir = unique_dir("passthrough");
    do_login(&mock, &dir, "a").await;
    let audit_path = dir.join("audit.jsonl");
    let server = start_proxy_with_audit(
        &oauth_config(&mock, &["a"]),
        &dir,
        Some(LOCAL_TOKEN),
        fast_timing(),
        Arc::new(AuditLogger::open(&audit_path).unwrap()),
    )
    .await;

    let init = post_rpc(
        &server,
        "a",
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"secret":"do-not-log"}}),
        &[("Cookie", "local=1"), ("X-MCP-Mux-Token", LOCAL_TOKEN)],
    )
    .await;
    assert_eq!(init.status(), 200);
    assert!(init.headers().get("set-cookie").is_none());
    let sid = init
        .headers()
        .get("mcp-session-id")
        .expect("session id passed through")
        .to_str()
        .unwrap()
        .to_string();

    let echo = post_rpc(
        &server,
        "a",
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        &[
            ("Mcp-Session-Id", &sid),
            ("MCP-Protocol-Version", "2025-06-18"),
        ],
    )
    .await;
    assert_eq!(echo.status(), 200);
    let body: Value = to_json(echo).await;
    assert_eq!(body["result"]["session_id"], sid);
    assert_eq!(body["result"]["protocol_version"], "2025-06-18");
    assert_eq!(
        body["result"]["accept"],
        "application/json, text/event-stream"
    );

    let seen = mock.state.requests_to("/mcp");
    assert_eq!(seen.len(), 2);
    let upstream_access = CredentialStore::new(&dir, "a")
        .load()
        .unwrap()
        .unwrap()
        .tokens
        .unwrap()
        .access_token;
    for r in &seen {
        assert_eq!(
            r.authorization.as_deref(),
            Some(format!("Bearer {upstream_access}").as_str())
        );
        assert!(r.cookie.is_none(), "cookies must not be forwarded");
        assert!(
            r.local_token_header.is_none(),
            "local token must not be forwarded"
        );
    }

    let del = client()
        .delete(endpoint(&server, "a"))
        .bearer_auth(LOCAL_TOKEN)
        .header("Mcp-Session-Id", &sid)
        .send()
        .await
        .unwrap();
    assert_eq!(del.status(), 204);
    assert_eq!(
        mock.state.deleted_sessions.lock().unwrap().clone(),
        vec![sid]
    );

    // The audit log holds metadata only.
    let log = std::fs::read_to_string(&audit_path).unwrap();
    let lines: Vec<Value> = log
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["rpc_method"], "initialize");
    assert_eq!(lines[0]["upstream"], "a");
    assert_eq!(lines[2]["method"], "DELETE");
    assert!(!log.contains("do-not-log"));
    assert!(!log.contains(&upstream_access));
    assert!(!log.contains(LOCAL_TOKEN));

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn sse_streams_are_forwarded_unbuffered() {
    let mock = MockServer::start().await;
    let dir = unique_dir("sse");
    do_login(&mock, &dir, "a").await;
    let server = start_proxy(
        &oauth_config(&mock, &["a"]),
        &dir,
        Some(LOCAL_TOKEN),
        fast_timing(),
    )
    .await;

    // POST answered with text/event-stream: the first event must arrive while the upstream is
    // still holding the response open (the second event is gated on the test).
    let resp = post_rpc(
        &server,
        "a",
        json!({"jsonrpc":"2.0","id":7,"method":"test/sse"}),
        &[],
    )
    .await;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["content-type"], "text/event-stream");
    let mut stream = resp.bytes_stream();
    let mut got = String::new();
    while !got.contains("notifications/progress") {
        let chunk = tokio::time::timeout(Duration::from_secs(5), stream.next())
            .await
            .expect("first SSE event must be flushed before the stream ends")
            .expect("stream open")
            .unwrap();
        got.push_str(&String::from_utf8_lossy(&chunk));
    }
    assert!(!got.contains("\"done\""));
    mock.state.sse_gate.notify_waiters();
    while let Some(chunk) = tokio::time::timeout(Duration::from_secs(5), stream.next())
        .await
        .expect("rest of stream")
    {
        got.push_str(&String::from_utf8_lossy(&chunk.unwrap()));
    }
    assert!(got.contains("\"done\":true"));

    // GET stream with Last-Event-ID resumption header.
    let resp = client()
        .get(endpoint(&server, "a"))
        .bearer_auth(LOCAL_TOKEN)
        .header("Accept", "text/event-stream")
        .header("Last-Event-ID", "41")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let mut stream = resp.bytes_stream();
    let first = tokio::time::timeout(Duration::from_secs(5), stream.next())
        .await
        .expect("first GET event")
        .unwrap()
        .unwrap();
    let first = String::from_utf8_lossy(&first).to_string();
    assert!(first.contains("notifications/first"));
    assert!(first.contains("\"last_event_id\":\"41\""));
    mock.state.sse_gate.notify_waiters();

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn concurrent_401s_trigger_exactly_one_rotation() {
    let mock = MockServer::start().await;
    let dir = unique_dir("concurrent");
    do_login(&mock, &dir, "a").await;
    let server = start_proxy(
        &oauth_config(&mock, &["a"]),
        &dir,
        Some(LOCAL_TOKEN),
        fast_timing(),
    )
    .await;
    let server = Arc::new(server);

    mock.state.refresh_delay_ms.store(200, Ordering::SeqCst);
    mock.state.revoke_access_tokens();

    let mut tasks = Vec::new();
    for i in 0..40 {
        let server = server.clone();
        tasks.push(tokio::spawn(async move {
            post_rpc(
                &server,
                "a",
                json!({"jsonrpc":"2.0","id":i,"method":"tools/list"}),
                &[],
            )
            .await
            .status()
            .as_u16()
        }));
    }
    for t in tasks {
        assert_eq!(t.await.unwrap(), 200);
    }
    assert_eq!(mock.state.refresh_grants.load(Ordering::SeqCst), 1);
    assert_eq!(mock.state.invalid_grants.load(Ordering::SeqCst), 0);

    // The rotated refresh token was persisted and is the live one.
    let rt = stored_refresh_token(&dir, "a");
    assert!(mock.state.valid_refresh.lock().unwrap().contains(&rt));
    let st = status(&server).await;
    assert_eq!(st["upstreams"]["a"]["state"], "ready");
    assert_eq!(st["upstreams"]["a"]["refresh_count"], 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn unauthorized_upstream_response_is_refreshed_and_retried_once() {
    let mock = MockServer::start().await;
    let dir = unique_dir("retry");
    do_login(&mock, &dir, "a").await;
    let server = start_proxy(
        &oauth_config(&mock, &["a"]),
        &dir,
        Some(LOCAL_TOKEN),
        fast_timing(),
    )
    .await;

    let old_rt = stored_refresh_token(&dir, "a");
    mock.state.revoke_access_tokens();
    let payload = "x".repeat(50_000);
    let resp = post_rpc(
        &server,
        "a",
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"blob": payload}}),
        &[],
    )
    .await;
    assert_eq!(resp.status(), 200);
    assert!(resp.headers().get("www-authenticate").is_none());
    let body: Value = to_json(resp).await;
    let sent = mock.state.requests_to("/mcp");
    assert_eq!(sent.len(), 2);
    assert_eq!(
        sent[0].body, sent[1].body,
        "retry must resend the same body"
    );
    assert_eq!(body["result"]["body_len"], sent[1].body.len());
    assert_ne!(sent[0].authorization, sent[1].authorization);
    assert_eq!(mock.state.unauthorized_mcp.load(Ordering::SeqCst), 1);
    assert_eq!(mock.state.refresh_grants.load(Ordering::SeqCst), 1);
    assert_ne!(stored_refresh_token(&dir, "a"), old_rt);

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn client_hangup_mid_refresh_still_persists_rotated_token() {
    let mock = MockServer::start().await;
    let dir = unique_dir("hangup");
    do_login(&mock, &dir, "a").await;
    let server = start_proxy(
        &oauth_config(&mock, &["a"]),
        &dir,
        Some(LOCAL_TOKEN),
        fast_timing(),
    )
    .await;

    mock.state.refresh_delay_ms.store(500, Ordering::SeqCst);
    mock.state.revoke_access_tokens();
    let old_rt = stored_refresh_token(&dir, "a");
    let hung_up = client()
        .post(endpoint(&server, "a"))
        .bearer_auth(LOCAL_TOKEN)
        .header("Content-Type", "application/json")
        .body(json!({"jsonrpc":"2.0","id":1,"method":"ping"}).to_string())
        .timeout(Duration::from_millis(150))
        .send()
        .await;
    assert!(hung_up.is_err(), "client should have given up mid-refresh");

    let st = mock.state.clone();
    wait_until("refresh to complete", Duration::from_secs(5), || {
        st.refresh_grants.load(Ordering::SeqCst) == 1
    })
    .await;
    let d = dir.clone();
    wait_until("rotated token persisted", Duration::from_secs(5), || {
        stored_refresh_token(&d, "a") != old_rt
    })
    .await;
    mock.state.refresh_delay_ms.store(0, Ordering::SeqCst);
    let resp = post_rpc(
        &server,
        "a",
        json!({"jsonrpc":"2.0","id":2,"method":"ping"}),
        &[],
    )
    .await;
    assert_eq!(resp.status(), 200);
    assert_eq!(mock.state.refresh_grants.load(Ordering::SeqCst), 1);
    assert_eq!(mock.state.invalid_grants.load(Ordering::SeqCst), 0);
    assert!(mock
        .state
        .valid_refresh
        .lock()
        .unwrap()
        .contains(&stored_refresh_token(&dir, "a")));

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn proactive_refresh_rotates_before_expiry() {
    let mock = MockServer::start().await;
    let dir = unique_dir("proactive");
    mock.state.access_ttl.store(2, Ordering::SeqCst);
    do_login(&mock, &dir, "a").await;
    let server = start_proxy(
        &oauth_config(&mock, &["a"]),
        &dir,
        Some(LOCAL_TOKEN),
        fast_timing(),
    )
    .await;

    let st = mock.state.clone();
    wait_until("proactive refresh", Duration::from_secs(8), || {
        st.refresh_grants.load(Ordering::SeqCst) >= 1
    })
    .await;
    assert!(
        mock.state.requests_to("/mcp").is_empty(),
        "no client traffic needed"
    );
    assert_eq!(mock.state.invalid_grants.load(Ordering::SeqCst), 0);
    let s = status(&server).await;
    assert!(s["upstreams"]["a"]["refresh_count"].as_u64().unwrap() >= 1);

    let resp = post_rpc(
        &server,
        "a",
        json!({"jsonrpc":"2.0","id":1,"method":"ping"}),
        &[],
    )
    .await;
    assert_eq!(resp.status(), 200);
    assert_eq!(mock.state.unauthorized_mcp.load(Ordering::SeqCst), 0);

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn invalid_grant_is_terminal_and_isolated_per_upstream() {
    let mock = MockServer::start().await;
    let dir = unique_dir("invalid-grant");
    do_login(&mock, &dir, "a").await;
    do_login(&mock, &dir, "b").await;
    let registrations = mock.state.registrations.load(Ordering::SeqCst);
    let server = start_proxy(
        &oauth_config(&mock, &["a", "b"]),
        &dir,
        Some(LOCAL_TOKEN),
        fast_timing(),
    )
    .await;

    mock.state
        .revoke_refresh_token(&stored_refresh_token(&dir, "a"));
    mock.state.revoke_access_tokens();

    let resp = post_rpc(
        &server,
        "a",
        json!({"jsonrpc":"2.0","id":1,"method":"ping"}),
        &[],
    )
    .await;
    assert_eq!(resp.status(), 502);
    assert!(resp.headers().get("www-authenticate").is_none());
    let body: Value = to_json(resp).await;
    assert_eq!(body["error"], "upstream_needs_login");
    assert!(body["message"]
        .as_str()
        .unwrap()
        .contains("mcp-mux login a"));
    assert_eq!(mock.state.invalid_grants.load(Ordering::SeqCst), 1);

    let s = status(&server).await;
    assert_eq!(s["upstreams"]["a"]["state"], "needs_login");
    assert!(s["upstreams"]["a"]["reason"]
        .as_str()
        .unwrap()
        .contains("invalid_grant"));

    // Terminal: no further token requests for a.
    let token_calls = mock.state.refresh_grants.load(Ordering::SeqCst)
        + mock.state.invalid_grants.load(Ordering::SeqCst);
    let resp = post_rpc(
        &server,
        "a",
        json!({"jsonrpc":"2.0","id":2,"method":"ping"}),
        &[],
    )
    .await;
    assert_eq!(resp.status(), 502);
    assert_eq!(
        mock.state.refresh_grants.load(Ordering::SeqCst)
            + mock.state.invalid_grants.load(Ordering::SeqCst),
        token_calls
    );

    // b is unaffected (its own grant refreshes normally).
    let resp = post_rpc(
        &server,
        "b",
        json!({"jsonrpc":"2.0","id":3,"method":"ping"}),
        &[],
    )
    .await;
    assert_eq!(resp.status(), 200);
    let s = status(&server).await;
    assert_eq!(s["upstreams"]["b"]["state"], "ready");

    let stored = CredentialStore::new(&dir, "a").load().unwrap().unwrap();
    assert!(stored.tokens.is_none());
    assert!(stored.needs_login_reason.is_some());
    assert!(
        stored.client.is_some(),
        "registration survives a dead grant"
    );

    // Logging in again (another process) and reloading recovers without re-registering.
    do_login(&mock, &dir, "a").await;
    assert_eq!(
        mock.state.registrations.load(Ordering::SeqCst),
        registrations
    );
    let reload = client()
        .post(format!(
            "http://{}/mcp-mux/upstreams/a/reload",
            server.addr()
        ))
        .bearer_auth(LOCAL_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(reload.status(), 200);
    let resp = post_rpc(
        &server,
        "a",
        json!({"jsonrpc":"2.0","id":4,"method":"ping"}),
        &[],
    )
    .await;
    assert_eq!(resp.status(), 200);
    assert_eq!(status(&server).await["upstreams"]["a"]["state"], "ready");

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn transient_refresh_failures_return_503_and_recover() {
    let mock = MockServer::start().await;
    let dir = unique_dir("transient");
    do_login(&mock, &dir, "a").await;
    let server = start_proxy(
        &oauth_config(&mock, &["a"]),
        &dir,
        Some(LOCAL_TOKEN),
        fast_timing(),
    )
    .await;

    mock.state.fail_token_5xx.store(1, Ordering::SeqCst);
    mock.state.revoke_access_tokens();
    let resp = post_rpc(
        &server,
        "a",
        json!({"jsonrpc":"2.0","id":1,"method":"ping"}),
        &[],
    )
    .await;
    assert_eq!(resp.status(), 503);
    assert!(resp.headers().get("retry-after").is_some());
    let s = status(&server).await;
    assert_ne!(s["upstreams"]["a"]["state"], "needs_login");
    assert!(s["upstreams"]["a"]["last_error"].as_str().is_some());

    tokio::time::sleep(Duration::from_millis(150)).await;
    let resp = post_rpc(
        &server,
        "a",
        json!({"jsonrpc":"2.0","id":2,"method":"ping"}),
        &[],
    )
    .await;
    assert_eq!(resp.status(), 200);
    assert_eq!(mock.state.refresh_grants.load(Ordering::SeqCst), 1);
    assert_eq!(mock.state.invalid_grants.load(Ordering::SeqCst), 0);

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn proactive_refresh_backs_off_on_server_errors() {
    let mock = MockServer::start().await;
    let dir = unique_dir("backoff");
    mock.state.access_ttl.store(2, Ordering::SeqCst);
    do_login(&mock, &dir, "a").await;
    mock.state.fail_token_5xx.store(2, Ordering::SeqCst);
    let server = start_proxy(
        &oauth_config(&mock, &["a"]),
        &dir,
        Some(LOCAL_TOKEN),
        fast_timing(),
    )
    .await;

    let st = mock.state.clone();
    wait_until("refresh after backoff", Duration::from_secs(10), || {
        st.refresh_grants.load(Ordering::SeqCst) >= 1
    })
    .await;
    assert_eq!(mock.state.token_5xx_served.load(Ordering::SeqCst), 2);
    assert_eq!(mock.state.invalid_grants.load(Ordering::SeqCst), 0);
    let s = status(&server).await;
    assert_eq!(s["upstreams"]["a"]["state"], "ready");

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn separate_processes_never_spend_the_same_refresh_token() {
    let mock = MockServer::start().await;
    let dir = unique_dir("cross-process");
    do_login(&mock, &dir, "a").await;
    let url = mock.state.mcp_url();
    let make = || {
        Arc::new(OAuthUpstream::new(
            "a",
            &url,
            CredentialStore::new(&dir, "a"),
            build_http_client().unwrap(),
            fast_timing(),
            None,
        ))
    };
    let (daemon, cli) = (make(), make());
    mock.state.refresh_delay_ms.store(200, Ordering::SeqCst);
    mock.state.revoke_access_tokens();

    let (g1, g2) = (daemon.generation(), cli.generation());
    let (d2, c2) = (daemon.clone(), cli.clone());
    let (r1, r2) = tokio::join!(
        tokio::spawn(async move { d2.handle_unauthorized(g1).await }),
        tokio::spawn(async move { c2.handle_unauthorized(g2).await }),
    );
    let (t1, t2) = (r1.unwrap().unwrap(), r2.unwrap().unwrap());
    assert_eq!(t1.token, t2.token);
    assert_eq!(mock.state.refresh_grants.load(Ordering::SeqCst), 1);
    assert_eq!(mock.state.invalid_grants.load(Ordering::SeqCst), 0);

    // `mcp-mux refresh` in another process; the daemon then adopts the rotated grant from disk.
    cli.force_refresh().await.unwrap();
    assert_eq!(mock.state.refresh_grants.load(Ordering::SeqCst), 2);
    let adopted = daemon
        .handle_unauthorized(daemon.generation())
        .await
        .unwrap();
    assert_eq!(mock.state.refresh_grants.load(Ordering::SeqCst), 2);
    assert_eq!(mock.state.invalid_grants.load(Ordering::SeqCst), 0);
    assert_eq!(adopted.token, cli.access_token().await.unwrap().token);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn enforces_loopback_host_origin_and_local_token() {
    let mock = MockServer::start().await;
    let dir = unique_dir("security");
    do_login(&mock, &dir, "a").await;
    let server = start_proxy(
        &oauth_config(&mock, &["a"]),
        &dir,
        Some(LOCAL_TOKEN),
        fast_timing(),
    )
    .await;
    let addr = server.addr();
    let port = addr.port();
    let auth = format!("Authorization: Bearer {LOCAL_TOKEN}\r\n");

    let (s, _, _) = raw_request(
        addr,
        &format!("GET /mcp-mux/status HTTP/1.1\r\nHost: attacker.example:{port}\r\n{auth}Connection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(s, 421);

    let (s, _, _) = raw_request(
        addr,
        &format!("GET /mcp-mux/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://localhost:3000\r\n{auth}Connection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(s, 403);

    let (s, head, _) = raw_request(
        addr,
        &format!("POST /a/mcp HTTP/1.1\r\nHost: localhost:{port}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"),
    )
    .await;
    assert_eq!(s, 401);
    assert!(!head.contains("www-authenticate"));

    let (s, _, _) = raw_request(
        addr,
        &format!("GET /mcp-mux/status HTTP/1.1\r\nHost: [::1]:{port}\r\nAuthorization: Bearer wrong\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(s, 401);

    for path in [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/a/mcp",
        "/.well-known/oauth-authorization-server",
        "/nope/mcp",
    ] {
        let (s, _, _) = raw_request(
            addr,
            &format!(
                "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{auth}Connection: close\r\n\r\n"
            ),
        )
        .await;
        assert_eq!(s, 404, "{path}");
    }

    let (s, _, _) = raw_request(
        addr,
        &format!("PUT /a/mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{auth}Content-Length: 0\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(s, 405);

    let (s, _, body) = raw_request(
        addr,
        &format!("GET /mcp-mux/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{auth}Connection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(s, 200);
    let creds = CredentialStore::new(&dir, "a").load().unwrap().unwrap();
    let tokens = creds.tokens.unwrap();
    assert!(!body.contains(&tokens.access_token));
    assert!(!body.contains(tokens.refresh_token.as_deref().unwrap()));
    assert!(!body.contains(LOCAL_TOKEN));
    assert!(!body.contains(&creds.client.unwrap().client_id));

    // Oversized bodies are refused before anything reaches the upstream.
    let big = "x".repeat(1024 * 1024 + 1);
    let resp = post_rpc(&server, "a", json!({ "blob": big }), &[]).await;
    assert_eq!(resp.status(), 413);
    server.shutdown().await;

    // --no-token: Host and Origin checks still apply.
    let open = start_proxy(&oauth_config(&mock, &["a"]), &dir, None, fast_timing()).await;
    let addr = open.addr();
    let (s, _, _) = raw_request(
        addr,
        &format!(
            "GET /mcp-mux/status HTTP/1.1\r\nHost: localhost:{}\r\nConnection: close\r\n\r\n",
            addr.port()
        ),
    )
    .await;
    assert_eq!(s, 200);
    let (s, _, _) = raw_request(
        addr,
        &format!("GET /mcp-mux/status HTTP/1.1\r\nHost: localhost:{}\r\nOrigin: null\r\nConnection: close\r\n\r\n", addr.port()),
    )
    .await;
    assert_eq!(s, 403);
    open.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn static_header_upstreams_inject_configured_credentials() {
    let mock = MockServer::start().await;
    let dir = unique_dir("static");
    std::env::set_var("MCP_MUX_IT_STATIC_SECRET", STATIC_SECRET);
    let base = mock.state.base();
    let cfg = Config::parse(&format!(
        r#"
        [upstreams.s]
        url = "{base}/static-mcp"
        auth = "headers"
        headers = {{ Authorization = {{ env = "MCP_MUX_IT_STATIC_SECRET", prefix = "Bearer " }} }}

        [upstreams.wrong]
        url = "{base}/static-mcp"
        auth = "headers"
        headers = {{ Authorization = "Bearer nope" }}
        "#
    ))
    .unwrap();
    let server = start_proxy(&cfg, &dir, Some(LOCAL_TOKEN), fast_timing()).await;

    let resp = post_rpc(
        &server,
        "s",
        json!({"jsonrpc":"2.0","id":1,"method":"ping"}),
        &[],
    )
    .await;
    assert_eq!(resp.status(), 200);
    let seen = mock.state.requests_to("/static-mcp");
    assert_eq!(
        seen[0].authorization.as_deref(),
        Some(format!("Bearer {STATIC_SECRET}").as_str())
    );

    let resp = post_rpc(
        &server,
        "wrong",
        json!({"jsonrpc":"2.0","id":1,"method":"ping"}),
        &[],
    )
    .await;
    assert_eq!(resp.status(), 502);
    assert!(resp.headers().get("www-authenticate").is_none());

    let s = status(&server).await;
    assert_eq!(s["upstreams"]["s"]["state"], "static");
    assert_eq!(s["upstreams"]["s"]["auth"], "headers");
    assert!(!s.to_string().contains(STATIC_SECRET));

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------------------------
// End-to-end through the compiled binary.

struct Cli {
    config: PathBuf,
    state_dir: PathBuf,
    runtime: PathBuf,
}

impl Cli {
    fn cmd(&self, args: &[&str]) -> std::process::Command {
        let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_mcp-mux"));
        c.args(args)
            .arg("--config")
            .arg(&self.config)
            .arg("--state-dir")
            .arg(&self.state_dir)
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_STATE_HOME");
        c
    }

    /// Run to completion off the async runtime (the mock server must keep serving meanwhile).
    async fn run(&self, args: &[&str]) -> std::process::Output {
        let mut cmd = self.cmd(args);
        tokio::task::spawn_blocking(move || cmd.output().expect("run mcp-mux"))
            .await
            .unwrap()
    }
}

impl Drop for Cli {
    fn drop(&mut self) {
        let rt = self.runtime.to_string_lossy().to_string();
        let _ = self.cmd(&["stop", "--state-file", &rt]).output();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn binary_login_daemon_status_refresh_and_stop() {
    let mock = MockServer::start().await;
    let dir = unique_dir("binary");
    let config = dir.join("config.toml");
    std::fs::write(
        &config,
        format!("[upstreams.a]\nurl = \"{}\"\n", mock.state.mcp_url()),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let cli = Cli {
        config,
        state_dir: dir.join("state"),
        runtime: dir.join("run").join("mcp-mux.json"),
    };
    let rt = cli.runtime.to_string_lossy().to_string();

    // login --no-browser prints the URL; act as the browser.
    let mut child = cli
        .cmd(&["login", "a", "--no-browser", "--timeout", "30"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = child.stderr.take().unwrap();
    let url = tokio::task::spawn_blocking(move || {
        use std::io::BufRead;
        for line in std::io::BufReader::new(stderr).lines() {
            let line = line.unwrap();
            if let Some(u) = line.trim().strip_prefix("http") {
                return format!("http{u}");
            }
        }
        panic!("login did not print an authorization URL");
    })
    .await
    .unwrap();
    complete_browser_flow(url).await.unwrap();
    let out = tokio::task::spawn_blocking(move || child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert!(out.status.success(), "login failed: {out:?}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("logged in to a"));

    // Start detached on an ephemeral port.
    let out = cli
        .run(&["start", "--daemon", "--port", "0", "--state-file", &rt])
        .await;
    assert!(out.status.success(), "daemon start failed: {out:?}");

    let out = cli.run(&["status", "--json", "--state-file", &rt]).await;
    assert!(out.status.success(), "status failed: {out:?}");
    let st: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(st["upstreams"]["a"]["state"], "ready");
    assert_eq!(st["auth_enabled"], true);

    let out = cli.run(&["refresh", "a", "--state-file", &rt]).await;
    assert!(out.status.success(), "refresh failed: {out:?}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("via running instance"));
    assert_eq!(mock.state.refresh_grants.load(Ordering::SeqCst), 1);

    let out = cli.run(&["token"]).await;
    assert!(out.status.success());
    let token = String::from_utf8_lossy(&out.stdout).trim().to_string();
    assert_eq!(token.len(), 64);
    let state: Value = serde_json::from_slice(&std::fs::read(&cli.runtime).unwrap()).unwrap();
    let resp = client()
        .post(format!("{}/a/mcp", state["http_url"].as_str().unwrap()))
        .bearer_auth(&token)
        .header("Content-Type", "application/json")
        .body(json!({"jsonrpc":"2.0","id":1,"method":"ping"}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let out = cli.run(&["stop", "--state-file", &rt]).await;
    assert!(out.status.success(), "stop failed: {out:?}");
    assert!(!cli.runtime.exists());
    let _ = std::fs::remove_dir_all(&dir);
}
