use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, ExitCode, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::Parser;
use tokio::time::sleep;

use mcp_mux::audit::AuditLogger;
use mcp_mux::auth::{configured_client, AuthError, OAuthUpstream, RefreshTiming};
use mcp_mux::cli::{
    Cli, Command, CommonArgs, InstanceArgs, LoginArgs, StartArgs, StatusArgs, StopArgs, TokenArgs,
    UpstreamArgs,
};
use mcp_mux::config::{expand_tilde, AuthMode, Config, DEFAULT_PORT};
use mcp_mux::fsutil::{
    default_config_path, default_runtime_path, default_state_dir, load_or_create_token,
};
use mcp_mux::login::{self, LoginOptions};
use mcp_mux::proxy::{
    build_http_client, build_upstreams, RunningServer, ServerConfig, DEFAULT_MAX_BODY_BYTES,
};
use mcp_mux::runtime::{
    is_pid_alive, looks_like_mcp_mux_process, read_state, remove_state_if_owned, send_sigterm,
    write_state, RuntimeState,
};
use mcp_mux::store::CredentialStore;

/// How long a stopping daemon waits for an in-flight token refresh (30s request timeout) to
/// finish and persist before exiting.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(35);

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("mcp-mux: {msg}");
    ExitCode::from(1)
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Some(Command::Start(args)) => run_start(args).await,
        None => run_start(cli.start).await,
        Some(Command::Status(args)) => run_status(args).await,
        Some(Command::Stop(args)) => run_stop(args).await,
        Some(Command::Login(args)) => run_login(args).await,
        Some(Command::Logout(args)) => run_logout(args).await,
        Some(Command::Refresh(args)) => run_refresh(args).await,
        Some(Command::Token(args)) => run_token(args),
    };
    result.unwrap_or_else(fail)
}

struct Env {
    config_path: PathBuf,
    config: Config,
    state_dir: PathBuf,
}

fn load_env(common: &CommonArgs) -> Result<Env, String> {
    let config_path = match &common.config {
        Some(p) => expand_tilde(p),
        None => default_config_path().map_err(|e| format!("cannot locate config: {e}"))?,
    };
    let config = Config::load(&config_path).map_err(|e| e.to_string())?;
    let state_dir = match &common.state_dir {
        Some(p) => expand_tilde(p),
        None => default_state_dir().map_err(|e| format!("cannot locate state dir: {e}"))?,
    };
    Ok(Env {
        config_path,
        config,
        state_dir,
    })
}

impl Env {
    fn port(&self, flag: Option<u16>) -> u16 {
        flag.or(self.config.port).unwrap_or(DEFAULT_PORT)
    }

    fn token_file(&self, flag: Option<&Path>) -> (PathBuf, bool) {
        match flag
            .map(Path::to_path_buf)
            .or_else(|| self.config.token_file.clone())
        {
            Some(p) => (expand_tilde(&p), false),
            None => (self.state_dir.join("token"), true),
        }
    }

    fn runtime_path(&self, inst: &InstanceArgs) -> Result<PathBuf, String> {
        match &inst.state_file {
            Some(p) => Ok(expand_tilde(p)),
            None => default_runtime_path(self.port(inst.port))
                .map_err(|e| format!("cannot locate runtime state: {e}")),
        }
    }
}

async fn run_start(args: StartArgs) -> Result<ExitCode, String> {
    let env = load_env(&args.common)?;
    let port = env.port(args.port);
    if args.daemon {
        return run_daemon(&args, &env, port).await;
    }
    if env.config.upstreams.is_empty() {
        eprintln!(
            "mcp-mux: warning: no upstreams configured in {}",
            env.config_path.display()
        );
    }

    let audit_path = args.log.clone().or_else(|| env.config.audit_log.clone());
    let audit = match audit_path {
        Some(p) => {
            let p = expand_tilde(&p);
            Arc::new(
                AuditLogger::open(&p)
                    .map_err(|e| format!("failed to open audit log {}: {e}", p.display()))?,
            )
        }
        None => Arc::new(AuditLogger::disabled()),
    };

    let (token, token_file) = if args.no_token {
        (None, None)
    } else {
        let (path, default) = env.token_file(args.token_file.as_deref());
        let tok = load_or_create_token(&path, default)
            .map_err(|e| format!("token file {}: {e}", path.display()))?;
        (Some(tok), Some(path))
    };

    let http = build_http_client().map_err(|e| format!("failed to build HTTP client: {e}"))?;
    let upstreams = build_upstreams(
        &env.config,
        &env.state_dir,
        &http,
        &RefreshTiming::default(),
    )
    .map_err(|e| e.to_string())?;

    let server = RunningServer::start(ServerConfig {
        port,
        token,
        audit,
        upstreams,
        http,
        max_body_bytes: DEFAULT_MAX_BODY_BYTES,
    })
    .await
    .map_err(|e| format!("failed to listen on 127.0.0.1:{port}: {e}"))?;

    let (state_path, enforce) = match &args.state_file {
        Some(p) => (expand_tilde(p), false),
        None => (
            default_runtime_path(server.addr().port())
                .map_err(|e| format!("cannot locate runtime state: {e}"))?,
            true,
        ),
    };
    let pid = std::process::id();
    let state = RuntimeState {
        pid,
        port: server.addr().port(),
        http_url: format!("http://{}", server.addr()),
        token_file,
    };
    write_state(&state_path, &state, enforce)
        .map_err(|e| format!("failed to write {}: {e}", state_path.display()))?;

    let names: Vec<&str> = env.config.upstreams.keys().map(String::as_str).collect();
    eprintln!(
        "mcp-mux listening on http://{} (pid {pid}, auth {}, upstreams [{}], state {})",
        server.addr(),
        if server.token().is_some() {
            "enabled"
        } else {
            "disabled"
        },
        names.join(", "),
        state_path.display()
    );

    let trigger = server.shutdown_trigger();
    let wait = tokio::spawn(server.wait());
    wait_for_termination_signal().await;
    let _ = trigger.send(true);
    let _ = tokio::time::timeout(SHUTDOWN_GRACE, wait).await;
    remove_state_if_owned(&state_path, pid);
    Ok(ExitCode::SUCCESS)
}

async fn run_daemon(args: &StartArgs, env: &Env, port: u16) -> Result<ExitCode, String> {
    let state_path = match &args.state_file {
        Some(p) => expand_tilde(p),
        None if port == 0 => return Err("--daemon with --port 0 requires --state-file".into()),
        None => {
            default_runtime_path(port).map_err(|e| format!("cannot locate runtime state: {e}"))?
        }
    };
    if let Ok(existing) = read_state(&state_path) {
        if probe_status(&existing).await.is_ok() {
            return Err(format!(
                "already running on {} (pid {})",
                existing.http_url, existing.pid
            ));
        }
    }

    let exe = std::env::current_exe().map_err(|e| format!("cannot locate executable: {e}"))?;
    let mut cmd = ProcessCommand::new(exe);
    cmd.arg("start")
        .arg("--foreground")
        .arg("--port")
        .arg(port.to_string())
        .arg("--state-file")
        .arg(&state_path)
        .arg("--config")
        .arg(&env.config_path)
        .arg("--state-dir")
        .arg(&env.state_dir);
    if args.no_token {
        cmd.arg("--no-token");
    } else if let Some(p) = &args.token_file {
        cmd.arg("--token-file").arg(p);
    }
    if let Some(p) = &args.log {
        cmd.arg("--log").arg(p);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn background daemon: {e}"))?;
    let child_pid = child.id();

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            return Err(format!(
                "background daemon exited early with {status} (run in the foreground for details)"
            ));
        }
        if let Ok(state) = read_state(&state_path) {
            if state.pid == child_pid && probe_status(&state).await.is_ok() {
                println!(
                    "mcp-mux started (pid {}, {}, state {})",
                    state.pid,
                    state.http_url,
                    state_path.display()
                );
                return Ok(ExitCode::SUCCESS);
            }
        }
        if Instant::now() >= deadline {
            let _ = send_sigterm(child_pid);
            return Err("timed out waiting for the background daemon".into());
        }
        sleep(Duration::from_millis(50)).await;
    }
}

fn local_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("failed to build HTTP client: {e}"))
}

fn read_token_for(state: &RuntimeState) -> Option<String> {
    let path = state.token_file.as_ref()?;
    std::fs::read_to_string(path)
        .ok()
        .map(|t| t.trim().to_string())
}

async fn call_instance(
    state: &RuntimeState,
    method: reqwest::Method,
    path: &str,
    timeout: Duration,
) -> Result<(u16, serde_json::Value), String> {
    let url = format!("{}{path}", state.http_url.trim_end_matches('/'));
    let mut req = local_client()?.request(method, url).timeout(timeout);
    if let Some(t) = read_token_for(state) {
        req = req.bearer_auth(t);
    }
    let resp = req.send().await.map_err(|e| e.to_string())?;
    let status = resp.status().as_u16();
    let body = resp.bytes().await.map_err(|e| e.to_string())?;
    let json = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
    Ok((status, json))
}

async fn probe_status(state: &RuntimeState) -> Result<serde_json::Value, String> {
    match call_instance(
        state,
        reqwest::Method::GET,
        "/mcp-mux/status",
        Duration::from_secs(2),
    )
    .await?
    {
        (200, v) => Ok(v),
        (s, _) => Err(format!("HTTP {s}")),
    }
}

/// Find a reachable running instance for these args, if any.
async fn running_instance(env: &Env, inst: &InstanceArgs) -> Option<RuntimeState> {
    let path = env.runtime_path(inst).ok()?;
    let state = read_state(&path).ok()?;
    probe_status(&state).await.ok().map(|_| state)
}

async fn run_status(args: StatusArgs) -> Result<ExitCode, String> {
    let env = load_env(&args.common)?;
    let path = env.runtime_path(&args.instance)?;
    let state = read_state(&path)
        .map_err(|_| format!("not running (no state file at {})", path.display()))?;
    let status = probe_status(&state).await.map_err(|e| {
        format!(
            "not reachable at {} (pid {}, state {}): {e}",
            state.http_url,
            state.pid,
            path.display()
        )
    })?;
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&status).unwrap_or_default()
        );
        return Ok(ExitCode::SUCCESS);
    }
    println!("status: running");
    println!("pid: {}", status["pid"]);
    println!("url: {}", state.http_url);
    println!("auth_enabled: {}", status["auth_enabled"]);
    println!("uptime_secs: {}", status["uptime_secs"]);
    if let Some(ups) = status["upstreams"].as_object() {
        for (name, u) in ups {
            let mut line = format!(
                "upstream {name}: {} ({} auth) {}",
                u["state"].as_str().unwrap_or("?"),
                u["auth"].as_str().unwrap_or("?"),
                u["endpoint"].as_str().unwrap_or("")
            );
            if let Some(e) = u["expires_in_secs"].as_i64() {
                line.push_str(&format!(", expires_in {e}s"));
            }
            if let Some(r) = u["reason"].as_str() {
                line.push_str(&format!(", {r}"));
            }
            println!("{line}");
        }
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_stop(args: StopArgs) -> Result<ExitCode, String> {
    let env = load_env(&args.common)?;
    let path = env.runtime_path(&args.instance)?;
    let state = read_state(&path)
        .map_err(|_| format!("not running (no state file at {})", path.display()))?;
    let verified = probe_status(&state)
        .await
        .ok()
        .and_then(|v| v["pid"].as_u64())
        == Some(u64::from(state.pid));
    if !is_pid_alive(state.pid) {
        remove_state_if_owned(&path, state.pid);
        return Err(format!(
            "not running (removed stale state file for pid {})",
            state.pid
        ));
    }
    if !verified && !looks_like_mcp_mux_process(state.pid) {
        return Err(format!(
            "refusing to signal pid {} (does not appear to be mcp-mux)",
            state.pid
        ));
    }
    send_sigterm(state.pid).map_err(|e| format!("failed to stop pid {}: {e}", state.pid))?;
    let deadline = Instant::now() + SHUTDOWN_GRACE + Duration::from_secs(5);
    while is_pid_alive(state.pid) {
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for pid {} to exit", state.pid));
        }
        sleep(Duration::from_millis(50)).await;
    }
    remove_state_if_owned(&path, state.pid);
    println!("stopped mcp-mux (pid {})", state.pid);
    Ok(ExitCode::SUCCESS)
}

fn oauth_upstream<'a>(
    env: &'a Env,
    name: &str,
) -> Result<&'a mcp_mux::config::UpstreamConfig, String> {
    let up = env
        .config
        .upstream(name)
        .map_err(|e| format!("{e} ({})", env.config_path.display()))?;
    if up.auth != AuthMode::Oauth {
        return Err(format!(
            "upstream {name:?} uses auth = \"{}\"; login/logout/refresh apply to OAuth upstreams",
            up.auth.as_str()
        ));
    }
    Ok(up)
}

fn open_browser(url: &url::Url) -> bool {
    let opener = if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    ProcessCommand::new(opener)
        .arg(url.as_str())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .is_ok()
}

/// Tell a running instance to re-read an upstream's credentials (best effort).
async fn notify_reload(env: &Env, inst: &InstanceArgs, name: &str) {
    if let Some(state) = running_instance(env, inst).await {
        let path = format!("/mcp-mux/upstreams/{name}/reload");
        match call_instance(
            &state,
            reqwest::Method::POST,
            &path,
            Duration::from_secs(10),
        )
        .await
        {
            Ok((200, _)) | Ok((502, _)) => {
                eprintln!(
                    "mcp-mux: running instance (pid {}) reloaded {name}",
                    state.pid
                )
            }
            Ok((s, _)) => {
                eprintln!("mcp-mux: warning: reload on running instance returned HTTP {s}")
            }
            Err(e) => eprintln!("mcp-mux: warning: could not notify running instance: {e}"),
        }
    }
}

async fn run_login(args: LoginArgs) -> Result<ExitCode, String> {
    let up_args = &args.upstream;
    let env = load_env(&up_args.common)?;
    let name = up_args.name.as_str();
    let up = oauth_upstream(&env, name)?;
    let http = build_http_client().map_err(|e| e.to_string())?;
    let store = CredentialStore::new(&env.state_dir, name);
    let opts = LoginOptions {
        name: name.to_string(),
        server_url: up.parsed_url(),
        scopes: up.scopes.clone(),
        client_name: up.client_name.clone().unwrap_or_else(|| "mcp-mux".into()),
        configured_client: configured_client(up)?,
        callback_port: up.callback_port,
        timeout: Duration::from_secs(args.timeout.max(1)),
    };
    let no_browser = args.no_browser;
    let outcome = login::login(&http, &store, &opts, |url| {
        eprintln!("mcp-mux: open this URL to log in to {name}:\n\n  {url}\n");
        if !no_browser && !open_browser(url) {
            eprintln!("mcp-mux: could not launch a browser; open the URL manually");
        }
    })
    .await
    .map_err(|e| format!("login to {name} failed: {e}"))?;

    println!(
        "logged in to {name}{}{}{}",
        if outcome.registered_client {
            " (registered new client)"
        } else {
            ""
        },
        outcome
            .expires_in_secs
            .map(|e| format!(", access token expires in {e}s"))
            .unwrap_or_default(),
        if outcome.has_refresh_token {
            ", refresh token stored"
        } else {
            ", no refresh token issued"
        },
    );
    if let Some(scope) = outcome.scope {
        println!("scope: {scope}");
    }
    notify_reload(&env, &up_args.instance, name).await;
    Ok(ExitCode::SUCCESS)
}

async fn run_logout(args: UpstreamArgs) -> Result<ExitCode, String> {
    let env = load_env(&args.common)?;
    oauth_upstream(&env, &args.name)?;
    let store = CredentialStore::new(&env.state_dir, &args.name);
    let had = login::logout(&store)
        .await
        .map_err(|e| format!("logout failed: {e}"))?;
    println!(
        "{}",
        if had {
            format!("logged out of {}", args.name)
        } else {
            format!("{} had no stored tokens", args.name)
        }
    );
    notify_reload(&env, &args.instance, &args.name).await;
    Ok(ExitCode::SUCCESS)
}

async fn run_refresh(args: UpstreamArgs) -> Result<ExitCode, String> {
    let env = load_env(&args.common)?;
    let up = oauth_upstream(&env, &args.name)?;
    let name = args.name.as_str();

    // Prefer the running instance so its in-memory state and status update immediately.
    if let Some(state) = running_instance(&env, &args.instance).await {
        let path = format!("/mcp-mux/upstreams/{name}/refresh");
        let (status, body) = call_instance(
            &state,
            reqwest::Method::POST,
            &path,
            Duration::from_secs(60),
        )
        .await?;
        if status == 200 {
            println!(
                "refreshed {name} via running instance (pid {}){}",
                state.pid,
                body["expires_in_secs"]
                    .as_i64()
                    .map(|e| format!(", access token expires in {e}s"))
                    .unwrap_or_default()
            );
            return Ok(ExitCode::SUCCESS);
        }
        return Err(body["message"]
            .as_str()
            .map(|m| m.trim_start_matches("mcp-mux: ").to_string())
            .unwrap_or_else(|| format!("refresh failed with HTTP {status}")));
    }

    let http = build_http_client().map_err(|e| e.to_string())?;
    let auth = Arc::new(OAuthUpstream::new(
        name,
        &up.server_key(),
        CredentialStore::new(&env.state_dir, name),
        http,
        RefreshTiming::default(),
        configured_client(up)?,
    ));
    match auth.force_refresh().await {
        Ok(_) => {
            let st = auth.status();
            println!(
                "refreshed {name}{}",
                st.expires_in_secs
                    .map(|e| format!(", access token expires in {e}s"))
                    .unwrap_or_default()
            );
            Ok(ExitCode::SUCCESS)
        }
        Err(AuthError::NeedsLogin(r)) => Err(format!(
            "{name} needs login ({r}); run `mcp-mux login {name}`"
        )),
        Err(e) => Err(e.to_string()),
    }
}

fn run_token(args: TokenArgs) -> Result<ExitCode, String> {
    let env = load_env(&args.common)?;
    let (path, default) = env.token_file(args.token_file.as_deref());
    if args.path {
        println!("{}", path.display());
        return Ok(ExitCode::SUCCESS);
    }
    let tok = load_or_create_token(&path, default)
        .map_err(|e| format!("token file {}: {e}", path.display()))?;
    println!("{tok}");
    Ok(ExitCode::SUCCESS)
}

async fn wait_for_termination_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
