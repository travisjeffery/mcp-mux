//! Token lifecycle for one OAuth upstream: single-flight refresh, proactive background refresh,
//! and terminal `invalid_grant` handling.
//!
//! Every token change bumps a generation counter. A request remembers the generation of the token
//! it sent; on a 401 it asks for a refresh *of that generation*. Refreshes run one at a time per
//! upstream (in-process mutex) and across processes (an advisory file lock plus a re-read of the
//! credential file), so a rotating refresh token is spent exactly once no matter how many clients
//! hit a 401 at the same moment.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use serde::Serialize;
use tokio::sync::{watch, Notify};

use crate::config::{redact_url, UpstreamConfig};
use crate::discovery::canonical_resource;
use crate::oauth::{self, now_unix, ClientCredentials, OAuthError};
use crate::security::sanitize_message;
use crate::store::{CredentialStore, UpstreamCredentials};

/// Timing knobs for proactive refresh (defaults match production; tests shrink them).
#[derive(Debug, Clone)]
pub struct RefreshTiming {
    /// Refresh this long before expiry at the earliest...
    pub lead_max: Duration,
    /// ...and at the latest (a random point in between is chosen, capped at half the lifetime).
    pub lead_min: Duration,
    /// Refresh before forwarding a request when the token expires within this window
    /// (capped at a quarter of the token lifetime).
    pub expiry_skew: Duration,
    pub backoff_initial: Duration,
    pub backoff_max: Duration,
}

impl Default for RefreshTiming {
    fn default() -> Self {
        Self {
            lead_min: Duration::from_secs(5 * 60),
            lead_max: Duration::from_secs(10 * 60),
            expiry_skew: Duration::from_secs(30),
            backoff_initial: Duration::from_secs(2),
            backoff_max: Duration::from_secs(5 * 60),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    /// A new interactive `mcp-mux login <name>` is required.
    NeedsLogin(String),
    /// Refresh failed for a retryable reason (network, 5xx) or a non-terminal protocol error.
    Unavailable(String),
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuthError::NeedsLogin(r) => write!(f, "needs login: {r}"),
            AuthError::Unavailable(r) => write!(f, "token refresh failed: {r}"),
        }
    }
}

impl std::error::Error for AuthError {}

/// An access token plus the generation it belongs to.
#[derive(Clone)]
pub struct Bearer {
    pub token: String,
    pub generation: u64,
}

impl std::fmt::Debug for Bearer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bearer")
            .field("token", &"<redacted>")
            .field("generation", &self.generation)
            .finish()
    }
}

/// Who is asking for a refresh.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefreshMode {
    /// A proxied request: skips if already rotated, fails fast during the failure cooldown.
    Request,
    /// The proactive loop: skips if already rotated, ignores the cooldown (it has its own backoff).
    Background,
    /// `mcp-mux refresh`: always contacts the token endpoint.
    Force,
}

#[derive(Debug, Default)]
struct Snapshot {
    creds: Option<UpstreamCredentials>,
    generation: u64,
}

#[derive(Debug, Default)]
struct Stats {
    refresh_count: u64,
    last_refresh_at: Option<u64>,
    last_error: Option<String>,
}

/// Public, secret-free view of an upstream's auth state for `/mcp-mux/status`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AuthStatus {
    /// `ready`, `expired`, or `needs_login`.
    pub state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_in_secs: Option<i64>,
    pub has_refresh_token: bool,
    pub client_registered: bool,
    pub refresh_count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_refresh_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

pub struct OAuthUpstream {
    name: String,
    server_url: String,
    store: CredentialStore,
    http: reqwest::Client,
    timing: RefreshTiming,
    configured_client: Option<ClientCredentials>,
    flight: tokio::sync::Mutex<()>,
    snap: RwLock<Snapshot>,
    changed: Notify,
    stats: Mutex<Stats>,
    token_requests: AtomicU64,
    /// After a transient failure, request-driven refreshes fail fast until this instant so an
    /// unreachable token endpoint is not hammered by every queued request.
    cooldown_until: Mutex<Option<std::time::Instant>>,
    /// Set when a rotated grant could not be written to disk: memory is then authoritative and
    /// the stale file must not be adopted (its refresh token is already spent).
    unpersisted: AtomicBool,
}

/// Build a pre-registered client from config, if one is configured.
pub fn configured_client(cfg: &UpstreamConfig) -> Result<Option<ClientCredentials>, String> {
    let Some(id) = cfg.client_id.clone() else {
        return Ok(None);
    };
    let secret = match &cfg.client_secret {
        Some(src) => Some(src.resolve().map_err(|e| format!("client_secret: {e}"))?),
        None => None,
    };
    Ok(Some(ClientCredentials {
        client_id: id,
        token_endpoint_auth_method: if secret.is_some() {
            "client_secret_basic".into()
        } else {
            "none".into()
        },
        client_secret: secret,
        client_secret_expires_at: None,
        redirect_uri: None,
    }))
}

fn lock_poisoned<T>(r: std::sync::LockResult<T>) -> T {
    r.unwrap_or_else(|e| e.into_inner())
}

impl OAuthUpstream {
    pub fn new(
        name: &str,
        server_url: &str,
        store: CredentialStore,
        http: reqwest::Client,
        timing: RefreshTiming,
        configured_client: Option<ClientCredentials>,
    ) -> Self {
        let creds = match store.load_for(server_url) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("mcp-mux: [{name}] ignoring unreadable credentials: {e}");
                None
            }
        };
        Self {
            name: name.to_string(),
            server_url: server_url.to_string(),
            store,
            http,
            timing,
            configured_client,
            flight: tokio::sync::Mutex::new(()),
            snap: RwLock::new(Snapshot {
                creds,
                generation: 1,
            }),
            changed: Notify::new(),
            stats: Mutex::new(Stats::default()),
            token_requests: AtomicU64::new(0),
            cooldown_until: Mutex::new(None),
            unpersisted: AtomicBool::new(false),
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Number of refresh-token requests this process has sent (diagnostics and tests).
    pub fn token_requests(&self) -> u64 {
        self.token_requests.load(Ordering::SeqCst)
    }

    pub fn generation(&self) -> u64 {
        lock_poisoned(self.snap.read()).generation
    }

    /// Current token or the reason none is usable, without any I/O.
    fn current(&self) -> Result<(Bearer, Option<u64>, Option<u64>, bool), AuthError> {
        let s = lock_poisoned(self.snap.read());
        let creds = s
            .creds
            .as_ref()
            .ok_or_else(|| AuthError::NeedsLogin("not logged in".into()))?;
        if let Some(reason) = &creds.needs_login_reason {
            return Err(AuthError::NeedsLogin(reason.clone()));
        }
        let tokens = creds
            .tokens
            .as_ref()
            .ok_or_else(|| AuthError::NeedsLogin("not logged in".into()))?;
        Ok((
            Bearer {
                token: tokens.access_token.clone(),
                generation: s.generation,
            },
            tokens.expires_at,
            Some(tokens.obtained_at),
            tokens.refresh_token.is_some(),
        ))
    }

    /// Replace in-memory credentials when they differ from `disk`. Returns true if changed.
    fn adopt_if_changed(&self, disk: Option<UpstreamCredentials>) -> bool {
        let mut s = lock_poisoned(self.snap.write());
        let same = match (&s.creds, &disk) {
            (Some(a), Some(b)) => {
                a.tokens == b.tokens
                    && a.needs_login_reason == b.needs_login_reason
                    && a.client == b.client
            }
            (None, None) => true,
            _ => false,
        };
        if same {
            return false;
        }
        s.creds = disk;
        s.generation += 1;
        drop(s);
        self.changed.notify_waiters();
        true
    }

    fn adopt(&self, creds: UpstreamCredentials) {
        let mut s = lock_poisoned(self.snap.write());
        s.creds = Some(creds);
        s.generation += 1;
        drop(s);
        self.changed.notify_waiters();
    }

    /// Re-read the credential file (after `mcp-mux login`/`logout` in another process).
    pub async fn reload(&self) -> Result<bool, AuthError> {
        let _flight = self.flight.lock().await;
        let disk = self
            .store
            .load_for(&self.server_url)
            .map_err(|e| AuthError::Unavailable(format!("reading credentials: {e}")))?;
        self.unpersisted.store(false, Ordering::SeqCst);
        Ok(self.adopt_if_changed(disk))
    }

    fn effective_skew(&self, expires_at: u64, obtained_at: u64) -> u64 {
        let lifetime = expires_at.saturating_sub(obtained_at);
        self.timing.expiry_skew.as_secs().min(lifetime / 4)
    }

    /// Return a usable access token, refreshing first if it is (nearly) expired.
    pub async fn access_token(self: &Arc<Self>) -> Result<Bearer, AuthError> {
        let current = match self.current() {
            Ok(c) => c,
            Err(err @ AuthError::NeedsLogin(_)) => {
                // Another process (`mcp-mux login`) may have stored fresh credentials. Skip the
                // re-read while a refresh is in flight; that refresh re-reads under the lock.
                let changed = match self.flight.try_lock() {
                    Ok(_g) => {
                        let disk = self.store.load_for(&self.server_url).ok().flatten();
                        self.adopt_if_changed(disk)
                    }
                    Err(_) => false,
                };
                if !changed {
                    return Err(err);
                }
                self.current()?
            }
            Err(e) => return Err(e),
        };
        let (bearer, expires_at, obtained_at, has_refresh) = current;
        let Some(expires_at) = expires_at else {
            return Ok(bearer);
        };
        let now = now_unix();
        let skew = self.effective_skew(expires_at, obtained_at.unwrap_or(now));
        if expires_at > now + skew || !has_refresh {
            return Ok(bearer);
        }
        match self
            .refresh_if_current(bearer.generation, RefreshMode::Request)
            .await
        {
            Ok(b) => Ok(b),
            // Still inside the skew window: the old token is valid; let the request try it.
            Err(AuthError::Unavailable(_)) if expires_at > now => Ok(bearer),
            Err(e) => Err(e),
        }
    }

    /// Called after the upstream rejected the token of `generation` with 401.
    pub async fn handle_unauthorized(
        self: &Arc<Self>,
        generation: u64,
    ) -> Result<Bearer, AuthError> {
        self.refresh_if_current(generation, RefreshMode::Request)
            .await
    }

    /// Force an immediate (serialized) refresh, e.g. from `mcp-mux refresh <name>`.
    pub async fn force_refresh(self: &Arc<Self>) -> Result<Bearer, AuthError> {
        let generation = self.generation();
        self.refresh_if_current(generation, RefreshMode::Force)
            .await
    }

    fn record_error(&self, msg: &str) {
        lock_poisoned(self.stats.lock()).last_error = Some(sanitize_message(msg, 300));
    }

    /// Wait for any in-flight refresh to finish (used at shutdown so a rotated refresh token is
    /// always persisted before the process exits).
    pub async fn quiesce(&self) {
        let _flight = self.flight.lock().await;
    }

    /// Single-flight refresh. Unless forced, does nothing (returns the current token) when the
    /// generation already moved past `seen`: another request or process rotated it meanwhile.
    ///
    /// Runs on a detached task: if the caller is cancelled (a client hangs up mid-request), the
    /// refresh still completes and the rotated refresh token is still persisted. Dropping it
    /// halfway would leave the server holding a rotated grant we never saved.
    async fn refresh_if_current(
        self: &Arc<Self>,
        seen: u64,
        mode: RefreshMode,
    ) -> Result<Bearer, AuthError> {
        let this = Arc::clone(self);
        tokio::spawn(async move { this.refresh_locked(seen, mode).await })
            .await
            .unwrap_or_else(|e| Err(AuthError::Unavailable(format!("refresh task failed: {e}"))))
    }

    async fn refresh_locked(&self, seen: u64, mode: RefreshMode) -> Result<Bearer, AuthError> {
        let force = mode == RefreshMode::Force;
        let _flight = self.flight.lock().await;
        if !force && self.generation() != seen {
            return self.current().map(|c| c.0);
        }
        if mode == RefreshMode::Request {
            let cooling = lock_poisoned(self.cooldown_until.lock())
                .is_some_and(|until| std::time::Instant::now() < until);
            if cooling {
                let last = lock_poisoned(self.stats.lock())
                    .last_error
                    .clone()
                    .unwrap_or_else(|| "token endpoint unavailable".into());
                return Err(AuthError::Unavailable(last));
            }
        }

        let _file_lock = self
            .store
            .lock()
            .await
            .map_err(|e| AuthError::Unavailable(format!("locking credentials: {e}")))?;
        let creds = if self.unpersisted.load(Ordering::SeqCst) {
            lock_poisoned(self.snap.read()).creds.clone()
        } else {
            let disk = self
                .store
                .load_for(&self.server_url)
                .map_err(|e| AuthError::Unavailable(format!("reading credentials: {e}")))?;
            if self.adopt_if_changed(disk.clone()) && !force {
                // Rotated by another process since we last looked: use what it stored.
                return self.current().map(|c| c.0);
            }
            disk
        };

        let Some(mut creds) = creds else {
            return Err(AuthError::NeedsLogin("not logged in".into()));
        };
        if let Some(reason) = &creds.needs_login_reason {
            return Err(AuthError::NeedsLogin(reason.clone()));
        }
        let Some(old) = creds.tokens.clone() else {
            return Err(AuthError::NeedsLogin("not logged in".into()));
        };
        let token_endpoint = creds.metadata.as_ref().map(|m| m.token_endpoint.clone());
        let client = self
            .configured_client
            .clone()
            .or_else(|| creds.client.clone());
        let (Some(refresh_token), Some(token_endpoint), Some(client)) =
            (old.refresh_token.clone(), token_endpoint, client)
        else {
            let reason = "access token expired or rejected and no refresh token is available";
            return Err(self.mark_needs_login(&mut creds, reason, false));
        };
        let resource =
            creds
                .resource
                .clone()
                .unwrap_or_else(|| match url::Url::parse(&self.server_url) {
                    Ok(u) => canonical_resource(&u),
                    Err(_) => self.server_url.clone(),
                });

        self.token_requests.fetch_add(1, Ordering::SeqCst);
        match oauth::refresh(
            &self.http,
            &token_endpoint,
            &client,
            &refresh_token,
            &resource,
        )
        .await
        {
            Ok(mut fresh) => {
                if fresh.refresh_token.is_none() {
                    // No rotation: keep using the same refresh token.
                    fresh.refresh_token = Some(refresh_token);
                }
                if fresh.scope.is_none() {
                    fresh.scope = old.scope;
                }
                creds.tokens = Some(fresh);
                creds.needs_login_reason = None;
                *lock_poisoned(self.cooldown_until.lock()) = None;
                if let Err(e) = self.store.save(&creds) {
                    // The new refresh token lives only in memory now; keep serving with it and
                    // retry persisting on the next refresh.
                    self.unpersisted.store(true, Ordering::SeqCst);
                    eprintln!(
                        "mcp-mux: [{}] refreshed but failed to persist credentials: {e}",
                        self.name
                    );
                    self.record_error(&format!("persisting refreshed credentials: {e}"));
                } else {
                    self.unpersisted.store(false, Ordering::SeqCst);
                    lock_poisoned(self.stats.lock()).last_error = None;
                }
                {
                    let mut st = lock_poisoned(self.stats.lock());
                    st.refresh_count += 1;
                    st.last_refresh_at = Some(now_unix());
                }
                self.adopt(creds);
                self.current().map(|c| c.0)
            }
            Err(OAuthError::Terminal { code, description }) => {
                let reason = if description.is_empty() {
                    format!("refresh token rejected ({code})")
                } else {
                    format!("refresh token rejected ({code}: {description})")
                };
                Err(self.mark_needs_login(&mut creds, &reason, code == "invalid_client"))
            }
            Err(e) => {
                let msg = e.to_string();
                eprintln!("mcp-mux: [{}] token refresh failed: {msg}", self.name);
                self.record_error(&msg);
                *lock_poisoned(self.cooldown_until.lock()) =
                    Some(std::time::Instant::now() + self.timing.backoff_initial);
                Err(AuthError::Unavailable(msg))
            }
        }
    }

    /// Persist a terminal failure: drop the dead grant (and a rejected client registration) and
    /// stop refreshing until the user logs in again.
    fn mark_needs_login(
        &self,
        creds: &mut UpstreamCredentials,
        reason: &str,
        drop_client: bool,
    ) -> AuthError {
        let reason = sanitize_message(reason, 300);
        eprintln!(
            "mcp-mux: [{}] {reason}; run `mcp-mux login {}`",
            self.name, self.name
        );
        creds.tokens = None;
        creds.needs_login_reason = Some(reason.clone());
        if drop_client {
            creds.client = None;
        }
        if let Err(e) = self.store.save(creds) {
            eprintln!("mcp-mux: [{}] failed to persist state: {e}", self.name);
        }
        self.record_error(&reason);
        self.adopt(creds.clone());
        AuthError::NeedsLogin(reason)
    }

    /// When the background loop should next refresh, if at all.
    fn next_refresh(&self) -> Option<(Duration, u64)> {
        let (bearer, expires_at, obtained_at, has_refresh) = self.current().ok()?;
        let expires_at = expires_at?;
        if !has_refresh {
            return None;
        }
        let lifetime = expires_at.saturating_sub(obtained_at.unwrap_or(expires_at));
        let min = self.timing.lead_min.as_millis() as u64;
        let max = self.timing.lead_max.as_millis().max(min as u128) as u64;
        let jitter = crate::security::random_bytes::<8>()
            .map(u64::from_le_bytes)
            .unwrap_or(0);
        let lead_ms = (min + jitter % (max - min + 1)).min(lifetime * 1000 / 2);
        let refresh_at_ms = (expires_at * 1000).saturating_sub(lead_ms);
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        // Floor the wait so a server issuing zero-lifetime tokens cannot spin this loop.
        let wait_ms = refresh_at_ms.saturating_sub(now_ms).max(1000);
        Some((Duration::from_millis(wait_ms), bearer.generation))
    }

    fn backoff(&self, failures: u32) -> Duration {
        let base = self.timing.backoff_initial.as_millis() as u64;
        let exp = base.saturating_mul(1u64 << failures.saturating_sub(1).min(20));
        let capped = exp.min(self.timing.backoff_max.as_millis() as u64).max(1);
        let jitter = crate::security::random_bytes::<8>()
            .map(u64::from_le_bytes)
            .unwrap_or(0)
            % (capped / 4 + 1);
        Duration::from_millis(capped - capped / 8 + jitter)
    }

    /// Proactively refresh shortly before expiry until `shutdown` flips to true.
    pub async fn run_refresh_loop(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        let mut failures: u32 = 0;
        loop {
            if *shutdown.borrow() {
                return;
            }
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let plan = self.next_refresh();
            let wait = match plan {
                Some((d, _)) if failures == 0 => d,
                Some(_) => self.backoff(failures),
                None => Duration::from_secs(24 * 60 * 60),
            };
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = &mut notified => {
                    failures = 0;
                    continue;
                }
                _ = tokio::time::sleep(wait) => {}
            }
            let Some((_, generation)) = plan else {
                continue;
            };
            match self
                .refresh_if_current(generation, RefreshMode::Background)
                .await
            {
                Ok(_) | Err(AuthError::NeedsLogin(_)) => failures = 0,
                Err(AuthError::Unavailable(_)) => failures = failures.saturating_add(1),
            }
        }
    }

    pub fn status(&self) -> AuthStatus {
        let s = lock_poisoned(self.snap.read());
        let st = lock_poisoned(self.stats.lock());
        let creds = s.creds.as_ref();
        let tokens = creds.and_then(|c| c.tokens.as_ref());
        let now = now_unix() as i64;
        let expires_in = tokens.and_then(|t| t.expires_at).map(|e| e as i64 - now);
        let needs_login_reason = match creds {
            None => Some("not logged in".to_string()),
            Some(c) => c
                .needs_login_reason
                .clone()
                .or_else(|| c.tokens.is_none().then(|| "not logged in".to_string())),
        };
        let has_refresh = tokens.is_some_and(|t| t.refresh_token.is_some());
        let state = if needs_login_reason.is_some() {
            "needs_login"
        } else if matches!(expires_in, Some(e) if e <= 0) {
            if has_refresh {
                "expired"
            } else {
                "needs_login"
            }
        } else {
            "ready"
        };
        AuthStatus {
            state,
            reason: needs_login_reason,
            expires_in_secs: expires_in,
            has_refresh_token: has_refresh,
            client_registered: self.configured_client.is_some()
                || creds.is_some_and(|c| c.client.is_some()),
            refresh_count: st.refresh_count,
            last_refresh_at: st.last_refresh_at,
            last_error: st.last_error.clone(),
        }
    }

    pub fn redacted_url(&self) -> String {
        match url::Url::parse(&self.server_url) {
            Ok(u) => redact_url(&u),
            Err(_) => String::new(),
        }
    }
}
