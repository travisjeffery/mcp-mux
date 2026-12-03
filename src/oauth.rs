//! OAuth 2.1 client primitives: PKCE, RFC 7591 dynamic client registration, and token requests.

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::discovery::MAX_METADATA_BYTES;
use crate::security::{random_urlsafe, sanitize_message};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OAuthError {
    /// The grant or client is no longer usable; a new interactive login is required.
    Terminal { code: String, description: String },
    /// Network errors, 5xx, rate limiting: safe to retry later.
    Transient(String),
    /// Metadata discovery or registration failed.
    Discovery(String),
    /// Other protocol errors (malformed responses, user denied consent, ...).
    Protocol(String),
}

impl OAuthError {
    pub fn is_terminal(&self) -> bool {
        matches!(self, OAuthError::Terminal { .. })
    }

    pub fn is_transient(&self) -> bool {
        matches!(self, OAuthError::Transient(_))
    }
}

impl fmt::Display for OAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OAuthError::Terminal { code, description } if description.is_empty() => {
                write!(f, "{code}")
            }
            OAuthError::Terminal { code, description } => write!(f, "{code}: {description}"),
            OAuthError::Transient(m) => write!(f, "transient error: {m}"),
            OAuthError::Discovery(m) => write!(f, "discovery failed: {m}"),
            OAuthError::Protocol(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for OAuthError {}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// PKCE verifier and S256 challenge (RFC 7636).
#[derive(Debug, Clone)]
pub struct Pkce {
    pub verifier: String,
    pub challenge: String,
}

impl Pkce {
    pub fn generate() -> std::io::Result<Pkce> {
        let verifier = random_urlsafe::<32>()?;
        let challenge = s256_challenge(&verifier);
        Ok(Pkce {
            verifier,
            challenge,
        })
    }
}

pub fn s256_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// Registered (or configured) OAuth client credentials.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientCredentials {
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    /// Unix seconds; `0`/absent means the secret does not expire.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret_expires_at: Option<u64>,
    /// `none`, `client_secret_basic`, or `client_secret_post`.
    pub token_endpoint_auth_method: String,
    /// Redirect URI used at registration time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_uri: Option<String>,
}

impl ClientCredentials {
    pub fn secret_expired(&self) -> bool {
        matches!(self.client_secret_expires_at, Some(t) if t != 0 && t <= now_unix())
    }

    /// Loopback port of the registered redirect URI, if any.
    pub fn redirect_port(&self) -> Option<u16> {
        let u = url::Url::parse(self.redirect_uri.as_deref()?).ok()?;
        u.port()
    }
}

/// Token set as persisted (never exposed through status or logs).
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenSet {
    pub access_token: String,
    #[serde(default = "default_token_type")]
    pub token_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    /// Unix seconds when the access token expires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    /// Unix seconds when the access token was obtained.
    pub obtained_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

fn default_token_type() -> String {
    "Bearer".into()
}

impl fmt::Debug for TokenSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenSet")
            .field("access_token", &"<redacted>")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "<redacted>"),
            )
            .field("expires_at", &self.expires_at)
            .field("obtained_at", &self.obtained_at)
            .field("scope", &self.scope)
            .finish()
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default)]
    token_type: Option<String>,
    #[serde(default)]
    expires_in: Option<serde_json::Value>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    scope: Option<String>,
}

#[derive(Deserialize)]
struct ErrorResponse {
    error: String,
    #[serde(default)]
    error_description: Option<String>,
}

/// Read a response body, refusing anything larger than `limit` bytes.
pub async fn read_limited(resp: reqwest::Response, limit: usize) -> Result<Vec<u8>, OAuthError> {
    if let Some(len) = resp.content_length() {
        if len > limit as u64 {
            return Err(OAuthError::Protocol(format!(
                "response too large ({len} bytes)"
            )));
        }
    }
    let mut out = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| OAuthError::Transient(format!("reading response: {e}")))?;
        if out.len() + chunk.len() > limit {
            return Err(OAuthError::Protocol("response too large".into()));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn parse_expires_in(v: &serde_json::Value) -> Option<u64> {
    match v {
        serde_json::Value::Number(n) => {
            n.as_u64().or_else(|| n.as_f64().map(|f| f.max(0.0) as u64))
        }
        serde_json::Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// Classify an error response from the token endpoint.
pub fn classify_token_error(status: u16, body: &[u8]) -> OAuthError {
    let parsed: Option<ErrorResponse> = serde_json::from_slice(body).ok();
    if status >= 500 || status == 429 || status == 408 {
        return OAuthError::Transient(format!("token endpoint returned HTTP {status}"));
    }
    match parsed {
        Some(e) => {
            let description = sanitize_message(e.error_description.as_deref().unwrap_or(""), 200);
            match e.error.as_str() {
                "invalid_grant" | "invalid_client" | "unauthorized_client" => {
                    OAuthError::Terminal {
                        code: sanitize_message(&e.error, 64),
                        description,
                    }
                }
                "temporarily_unavailable" | "server_error" | "slow_down" => {
                    OAuthError::Transient(format!("token endpoint error {}", e.error))
                }
                other => OAuthError::Protocol(format!(
                    "token endpoint error {}{}{}",
                    sanitize_message(other, 64),
                    if description.is_empty() { "" } else { ": " },
                    description
                )),
            }
        }
        None if status == 401 => OAuthError::Terminal {
            code: "invalid_client".into(),
            description: "token endpoint returned HTTP 401".into(),
        },
        None => OAuthError::Protocol(format!("token endpoint returned HTTP {status}")),
    }
}

/// Encode a value for HTTP Basic client authentication (RFC 6749 §2.3.1).
fn form_component(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// POST a token request with the client's authentication method and parse the result.
pub async fn token_request(
    http: &reqwest::Client,
    token_endpoint: &str,
    client: &ClientCredentials,
    mut params: Vec<(&str, String)>,
) -> Result<TokenSet, OAuthError> {
    let mut req = http
        .post(token_endpoint)
        .header("Accept", "application/json")
        .timeout(Duration::from_secs(30));
    match client.token_endpoint_auth_method.as_str() {
        "client_secret_basic" => {
            let secret = client.client_secret.as_deref().unwrap_or("");
            let raw = format!(
                "{}:{}",
                form_component(&client.client_id),
                form_component(secret)
            );
            req = req.header("Authorization", format!("Basic {}", STANDARD.encode(raw)));
        }
        "client_secret_post" => {
            params.push(("client_id", client.client_id.clone()));
            params.push((
                "client_secret",
                client.client_secret.clone().unwrap_or_default(),
            ));
        }
        _ => params.push(("client_id", client.client_id.clone())),
    }
    let body: String = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(params.iter().map(|(k, v)| (*k, v.as_str())))
        .finish();
    let resp = req
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .map_err(|e| OAuthError::Transient(format!("token request failed: {}", without_url(&e))))?;
    let status = resp.status().as_u16();
    let bytes = read_limited(resp, MAX_METADATA_BYTES).await?;
    if !(200..300).contains(&status) {
        return Err(classify_token_error(status, &bytes));
    }
    let tr: TokenResponse = serde_json::from_slice(&bytes)
        .map_err(|e| OAuthError::Protocol(format!("invalid token response: {e}")))?;
    if tr.access_token.is_empty() {
        return Err(OAuthError::Protocol(
            "token response has empty access_token".into(),
        ));
    }
    let token_type = tr.token_type.unwrap_or_else(default_token_type);
    if !token_type.eq_ignore_ascii_case("bearer") {
        return Err(OAuthError::Protocol(format!(
            "unsupported token_type {}",
            sanitize_message(&token_type, 32)
        )));
    }
    let now = now_unix();
    Ok(TokenSet {
        access_token: tr.access_token,
        token_type,
        refresh_token: tr.refresh_token.filter(|r| !r.is_empty()),
        expires_at: tr
            .expires_in
            .as_ref()
            .and_then(parse_expires_in)
            .map(|s| now.saturating_add(s)),
        obtained_at: now,
        scope: tr.scope,
    })
}

/// Exchange an authorization code (with PKCE verifier) for tokens.
pub async fn exchange_code(
    http: &reqwest::Client,
    token_endpoint: &str,
    client: &ClientCredentials,
    code: &str,
    redirect_uri: &str,
    verifier: &str,
    resource: &str,
) -> Result<TokenSet, OAuthError> {
    token_request(
        http,
        token_endpoint,
        client,
        vec![
            ("grant_type", "authorization_code".into()),
            ("code", code.into()),
            ("redirect_uri", redirect_uri.into()),
            ("code_verifier", verifier.into()),
            ("resource", resource.into()),
        ],
    )
    .await
}

/// Use `refresh_token` once. The caller must persist any rotated refresh token before using it.
pub async fn refresh(
    http: &reqwest::Client,
    token_endpoint: &str,
    client: &ClientCredentials,
    refresh_token: &str,
    resource: &str,
) -> Result<TokenSet, OAuthError> {
    token_request(
        http,
        token_endpoint,
        client,
        vec![
            ("grant_type", "refresh_token".into()),
            ("refresh_token", refresh_token.into()),
            ("resource", resource.into()),
        ],
    )
    .await
}

#[derive(Deserialize)]
struct RegistrationResponse {
    client_id: String,
    #[serde(default)]
    client_secret: Option<String>,
    #[serde(default)]
    client_secret_expires_at: Option<u64>,
    #[serde(default)]
    token_endpoint_auth_method: Option<String>,
}

/// RFC 7591 dynamic client registration for a public native client.
pub async fn register_client(
    http: &reqwest::Client,
    registration_endpoint: &str,
    client_name: &str,
    redirect_uri: &str,
    scope: Option<&str>,
) -> Result<ClientCredentials, OAuthError> {
    let mut body = serde_json::json!({
        "client_name": client_name,
        "redirect_uris": [redirect_uri],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
        "application_type": "native",
    });
    if let Some(s) = scope {
        body["scope"] = serde_json::Value::String(s.to_string());
    }
    let resp = http
        .post(registration_endpoint)
        .header("Accept", "application/json")
        .header("Content-Type", "application/json")
        .timeout(Duration::from_secs(30))
        .body(body.to_string())
        .send()
        .await
        .map_err(|e| {
            OAuthError::Transient(format!("client registration failed: {}", without_url(&e)))
        })?;
    let status = resp.status().as_u16();
    let bytes = read_limited(resp, MAX_METADATA_BYTES).await?;
    if !(200..300).contains(&status) {
        let detail = serde_json::from_slice::<ErrorResponse>(&bytes)
            .map(|e| {
                format!(
                    "{} {}",
                    sanitize_message(&e.error, 64),
                    sanitize_message(e.error_description.as_deref().unwrap_or(""), 200)
                )
            })
            .unwrap_or_default();
        return Err(OAuthError::Discovery(format!(
            "client registration returned HTTP {status} {}",
            detail.trim()
        )));
    }
    let rr: RegistrationResponse = serde_json::from_slice(&bytes)
        .map_err(|e| OAuthError::Discovery(format!("invalid registration response: {e}")))?;
    if rr.client_id.is_empty() {
        return Err(OAuthError::Discovery(
            "registration returned empty client_id".into(),
        ));
    }
    let method = match (rr.token_endpoint_auth_method, rr.client_secret.is_some()) {
        (Some(m), _) => m,
        (None, true) => "client_secret_basic".into(),
        (None, false) => "none".into(),
    };
    Ok(ClientCredentials {
        client_id: rr.client_id,
        client_secret: rr.client_secret,
        client_secret_expires_at: rr.client_secret_expires_at,
        token_endpoint_auth_method: method,
        redirect_uri: Some(redirect_uri.to_string()),
    })
}

/// Render a reqwest error without the request URL (which may carry secrets in its query).
pub fn without_url(e: &reqwest::Error) -> String {
    let mut msg = String::new();
    if e.is_timeout() {
        msg.push_str("timed out");
    } else if e.is_connect() {
        msg.push_str("connection failed");
    } else if e.is_request() {
        msg.push_str("request error");
    } else if e.is_body() || e.is_decode() {
        msg.push_str("body error");
    } else {
        msg.push_str("error");
    }
    let mut source = std::error::Error::source(e);
    while let Some(s) = source {
        msg.push_str(": ");
        msg.push_str(&sanitize_message(&s.to_string(), 200));
        source = s.source();
    }
    msg
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_s256_matches_rfc7636_vector() {
        // RFC 7636 Appendix B.
        assert_eq!(
            s256_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        let p = Pkce::generate().unwrap();
        assert_eq!(p.verifier.len(), 43);
        assert_eq!(p.challenge, s256_challenge(&p.verifier));
    }

    #[test]
    fn classifies_token_errors() {
        assert!(classify_token_error(400, br#"{"error":"invalid_grant"}"#).is_terminal());
        assert!(classify_token_error(401, br#"{"error":"invalid_client"}"#).is_terminal());
        assert!(classify_token_error(401, b"").is_terminal());
        assert!(classify_token_error(503, br#"{"error":"invalid_grant"}"#).is_transient());
        assert!(classify_token_error(429, b"").is_transient());
        assert!(
            classify_token_error(400, br#"{"error":"temporarily_unavailable"}"#).is_transient()
        );
        assert!(matches!(
            classify_token_error(400, br#"{"error":"invalid_scope"}"#),
            OAuthError::Protocol(_)
        ));
    }

    #[test]
    fn token_set_debug_redacts_secrets() {
        let t = TokenSet {
            access_token: "AT-secret".into(),
            token_type: "Bearer".into(),
            refresh_token: Some("RT-secret".into()),
            expires_at: Some(1),
            obtained_at: 0,
            scope: None,
        };
        let dbg = format!("{t:?}");
        assert!(!dbg.contains("secret"));
    }

    #[test]
    fn parses_expires_in_variants() {
        assert_eq!(parse_expires_in(&serde_json::json!(3600)), Some(3600));
        assert_eq!(parse_expires_in(&serde_json::json!("60")), Some(60));
        assert_eq!(parse_expires_in(&serde_json::json!(1.5)), Some(1));
        assert_eq!(parse_expires_in(&serde_json::json!(null)), None);
    }

    #[test]
    fn redirect_port_from_registration() {
        let c = ClientCredentials {
            client_id: "c".into(),
            client_secret: None,
            client_secret_expires_at: Some(0),
            token_endpoint_auth_method: "none".into(),
            redirect_uri: Some("http://127.0.0.1:53682/callback".into()),
        };
        assert_eq!(c.redirect_port(), Some(53682));
        assert!(!c.secret_expired());
    }
}
