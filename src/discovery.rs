//! MCP authorization discovery: RFC 9728 Protected Resource Metadata and RFC 8414 / OpenID
//! Connect authorization server metadata.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::config::{redact_url, require_secure_url};
use crate::oauth::OAuthError;

/// Cap on metadata documents and other small OAuth responses.
pub const MAX_METADATA_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BearerChallenge {
    pub resource_metadata: Option<String>,
    pub scope: Option<String>,
    pub error: Option<String>,
}

/// Parse `WWW-Authenticate` header values, returning the parameters of the first `Bearer`
/// challenge (RFC 6750 / RFC 9728 §5.1).
pub fn parse_bearer_challenge<'a>(
    values: impl IntoIterator<Item = &'a str>,
) -> Option<BearerChallenge> {
    for value in values {
        let mut tokens = AuthParamTokenizer::new(value);
        let mut in_bearer = false;
        let mut found = false;
        let mut out = BearerChallenge::default();
        while let Some(tok) = tokens.next_item() {
            match tok {
                AuthItem::Scheme(s) => {
                    if found && in_bearer {
                        return Some(out);
                    }
                    in_bearer = s.eq_ignore_ascii_case("bearer");
                    found |= in_bearer;
                }
                AuthItem::Param(k, v) if in_bearer => match k.to_ascii_lowercase().as_str() {
                    "resource_metadata" => out.resource_metadata = Some(v),
                    "scope" => out.scope = Some(v),
                    "error" => out.error = Some(v),
                    _ => {}
                },
                AuthItem::Param(..) => {}
            }
        }
        if found {
            return Some(out);
        }
    }
    None
}

enum AuthItem {
    Scheme(String),
    Param(String, String),
}

/// Tolerant tokenizer for `challenge = auth-scheme [ 1*SP ( token68 / #auth-param ) ]` lists.
struct AuthParamTokenizer<'a> {
    s: &'a [u8],
    i: usize,
}

impl<'a> AuthParamTokenizer<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            s: s.as_bytes(),
            i: 0,
        }
    }

    fn skip_ws_commas(&mut self) {
        while self.i < self.s.len() && matches!(self.s[self.i], b' ' | b'\t' | b',') {
            self.i += 1;
        }
    }

    fn skip_ws(&mut self) {
        while self.i < self.s.len() && matches!(self.s[self.i], b' ' | b'\t') {
            self.i += 1;
        }
    }

    fn token(&mut self) -> String {
        let start = self.i;
        while self.i < self.s.len() && !matches!(self.s[self.i], b' ' | b'\t' | b',' | b'=') {
            self.i += 1;
        }
        String::from_utf8_lossy(&self.s[start..self.i]).into_owned()
    }

    fn value(&mut self) -> String {
        if self.i < self.s.len() && self.s[self.i] == b'"' {
            self.i += 1;
            let mut out = Vec::new();
            while self.i < self.s.len() {
                match self.s[self.i] {
                    b'\\' if self.i + 1 < self.s.len() => {
                        out.push(self.s[self.i + 1]);
                        self.i += 2;
                    }
                    b'"' => {
                        self.i += 1;
                        break;
                    }
                    c => {
                        out.push(c);
                        self.i += 1;
                    }
                }
            }
            String::from_utf8_lossy(&out).into_owned()
        } else {
            let start = self.i;
            while self.i < self.s.len() && !matches!(self.s[self.i], b' ' | b'\t' | b',') {
                self.i += 1;
            }
            String::from_utf8_lossy(&self.s[start..self.i]).into_owned()
        }
    }

    fn next_item(&mut self) -> Option<AuthItem> {
        self.skip_ws_commas();
        if self.i >= self.s.len() {
            return None;
        }
        let name = self.token();
        if name.is_empty() {
            // Stray '=' (e.g. token68 padding); skip it.
            self.i += 1;
            return self.next_item();
        }
        self.skip_ws();
        if self.i < self.s.len() && self.s[self.i] == b'=' {
            // Distinguish `param=value` from token68 padding like `abc==`.
            let mut j = self.i;
            while j < self.s.len() && self.s[j] == b'=' {
                j += 1;
            }
            if j - self.i > 1 || j >= self.s.len() || matches!(self.s[j], b',') {
                self.i = j;
                return Some(AuthItem::Scheme(String::new()));
            }
            self.i += 1;
            self.skip_ws();
            let v = self.value();
            return Some(AuthItem::Param(name, v));
        }
        Some(AuthItem::Scheme(name))
    }
}

/// RFC 9728 Protected Resource Metadata (subset).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ProtectedResourceMetadata {
    pub resource: Option<String>,
    #[serde(default)]
    pub authorization_servers: Vec<String>,
    #[serde(default)]
    pub scopes_supported: Vec<String>,
}

/// RFC 8414 Authorization Server Metadata (subset).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthServerMetadata {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes_supported: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub code_challenge_methods_supported: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub token_endpoint_auth_methods_supported: Vec<String>,
    #[serde(default)]
    pub authorization_response_iss_parameter_supported: bool,
}

/// Result of discovery for one MCP server.
#[derive(Debug, Clone)]
pub struct Discovered {
    /// RFC 8707 resource indicator to send (canonical MCP server URI).
    pub resource: String,
    pub metadata: AuthServerMetadata,
    /// Scope suggested by the server (`WWW-Authenticate` scope, else PRM `scopes_supported`).
    pub suggested_scope: Option<String>,
}

/// Well-known protected resource metadata URLs for `server`: path-specific first, then root.
pub fn protected_resource_metadata_urls(server: &Url) -> Vec<Url> {
    let mut out = Vec::new();
    let path = server.path().trim_end_matches('/');
    let mut base = server.clone();
    base.set_query(None);
    base.set_fragment(None);
    if !path.is_empty() {
        let mut u = base.clone();
        u.set_path(&format!("/.well-known/oauth-protected-resource{path}"));
        out.push(u);
    }
    let mut root = base;
    root.set_path("/.well-known/oauth-protected-resource");
    out.push(root);
    out
}

/// Well-known authorization server metadata URLs for `issuer` (MCP 2025-11-25 ordering).
pub fn auth_server_metadata_urls(issuer: &Url) -> Vec<Url> {
    let mut base = issuer.clone();
    base.set_query(None);
    base.set_fragment(None);
    let path = issuer.path().trim_end_matches('/').to_string();
    let with_path = |p: String| {
        let mut u = base.clone();
        u.set_path(&p);
        u
    };
    if path.is_empty() {
        vec![
            with_path("/.well-known/oauth-authorization-server".into()),
            with_path("/.well-known/openid-configuration".into()),
        ]
    } else {
        vec![
            with_path(format!("/.well-known/oauth-authorization-server{path}")),
            with_path(format!("/.well-known/openid-configuration{path}")),
            with_path(format!("{path}/.well-known/openid-configuration")),
        ]
    }
}

/// Whether `resource` (from PRM) legitimately identifies `server`: same origin, and the server
/// path equals or is nested under the resource path.
pub fn resource_matches_server(resource: &Url, server: &Url) -> bool {
    if resource.origin() != server.origin() {
        return false;
    }
    let rp = resource.path().trim_end_matches('/');
    let sp = server.path().trim_end_matches('/');
    sp == rp || sp.starts_with(&format!("{rp}/"))
}

/// Canonical resource URI for `server`: no fragment, no query.
pub fn canonical_resource(server: &Url) -> String {
    let mut u = server.clone();
    u.set_fragment(None);
    u.set_query(None);
    u.to_string()
}

fn issuer_matches(declared: &str, expected: &Url) -> bool {
    declared.trim_end_matches('/') == expected.as_str().trim_end_matches('/')
}

async fn get_json<T: for<'de> Deserialize<'de>>(
    http: &reqwest::Client,
    url: &Url,
) -> Result<Option<T>, OAuthError> {
    let resp = http
        .get(url.clone())
        .header("Accept", "application/json")
        .header("MCP-Protocol-Version", crate::MCP_PROTOCOL_VERSION)
        .timeout(Duration::from_secs(30))
        .send()
        .await
        .map_err(|e| OAuthError::Transient(format!("GET {}: {e}", redact_url(url))))?;
    let status = resp.status();
    if status.is_server_error() {
        return Err(OAuthError::Transient(format!(
            "GET {}: HTTP {status}",
            redact_url(url)
        )));
    }
    if !status.is_success() {
        return Ok(None);
    }
    let body = crate::oauth::read_limited(resp, MAX_METADATA_BYTES).await?;
    match serde_json::from_slice::<T>(&body) {
        Ok(v) => Ok(Some(v)),
        Err(_) => Ok(None),
    }
}

/// Send an unauthenticated `initialize` to learn the server's `WWW-Authenticate` challenge.
async fn probe_challenge(http: &reqwest::Client, server: &Url) -> Option<BearerChallenge> {
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 0,
        "method": "initialize",
        "params": {
            "protocolVersion": crate::MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "mcp-mux", "version": env!("CARGO_PKG_VERSION")}
        }
    });
    let resp = http
        .post(server.clone())
        .header("Accept", "application/json, text/event-stream")
        .header("Content-Type", "application/json")
        .timeout(Duration::from_secs(30))
        .body(body.to_string())
        .send()
        .await
        .ok()?;
    if resp.status() != reqwest::StatusCode::UNAUTHORIZED {
        return None;
    }
    let values: Vec<String> = resp
        .headers()
        .get_all("www-authenticate")
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_string))
        .collect();
    parse_bearer_challenge(values.iter().map(String::as_str))
}

/// Discover the authorization server for MCP server `server`.
pub async fn discover(http: &reqwest::Client, server: &Url) -> Result<Discovered, OAuthError> {
    let challenge = probe_challenge(http, server).await.unwrap_or_default();

    // 1. Protected Resource Metadata: challenge-provided URL first, then well-known fallbacks.
    let mut prm_urls = Vec::new();
    if let Some(raw) = challenge.resource_metadata.as_deref() {
        match require_secure_url(raw, "resource_metadata URL") {
            Ok(u) => prm_urls.push(u),
            Err(e) => eprintln!("mcp-mux: ignoring resource_metadata from challenge: {e}"),
        }
    }
    for u in protected_resource_metadata_urls(server) {
        if !prm_urls.contains(&u) {
            prm_urls.push(u);
        }
    }
    let mut prm: Option<ProtectedResourceMetadata> = None;
    for u in &prm_urls {
        if let Some(doc) = get_json::<ProtectedResourceMetadata>(http, u).await? {
            if !doc.authorization_servers.is_empty() {
                prm = Some(doc);
                break;
            }
        }
    }

    let (issuer, resource, prm_scopes) = match prm {
        Some(doc) => {
            let resource = match doc.resource.as_deref() {
                Some(r) => {
                    let ru = Url::parse(r).map_err(|e| {
                        OAuthError::Discovery(format!("invalid resource in metadata: {e}"))
                    })?;
                    if !resource_matches_server(&ru, server) {
                        return Err(OAuthError::Discovery(format!(
                            "protected resource metadata names resource {} which does not match {}",
                            redact_url(&ru),
                            redact_url(server)
                        )));
                    }
                    r.to_string()
                }
                None => canonical_resource(server),
            };
            let issuer = require_secure_url(&doc.authorization_servers[0], "authorization server")
                .map_err(|e| OAuthError::Discovery(e.to_string()))?;
            (issuer, resource, doc.scopes_supported)
        }
        None => {
            // Pre-RFC 9728 servers: the authorization server shares the MCP server's origin.
            let mut issuer = server.clone();
            issuer.set_path("/");
            issuer.set_query(None);
            issuer.set_fragment(None);
            (issuer, canonical_resource(server), Vec::new())
        }
    };

    // 2. Authorization Server Metadata.
    let mut metadata: Option<AuthServerMetadata> = None;
    for u in auth_server_metadata_urls(&issuer) {
        if let Some(doc) = get_json::<AuthServerMetadata>(http, &u).await? {
            if !issuer_matches(&doc.issuer, &issuer) {
                return Err(OAuthError::Discovery(format!(
                    "authorization server metadata issuer {:?} does not match {}",
                    doc.issuer,
                    redact_url(&issuer)
                )));
            }
            metadata = Some(doc);
            break;
        }
    }
    let metadata = match metadata {
        Some(m) => m,
        None => {
            // MCP 2025-03-26 fallback: default endpoint paths on the issuer origin.
            let origin = issuer.origin().ascii_serialization();
            AuthServerMetadata {
                issuer: issuer.as_str().trim_end_matches('/').to_string(),
                authorization_endpoint: format!("{origin}/authorize"),
                token_endpoint: format!("{origin}/token"),
                registration_endpoint: Some(format!("{origin}/register")),
                ..Default::default()
            }
        }
    };
    validate_metadata(&metadata)?;

    let suggested_scope = challenge
        .scope
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            if prm_scopes.is_empty() {
                None
            } else {
                Some(prm_scopes.join(" "))
            }
        });

    Ok(Discovered {
        resource,
        metadata,
        suggested_scope,
    })
}

pub fn validate_metadata(m: &AuthServerMetadata) -> Result<(), OAuthError> {
    let check = |raw: &str, what: &str| {
        require_secure_url(raw, what).map_err(|e| OAuthError::Discovery(e.to_string()))
    };
    check(&m.authorization_endpoint, "authorization_endpoint")?;
    check(&m.token_endpoint, "token_endpoint")?;
    if let Some(r) = &m.registration_endpoint {
        check(r, "registration_endpoint")?;
    }
    if !m.code_challenge_methods_supported.is_empty()
        && !m
            .code_challenge_methods_supported
            .iter()
            .any(|c| c == "S256")
    {
        return Err(OAuthError::Discovery(
            "authorization server does not support PKCE S256".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bearer_challenges() {
        let c = parse_bearer_challenge([
            r#"Bearer realm="OAuth", resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp", scope="default""#,
        ])
        .unwrap();
        assert_eq!(
            c.resource_metadata.as_deref(),
            Some("https://mcp.example.com/.well-known/oauth-protected-resource/mcp")
        );
        assert_eq!(c.scope.as_deref(), Some("default"));

        let c = parse_bearer_challenge([
            r#"Basic realm="x", Bearer error="invalid_token", scope="a b", error_description="has \"quotes\", commas""#,
        ])
        .unwrap();
        assert_eq!(c.error.as_deref(), Some("invalid_token"));
        assert_eq!(c.scope.as_deref(), Some("a b"));
        assert!(c.resource_metadata.is_none());

        let c = parse_bearer_challenge(["Negotiate abc==", "bearer resource_metadata=https://x/y"])
            .unwrap();
        assert_eq!(c.resource_metadata.as_deref(), Some("https://x/y"));

        assert!(parse_bearer_challenge(["Basic realm=\"x\""]).is_none());
        assert_eq!(
            parse_bearer_challenge(["Bearer"]),
            Some(BearerChallenge::default())
        );
    }

    #[test]
    fn builds_well_known_urls() {
        let s = Url::parse("https://example.com/public/mcp?x=1").unwrap();
        let prm: Vec<String> = protected_resource_metadata_urls(&s)
            .iter()
            .map(Url::to_string)
            .collect();
        assert_eq!(
            prm,
            vec![
                "https://example.com/.well-known/oauth-protected-resource/public/mcp",
                "https://example.com/.well-known/oauth-protected-resource",
            ]
        );
        let root = Url::parse("https://example.com/").unwrap();
        assert_eq!(protected_resource_metadata_urls(&root).len(), 1);

        let iss = Url::parse("https://auth.example.com/tenant1").unwrap();
        let asm: Vec<String> = auth_server_metadata_urls(&iss)
            .iter()
            .map(Url::to_string)
            .collect();
        assert_eq!(
            asm,
            vec![
                "https://auth.example.com/.well-known/oauth-authorization-server/tenant1",
                "https://auth.example.com/.well-known/openid-configuration/tenant1",
                "https://auth.example.com/tenant1/.well-known/openid-configuration",
            ]
        );
        let iss = Url::parse("https://auth.example.com").unwrap();
        assert_eq!(
            auth_server_metadata_urls(&iss)[0].as_str(),
            "https://auth.example.com/.well-known/oauth-authorization-server"
        );
    }

    #[test]
    fn resource_matching() {
        let s = Url::parse("https://mcp.example.com/mcp").unwrap();
        for ok in [
            "https://mcp.example.com/mcp",
            "https://mcp.example.com",
            "https://mcp.example.com/",
        ] {
            assert!(
                resource_matches_server(&Url::parse(ok).unwrap(), &s),
                "{ok}"
            );
        }
        for bad in [
            "https://evil.example.com/mcp",
            "http://mcp.example.com/mcp",
            "https://mcp.example.com/other",
            "https://mcp.example.com/mc",
        ] {
            assert!(
                !resource_matches_server(&Url::parse(bad).unwrap(), &s),
                "{bad}"
            );
        }
        assert!(issuer_matches(
            "https://a.example/",
            &Url::parse("https://a.example").unwrap()
        ));
        assert!(!issuer_matches(
            "https://b.example",
            &Url::parse("https://a.example").unwrap()
        ));
    }

    #[test]
    fn rejects_metadata_without_s256() {
        let m = AuthServerMetadata {
            issuer: "https://a.example".into(),
            authorization_endpoint: "https://a.example/authorize".into(),
            token_endpoint: "https://a.example/token".into(),
            code_challenge_methods_supported: vec!["plain".into()],
            ..Default::default()
        };
        assert!(validate_metadata(&m).is_err());
        let insecure = AuthServerMetadata {
            token_endpoint: "http://a.example/token".into(),
            code_challenge_methods_supported: vec![],
            ..m
        };
        assert!(validate_metadata(&insecure).is_err());
    }
}
