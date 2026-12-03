//! `config.toml` parsing and validation.
//!
//! ```toml
//! port = 9444
//!
//! [upstreams.notion]
//! url = "https://mcp.notion.com/mcp"
//!
//! [upstreams.internal]
//! url = "https://mcp.example.com/mcp"
//! auth = "headers"
//! headers = { Authorization = { env = "EXAMPLE_TOKEN", prefix = "Bearer " } }
//! ```

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use url::Url;

pub const DEFAULT_PORT: u16 = 9444;

/// Path segment reserved for mcp-mux's own endpoints (`/mcp-mux/status`, ...).
pub const RESERVED_NAME: &str = "mcp-mux";

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Loopback port to listen on (default 9444).
    pub port: Option<u16>,
    /// Local bearer token file (default `<state dir>/token`).
    pub token_file: Option<PathBuf>,
    /// Optional metadata-only JSONL audit log.
    pub audit_log: Option<PathBuf>,
    #[serde(default)]
    pub upstreams: BTreeMap<String, UpstreamConfig>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthMode {
    #[default]
    Oauth,
    Headers,
    None,
}

impl AuthMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            AuthMode::Oauth => "oauth",
            AuthMode::Headers => "headers",
            AuthMode::None => "none",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamConfig {
    /// Remote Streamable HTTP MCP endpoint.
    pub url: String,
    #[serde(default)]
    pub auth: AuthMode,
    /// Static headers added to every upstream request.
    #[serde(default)]
    pub headers: BTreeMap<String, HeaderValueSource>,
    /// OAuth scopes to request (default: from the server's challenge or metadata).
    pub scopes: Option<Vec<String>>,
    /// Pre-registered OAuth client id (skips dynamic client registration).
    pub client_id: Option<String>,
    /// Secret for a pre-registered confidential client.
    pub client_secret: Option<HeaderValueSource>,
    /// `client_name` sent during dynamic client registration.
    pub client_name: Option<String>,
    /// Fixed loopback port for the OAuth redirect URI (default: reuse the registered port).
    pub callback_port: Option<u16>,
}

/// A secret or header value given literally, from an environment variable, or from a file.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum HeaderValueSource {
    Literal(String),
    Env {
        env: String,
        #[serde(default)]
        prefix: Option<String>,
    },
    File {
        file: PathBuf,
        #[serde(default)]
        prefix: Option<String>,
    },
}

impl HeaderValueSource {
    pub fn resolve(&self) -> Result<String, ConfigError> {
        let (prefix, value) = match self {
            HeaderValueSource::Literal(v) => (None, v.clone()),
            HeaderValueSource::Env { env, prefix } => {
                let v = std::env::var(env).map_err(|_| {
                    ConfigError::new(format!("environment variable {env} is not set"))
                })?;
                (prefix.as_deref(), v)
            }
            HeaderValueSource::File { file, prefix } => {
                let path = expand_tilde(file);
                let v = fs::read_to_string(&path).map_err(|e| {
                    ConfigError::new(format!("failed to read {}: {e}", path.display()))
                })?;
                (
                    prefix.as_deref(),
                    v.trim_end_matches(['\r', '\n']).to_string(),
                )
            }
        };
        let full = format!("{}{}", prefix.unwrap_or(""), value);
        if full.is_empty() || full.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(ConfigError::new(
                "header value is empty or contains control characters",
            ));
        }
        Ok(full)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(String);

impl ConfigError {
    pub fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

/// Expand a leading `~/` to `$HOME/`.
pub fn expand_tilde(path: &Path) -> PathBuf {
    if let Ok(rest) = path.strip_prefix("~") {
        if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
            return PathBuf::from(home).join(rest);
        }
    }
    path.to_path_buf()
}

/// Whether `name` is usable as a `/<name>/mcp` path segment.
pub fn is_valid_upstream_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name != RESERVED_NAME
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

/// True for `http(s)` URLs whose host is a loopback address.
pub fn is_loopback_url(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// Require `https`, except for loopback hosts (local development and tests).
pub fn require_secure_url(raw: &str, what: &str) -> Result<Url, ConfigError> {
    let url =
        Url::parse(raw).map_err(|e| ConfigError::new(format!("invalid {what} {raw:?}: {e}")))?;
    match url.scheme() {
        "https" => {}
        "http" if is_loopback_url(&url) => {}
        _ => {
            return Err(ConfigError::new(format!(
                "{what} must use https (http is only allowed for loopback hosts): {}",
                redact_url(&url)
            )))
        }
    }
    if url.host().is_none() {
        return Err(ConfigError::new(format!("{what} has no host")));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ConfigError::new(format!(
            "{what} must not embed credentials"
        )));
    }
    Ok(url)
}

/// Render a URL without its query string or fragment (which may carry secrets).
pub fn redact_url(url: &Url) -> String {
    let mut u = url.clone();
    u.set_query(None);
    u.set_fragment(None);
    let _ = u.set_username("");
    let _ = u.set_password(None);
    u.to_string()
}

impl Config {
    pub fn parse(raw: &str) -> Result<Config, ConfigError> {
        let cfg: Config =
            toml::from_str(raw).map_err(|e| ConfigError::new(format!("invalid config: {e}")))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Load and validate `path`. A missing file yields an empty config.
    pub fn load(path: &Path) -> Result<Config, ConfigError> {
        let raw = match fs::read_to_string(path) {
            Ok(r) => r,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Config::default()),
            Err(e) => {
                return Err(ConfigError::new(format!(
                    "failed to read {}: {e}",
                    path.display()
                )))
            }
        };
        #[cfg(unix)]
        {
            let mode = crate::fsutil::mode_of(path)
                .map_err(|e| ConfigError::new(format!("failed to stat {}: {e}", path.display())))?;
            if mode & 0o022 != 0 {
                return Err(ConfigError::new(format!(
                    "{} is writable by other users; run `chmod 600 {}`",
                    path.display(),
                    path.display()
                )));
            }
            if mode & 0o044 != 0 {
                eprintln!(
                    "mcp-mux: warning: {} is readable by other users; run `chmod 600 {}`",
                    path.display(),
                    path.display()
                );
            }
        }
        Config::parse(&raw).map_err(|e| ConfigError::new(format!("{}: {e}", path.display())))
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.port == Some(0) {
            return Err(ConfigError::new("port must be between 1 and 65535"));
        }
        for (name, up) in &self.upstreams {
            if !is_valid_upstream_name(name) {
                return Err(ConfigError::new(format!(
                    "invalid upstream name {name:?} (use letters, digits, '-', '_', '.'; {RESERVED_NAME:?} is reserved)"
                )));
            }
            let url = require_secure_url(&up.url, &format!("upstreams.{name}.url"))?;
            if url.fragment().is_some() {
                return Err(ConfigError::new(format!(
                    "upstreams.{name}.url must not contain a fragment"
                )));
            }
            for header in up.headers.keys() {
                if hyper::header::HeaderName::from_bytes(header.as_bytes()).is_err() {
                    return Err(ConfigError::new(format!(
                        "upstreams.{name}.headers: invalid header name {header:?}"
                    )));
                }
                let lower = header.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "host" | "content-length" | "transfer-encoding" | "connection"
                ) {
                    return Err(ConfigError::new(format!(
                        "upstreams.{name}.headers: {header} cannot be overridden"
                    )));
                }
                if up.auth == AuthMode::Oauth && lower == "authorization" {
                    return Err(ConfigError::new(format!(
                        "upstreams.{name}: Authorization is managed by OAuth; use auth = \"headers\" for static credentials"
                    )));
                }
            }
            if up.auth == AuthMode::Headers && up.headers.is_empty() {
                return Err(ConfigError::new(format!(
                    "upstreams.{name}: auth = \"headers\" requires at least one header"
                )));
            }
            if up.auth != AuthMode::Oauth
                && (up.scopes.is_some()
                    || up.client_id.is_some()
                    || up.client_secret.is_some()
                    || up.client_name.is_some()
                    || up.callback_port.is_some())
            {
                return Err(ConfigError::new(format!(
                    "upstreams.{name}: OAuth settings require auth = \"oauth\""
                )));
            }
            if up.client_secret.is_some() && up.client_id.is_none() {
                return Err(ConfigError::new(format!(
                    "upstreams.{name}: client_secret requires client_id"
                )));
            }
            if up.callback_port == Some(0) {
                return Err(ConfigError::new(format!(
                    "upstreams.{name}: callback_port must be between 1 and 65535"
                )));
            }
        }
        Ok(())
    }

    pub fn upstream(&self, name: &str) -> Result<&UpstreamConfig, ConfigError> {
        self.upstreams
            .get(name)
            .ok_or_else(|| ConfigError::new(format!("no upstream named {name:?} in config")))
    }
}

impl UpstreamConfig {
    pub fn parsed_url(&self) -> Url {
        // Validated in `Config::validate`.
        Url::parse(&self.url).expect("validated upstream url")
    }

    /// Normalized URL string that keys stored credentials (stable across cosmetic config edits
    /// such as a missing trailing slash on a bare origin).
    pub fn server_key(&self) -> String {
        self.parsed_url().to_string()
    }

    /// Resolve static headers (env and file indirection) into concrete values.
    pub fn resolve_headers(&self) -> Result<Vec<(String, String)>, ConfigError> {
        self.headers
            .iter()
            .map(|(k, v)| {
                v.resolve()
                    .map(|val| (k.clone(), val))
                    .map_err(|e| ConfigError::new(format!("header {k}: {e}")))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_upstreams_with_defaults_and_header_sources() {
        std::env::set_var("MCP_MUX_TEST_HDR", "abc");
        let cfg = Config::parse(
            r#"
            port = 9555
            [upstreams.notion]
            url = "https://mcp.notion.com/mcp"

            [upstreams.local]
            url = "http://127.0.0.1:8080/mcp"
            auth = "headers"
            headers = { Authorization = { env = "MCP_MUX_TEST_HDR", prefix = "Token " }, X-Extra = "1" }

            [upstreams.open]
            url = "https://example.com/mcp"
            auth = "none"
            "#,
        )
        .unwrap();
        assert_eq!(cfg.port, Some(9555));
        assert_eq!(cfg.upstreams["notion"].auth, AuthMode::Oauth);
        assert_eq!(cfg.upstreams["open"].auth, AuthMode::None);
        let hdrs = cfg.upstreams["local"].resolve_headers().unwrap();
        assert!(hdrs.contains(&("Authorization".into(), "Token abc".into())));
        assert!(hdrs.contains(&("X-Extra".into(), "1".into())));
    }

    #[test]
    fn rejects_insecure_or_invalid_configs() {
        for bad in [
            "[upstreams.a]\nurl = \"http://example.com/mcp\"",
            "[upstreams.mcp-mux]\nurl = \"https://example.com/mcp\"",
            "[upstreams.\"a/b\"]\nurl = \"https://example.com/mcp\"",
            "[upstreams.a]\nurl = \"https://user:pw@example.com/mcp\"",
            "[upstreams.a]\nurl = \"https://example.com/mcp\"\nheaders = { Authorization = \"x\" }",
            "[upstreams.a]\nurl = \"https://example.com/mcp\"\nauth = \"headers\"",
            "[upstreams.a]\nurl = \"https://example.com/mcp\"\nauth = \"none\"\nscopes = [\"x\"]",
            "[upstreams.a]\nurl = \"https://example.com/mcp\"\nbogus = 1",
            "port = 0",
        ] {
            assert!(Config::parse(bad).is_err(), "expected rejection: {bad}");
        }
    }

    #[test]
    fn redacts_query_strings() {
        let u = Url::parse("https://example.com/mcp?api_key=secret#frag").unwrap();
        assert_eq!(redact_url(&u), "https://example.com/mcp");
    }

    #[test]
    fn file_header_source_trims_newline() {
        let dir = std::env::temp_dir().join(format!(
            "mcp-mux-cfg-{}",
            crate::security::generate_token().unwrap()
        ));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("secret");
        fs::write(&p, "s3cret\n").unwrap();
        let src = HeaderValueSource::File {
            file: p,
            prefix: Some("Bearer ".into()),
        };
        assert_eq!(src.resolve().unwrap(), "Bearer s3cret");
        let _ = fs::remove_dir_all(&dir);
    }
}
