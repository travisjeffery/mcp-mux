//! Per-upstream credential persistence under `$XDG_STATE_HOME/mcp-mux/upstreams/`.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::discovery::AuthServerMetadata;
use crate::fsutil::{ensure_private_dir, write_atomic, FileLock};
use crate::oauth::{now_unix, ClientCredentials, TokenSet};

pub const STORE_VERSION: u32 = 1;

/// Everything mcp-mux persists for one OAuth upstream. Written atomically with `0600`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpstreamCredentials {
    pub version: u32,
    /// The configured MCP server URL these credentials were obtained for.
    pub server_url: String,
    /// RFC 8707 resource indicator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<AuthServerMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Dynamically registered client (cached; reused across restarts and logins).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<ClientCredentials>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens: Option<TokenSet>,
    /// Set when the grant was rejected and a new interactive login is required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub needs_login_reason: Option<String>,
    #[serde(default)]
    pub updated_at: u64,
}

impl UpstreamCredentials {
    pub fn new(server_url: &str) -> Self {
        Self {
            version: STORE_VERSION,
            server_url: server_url.to_string(),
            ..Default::default()
        }
    }

    /// Whether the stored grant belongs to `server_url` (a changed config URL invalidates it).
    pub fn matches_server(&self, server_url: &str) -> bool {
        self.server_url == server_url
    }
}

/// File-backed credential store for one upstream.
#[derive(Debug, Clone)]
pub struct CredentialStore {
    state_dir: PathBuf,
    name: String,
}

impl CredentialStore {
    pub fn new(state_dir: &Path, name: &str) -> Self {
        Self {
            state_dir: state_dir.to_path_buf(),
            name: name.to_string(),
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    fn dir(&self) -> PathBuf {
        self.state_dir.join("upstreams")
    }

    pub fn path(&self) -> PathBuf {
        self.dir().join(format!("{}.json", self.name))
    }

    pub fn lock_path(&self) -> PathBuf {
        self.dir().join(format!("{}.lock", self.name))
    }

    fn ensure_dirs(&self) -> io::Result<()> {
        ensure_private_dir(&self.state_dir, true)?;
        ensure_private_dir(&self.dir(), true)
    }

    /// Acquire the cross-process lock for this upstream's credentials.
    pub async fn lock(&self) -> io::Result<FileLock> {
        self.ensure_dirs()?;
        FileLock::acquire(self.lock_path()).await
    }

    pub fn load(&self) -> io::Result<Option<UpstreamCredentials>> {
        match fs::read(self.path()) {
            Ok(raw) => serde_json::from_slice(&raw)
                .map(Some)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Load credentials for `server_url`, ignoring a grant stored for a different URL.
    pub fn load_for(&self, server_url: &str) -> io::Result<Option<UpstreamCredentials>> {
        Ok(self.load()?.filter(|c| c.matches_server(server_url)))
    }

    /// Atomically persist `creds`. Callers that read-modify-write must hold [`Self::lock`].
    pub fn save(&self, creds: &UpstreamCredentials) -> io::Result<()> {
        self.ensure_dirs()?;
        let mut c = creds.clone();
        c.version = STORE_VERSION;
        c.updated_at = now_unix();
        let mut body = serde_json::to_vec_pretty(&c)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        body.push(b'\n');
        write_atomic(&self.path(), &body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_with_private_permissions() {
        let root = std::env::temp_dir().join(format!(
            "mcp-mux-store-{}",
            crate::security::generate_token().unwrap()
        ));
        let store = CredentialStore::new(&root, "notion");
        assert!(store.load().unwrap().is_none());
        let mut creds = UpstreamCredentials::new("https://mcp.example.com/mcp");
        creds.tokens = Some(TokenSet {
            access_token: "a".into(),
            token_type: "Bearer".into(),
            refresh_token: Some("r".into()),
            expires_at: Some(10),
            obtained_at: 1,
            scope: None,
        });
        store.save(&creds).unwrap();
        let loaded = store.load().unwrap().unwrap();
        assert_eq!(loaded.tokens, creds.tokens);
        assert!(store
            .load_for("https://other.example.com/mcp")
            .unwrap()
            .is_none());
        #[cfg(unix)]
        {
            use crate::fsutil::mode_of;
            assert_eq!(mode_of(&root).unwrap(), 0o700);
            assert_eq!(mode_of(&root.join("upstreams")).unwrap(), 0o700);
            assert_eq!(mode_of(&store.path()).unwrap(), 0o600);
        }
        let _ = fs::remove_dir_all(&root);
    }
}
