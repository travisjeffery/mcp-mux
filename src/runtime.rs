//! Runtime state file used by `mcp-mux status` and `mcp-mux stop` to find a running instance.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::fsutil::{ensure_private_dir, parent_dir, write_atomic};

/// Written atomically with `0600` permissions while the proxy runs. Holds no secrets: clients
/// read the local bearer token from `token_file`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuntimeState {
    pub pid: u32,
    pub port: u16,
    pub http_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_file: Option<PathBuf>,
}

pub fn write_state(path: &Path, state: &RuntimeState, enforce_dir_mode: bool) -> io::Result<()> {
    ensure_private_dir(parent_dir(path), enforce_dir_mode)?;
    let mut body = serde_json::to_vec_pretty(state)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    body.push(b'\n');
    write_atomic(path, &body)
}

pub fn read_state(path: &Path) -> io::Result<RuntimeState> {
    let raw = fs::read(path)?;
    serde_json::from_slice(&raw).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Remove the runtime state file only if it still belongs to `pid`.
pub fn remove_state_if_owned(path: &Path, pid: u32) {
    if let Ok(state) = read_state(path) {
        if state.pid == pid {
            let _ = fs::remove_file(path);
        }
    }
}

#[cfg(unix)]
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    // SAFETY: `kill(pid, 0)` only checks process existence/permission without sending a signal.
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc == 0 {
        return true;
    }
    io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(not(unix))]
pub fn is_pid_alive(_pid: u32) -> bool {
    false
}

/// Best-effort check on Linux whether `/proc/<pid>/cmdline` belongs to `mcp-mux`.
pub fn looks_like_mcp_mux_process(pid: u32) -> bool {
    if let Ok(bytes) = fs::read(format!("/proc/{pid}/cmdline")) {
        return String::from_utf8_lossy(&bytes).contains("mcp-mux");
    }
    !Path::new("/proc").exists()
}

#[cfg(unix)]
pub fn send_sigterm(pid: u32) -> io::Result<()> {
    if pid == 0 || pid > i32::MAX as u32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid pid {pid}"),
        ));
    }
    // SAFETY: `pid` is validated to be positive and within `pid_t` bounds.
    let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(unix))]
pub fn send_sigterm(_pid: u32) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "SIGTERM is only supported on Unix platforms",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_and_removes_owned_state() {
        let root = std::env::temp_dir().join(format!(
            "mcp-mux-runtime-{}",
            crate::security::generate_token().unwrap()
        ));
        let path = root.join("mcp-mux").join("9444.json");
        let st = RuntimeState {
            pid: 4242,
            port: 9444,
            http_url: "http://127.0.0.1:9444".into(),
            token_file: Some("/x/token".into()),
        };
        write_state(&path, &st, true).unwrap();
        assert_eq!(read_state(&path).unwrap(), st);
        #[cfg(unix)]
        assert_eq!(crate::fsutil::mode_of(&path).unwrap(), 0o600);
        remove_state_if_owned(&path, 1);
        assert!(path.exists());
        remove_state_if_owned(&path, 4242);
        assert!(!path.exists());
        let _ = fs::remove_dir_all(&root);
    }
}
