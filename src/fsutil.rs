//! Private-file helpers: `0700` directories, atomic `0600` writes, and advisory file locks.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::security;

/// Resolve `$XDG_STATE_HOME/mcp-mux`, falling back to `~/.local/state/mcp-mux`.
pub fn default_state_dir() -> io::Result<PathBuf> {
    xdg_dir("XDG_STATE_HOME", &[".local", "state"]).map(|d| d.join("mcp-mux"))
}

/// Resolve `$XDG_CONFIG_HOME/mcp-mux/config.toml`, falling back to `~/.config/mcp-mux/config.toml`.
pub fn default_config_path() -> io::Result<PathBuf> {
    xdg_dir("XDG_CONFIG_HOME", &[".config"]).map(|d| d.join("mcp-mux").join("config.toml"))
}

/// Resolve the runtime state file `$XDG_RUNTIME_DIR/mcp-mux/<port>.json`, falling back to
/// `~/.cache/mcp-mux/<port>.json`.
pub fn default_runtime_path(port: u16) -> io::Result<PathBuf> {
    let base = match non_empty_env("XDG_RUNTIME_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => home_dir()?.join(".cache"),
    };
    Ok(base.join("mcp-mux").join(format!("{port}.json")))
}

fn xdg_dir(var: &str, home_fallback: &[&str]) -> io::Result<PathBuf> {
    if let Some(dir) = non_empty_env(var) {
        let p = PathBuf::from(dir);
        if p.is_absolute() {
            return Ok(p);
        }
    }
    let mut p = home_dir()?;
    for seg in home_fallback {
        p.push(seg);
    }
    Ok(p)
}

fn home_dir() -> io::Result<PathBuf> {
    non_empty_env("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "HOME is not set"))
}

fn non_empty_env(var: &str) -> Option<std::ffi::OsString> {
    std::env::var_os(var).filter(|v| !v.is_empty())
}

pub fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// Create `dir` (recursively) with `0700` permissions. When `enforce_mode` is true an existing
/// directory is also tightened to `0700`; never pass true for shared directories.
pub fn ensure_private_dir(dir: &Path, enforce_mode: bool) -> io::Result<()> {
    let existed = dir.exists();
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        if !existed {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        } else if enforce_mode {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = enforce_mode;
        if !existed {
            fs::create_dir_all(dir)?;
        }
    }
    Ok(())
}

/// Atomically replace `path` with `body`: write a `0600` temp file in the same directory,
/// `fsync` it, rename it over the target, then `fsync` the directory.
pub fn write_atomic(path: &Path, body: &[u8]) -> io::Result<()> {
    let parent = parent_dir(path);
    let suffix = security::hex_encode(&security::random_bytes::<8>()?);
    let file_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("file");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{suffix}", std::process::id()));

    let write_res = (|| -> io::Result<()> {
        let mut f = private_options()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        f.write_all(body)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    #[cfg(unix)]
    {
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

/// Open options that create files with `0600` permissions on Unix.
pub fn private_options() -> OpenOptions {
    let mut opts = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts
}

/// Return the permission bits of `path` (Unix only).
#[cfg(unix)]
pub fn mode_of(path: &Path) -> io::Result<u32> {
    use std::os::unix::fs::PermissionsExt;
    Ok(fs::metadata(path)?.permissions().mode() & 0o777)
}

/// Load the local bearer token from `path`, creating it (`0600`, 256-bit random) when missing.
/// The token is stable across restarts so static client configs keep working.
pub fn load_or_create_token(path: &Path, enforce_parent_mode: bool) -> io::Result<String> {
    match fs::read_to_string(path) {
        Ok(raw) => {
            let tok = raw.trim().to_string();
            if tok.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("token file {} is empty", path.display()),
                ));
            }
            #[cfg(unix)]
            {
                if mode_of(path)? & 0o077 != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "token file {} is accessible by other users; run `chmod 600` on it",
                            path.display()
                        ),
                    ));
                }
            }
            Ok(tok)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            ensure_private_dir(parent_dir(path), enforce_parent_mode)?;
            let tok = security::generate_token()?;
            let body = format!("{tok}\n");
            // create_new so two racing starters never overwrite each other's token.
            match private_options().write(true).create_new(true).open(path) {
                Ok(mut f) => {
                    f.write_all(body.as_bytes())?;
                    f.sync_all()?;
                    Ok(tok)
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    load_or_create_token(path, enforce_parent_mode)
                }
                Err(e) => Err(e),
            }
        }
        Err(e) => Err(e),
    }
}

/// An exclusive advisory lock (`flock`) held until dropped. Serializes credential refreshes across
/// processes (the daemon, `mcp-mux login`, `mcp-mux refresh`) so a rotating refresh token is
/// never spent twice.
#[derive(Debug)]
pub struct FileLock {
    _file: File,
}

impl FileLock {
    /// Block until the exclusive lock on `path` is acquired (creating the lock file if needed).
    pub fn acquire_blocking(path: &Path) -> io::Result<FileLock> {
        let file = private_options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            loop {
                // SAFETY: `file` owns a valid open descriptor for the duration of the call.
                let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
                if rc == 0 {
                    break;
                }
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::Interrupted {
                    return Err(err);
                }
            }
        }
        Ok(FileLock { _file: file })
    }

    /// Acquire the lock without blocking the async runtime.
    pub async fn acquire(path: PathBuf) -> io::Result<FileLock> {
        tokio::task::spawn_blocking(move || FileLock::acquire_blocking(&path))
            .await
            .map_err(|e| io::Error::other(format!("lock task failed: {e}")))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "mcp-mux-{label}-{}",
            security::generate_token().unwrap_or_default()
        ))
    }

    #[test]
    fn atomic_write_is_private_and_replaces() {
        let root = scratch("fsutil");
        let dir = root.join("mcp-mux");
        ensure_private_dir(&dir, true).unwrap();
        let path = dir.join("x.json");
        write_atomic(&path, b"one").unwrap();
        write_atomic(&path, b"two").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"two");
        #[cfg(unix)]
        {
            assert_eq!(mode_of(&dir).unwrap(), 0o700);
            assert_eq!(mode_of(&path).unwrap(), 0o600);
        }
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn token_file_is_stable_and_private() {
        let root = scratch("token");
        let path = root.join("mcp-mux").join("token");
        let a = load_or_create_token(&path, true).unwrap();
        let b = load_or_create_token(&path, true).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(mode_of(&path).unwrap(), 0o600);
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(load_or_create_token(&path, true).is_err());
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn file_lock_is_exclusive() {
        let root = scratch("lock");
        fs::create_dir_all(&root).unwrap();
        let path = root.join("a.lock");
        let held = FileLock::acquire_blocking(&path).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let p2 = path.clone();
        let t = std::thread::spawn(move || {
            let _l = FileLock::acquire_blocking(&p2).unwrap();
            tx.send(()).unwrap();
        });
        assert!(rx
            .recv_timeout(std::time::Duration::from_millis(200))
            .is_err());
        drop(held);
        assert!(rx.recv_timeout(std::time::Duration::from_secs(5)).is_ok());
        t.join().unwrap();
        let _ = fs::remove_dir_all(&root);
    }
}
