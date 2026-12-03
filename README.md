# mcp-mux

A lightweight localhost OAuth proxy for remote Streamable HTTP MCP servers, written in Rust.

Remote MCP servers increasingly require OAuth, and every MCP client (CLI agents, IDEs, parallel workers) runs its own OAuth flow and keeps its own tokens. With several clients pointed at the same server you log in over and over, and when the server rotates refresh tokens the clients race each other: one spends the refresh token, the next one presents the now-dead token, gets `invalid_grant`, and asks you to log in again.

`mcp-mux` holds **one OAuth grant per remote server** and exposes each server on `http://127.0.0.1:9444/<name>/mcp`. Clients talk to the local endpoint with a static local token; `mcp-mux` injects the upstream access token, refreshes it on a single code path, and streams responses straight through.

## Features

- **One grant, many clients:** every local client shares the same upstream session credentials. Log in once per server with `mcp-mux login <name>`.
- **No refresh-token races:** refreshes run single-flight per upstream (an in-process mutex plus a cross-process file lock), so a rotating refresh token is spent exactly once even when dozens of requests hit a `401` at the same moment, or when `mcp-mux login`/`refresh` run in another process.
- **Proactive refresh:** tokens are refreshed 5–10 minutes (with jitter) before they expire, with exponential backoff on network errors and `5xx` responses.
- **Transparent `401` retry:** request bodies (up to 16 MiB) are buffered, so a request rejected with `401` is retried once after a refresh — or after picking up a token another request already rotated.
- **Terminal `invalid_grant` handling:** a rejected grant stops all refresh attempts for that upstream, marks it `needs_login` in `/mcp-mux/status`, and returns a clear error naming the fix. Other upstreams are unaffected.
- **Spec-following OAuth discovery:** RFC 9728 Protected Resource Metadata (from the `WWW-Authenticate` challenge, then path-specific and root well-known URLs), RFC 8414 / OpenID Connect authorization server metadata, RFC 7591 dynamic client registration (cached and reused, never re-registered on restart), Authorization Code + PKCE (`S256`) on a loopback callback, RFC 8707 resource indicators, and RFC 9207 issuer checks.
- **Streamable HTTP pass-through:** `POST`, `GET`, and `DELETE` are forwarded with `Mcp-Session-Id`, `MCP-Protocol-Version`, `Last-Event-ID`, `Accept`, and `Content-Type` preserved; `text/event-stream` responses are streamed chunk by chunk without buffering.
- **Static-credential upstreams too:** `auth = "headers"` fronts servers that use a fixed token (from the config, an environment variable, or a file); `auth = "none"` fronts open servers.
- **Hardened localhost listener:** binds `127.0.0.1` only, validates the `Host` header, rejects any request with an `Origin` header, and requires a local bearer token by default.

## Installation

Build from source with a stable Rust toolchain (1.85+):

```bash
cargo install --path .
```

This installs `mcp-mux` to `~/.cargo/bin/mcp-mux`.

## Quickstart

### 1. Configure upstreams

Create `~/.config/mcp-mux/config.toml` (mode `0600`; `mcp-mux` refuses a config file writable by other users):

```toml
# port = 9444

[upstreams.notion]
url = "https://mcp.notion.com/mcp"
```

### 2. Log in

```bash
mcp-mux login notion
```

This discovers the server's authorization server, registers `mcp-mux` as an OAuth client (once), opens your browser (use `--no-browser` to just print the URL), and stores the tokens.

### 3. Run the proxy

```bash
# Foreground (default; ideal for systemd)
mcp-mux

# Or detached
mcp-mux start --daemon
mcp-mux status
mcp-mux stop
```

### 4. Point clients at the local endpoint

Every client uses the same local URL and a static local token:

```bash
mcp-mux token   # prints the local bearer token (created on first use)
```

For example, in an `mcp.json`-style client config:

```json
{
  "mcpServers": {
    "notion": {
      "type": "http",
      "url": "http://127.0.0.1:9444/notion/mcp",
      "headers": { "Authorization": "Bearer <output of mcp-mux token>" }
    }
  }
}
```

The local token is stored at `$XDG_STATE_HOME/mcp-mux/token` (default `~/.local/state/mcp-mux/token`) and is stable across restarts, so static client configs keep working.

## Configuration

```toml
port = 9444                          # optional, default 9444
token_file = "~/.local/state/mcp-mux/token"  # optional
audit_log = "~/.local/state/mcp-mux/audit.jsonl"  # optional metadata-only log

# OAuth (default)
[upstreams.notion]
url = "https://mcp.notion.com/mcp"
# scopes = ["default"]               # default: the server's challenge or metadata
# client_name = "mcp-mux"            # sent during dynamic client registration
# callback_port = 53682              # fixed loopback redirect port
# client_id = "..."                  # pre-registered client (skips registration)
# client_secret = { env = "NOTION_CLIENT_SECRET" }

# Static credentials
[upstreams.internal]
url = "https://mcp.example.com/mcp"
auth = "headers"
headers = { Authorization = { env = "EXAMPLE_MCP_TOKEN", prefix = "Bearer " } }

# Static credentials read from a file
[upstreams.files]
url = "https://files.example.com/mcp"
auth = "headers"
headers = { Authorization = { file = "~/.secrets/files-token", prefix = "Token " } }

# No upstream auth
[upstreams.open]
url = "https://open.example.com/mcp"
auth = "none"
```

Upstream names may contain letters, digits, `-`, `_`, and `.`. Upstream URLs must use `https` (plain `http` is accepted only for loopback hosts).

## CLI Reference

```text
mcp-mux [start] [--port <PORT>] [--token-file <PATH> | --no-token] [--log <PATH>] [--daemon]
mcp-mux status  [--port <PORT>] [--json]
mcp-mux stop    [--port <PORT>]
mcp-mux login   <NAME> [--no-browser] [--timeout <SECS>]
mcp-mux logout  <NAME>
mcp-mux refresh <NAME>
mcp-mux token   [--token-file <PATH>] [--path]
```

All commands accept `--config <PATH>` and `--state-dir <DIR>`.

| Flag | Default | Description |
| --- | --- | --- |
| `-p, --port <PORT>` | config `port` or `9444` | Loopback port on `127.0.0.1` |
| `--token-file <PATH>` | `<state dir>/token` | Local bearer token file (created `0600` if missing) |
| `--no-token` | off | Explicitly disable local bearer token authentication |
| `--log <PATH>` | none | Append-only `0600` JSONL audit log |
| `--state-file <PATH>` | `$XDG_RUNTIME_DIR/mcp-mux/<port>.json` | Runtime state file used by `status`/`stop` |
| `-d, --daemon` | off | Detach into the background and exit once listening |

`login`, `logout`, and `refresh` coordinate with a running instance: `login` and `logout` ask it to reload the stored credentials, and `refresh` asks it to refresh (falling back to a locked local refresh when no instance is running).

## HTTP Endpoints

All endpoints enforce the loopback `Host`, reject any `Origin` header, and require the local token (`Authorization: Bearer <token>` or `X-MCP-Mux-Token: <token>`) unless `--no-token` is set.

- `POST|GET|DELETE /<name>/mcp` — Streamable HTTP pass-through to the configured upstream
- `GET /mcp-mux/status` — per-upstream auth state (`ready`, `expired`, `needs_login`, `static`), token expiry, refresh counts, and the last error; never tokens or secrets
- `POST /mcp-mux/upstreams/<name>/refresh` — force a serialized refresh
- `POST /mcp-mux/upstreams/<name>/reload` — re-read stored credentials

`mcp-mux` does not serve `/.well-known/oauth-protected-resource`, so clients never try to run their own OAuth flow against it. Upstream authentication failures are reported as `502` (needs login) or `503` (refresh temporarily failing) with a JSON body, never as a `401` with the upstream's `WWW-Authenticate` challenge.

## How refresh races are prevented

Each token change bumps a per-upstream generation counter. A proxied request remembers the generation of the token it sent. On a `401` it asks for a refresh *of that generation*:

1. Refreshes for an upstream run one at a time (in-process mutex).
2. If the generation has already moved on, another request rotated the token while this one was in flight: the request is retried with the new token, without contacting the token endpoint.
3. Otherwise `mcp-mux` takes an exclusive file lock, re-reads the credential file (another process may have rotated the token), and only then spends the refresh token, persisting the rotated one atomically before releasing the lock.

## Files

| Path | Contents |
| --- | --- |
| `~/.config/mcp-mux/config.toml` | Upstream configuration |
| `$XDG_STATE_HOME/mcp-mux/token` | Local bearer token (`0600`) |
| `$XDG_STATE_HOME/mcp-mux/upstreams/<name>.json` | Client registration and tokens (`0600`, written atomically) |
| `$XDG_STATE_HOME/mcp-mux/upstreams/<name>.lock` | Cross-process refresh lock |
| `$XDG_RUNTIME_DIR/mcp-mux/<port>.json` | Runtime state (pid, port, token file path; no secrets) |

`$XDG_STATE_HOME` defaults to `~/.local/state`. State directories are created `0700`.

## Systemd User Service

```ini
# ~/.config/systemd/user/mcp-mux.service
[Unit]
Description=Localhost OAuth proxy for remote MCP servers

[Service]
Type=simple
ExecStart=%h/.cargo/bin/mcp-mux --foreground
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
```

```bash
systemctl --user daemon-reload
systemctl --user enable --now mcp-mux.service
```

## Security Model

1. **Loopback-only listener:** always binds `127.0.0.1:<port>`.
2. **Strict `Host` allowlist:** only `localhost`, `127.0.0.1`, and `[::1]` (with an optional port) are accepted; anything else, or a duplicate `Host`, gets `421` to block DNS rebinding.
3. **`Origin` rejection:** any request carrying an `Origin` header gets `403`, so web pages cannot reach the proxy.
4. **Local bearer token by default:** a 256-bit token from OS randomness, compared in constant time. The client's local credentials are never forwarded upstream; only an allowlist of request headers is.
5. **Private files:** credentials, the token file, the runtime state file, and the audit log are created `0600` inside `0700` directories; credential writes are atomic (temp file, `fsync`, rename).
6. **Credentials stay with their server:** upstream redirects are followed only within the same origin, and OAuth endpoints must use `https` (except loopback).
7. **Metadata-only audit log:** `--log` records the timestamp, upstream, HTTP method, JSON-RPC method name, status, duration, and whether a retry happened — never params, bodies, headers, or tokens.

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

The integration tests run against an in-process mock OAuth authorization server and Streamable HTTP MCP server with strictly single-use refresh tokens.

## License

MIT — see [LICENSE](LICENSE).
