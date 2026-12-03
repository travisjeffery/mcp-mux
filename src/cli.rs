use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "mcp-mux",
    version,
    about = "Localhost OAuth proxy that lets many MCP clients share one grant per remote Streamable HTTP MCP server",
    subcommand_negates_reqs = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,

    #[command(flatten)]
    pub start: StartArgs,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the proxy (default when no subcommand is given).
    Start(StartArgs),
    /// Show the status of a running mcp-mux instance.
    Status(StatusArgs),
    /// Stop a running mcp-mux instance.
    Stop(StopArgs),
    /// Log in to an OAuth upstream in the browser and store its tokens.
    Login(LoginArgs),
    /// Forget the stored tokens for an upstream.
    Logout(UpstreamArgs),
    /// Force an immediate token refresh for an upstream.
    Refresh(UpstreamArgs),
    /// Print the local bearer token clients must send (creating it if needed).
    Token(TokenArgs),
}

#[derive(Debug, Clone, Default, Args)]
pub struct CommonArgs {
    /// Config file (default: $XDG_CONFIG_HOME/mcp-mux/config.toml).
    #[arg(long, value_name = "PATH", global = true)]
    pub config: Option<PathBuf>,

    /// State directory for credentials and the token file
    /// (default: $XDG_STATE_HOME/mcp-mux or ~/.local/state/mcp-mux).
    #[arg(long, value_name = "DIR", global = true)]
    pub state_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Args)]
pub struct StartArgs {
    #[command(flatten)]
    pub common: CommonArgs,

    /// Loopback TCP port (always bound to 127.0.0.1; default: config `port` or 9444).
    #[arg(short, long)]
    pub port: Option<u16>,

    /// Local bearer token file (default: <state dir>/token). Created with 0600 if missing.
    #[arg(long, value_name = "PATH", conflicts_with = "no_token")]
    pub token_file: Option<PathBuf>,

    /// Disable local bearer token authentication (not recommended).
    #[arg(long, conflicts_with = "token_file")]
    pub no_token: bool,

    /// Append-only 0600 JSONL audit log (metadata only; never params, headers, or tokens).
    #[arg(long, value_name = "PATH")]
    pub log: Option<PathBuf>,

    /// Override the runtime state file path.
    #[arg(long, value_name = "PATH")]
    pub state_file: Option<PathBuf>,

    /// Run in the foreground (default).
    #[arg(long, conflicts_with = "daemon")]
    pub foreground: bool,

    /// Start detached in the background and exit once ready.
    #[arg(
        short = 'd',
        long,
        visible_alias = "background",
        conflicts_with = "foreground"
    )]
    pub daemon: bool,
}

#[derive(Debug, Clone, Args)]
pub struct InstanceArgs {
    /// Port of the mcp-mux instance (default: config `port` or 9444).
    #[arg(short, long)]
    pub port: Option<u16>,

    /// Override the runtime state file path.
    #[arg(long, value_name = "PATH")]
    pub state_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Args)]
pub struct StatusArgs {
    #[command(flatten)]
    pub common: CommonArgs,

    #[command(flatten)]
    pub instance: InstanceArgs,

    /// Print the raw JSON status response.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct StopArgs {
    #[command(flatten)]
    pub common: CommonArgs,

    #[command(flatten)]
    pub instance: InstanceArgs,
}

#[derive(Debug, Clone, Args)]
pub struct UpstreamArgs {
    /// Upstream name from the config file.
    pub name: String,

    #[command(flatten)]
    pub common: CommonArgs,

    #[command(flatten)]
    pub instance: InstanceArgs,
}

#[derive(Debug, Clone, Args)]
pub struct LoginArgs {
    #[command(flatten)]
    pub upstream: UpstreamArgs,

    /// Print the authorization URL instead of opening a browser.
    #[arg(long)]
    pub no_browser: bool,

    /// Seconds to wait for the browser to complete the login.
    #[arg(long, default_value_t = 300)]
    pub timeout: u64,
}

#[derive(Debug, Clone, Args)]
pub struct TokenArgs {
    #[command(flatten)]
    pub common: CommonArgs,

    /// Token file to read or create (default: config `token_file` or <state dir>/token).
    #[arg(long, value_name = "PATH")]
    pub token_file: Option<PathBuf>,

    /// Print the token file path instead of the token.
    #[arg(long)]
    pub path: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_default_start() {
        let cli = Cli::try_parse_from(["mcp-mux", "--port", "9555", "--no-token"]).unwrap();
        assert!(cli.command.is_none());
        assert_eq!(cli.start.port, Some(9555));
        assert!(cli.start.no_token);

        let cli = Cli::try_parse_from(["mcp-mux", "start", "-d", "--config", "/x.toml"]).unwrap();
        match cli.command {
            Some(Command::Start(a)) => {
                assert!(a.daemon);
                assert_eq!(
                    a.common.config.as_deref(),
                    Some(std::path::Path::new("/x.toml"))
                );
            }
            other => panic!("expected start, got {other:?}"),
        }
    }

    #[test]
    fn rejects_conflicting_flags() {
        assert!(Cli::try_parse_from(["mcp-mux", "--token-file", "/t", "--no-token"]).is_err());
        assert!(Cli::try_parse_from(["mcp-mux", "--daemon", "--foreground"]).is_err());
        assert!(Cli::try_parse_from(["mcp-mux", "login"]).is_err());
    }

    #[test]
    fn parses_upstream_commands() {
        let cli = Cli::try_parse_from([
            "mcp-mux",
            "login",
            "notion",
            "--no-browser",
            "--timeout",
            "60",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Login(a)) => {
                assert_eq!(a.upstream.name, "notion");
                assert!(a.no_browser);
                assert_eq!(a.timeout, 60);
            }
            other => panic!("expected login, got {other:?}"),
        }
        for cmd in ["logout", "refresh"] {
            let cli = Cli::try_parse_from(["mcp-mux", cmd, "notion", "--port", "9555"]).unwrap();
            match cli.command {
                Some(Command::Logout(a)) | Some(Command::Refresh(a)) => {
                    assert_eq!(a.name, "notion");
                    assert_eq!(a.instance.port, Some(9555));
                }
                other => panic!("expected {cmd}, got {other:?}"),
            }
        }
        let cli = Cli::try_parse_from(["mcp-mux", "status", "--json"]).unwrap();
        assert!(matches!(cli.command, Some(Command::Status(a)) if a.json));
    }
}
