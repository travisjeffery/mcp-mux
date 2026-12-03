//! mcp-mux: a localhost OAuth proxy that lets many MCP clients share one grant per remote
//! Streamable HTTP MCP server.

pub mod audit;
pub mod auth;
pub mod cli;
pub mod config;
pub mod discovery;
pub mod fsutil;
pub mod login;
pub mod oauth;
pub mod proxy;
pub mod runtime;
pub mod security;
pub mod store;

/// MCP protocol revision sent on mcp-mux's own discovery requests.
pub const MCP_PROTOCOL_VERSION: &str = "2025-06-18";
