use std::fmt;
use std::hint::black_box;
use std::io;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;

/// Header clients may use instead of `Authorization: Bearer <token>`.
pub const LOCAL_TOKEN_HEADER: &str = "x-mcp-mux-token";

/// Fill a buffer with OS randomness.
pub fn random_bytes<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|e| io::Error::other(format!("getrandom failed: {e}")))?;
    Ok(bytes)
}

/// Generate a cryptographically random 256-bit token encoded as 64 lowercase hex chars.
pub fn generate_token() -> io::Result<String> {
    Ok(hex_encode(&random_bytes::<32>()?))
}

/// Generate a random URL-safe (base64url, unpadded) string from `N` random bytes.
pub fn random_urlsafe<const N: usize>() -> io::Result<String> {
    Ok(URL_SAFE_NO_PAD.encode(random_bytes::<N>()?))
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Constant-time byte slice equality check.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    black_box(diff) == 0
}

/// Validate that a `Host` header strictly targets a loopback address (`localhost`, `127.0.0.1`,
/// or `[::1]`) with an optional valid port (`1..=65535`).
pub fn is_valid_loopback_host(host: &str) -> bool {
    let host = host.trim_matches([' ', '\t']);
    if host.is_empty() {
        return false;
    }

    if let Some(rest) = host.strip_prefix('[') {
        let Some((addr, after_bracket)) = rest.split_once(']') else {
            return false;
        };
        if addr != "::1" {
            return false;
        }
        if after_bracket.is_empty() {
            return true;
        }
        let Some(port_str) = after_bracket.strip_prefix(':') else {
            return false;
        };
        return is_valid_port(port_str);
    }

    let (name, port) = match host.split_once(':') {
        Some((n, p)) => {
            if p.contains(':') {
                return false;
            }
            (n, Some(p))
        }
        None => (host, None),
    };

    let valid_name = name.eq_ignore_ascii_case("localhost") || name == "127.0.0.1";
    if !valid_name {
        return false;
    }

    match port {
        Some(p) => is_valid_port(p),
        None => true,
    }
}

fn is_valid_port(port_str: &str) -> bool {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    matches!(port_str.parse::<u16>(), Ok(p) if p > 0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityError {
    MissingOrInvalidHost,
    OriginNotAllowed,
    Unauthorized,
}

impl SecurityError {
    pub fn status_code(&self) -> u16 {
        match self {
            SecurityError::MissingOrInvalidHost => 421,
            SecurityError::OriginNotAllowed => 403,
            SecurityError::Unauthorized => 401,
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            SecurityError::MissingOrInvalidHost => "invalid_host",
            SecurityError::OriginNotAllowed => "origin_not_allowed",
            SecurityError::Unauthorized => "unauthorized",
        }
    }

    pub fn message(&self) -> &'static str {
        match self {
            SecurityError::MissingOrInvalidHost => "non-loopback or missing Host header",
            SecurityError::OriginNotAllowed => "Origin header is not allowed",
            SecurityError::Unauthorized => "missing or invalid mcp-mux bearer token",
        }
    }
}

impl fmt::Display for SecurityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for SecurityError {}

/// Validate `Host`, `Origin`, and the local bearer token on an incoming request.
///
/// `headers` yields `(name, value)` pairs; values that are not valid UTF-8 should be passed as
/// `None` and are treated as invalid.
pub fn validate_request<'a, I>(
    expected_token: Option<&str>,
    headers: I,
) -> Result<(), SecurityError>
where
    I: IntoIterator<Item = (&'a str, Option<&'a str>)>,
{
    let mut host_value: Option<Option<&str>> = None;
    let mut saw_origin = false;
    let mut token_candidates: Vec<Option<&str>> = Vec::new();

    for (k, v) in headers {
        if k.eq_ignore_ascii_case("host") {
            if host_value.is_some() {
                return Err(SecurityError::MissingOrInvalidHost);
            }
            host_value = Some(v);
        } else if k.eq_ignore_ascii_case("origin") {
            saw_origin = true;
        } else if k.eq_ignore_ascii_case("authorization") {
            token_candidates
                .push(v.and_then(|raw| strip_bearer_prefix(raw.trim_matches([' ', '\t']))));
        } else if k.eq_ignore_ascii_case(LOCAL_TOKEN_HEADER) {
            token_candidates.push(v.map(|raw| raw.trim_matches([' ', '\t'])));
        }
    }

    // 1. Strict single loopback Host header.
    match host_value {
        Some(Some(h)) if is_valid_loopback_host(h) => {}
        _ => return Err(SecurityError::MissingOrInvalidHost),
    }

    // 2. Reject any request carrying an Origin header (blocks browser CSRF / DNS rebinding).
    if saw_origin {
        return Err(SecurityError::OriginNotAllowed);
    }

    // 3. Validate the bearer token when enabled. Every presented credential must match.
    let Some(expected) = expected_token else {
        return Ok(());
    };
    if token_candidates.is_empty() {
        return Err(SecurityError::Unauthorized);
    }
    for candidate in token_candidates {
        match candidate {
            Some(c) if !c.is_empty() && constant_time_eq(c.as_bytes(), expected.as_bytes()) => {}
            _ => return Err(SecurityError::Unauthorized),
        }
    }
    Ok(())
}

fn strip_bearer_prefix(value: &str) -> Option<&str> {
    let prefix = value.get(..6)?;
    if !prefix.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let rest = &value[6..];
    if rest.starts_with(' ') || rest.starts_with('\t') {
        Some(rest.trim_matches([' ', '\t']))
    } else {
        None
    }
}

/// Truncate and strip control characters from a message destined for logs or status output.
pub fn sanitize_message(msg: &str, max: usize) -> String {
    let mut out = String::with_capacity(msg.len().min(max));
    for ch in msg.chars() {
        if out.len() >= max {
            break;
        }
        out.push(if ch.is_control() { ' ' } else { ch });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers<'a>(pairs: &'a [(&'a str, &'a str)]) -> Vec<(&'a str, Option<&'a str>)> {
        pairs.iter().map(|(k, v)| (*k, Some(*v))).collect()
    }

    #[test]
    fn generates_distinct_tokens() {
        let a = generate_token().expect("token a");
        let b = generate_token().expect("token b");
        assert_eq!(a.len(), 64);
        assert_ne!(a, b);
        assert!(a.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')));
        let s = random_urlsafe::<32>().expect("urlsafe");
        assert_eq!(s.len(), 43);
        assert!(s
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'));
    }

    #[test]
    fn loopback_host_validation() {
        for valid in [
            "localhost",
            "LOCALHOST",
            "localhost:9444",
            "127.0.0.1",
            "127.0.0.1:9444",
            "[::1]",
            "[::1]:9444",
            " 127.0.0.1:1 ",
            "[::1]:65535",
        ] {
            assert!(is_valid_loopback_host(valid), "expected valid: {valid}");
        }
        for invalid in [
            "",
            "evil.com",
            "evil.com:9444",
            "localhost.evil.com",
            "127.0.0.1.evil.com",
            "127.0.0.2",
            "0.0.0.0:9444",
            "::1",
            "[::1]:",
            "[::1]:0",
            "[::1]:70000",
            "localhost:",
            "localhost:0",
            "localhost:+9444",
            "localhost:9444:9444",
            "[::2]:9444",
            "localhost.",
        ] {
            assert!(
                !is_valid_loopback_host(invalid),
                "expected rejected: {invalid}"
            );
        }
    }

    #[test]
    fn request_validation_enforces_host_origin_and_token() {
        let tok = "secret123";
        let host_only = [("Host", "127.0.0.1:9444")];
        assert_eq!(
            validate_request(Some(tok), headers(&host_only)),
            Err(SecurityError::Unauthorized)
        );
        assert_eq!(validate_request(None, headers(&host_only)), Ok(()));

        let bearer = [
            ("Host", "localhost:9444"),
            ("Authorization", "bearer secret123"),
        ];
        assert_eq!(validate_request(Some(tok), headers(&bearer)), Ok(()));

        let custom = [("Host", "[::1]:9444"), ("X-MCP-Mux-Token", "secret123")];
        assert_eq!(validate_request(Some(tok), headers(&custom)), Ok(()));

        let wrong = [("Host", "localhost"), ("Authorization", "Bearer nope")];
        assert_eq!(
            validate_request(Some(tok), headers(&wrong)),
            Err(SecurityError::Unauthorized)
        );

        let conflicting = [
            ("Host", "localhost"),
            ("Authorization", "Bearer secret123"),
            ("X-MCP-Mux-Token", "other"),
        ];
        assert_eq!(
            validate_request(Some(tok), headers(&conflicting)),
            Err(SecurityError::Unauthorized)
        );

        let basic = [("Host", "localhost"), ("Authorization", "Basic secret123")];
        assert_eq!(
            validate_request(Some(tok), headers(&basic)),
            Err(SecurityError::Unauthorized)
        );

        let origin = [
            ("Host", "127.0.0.1:9444"),
            ("Origin", "http://localhost:3000"),
            ("Authorization", "Bearer secret123"),
        ];
        assert_eq!(
            validate_request(Some(tok), headers(&origin)),
            Err(SecurityError::OriginNotAllowed)
        );

        let bad_host = [
            ("Host", "attacker.example:9444"),
            ("Authorization", "Bearer secret123"),
        ];
        assert_eq!(
            validate_request(Some(tok), headers(&bad_host)),
            Err(SecurityError::MissingOrInvalidHost)
        );

        let dup_host = [("Host", "127.0.0.1:9444"), ("Host", "localhost:9444")];
        assert_eq!(
            validate_request(None, headers(&dup_host)),
            Err(SecurityError::MissingOrInvalidHost)
        );

        let non_utf8 = vec![("Host", None)];
        assert_eq!(
            validate_request(None, non_utf8),
            Err(SecurityError::MissingOrInvalidHost)
        );
    }

    #[test]
    fn sanitizes_messages() {
        assert_eq!(sanitize_message("a\nb\tc", 100), "a b c");
        assert_eq!(sanitize_message("abcdef", 3), "abc");
    }
}
