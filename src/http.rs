//! Minimal read-only HTTP layer, zero cargo dependencies.
//! http:// uses std TcpStream; https:// uses the system `curl` binary
//! (argument array, never a shell) because std has no TLS.
//! Only GET/HEAD/OPTIONS are ever issued; redirects are not followed.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::Command;
use std::time::Duration;

pub const MAX_BODY: usize = 1_048_576;

#[derive(Debug, Clone, Default)]
pub struct Response {
    pub status: u16, // 0 = transport failure
    pub headers: Vec<(String, String)>, // lower-cased names, duplicates kept
    pub body: String,
    pub error: String,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
    pub fn header_all(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Url {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path_query: String,
}

impl Url {
    pub fn parse(raw: &str) -> Result<Url, String> {
        if raw.chars().any(|c| c.is_control() || c == ' ') {
            return Err(format!("invalid URL: {raw}"));
        }
        let (scheme, rest) = raw
            .split_once("://")
            .ok_or_else(|| format!("URL must start with http:// or https://: {raw}"))?;
        let scheme = scheme.to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            return Err(format!(
                "refusing scheme {scheme:?}: only http/https targets are allowed"
            ));
        }
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        if authority.is_empty() || authority.contains('@') {
            return Err(format!("invalid host in URL: {raw}"));
        }
        let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
            // IPv6 literal [::1]:port
            let (h, tail) = stripped
                .split_once(']')
                .ok_or_else(|| format!("invalid IPv6 host: {raw}"))?;
            let p = if let Some(p) = tail.strip_prefix(':') {
                p.parse::<u16>().map_err(|_| format!("invalid port: {raw}"))?
            } else if tail.is_empty() {
                default_port(&scheme)
            } else {
                return Err(format!("invalid authority: {raw}"));
            };
            (h.to_string(), p)
        } else if let Some((h, p)) = authority.rsplit_once(':') {
            (
                h.to_string(),
                p.parse::<u16>().map_err(|_| format!("invalid port: {raw}"))?,
            )
        } else {
            (authority.to_string(), default_port(&scheme))
        };
        if host.is_empty()
            || !host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_'))
        {
            return Err(format!("invalid host in URL: {raw}"));
        }
        Ok(Url {
            scheme,
            host: host.to_ascii_lowercase(),
            port,
            path_query: if path.is_empty() { "/".into() } else { path.into() },
        })
    }
    pub fn is_https(&self) -> bool {
        self.scheme == "https"
    }
}

fn default_port(scheme: &str) -> u16 {
    if scheme == "https" { 443 } else { 80 }
}

pub type FetchResult = Response;

/// Issue one read-only request. `headers` are extra request headers.
pub fn fetch(
    url: &str,
    method: &str,
    headers: &[(String, String)],
    timeout_secs: u64,
    user_agent: &str,
) -> Response {
    let method = method.to_ascii_uppercase();
    if !matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS") {
        return Response {
            status: 0,
            error: format!("refusing method {method}: read-only tool"),
            ..Default::default()
        };
    }
    let parsed = match Url::parse(url) {
        Ok(u) => u,
        Err(e) => {
            return Response {
                status: 0,
                error: e,
                ..Default::default()
            }
        }
    };
    if parsed.is_https() {
        fetch_curl(url, &method, headers, timeout_secs, user_agent)
    } else {
        fetch_plain(&parsed, &method, headers, timeout_secs, user_agent)
    }
}

fn fetch_plain(
    url: &Url,
    method: &str,
    headers: &[(String, String)],
    timeout_secs: u64,
    user_agent: &str,
) -> Response {
    let timeout = Duration::from_secs(timeout_secs.max(1));
    let addr = format!("{}:{}", url.host, url.port);
    let mut stream = match TcpStream::connect(&addr) {
        Ok(s) => s,
        Err(e) => {
            return Response {
                status: 0,
                error: e.to_string(),
                ..Default::default()
            }
        }
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let host_hdr = if url.port == 80 {
        url.host.clone()
    } else {
        format!("{}:{}", url.host, url.port)
    };
    let mut req = format!(
        "{method} {} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: {user_agent}\r\nAccept: */*\r\nConnection: close\r\n",
        url.path_query
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    if let Err(e) = stream.write_all(req.as_bytes()) {
        return Response {
            status: 0,
            error: e.to_string(),
            ..Default::default()
        };
    }
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > MAX_BODY + 65536 {
                    break;
                }
            }
            Err(e) => {
                if raw.is_empty() {
                    return Response {
                        status: 0,
                        error: e.to_string(),
                        ..Default::default()
                    };
                }
                break;
            }
        }
    }
    parse_raw(&String::from_utf8_lossy(&raw))
}

fn fetch_curl(
    url: &str,
    method: &str,
    headers: &[(String, String)],
    timeout_secs: u64,
    user_agent: &str,
) -> Response {
    let mut cmd = Command::new("curl");
    cmd.args([
        "-sS",
        "-i",
        "--max-time",
        &timeout_secs.max(1).to_string(),
        "--max-filesize",
        &MAX_BODY.to_string(),
        "-A",
        user_agent,
    ]);
    if method == "HEAD" {
        cmd.arg("--head");
    } else {
        cmd.args(["-X", method]);
    }
    for (k, v) in headers {
        cmd.args(["-H", &format!("{k}: {v}")]);
    }
    cmd.arg("--").arg(url);
    match cmd.output() {
        Ok(out) => {
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            if text.trim().is_empty() {
                Response {
                    status: 0,
                    error: String::from_utf8_lossy(&out.stderr).trim().to_string(),
                    ..Default::default()
                }
            } else {
                parse_raw(&text)
            }
        }
        Err(e) => Response {
            status: 0,
            error: format!("https needs the system curl binary: {e}"),
            ..Default::default()
        },
    }
}

/// Parse a raw HTTP response (status line, headers, body). Handles the
/// last header block if curl printed interim 1xx blocks, and chunked bodies.
pub fn parse_raw(raw: &str) -> Response {
    let mut rest = raw;
    loop {
        let (head, body) = match rest.split_once("\r\n\r\n") {
            Some((h, b)) => (h, b),
            None => match rest.split_once("\n\n") {
                Some((h, b)) => (h, b),
                None => (rest, ""),
            },
        };
        let mut lines = head.lines();
        let status_line = lines.next().unwrap_or("");
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if (100..200).contains(&status) && !body.is_empty() {
            rest = body;
            continue;
        }
        let mut headers = Vec::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
            }
        }
        let chunked = headers.iter().any(|(k, v)| {
            k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked")
        });
        let mut body = if chunked {
            decode_chunked(body)
        } else {
            body.to_string()
        };
        if body.len() > MAX_BODY {
            body.truncate(MAX_BODY);
        }
        return Response {
            status,
            headers,
            body,
            error: String::new(),
        };
    }
}

fn decode_chunked(body: &str) -> String {
    let mut out = String::new();
    let mut rest = body;
    loop {
        let (size_line, after) = match rest.split_once("\r\n") {
            Some(x) => x,
            None => break,
        };
        let size = usize::from_str_radix(size_line.trim().split(';').next().unwrap_or("0"), 16)
            .unwrap_or(0);
        if size == 0 {
            break;
        }
        let take = size.min(after.len());
        out.push_str(&after[..take]);
        if out.len() > MAX_BODY {
            break;
        }
        rest = after.get(take + 2..).unwrap_or("");
        if rest.is_empty() {
            break;
        }
    }
    out
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub fn percent_encode(s: &str, keep_slash: bool) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        let c = b as char;
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~') || (keep_slash && c == '/')
        {
            out.push(c);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
