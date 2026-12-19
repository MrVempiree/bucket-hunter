//! bucket-hunter (Rust edition) — cloud storage exposure checker for
//! Amazon S3, Google Cloud Storage and Azure Blob Storage.
//! Anonymous, read-only HEAD/GET probes only; write access is never
//! probed, only inferred from ACL/IAM/public-access hints.

pub mod http;

use http::{fetch, json_escape, percent_encode, Response};

pub const VERSION: &str = "0.1.0";
pub const USER_AGENT: &str = "bucket-hunter/0.1.0 (authorised security testing)";
pub const FIX_PRIVATE: &str = "Remove public access: block public access at account/project level, remove AllUsers/allUsers grants and public bucket/container policies, and serve objects through signed URLs or your application instead.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}
impl Severity {
    pub fn rank(self) -> u8 {
        self as u8
    }
    pub fn name(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
    pub fn parse(s: &str) -> Option<Severity> {
        match s.trim().to_ascii_lowercase().as_str() {
            "info" => Some(Severity::Info),
            "low" => Some(Severity::Low),
            "medium" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            "critical" => Some(Severity::Critical),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    NotFound,
    ExistsPrivate,
    PublicListing,
    PublicRead,
    Exists,
    Unknown,
}
impl State {
    pub fn name(self) -> &'static str {
        match self {
            State::NotFound => "not_found",
            State::ExistsPrivate => "exists_private",
            State::PublicListing => "public_listing",
            State::PublicRead => "public_read",
            State::Exists => "exists",
            State::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub id: &'static str,
    pub title: String,
    pub severity: Severity,
    pub evidence: String,
    pub fix: String,
}

#[derive(Debug, Clone)]
pub struct BucketResult {
    pub provider: String,
    pub name: String,
    pub state: State,
    pub findings: Vec<Finding>,
    pub object_keys: Vec<String>,
    pub notes: Vec<String>,
}
impl BucketResult {
    fn new(provider: &str, name: &str) -> Self {
        BucketResult {
            provider: provider.into(),
            name: name.into(),
            state: State::Unknown,
            findings: vec![],
            object_keys: vec![],
            notes: vec![],
        }
    }
    pub fn max_severity(&self) -> Severity {
        self.findings
            .iter()
            .map(|f| f.severity)
            .max()
            .unwrap_or(Severity::Info)
    }
}

/// (url, method) -> Response; tests stub this offline.
pub type FetchFn<'a> = dyn Fn(&str, &str) -> Response + 'a;

pub fn real_fetch(timeout_secs: u64) -> impl Fn(&str, &str) -> Response {
    move |url, method| fetch(url, method, &[], timeout_secs, USER_AGENT)
}

// ---------- name validation (prevents URL/host injection) ----------

pub fn valid_bucket_name(name: &str) -> bool {
    (3..=63).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '.'))
        && name.chars().next().map(|c| c.is_ascii_alphanumeric()).unwrap_or(false)
        && name.chars().last().map(|c| c.is_ascii_alphanumeric()).unwrap_or(false)
        && !name.contains("..")
}
pub fn valid_account_name(name: &str) -> bool {
    (3..=24).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

// ---------- tiny parsers (string-based, no XML/JSON crates) ----------

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Text of first <tag>...</tag>, namespace-tolerant.
pub fn xml_tag(body: &str, tag: &str) -> Option<String> {
    let mut search = body;
    loop {
        let lt = search.find('<')?;
        let rest = &search[lt + 1..];
        let gt = rest.find('>')?;
        let name = rest[..gt].trim().trim_end_matches('/');
        let local = name.rsplit(':').next().unwrap_or(name);
        if local == tag && !name.starts_with('/') {
            let after = &rest[gt + 1..];
            // find matching close (allow namespace prefix)
            let close = format!("</{name}>");
            if let Some(end) = after.find(&close) {
                return Some(xml_unescape(after[..end].trim()));
            }
            // generic close scan
            let mut s = after;
            loop {
                let i = s.find("</")?;
                let tail = &s[i + 2..];
                let j = tail.find('>')?;
                let cname = &tail[..j];
                if cname.rsplit(':').next() == Some(tag) {
                    return Some(xml_unescape(s[..i].trim()));
                }
                s = &tail[j + 1..];
            }
        }
        search = &rest[gt + 1..];
    }
}

pub fn xml_error_code(body: &str) -> String {
    xml_tag(body, "Code").unwrap_or_default()
}

fn xml_all_tags(body: &str, tag: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = body;
    while let Some(v) = xml_tag(rest, tag) {
        out.push(v);
        // advance past this occurrence's closing tag
        match rest.find(&format!("</{tag}>")) {
            Some(i) => rest = &rest[i + tag.len() + 3..],
            None => break,
        }
        if out.len() >= 1000 {
            break;
        }
    }
    out
}

pub fn is_s3_listing(body: &str) -> bool {
    body.contains("ListBucketResult")
}
pub fn parse_s3_listing(body: &str) -> Vec<String> {
    if !is_s3_listing(body) {
        return vec![];
    }
    xml_all_tags(body, "Key")
}
pub fn is_azure_listing(body: &str) -> bool {
    body.contains("EnumerationResults")
}
pub fn parse_azure_listing(body: &str) -> Vec<String> {
    if !is_azure_listing(body) {
        return vec![];
    }
    xml_all_tags(body, "Name")
}
pub fn acl_grants_public(body: &str) -> bool {
    body.contains("AllUsers") || body.contains("allUsers")
}
pub fn iam_grants_public(body: &str) -> Vec<String> {
    ["allUsers", "allAuthenticatedUsers"]
        .iter()
        .filter(|p| body.contains(&format!("\"{p}\"")))
        .map(|s| s.to_string())
        .collect()
}
/// Object names from a GCS JSON storage#objects body, None if not one.
pub fn gcs_json_listing(body: &str) -> Option<Vec<String>> {
    if !body.contains("\"storage#objects\"") {
        return None;
    }
    let mut names = Vec::new();
    let mut rest = body;
    while let Some(i) = rest.find("\"name\"") {
        let after = &rest[i + 6..];
        let Some(colon) = after.find(':') else { break };
        let after = after[colon + 1..].trim_start();
        if let Some(stripped) = after.strip_prefix('"') {
            if let Some(end) = stripped.find('"') {
                names.push(stripped[..end].to_string());
                rest = &stripped[end + 1..];
                continue;
            }
        }
        break;
    }
    Some(names)
}

// ---------- shared finding builders ----------

fn finding(id: &'static str, title: String, severity: Severity, evidence: String, fix: &str) -> Finding {
    Finding { id, title, severity, evidence, fix: fix.into() }
}
fn public_listing(label: &str, evidence: String) -> Finding {
    finding("public-listing", format!("{label} allows anonymous listing"), Severity::High, evidence, FIX_PRIVATE)
}
fn public_read(label: &str, evidence: String) -> Finding {
    finding("public-read", format!("{label} allows anonymous object read"), Severity::Medium, evidence, FIX_PRIVATE)
}
fn public_acl(evidence: String) -> Finding {
    finding("public-acl", "ACL/policy is readable anonymously and grants public access".into(), Severity::Medium, evidence, FIX_PRIVATE)
}
fn exists_private(label: &str, evidence: String) -> Finding {
    finding("exists-private", format!("{label} exists and appears private"), Severity::Info, evidence, "No action needed; keep public access blocked and re-check after policy changes.")
}
fn not_found(label: &str, evidence: String) -> Finding {
    finding("not-found", format!("{label} not found"), Severity::Info, evidence, "No action needed. Note: an unclaimed name may be registrable by someone else.")
}
fn unknown(evidence: String) -> Finding {
    finding("unknown", "Could not determine exposure state".into(), Severity::Low, evidence, "Re-run with network access to the provider, or check the bucket policy in the cloud console.")
}

fn object_check(
    result: &mut BucketResult,
    label: &str,
    base: &str,
    object_path: Option<&str>,
    fetch_fn: &FetchFn,
    hide_which: bool,
) {
    let Some(path) = object_path else { return };
    let encoded = percent_encode(path.trim_start_matches('/'), true);
    let url = format!("{base}/{encoded}");
    let obj = fetch_fn(&url, "HEAD");
    if obj.status == 200 {
        if result.state == State::ExistsPrivate {
            result.state = State::PublicRead;
        }
        result
            .findings
            .push(public_read(label, format!("HEAD {url} -> 200 (anonymous read)")));
    } else if obj.status == 403 && hide_which {
        result.notes.push(format!(
            "Object {path:?}: 403 (private or absent; provider hides which)."
        ));
    } else if matches!(obj.status, 403 | 404) {
        result
            .notes
            .push(format!("Object {path:?}: {} (not anonymously readable).", obj.status));
    }
}

// ---------- providers ----------

pub fn check_s3(
    bucket: &str,
    region: Option<&str>,
    object_path: Option<&str>,
    fetch_fn: &FetchFn,
) -> BucketResult {
    let label = "S3 bucket";
    let mut result = BucketResult::new("s3", bucket);
    let base = match region {
        Some(r) => format!("https://{bucket}.s3.{r}.amazonaws.com"),
        None => format!("https://{bucket}.s3.amazonaws.com"),
    };
    let listing = fetch_fn(&format!("{base}/"), "GET");
    if listing.status == 0 {
        result.findings.push(unknown(format!("GET {base}/ failed: {}", listing.error)));
        return result;
    }
    let code = xml_error_code(&listing.body);
    if listing.status == 404 || code == "NoSuchBucket" {
        result.state = State::NotFound;
        result.findings.push(not_found(label, format!("GET {base}/ -> 404 {}", if code.is_empty() { "NoSuchBucket" } else { &code })));
        return result;
    }
    if listing.status == 200 && is_s3_listing(&listing.body) {
        let keys = parse_s3_listing(&listing.body);
        result.state = State::PublicListing;
        result.object_keys = keys.iter().take(10).cloned().collect();
        result.findings.push(public_listing(
            label,
            format!(
                "GET {base}/ -> 200 ListBucketResult, {} key(s) visible{}",
                keys.len(),
                keys.first().map(|k| format!(", e.g. {k}")).unwrap_or_else(|| " (empty bucket)".into())
            ),
        ));
    } else if matches!(listing.status, 301 | 307)
        || matches!(code.as_str(), "PermanentRedirect" | "TemporaryRedirect")
    {
        let hint = listing.header("x-amz-bucket-region").unwrap_or("");
        result.state = State::Exists;
        result.notes.push(if hint.is_empty() {
            "Bucket exists in another region; re-run with --region <region>".into()
        } else {
            format!("Bucket exists in another region ({hint}); re-run with --region {hint}")
        });
        result.findings.push(exists_private(label, format!("GET {base}/ -> {} {}", listing.status, if code.is_empty() { "redirect" } else { &code })));
    } else if listing.status == 403 || code == "AccessDenied" {
        result.state = State::ExistsPrivate;
        result.findings.push(exists_private(label, format!("GET {base}/ -> 403 {}", if code.is_empty() { "AccessDenied" } else { &code })));
    } else {
        result.findings.push(unknown(format!("GET {base}/ -> {} {code}", listing.status).trim().into()));
        return result;
    }
    let acl = fetch_fn(&format!("{base}/?acl"), "GET");
    if acl.status == 200 && acl_grants_public(&acl.body) {
        result.findings.push(public_acl(format!(
            "GET {base}/?acl -> 200 and grants AllUsers (read-only check; no write attempted)"
        )));
    } else if acl.status == 200 {
        result.notes.push("Bucket ACL is anonymously readable (no AllUsers grant seen).".into());
    }
    object_check(&mut result, label, &base, object_path, fetch_fn, true);
    result
}

pub fn check_gcs(bucket: &str, object_path: Option<&str>, fetch_fn: &FetchFn) -> BucketResult {
    let label = "GCS bucket";
    let api = "https://storage.googleapis.com";
    let mut result = BucketResult::new("gcs", bucket);
    let quoted = percent_encode(bucket, false);
    let listing = fetch_fn(&format!("{api}/{quoted}"), "GET");
    if listing.status == 0 {
        result.findings.push(unknown(format!("GET {api}/{quoted} failed: {}", listing.error)));
        return result;
    }
    let code = xml_error_code(&listing.body);
    if listing.status == 404 || code == "NoSuchBucket" {
        result.state = State::NotFound;
        result.findings.push(not_found(label, format!("GET {api}/{quoted} -> 404 {}", if code.is_empty() { "NoSuchBucket" } else { &code })));
        return result;
    }
    if listing.status == 200 && is_s3_listing(&listing.body) {
        let keys = parse_s3_listing(&listing.body);
        result.state = State::PublicListing;
        result.object_keys = keys.iter().take(10).cloned().collect();
        result.findings.push(public_listing(
            label,
            format!(
                "GET {api}/{quoted} -> 200 ListBucketResult, {} object(s) visible{}",
                keys.len(),
                keys.first().map(|k| format!(", e.g. {k}")).unwrap_or_else(|| " (empty bucket)".into())
            ),
        ));
    } else if listing.status == 403 {
        result.state = State::ExistsPrivate;
        result.findings.push(exists_private(label, format!("GET {api}/{quoted} -> 403 {}", if code.is_empty() { "AccessDenied" } else { &code })));
    } else {
        let json = fetch_fn(&format!("{api}/storage/v1/b/{quoted}/o"), "GET");
        match (json.status, gcs_json_listing(&json.body)) {
            (200, Some(keys)) => {
                result.state = State::PublicListing;
                result.object_keys = keys.iter().take(10).cloned().collect();
                result.findings.push(public_listing(
                    label,
                    format!("GET {api}/storage/v1/b/{quoted}/o -> 200, {} object(s) visible", keys.len()),
                ));
            }
            (404, _) => {
                result.state = State::NotFound;
                result.findings.push(not_found(label, format!("GET {api}/storage/v1/b/{quoted}/o -> 404")));
                return result;
            }
            (403, _) => {
                result.state = State::ExistsPrivate;
                result.findings.push(exists_private(label, format!("GET {api}/storage/v1/b/{quoted}/o -> 403")));
            }
            _ => {
                result.findings.push(unknown(format!(
                    "XML listing -> {}, JSON listing -> {}",
                    listing.status, json.status
                )));
                return result;
            }
        }
    }
    let iam = fetch_fn(&format!("{api}/storage/v1/b/{quoted}/iam"), "GET");
    if iam.status == 200 {
        let principals = iam_grants_public(&iam.body);
        if !principals.is_empty() {
            result.findings.push(public_acl(format!(
                "GET {api}/storage/v1/b/{quoted}/iam -> 200, grants {} (read-only check; no write attempted)",
                principals.join(", ")
            )));
        }
    }
    object_check(&mut result, label, &format!("{api}/{quoted}"), object_path, fetch_fn, false);
    result
}

pub fn check_azure(
    container: &str,
    account: &str,
    object_path: Option<&str>,
    fetch_fn: &FetchFn,
) -> BucketResult {
    let label = "Azure Blob container";
    let mut result = BucketResult::new("azure", &format!("{account}/{container}"));
    let base = format!(
        "https://{account}.blob.core.windows.net/{}",
        percent_encode(container, false)
    );
    let list_url = format!("{base}?restype=container&comp=list");
    let listing = fetch_fn(&list_url, "GET");
    if listing.status == 0 {
        result.findings.push(unknown(format!("GET {list_url} failed: {}", listing.error)));
        return result;
    }
    let code = xml_error_code(&listing.body);
    if listing.status == 404
        || matches!(code.as_str(), "ContainerNotFound" | "AccountNotFound" | "BlobNotFound")
    {
        result.state = State::NotFound;
        result.findings.push(not_found(label, format!("GET {list_url} -> 404 {}", if code.is_empty() { "ContainerNotFound" } else { &code })));
        return result;
    }
    if listing.status == 200 && is_azure_listing(&listing.body) {
        let names = parse_azure_listing(&listing.body);
        result.state = State::PublicListing;
        result.object_keys = names.iter().take(10).cloned().collect();
        result.findings.push(public_listing(
            label,
            format!(
                "GET {list_url} -> 200 EnumerationResults, {} blob(s) visible{}",
                names.len(),
                names.first().map(|k| format!(", e.g. {k}")).unwrap_or_else(|| " (empty container)".into())
            ),
        ));
    } else if listing.status == 403
        || matches!(
            code.as_str(),
            "PublicAccessNotPermitted" | "AuthorizationPermissionMismatch" | "AuthenticationFailed"
        )
    {
        result.state = State::ExistsPrivate;
        result.findings.push(exists_private(label, format!("GET {list_url} -> 403 {}", if code.is_empty() { "PublicAccessNotPermitted" } else { &code })));
    } else if listing.status == 409 {
        result.state = State::ExistsPrivate;
        result.findings.push(exists_private(label, format!("GET {list_url} -> 409 {code}").trim().into()));
    } else {
        result.findings.push(unknown(format!("GET {list_url} -> {} {code}", listing.status).trim().into()));
        return result;
    }
    let acl = fetch_fn(&format!("{base}?restype=container&comp=acl"), "GET");
    let access = acl
        .header("x-ms-blob-public-access")
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if access == "container" {
        result.findings.push(finding(
            "public-access-container",
            "Container public access level is 'container' (list + read)".into(),
            Severity::High,
            format!("GET {base}?restype=container&comp=acl -> x-ms-blob-public-access: container (read-only check; no write attempted)"),
            FIX_PRIVATE,
        ));
    } else if access == "blob" {
        result.findings.push(finding(
            "public-access-blob",
            "Container public access level is 'blob' (read if name known)".into(),
            Severity::Medium,
            format!("GET {base}?restype=container&comp=acl -> x-ms-blob-public-access: blob (read-only check; no write attempted)"),
            FIX_PRIVATE,
        ));
    }
    object_check(&mut result, label, &base, object_path, fetch_fn, false);
    result
}

// ---------- reports ----------

pub fn render_text(results: &[BucketResult]) -> String {
    let mut out = format!("bucket-hunter {VERSION} — cloud storage exposure check\n\n");
    for r in results {
        out.push_str(&format!(
            "{}  {}  —  state: {}\n",
            r.provider.to_uppercase(),
            r.name,
            r.state.name()
        ));
        for f in &r.findings {
            out.push_str(&format!(
                "  [{:<8}] {}\n             evidence: {}\n             fix:      {}\n",
                f.severity.name().to_uppercase(),
                f.title,
                f.evidence,
                f.fix
            ));
        }
        if !r.object_keys.is_empty() {
            out.push_str(&format!("  sample keys: {}\n", r.object_keys.join(", ")));
        }
        for n in &r.notes {
            out.push_str(&format!("  note: {n}\n"));
        }
        out.push('\n');
    }
    let flagged = results
        .iter()
        .filter(|r| r.max_severity().rank() >= Severity::Medium.rank())
        .count();
    let worst = results
        .iter()
        .map(|r| r.max_severity())
        .max()
        .unwrap_or(Severity::Info);
    out.push_str(&format!(
        "Summary: {} target(s) checked, {} with medium-or-higher findings, worst severity: {}\n",
        results.len(),
        flagged,
        worst.name()
    ));
    out
}

pub fn render_json(results: &[BucketResult]) -> String {
    let items: Vec<String> = results
        .iter()
        .map(|r| {
            let findings: Vec<String> = r
                .findings
                .iter()
                .map(|f| {
                    format!(
                        "{{\"id\":\"{}\",\"title\":\"{}\",\"severity\":\"{}\",\"evidence\":\"{}\",\"fix\":\"{}\"}}",
                        f.id,
                        json_escape(&f.title),
                        f.severity.name(),
                        json_escape(&f.evidence),
                        json_escape(&f.fix)
                    )
                })
                .collect();
            let keys: Vec<String> = r
                .object_keys
                .iter()
                .map(|k| format!("\"{}\"", json_escape(k)))
                .collect();
            let notes: Vec<String> = r
                .notes
                .iter()
                .map(|n| format!("\"{}\"", json_escape(n)))
                .collect();
            format!(
                "{{\"provider\":\"{}\",\"name\":\"{}\",\"state\":\"{}\",\"max_severity\":\"{}\",\"findings\":[{}],\"object_keys_sample\":[{}],\"notes\":[{}]}}",
                json_escape(&r.provider),
                json_escape(&r.name),
                r.state.name(),
                r.max_severity().name(),
                findings.join(","),
                keys.join(","),
                notes.join(",")
            )
        })
        .collect();
    format!("[{}]", items.join(","))
}
