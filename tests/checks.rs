use bucket_hunter::http::Response;
use bucket_hunter::*;

fn resp(status: u16, body: &str) -> Response {
    Response { status, body: body.into(), ..Default::default() }
}
fn resp_h(status: u16, body: &str, headers: &[(&str, &str)]) -> Response {
    Response {
        status,
        body: body.into(),
        headers: headers.iter().map(|(k, v)| (k.to_ascii_lowercase(), v.to_string())).collect(),
        error: String::new(),
    }
}

const S3_LISTING: &str = "<?xml version=\"1.0\"?><ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>b</Name><Contents><Key>backups/db.sql</Key></Contents><Contents><Key>public/logo.png</Key></Contents></ListBucketResult>";
const S3_DENIED: &str = "<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>";
const S3_NOT_FOUND: &str = "<Error><Code>NoSuchBucket</Code><Message>no</Message></Error>";
const AZURE_LISTING: &str = "<EnumerationResults><Blobs><Blob><Name>a.txt</Name></Blob><Blob><Name>b.txt</Name></Blob></Blobs></EnumerationResults>";

#[test]
fn s3_public_listing_high() {
    let fetch = |url: &str, _m: &str| {
        if url.contains("?acl") { resp(403, S3_DENIED) } else { resp(200, S3_LISTING) }
    };
    let r = check_s3("example-public-backups", None, None, &fetch);
    assert_eq!(r.state, State::PublicListing);
    assert_eq!(r.max_severity(), Severity::High);
    assert_eq!(r.object_keys, vec!["backups/db.sql", "public/logo.png"]);
}

#[test]
fn s3_private_and_not_found() {
    let fetch = |_u: &str, _m: &str| resp(403, S3_DENIED);
    let r = check_s3("private-bucket", None, None, &fetch);
    assert_eq!(r.state, State::ExistsPrivate);
    let fetch = |_u: &str, _m: &str| resp(404, S3_NOT_FOUND);
    let r = check_s3("missing-bucket", None, None, &fetch);
    assert_eq!(r.state, State::NotFound);
}

#[test]
fn s3_public_acl_and_object_read() {
    let fetch = |url: &str, m: &str| {
        if url.contains("?acl") {
            resp(200, "<AccessControlPolicy><Grantee><URI>http://acs.amazonaws.com/groups/global/AllUsers</URI></Grantee></AccessControlPolicy>")
        } else if m == "HEAD" {
            resp(200, "")
        } else {
            resp(403, S3_DENIED)
        }
    };
    let r = check_s3("some-bucket", None, Some("backups/db.sql"), &fetch);
    assert_eq!(r.state, State::PublicRead);
    assert!(r.findings.iter().any(|f| f.id == "public-acl"));
    assert!(r.findings.iter().any(|f| f.id == "public-read"));
}

#[test]
fn s3_redirect_region_hint() {
    let fetch = |_u: &str, _m: &str| {
        resp_h(301, "<Error><Code>PermanentRedirect</Code></Error>", &[("x-amz-bucket-region", "eu-west-1")])
    };
    let r = check_s3("eu-bucket", None, None, &fetch);
    assert_eq!(r.state, State::Exists);
    assert!(r.notes.iter().any(|n| n.contains("eu-west-1")));
}

#[test]
fn gcs_public_listing_and_iam_hint() {
    let fetch = |url: &str, _m: &str| {
        if url.contains("/iam") {
            resp(200, "{\"bindings\":[{\"role\":\"roles/storage.objectViewer\",\"members\":[\"allUsers\"]}]}")
        } else {
            resp(200, S3_LISTING)
        }
    };
    let r = check_gcs("public-assets", None, &fetch);
    assert_eq!(r.state, State::PublicListing);
    assert!(r.findings.iter().any(|f| f.id == "public-acl" && f.evidence.contains("allUsers")));
}

#[test]
fn gcs_json_listing_fallback() {
    let fetch = |url: &str, _m: &str| {
        if url.contains("/storage/v1/b/") && url.ends_with("/o") {
            resp(200, "{\"kind\":\"storage#objects\",\"items\":[{\"name\":\"exports/users.csv\"}]}")
        } else if url.contains("/iam") {
            resp(403, "{}")
        } else {
            resp(200, "<html>unexpected</html>")
        }
    };
    let r = check_gcs("json-bucket", None, &fetch);
    assert_eq!(r.state, State::PublicListing);
    assert_eq!(r.object_keys, vec!["exports/users.csv"]);
}

#[test]
fn azure_public_listing_and_access_level() {
    let fetch = |url: &str, _m: &str| {
        if url.contains("comp=acl") {
            resp_h(200, "", &[("x-ms-blob-public-access", "container")])
        } else {
            resp(200, AZURE_LISTING)
        }
    };
    let r = check_azure("uploads", "mycompanystorage", None, &fetch);
    assert_eq!(r.state, State::PublicListing);
    assert!(r.findings.iter().any(|f| f.id == "public-access-container" && f.severity == Severity::High));
    assert_eq!(r.object_keys.len(), 2);
}

#[test]
fn azure_private_and_blob_level() {
    let fetch = |url: &str, m: &str| {
        if url.contains("comp=acl") {
            resp_h(200, "", &[("x-ms-blob-public-access", "blob")])
        } else if m == "HEAD" {
            resp(200, "")
        } else {
            resp(403, "<Error><Code>PublicAccessNotPermitted</Code></Error>")
        }
    };
    let r = check_azure("uploads", "mycompanystorage", Some("a.txt"), &fetch);
    assert_eq!(r.state, State::PublicRead);
    assert!(r.findings.iter().any(|f| f.id == "public-access-blob"));
}

#[test]
fn azure_not_found() {
    let fetch = |_u: &str, _m: &str| resp(404, "<Error><Code>ContainerNotFound</Code></Error>");
    let r = check_azure("nope", "mycompanystorage", None, &fetch);
    assert_eq!(r.state, State::NotFound);
}

#[test]
fn transport_failure_is_unknown_low() {
    let fetch = |_u: &str, _m: &str| Response { status: 0, error: "dns failed".into(), ..Default::default() };
    let r = check_s3("some-bucket", None, None, &fetch);
    assert_eq!(r.state, State::Unknown);
    assert_eq!(r.max_severity(), Severity::Low);
}

#[test]
fn parsers_handle_malformed_bodies() {
    assert_eq!(xml_error_code("not xml"), "");
    assert!(parse_s3_listing("<broken").is_empty());
    assert!(parse_azure_listing("").is_empty());
    assert_eq!(gcs_json_listing("{}"), None);
    assert!(iam_grants_public("garbage").is_empty());
    assert_eq!(xml_tag("<Error><Code>NoSuchBucket</Code></Error>", "Code").as_deref(), Some("NoSuchBucket"));
}

#[test]
fn name_validation_blocks_injection() {
    assert!(valid_bucket_name("my-company-backups"));
    assert!(!valid_bucket_name("../etc"));
    assert!(!valid_bucket_name("evil.com@attacker"));
    assert!(!valid_bucket_name("UPPER"));
    assert!(!valid_bucket_name("ab"));
    assert!(valid_account_name("mycompanystorage"));
    assert!(!valid_account_name("bad-account!"));
}

#[test]
fn reports_render() {
    let fetch = |url: &str, _m: &str| {
        if url.contains("?acl") { resp(403, S3_DENIED) } else { resp(200, S3_LISTING) }
    };
    let results = vec![check_s3("example-public-backups", None, None, &fetch)];
    let text = render_text(&results);
    assert!(text.contains("public_listing"));
    assert!(text.contains("worst severity: high"));
    let json = render_json(&results);
    assert!(json.contains("\"state\":\"public_listing\""));
}

#[test]
fn severity_parse() {
    assert_eq!(Severity::parse("High"), Some(Severity::High));
    assert_eq!(Severity::parse("bogus"), None);
}
