use bucket_hunter::{
    check_azure, check_gcs, check_s3, real_fetch, render_json, render_text, valid_account_name,
    valid_bucket_name, BucketResult, Severity, VERSION,
};
use std::process::exit;

fn usage() -> &'static str {
    "bucket-hunter (Rust edition) — cloud storage exposure checker (S3/GCS/Azure Blob, read-only)\n\
     Usage: bucket-hunter <name> [name...] [--provider s3|gcs|azure|all] [--account <azure-account>]\n\
     \x20                  [--region eu-west-1] [--object path] [--json]\n\
     \x20                  [--fail-on info|low|medium|high|critical|none] [--timeout secs]\n\
     Only test buckets/containers you own or are authorised to test. Exit 1 when the --fail-on gate trips (default high), 2 on usage error."
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{}", usage());
        return;
    }
    if args.iter().any(|a| a == "--version") {
        println!("bucket-hunter {VERSION}");
        return;
    }
    let mut names: Vec<String> = Vec::new();
    let mut provider = "s3".to_string();
    let mut account: Option<String> = None;
    let mut region: Option<String> = None;
    let mut object: Option<String> = None;
    let mut json = false;
    let mut fail_on = "high".to_string();
    let mut timeout: u64 = 10;
    let mut i = 0;
    while i < args.len() {
        let value = |i: &mut usize, flag: &str| -> String {
            *i += 1;
            args.get(*i)
                .cloned()
                .unwrap_or_else(|| usage_error(&format!("{flag} needs a value")))
        };
        match args[i].as_str() {
            "--provider" => provider = value(&mut i, "--provider"),
            "--account" => account = Some(value(&mut i, "--account")),
            "--region" => region = Some(value(&mut i, "--region")),
            "--object" => object = Some(value(&mut i, "--object")),
            "--fail-on" => fail_on = value(&mut i, "--fail-on"),
            "--timeout" => {
                timeout = value(&mut i, "--timeout")
                    .parse()
                    .unwrap_or_else(|_| usage_error("--timeout needs seconds"))
            }
            "--json" => json = true,
            other if other.starts_with("--") => usage_error(&format!("unknown option {other}")),
            other => names.push(other.to_string()),
        }
        i += 1;
    }
    if names.is_empty() {
        usage_error("no bucket/container names given");
    }
    if !matches!(provider.as_str(), "s3" | "gcs" | "azure" | "all") {
        usage_error("--provider must be s3, gcs, azure or all");
    }
    if provider == "azure" && account.is_none() {
        usage_error("--provider azure requires --account <storage-account>");
    }
    if let Some(a) = &account {
        if !valid_account_name(a) {
            usage_error("invalid Azure storage account name (3-24 lowercase letters/digits)");
        }
    }
    if let Some(r) = &region {
        if !r.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-') {
            usage_error("invalid region");
        }
    }
    for n in &names {
        if !valid_bucket_name(n) {
            usage_error(&format!("invalid bucket/container name: {n}"));
        }
    }
    let threshold = if fail_on == "none" {
        None
    } else {
        match Severity::parse(&fail_on) {
            Some(s) => Some(s),
            None => usage_error("--fail-on must be info|low|medium|high|critical|none"),
        }
    };

    let fetch_fn = real_fetch(timeout);
    let providers: Vec<&str> = if provider == "all" {
        vec!["s3", "gcs", "azure"]
    } else {
        vec![provider.as_str()]
    };
    let mut results: Vec<BucketResult> = Vec::new();
    for name in &names {
        for prov in &providers {
            match *prov {
                "s3" => results.push(check_s3(name, region.as_deref(), object.as_deref(), &fetch_fn)),
                "gcs" => results.push(check_gcs(name, object.as_deref(), &fetch_fn)),
                "azure" => {
                    if let Some(a) = &account {
                        results.push(check_azure(name, a, object.as_deref(), &fetch_fn));
                    } // 'all' without --account: azure not applicable
                }
                _ => unreachable!(),
            }
        }
    }
    println!(
        "{}",
        if json {
            render_json(&results)
        } else {
            render_text(&results)
        }
    );
    if let Some(th) = threshold {
        if results
            .iter()
            .flat_map(|r| &r.findings)
            .any(|f| f.severity.rank() >= th.rank())
        {
            exit(1);
        }
    }
}

fn usage_error(msg: &str) -> ! {
    eprintln!("error: {msg}\n{}", usage());
    exit(2);
}
