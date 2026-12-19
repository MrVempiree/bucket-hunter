# bucket-hunter

> License: MIT · 14 tests passing · single binary, zero cargo dependencies.

Cloud storage exposure checker for **Amazon S3**, **Google Cloud Storage**
and **Azure Blob Storage**. Given a bucket/container name, it tells you —
with evidence and a fix for every finding — whether that storage is
publicly listable, publicly readable, exists-but-private, or does not
exist at all. Rust implementation of
[bucket-hunter](https://github.com/MrVempiree/bucket-hunter) by Lavish
Gangwar ([MrVempiree](https://github.com/MrVempiree)).

> **Authorised use only.** Only test buckets and containers you own or
> are explicitly authorised to test. Checking storage you do not own may
> violate the provider's terms and applicable law. This tool does not
> enumerate or brute-force bucket names.

## What it does

For each target it makes a small number of anonymous, **read-only**
requests (HEAD/GET only — the fetch layer refuses every other method, so
the tool cannot write or delete anything even by accident) and parses the
provider's XML/JSON listing and error responses to classify the state:
`public_listing`, `public_read`, `exists_private`, `not_found`, `exists`
(other region) or `unknown`.

Write exposure is **never** probed destructively. Instead the tool reads
the ACL / IAM policy / public-access level where the provider exposes it
anonymously and reports public grants (`AllUsers`, `allUsers`,
`allAuthenticatedUsers`, Azure `x-ms-blob-public-access`) as a hint to
review — it never attempts an upload to "confirm" write access. Object
contents are never downloaded; the object check is a `HEAD`.

## Features

- Three providers: S3 (virtual-hosted, optional `--region`), GCS (XML +
  JSON API), Azure Blob (`--account` + container); `--provider all`
  checks S3+GCS, plus Azure when `--account` is given
- Distinguishes not-found vs exists-but-private vs public listing vs
  public read from real provider error/listing bodies, not just status
  codes; S3 region-redirect hint included
- Optional known-object check (`--object path`) for public-read even
  when listing is off
- Terminal report with severity, evidence and fix per finding; `--json`
  output for tooling; `--fail-on <severity>` CI gate
- Bucket/account names validated before any request (no URL injection),
  response body capped at 1 MiB, redirects not followed
- Zero cargo dependencies — provider endpoints are HTTPS, fetched via
  the system `curl` binary (argument array, never a shell) because the
  Rust standard library has no TLS

## Build & usage

```bash
cargo build --release
./target/release/bucket-hunter my-company-backups --provider s3
./target/release/bucket-hunter my-company-backups --provider s3 --region eu-west-1 --object backups/db.sql
./target/release/bucket-hunter my-company-assets --provider gcs --object exports/users.csv
./target/release/bucket-hunter uploads --provider azure --account mycompanystorage
./target/release/bucket-hunter bucket-a bucket-b --provider s3 --json
./target/release/bucket-hunter my-company-backups --provider s3 --fail-on medium
```

Exit codes: `0` = nothing at/above `--fail-on` (default `high`),
`1` = gate tripped, `2` = usage error.

## Demo (illustrative)

The transcript below is **illustrative** — it shows the shape of the
output against a hypothetical bucket, not a real target:

```text
$ bucket-hunter example-public-backups --provider s3 --object backups/db.sql
bucket-hunter 0.1.0 — cloud storage exposure check

S3  example-public-backups  —  state: public_listing
  [HIGH    ] S3 bucket allows anonymous listing
             evidence: GET https://example-public-backups.s3.amazonaws.com/ -> 200 ListBucketResult, 2 key(s) visible, e.g. backups/db.sql
             fix:      Remove public access: block public access at account/project level, ...
  [MEDIUM  ] S3 bucket allows anonymous object read
             evidence: HEAD https://example-public-backups.s3.amazonaws.com/backups/db.sql -> 200 (anonymous read)
             fix:      Remove public access: ...
  sample keys: backups/db.sql, public/logo.png

Summary: 1 target(s) checked, 1 with medium-or-higher findings, worst severity: high
$ echo $?
1
```

## Tests

```bash
cargo test
```

14 tests with stubbed provider responses (no live cloud calls): every
provider and exposure state, ACL/IAM/public-access hints, region
redirect, JSON listing fallback, malformed-body parsers, name
validation, and report rendering.

## Limitations

- Anonymous view only: a "private" result means private *to anonymous
  callers*, not correctly configured in every respect.
- No write testing, by design: public-write is inferred from ACL/IAM
  hints only.
- Treat `unknown` as "check in the cloud console", never as "safe".

## License

MIT — see [LICENSE](LICENSE).
