# bucket-hunter

> **Badges:** placeholder only — CI/license badges will be added once
> this repository is published and CI has actually run; no badge or CI
> status is claimed yet. License: MIT (see [LICENSE](LICENSE)).
> Python 3.10+, zero runtime dependencies (standard library only).

Cloud storage exposure checker for **Amazon S3**, **Google Cloud Storage**
and **Azure Blob Storage**. Given a bucket/container name, it tells you —
with evidence and a fix for every finding — whether that storage is
publicly listable, publicly readable, exists-but-private, or does not
exist at all.

Built by Lavish Gangwar ([MrVempiree](https://github.com/MrVempiree)).
Stdlib-only Python: no runtime dependencies, nothing to install beyond
Python 3.10+.

> **Authorised use only.** Only test buckets and containers you own or
> are explicitly authorised to test. Checking storage you do not own may
> violate the provider's terms and applicable law. This tool is for
> defensive verification of your own cloud footprint and for authorised
> security assessments.

## What it does

For each target it makes a small number of anonymous, **read-only**
requests (HEAD/GET only — the fetch layer refuses PUT/POST/DELETE
outright, so the tool cannot write or delete anything even by accident)
and parses the provider's XML/JSON listing and error responses to
classify the exposure state:

| State | Meaning |
|---|---|
| `public_listing` | Anyone can list the objects in the bucket/container |
| `public_read` | Listing is private, but a known object is anonymously readable |
| `exists_private` | Bucket/container exists and anonymous access is denied |
| `not_found` | No such bucket/container |
| `exists` | Exists, but in another region / state not fully determined |
| `unknown` | Network error or an unexpected response |

Write exposure is **never** probed destructively. Instead the tool reads
the ACL / IAM policy / public-access level where the provider exposes it
anonymously and reports public grants (`AllUsers`, `allUsers`,
`allAuthenticatedUsers`, Azure `x-ms-blob-public-access`) as a hint to
review — it never attempts an upload to "confirm" write access.

## Features

- Three providers: S3 (virtual-hosted, optional `--region`), GCS (XML +
  JSON API), Azure Blob (`--account` + container)
- Distinguishes not-found vs exists-but-private vs public listing vs
  public read from real provider error/listing bodies, not just status
  codes
- Optional known-object check (`--object path`) for public-read even
  when listing is off
- Terminal report with severity, evidence and fix per finding
- `--json` output for tooling
- `--fail-on <severity>` CI gate (exit 1 when tripped)
- Zero runtime dependencies (stdlib `urllib` + `xml.etree` + `json`)
- Fully offline test suite: the fetch layer is stubbed with canned
  S3/GCS/Azure responses, so tests make no live cloud calls

## Checks

| Check | Severity | How (read-only) |
|---|---|---|
| Public listing | High | `GET` listing endpoint returns `ListBucketResult` (S3/GCS XML), `storage#objects` JSON (GCS), or `EnumerationResults` (Azure) |
| Azure public access `container` | High | `x-ms-blob-public-access: container` on the ACL endpoint |
| Public object read | Medium | `HEAD` on a `--object` path returns 200 anonymously |
| Public ACL / IAM grant | Medium | S3 `?acl` grants `AllUsers`, or GCS IAM policy binds `allUsers` / `allAuthenticatedUsers` |
| Azure public access `blob` | Medium | `x-ms-blob-public-access: blob` on the ACL endpoint |
| Exists but private | Info | 403 (`AccessDenied` / `PublicAccessNotPermitted`) |
| Not found | Info | 404 (`NoSuchBucket` / `ContainerNotFound`) |
| Unknown | Low | Transport error or unrecognised response |

## Setup

```bash
git clone <this-repo>
cd bucket-hunter
pip install .          # installs the `bucket-hunter` console script
# …or run it without installing:
python3 -m bucket_hunter --help
```

## Usage

```bash
# S3 bucket (default provider)
bucket-hunter my-company-backups --provider s3

# S3 in a specific region, plus a known-object read check
bucket-hunter my-company-backups --provider s3 --region eu-west-1 \
    --object backups/db.sql

# Google Cloud Storage
bucket-hunter my-company-assets --provider gcs --object exports/users.csv

# Azure Blob (storage account + container)
bucket-hunter uploads --provider azure --account mycompanystorage

# Several names at once, JSON output
bucket-hunter bucket-a bucket-b --provider s3 --json

# CI gate: fail the build on any medium-or-higher finding
bucket-hunter my-company-backups --provider s3 --fail-on medium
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
  [HIGH]     S3 bucket allows anonymous listing
             evidence: GET https://example-public-backups.s3.amazonaws.com/ -> 200 ListBucketResult, 2 key(s) visible, e.g. backups/db.sql
             fix:      Remove public access: block public access at account/project level, remove AllUsers/allUsers grants and public bucket/container policies, and serve objects through signed URLs or your application instead.
  [MEDIUM]   S3 bucket allows anonymous object read
             evidence: HEAD https://example-public-backups.s3.amazonaws.com/backups/db.sql -> 200 (anonymous read)
             fix:      Remove public access: ...
  sample keys: backups/db.sql, public/logo.png

Summary: 1 target(s) checked, 1 with medium-or-higher findings, worst severity: high
$ echo $?
1
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

The suite stubs the fetch layer with canned provider responses
(`tests/fixtures.py`) and covers every provider and every exposure
state, the parsers, JSON output and the `--fail-on` gate. It performs
**no live cloud calls** and no bucket enumeration.

48 tests in total, including edge cases for malformed
provider bodies and report boundaries.

## Examples

[examples/](examples/README.md) has per-provider commands, a target
list format, and an illustrative JSON report showing the exact output
shape (not a scan of any real bucket).

## FAQ / troubleshooting

- **`unknown` state** — the response did not match a known exposure
  pattern (network failure, unexpected status/body). Treat it as
  "check in the cloud console", never as "safe".
- **S3 bucket reported as existing in another region** — re-run with
  `--region <region>`; the redirect response usually names the region
  and the report repeats that hint.
- **Azure needs `--account`** — a container name alone is not
  addressable; pass the storage account name too. With
  `--provider all` and no `--account`, Azure is skipped and S3+GCS
  are checked.
- **Private result, but I expected public** — the check is anonymous
  only. Authenticated-only exposure (another account, signed-URL
  leaks) is invisible here; "private" means private to anonymous
  callers.
- **Object check returns 403** — S3 deliberately hides whether the
  object is private or absent; the report says so instead of guessing.

## How it compares

Cloud consoles and CSPM tools see the full policy picture from inside
the account, which this tool cannot. Bucket-enumeration tools search
for names you do not own, which this tool deliberately does not do.
bucket-hunter answers one narrow question from the outside, read-only:
"is this bucket/container I own anonymously listable or readable?"

## Limitations

- **Authorised targets only** — see the notice at the top. This tool
  checks names you give it; it does not enumerate or brute-force bucket
  names, and it should not be pointed at storage you do not own.
- Anonymous view only: it cannot see authenticated-only exposure (e.g.
  a policy granting another AWS account, or `allAuthenticatedUsers`
  behaviour beyond the IAM hint), and a "private" result means private
  *to anonymous callers*, not correctly configured in every respect.
- No write testing, by design: public-write is inferred from ACL/IAM
  hints only, so a bucket can be writable in ways this tool won't flag.
- S3 buckets in a non-default region may need `--region`; the tool
  reports the region hint from the redirect response when present.
- Azure checks need the storage account name; a container name alone is
  not addressable.
- Listing evidence samples the first page of keys only (up to 10 shown);
  object contents are never downloaded — the object check is a `HEAD`.
- Provider behaviour changes over time; treat `unknown` as "check in the
  cloud console", not as "safe".

## License

MIT — see [LICENSE](LICENSE).
