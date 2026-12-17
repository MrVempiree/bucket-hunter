"""AWS S3 checks (virtual-hosted style, anonymous HEAD/GET only).

States distinguished from status + XML error/listing body:
  404 NoSuchBucket   -> not_found
  403 AccessDenied   -> exists_private
  200 ListBucketResult -> public_listing (keys sampled as evidence)
  200 on ?acl with AllUsers grant -> public ACL/policy hint (no write probe)
  200 on a known object path -> public_read
"""
from __future__ import annotations

import urllib.parse

from ..http_client import Fetch, fetch as default_fetch
from ..models import BucketResult, State
from ..parsers import acl_grants_public, is_s3_listing, parse_s3_listing, parse_xml_error
from . import common

LABEL = "S3 bucket"


def base_url(bucket: str, region: str | None = None) -> str:
    if region:
        return f"https://{bucket}.s3.{region}.amazonaws.com"
    return f"https://{bucket}.s3.amazonaws.com"


def check(bucket: str, *, region: str | None = None, object_path: str | None = None,
          timeout: float = 10.0, fetch: Fetch = default_fetch) -> BucketResult:
    result = BucketResult(provider="s3", name=bucket)
    base = base_url(bucket, region)

    listing = fetch(f"{base}/", "GET", timeout)
    if listing.status == 0:
        result.state = State.UNKNOWN
        result.findings.append(common.unknown(f"GET {base}/ failed: {listing.error}"))
        return result

    err = parse_xml_error(listing.body)
    code = err.get("code", "")

    if listing.status == 404 or code == "NoSuchBucket":
        result.state = State.NOT_FOUND
        result.findings.append(common.not_found(
            LABEL, f"GET {base}/ -> 404 {code or 'NoSuchBucket'}"))
        return result

    if listing.status == 200 and is_s3_listing(listing.body):
        keys = parse_s3_listing(listing.body)
        result.state = State.PUBLIC_LISTING
        result.object_keys = keys[:10]
        result.findings.append(common.public_listing(
            LABEL,
            f"GET {base}/ -> 200 ListBucketResult, {len(keys)} key(s) visible"
            + (f", e.g. {keys[0]}" if keys else " (empty bucket)")))
    elif listing.status in (301, 307) or code in ("PermanentRedirect", "TemporaryRedirect"):
        region_hint = listing.header("x-amz-bucket-region")
        result.state = State.EXISTS
        result.notes.append(
            "Bucket exists in another region"
            + (f" ({region_hint}); re-run with --region {region_hint}" if region_hint
               else "; re-run with --region <region>"))
        result.findings.append(common.exists_private(
            LABEL, f"GET {base}/ -> {listing.status} {code or 'redirect'}"))
    elif listing.status == 403 or code == "AccessDenied":
        result.state = State.EXISTS_PRIVATE
        result.findings.append(common.exists_private(
            LABEL, f"GET {base}/ -> 403 {code or 'AccessDenied'}"))
    else:
        result.state = State.UNKNOWN
        result.findings.append(common.unknown(
            f"GET {base}/ -> {listing.status} {code}".strip()))
        return result

    # Write/exposure hint WITHOUT a destructive probe: read the ACL.
    # An anonymously readable ACL granting AllUsers is reported; we never
    # attempt PUT/DELETE to "confirm" write access.
    acl = fetch(f"{base}/?acl", "GET", timeout)
    if acl.status == 200 and acl_grants_public(acl.body):
        result.findings.append(common.public_acl(
            f"GET {base}/?acl -> 200 and grants AllUsers (read-only check; no write attempted)"))
    elif acl.status == 200:
        result.notes.append("Bucket ACL is anonymously readable (no AllUsers grant seen).")

    if object_path:
        path = urllib.parse.quote(object_path.lstrip("/"), safe="/")
        obj = fetch(f"{base}/{path}", "HEAD", timeout)
        if obj.status == 200:
            if result.state == State.EXISTS_PRIVATE:
                result.state = State.PUBLIC_READ
            result.findings.append(common.public_read(
                LABEL, f"HEAD {base}/{path} -> 200 (anonymous read)"))
        elif obj.status == 403:
            result.notes.append(f"Object {object_path!r}: 403 (private or absent; S3 hides which).")
        elif obj.status == 404:
            result.notes.append(f"Object {object_path!r}: 404 not found.")
    return result
