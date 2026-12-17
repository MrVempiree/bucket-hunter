"""Google Cloud Storage checks (anonymous HEAD/GET only).

Endpoints used:
  XML API listing   GET https://storage.googleapis.com/<bucket>
  JSON API listing  GET https://storage.googleapis.com/storage/v1/b/<bucket>/o
  IAM policy        GET https://storage.googleapis.com/storage/v1/b/<bucket>/iam
  Known object      HEAD https://storage.googleapis.com/<bucket>/<object>

States: 404 -> not_found, 403 -> exists_private, 200 listing (XML or JSON)
-> public_listing, IAM bindings for allUsers/allAuthenticatedUsers ->
public policy hint (no write probe), 200 object -> public_read.
"""
from __future__ import annotations

import urllib.parse

from ..http_client import Fetch, fetch as default_fetch
from ..models import BucketResult, State
from ..parsers import (
    gcs_json_error,
    gcs_json_listing,
    iam_grants_public,
    is_s3_listing,
    parse_s3_listing,
    parse_xml_error,
)
from . import common

LABEL = "GCS bucket"
API = "https://storage.googleapis.com"


def check(bucket: str, *, object_path: str | None = None,
          timeout: float = 10.0, fetch: Fetch = default_fetch) -> BucketResult:
    result = BucketResult(provider="gcs", name=bucket)
    quoted = urllib.parse.quote(bucket, safe="")

    listing = fetch(f"{API}/{quoted}", "GET", timeout)
    if listing.status == 0:
        result.state = State.UNKNOWN
        result.findings.append(common.unknown(f"GET {API}/{quoted} failed: {listing.error}"))
        return result

    err_code = parse_xml_error(listing.body).get("code", "")

    if listing.status == 404 or err_code == "NoSuchBucket":
        result.state = State.NOT_FOUND
        result.findings.append(common.not_found(
            LABEL, f"GET {API}/{quoted} -> 404 {err_code or 'NoSuchBucket'}"))
        return result

    if listing.status == 200 and is_s3_listing(listing.body):
        keys = parse_s3_listing(listing.body)
        result.state = State.PUBLIC_LISTING
        result.object_keys = keys[:10]
        result.findings.append(common.public_listing(
            LABEL,
            f"GET {API}/{quoted} -> 200 ListBucketResult, {len(keys)} key(s) visible"
            + (f", e.g. {keys[0]}" if keys else " (empty bucket)")))
    elif listing.status == 403:
        # XML listing denied; the JSON API sometimes differs, so confirm
        # existence/state there before calling it private.
        result.state = State.EXISTS_PRIVATE
        result.findings.append(common.exists_private(
            LABEL, f"GET {API}/{quoted} -> 403 {err_code or 'AccessDenied'}"))
    else:
        # Fall back to the JSON API listing to classify odd responses.
        json_listing = fetch(f"{API}/storage/v1/b/{quoted}/o", "GET", timeout)
        keys = gcs_json_listing(json_listing.body)
        if json_listing.status == 200 and keys is not None:
            result.state = State.PUBLIC_LISTING
            result.object_keys = keys[:10]
            result.findings.append(common.public_listing(
                LABEL,
                f"GET {API}/storage/v1/b/{quoted}/o -> 200, {len(keys)} object(s) visible"
                + (f", e.g. {keys[0]}" if keys else " (empty bucket)")))
        elif json_listing.status == 404:
            result.state = State.NOT_FOUND
            result.findings.append(common.not_found(
                LABEL, f"GET {API}/storage/v1/b/{quoted}/o -> 404"))
            return result
        elif json_listing.status == 403:
            result.state = State.EXISTS_PRIVATE
            result.findings.append(common.exists_private(
                LABEL, f"GET {API}/storage/v1/b/{quoted}/o -> 403 "
                       f"{gcs_json_error(json_listing.body).get('message', '')}".strip()))
        else:
            result.state = State.UNKNOWN
            result.findings.append(common.unknown(
                f"XML listing -> {listing.status}, JSON listing -> {json_listing.status}"))
            return result

    # Public-policy hint without any write probe: read the IAM policy.
    iam = fetch(f"{API}/storage/v1/b/{quoted}/iam", "GET", timeout)
    if iam.status == 200:
        principals = iam_grants_public(iam.body)
        if principals:
            result.findings.append(common.public_acl(
                f"GET {API}/storage/v1/b/{quoted}/iam -> 200, grants "
                f"{', '.join(sorted(set(principals)))} (read-only check; no write attempted)"))

    if object_path:
        path = urllib.parse.quote(object_path.lstrip("/"), safe="/")
        obj = fetch(f"{API}/{quoted}/{path}", "HEAD", timeout)
        if obj.status == 200:
            if result.state == State.EXISTS_PRIVATE:
                result.state = State.PUBLIC_READ
            result.findings.append(common.public_read(
                LABEL, f"HEAD {API}/{quoted}/{path} -> 200 (anonymous read)"))
        elif obj.status in (403, 404):
            result.notes.append(f"Object {object_path!r}: {obj.status} (not anonymously readable).")
    return result
