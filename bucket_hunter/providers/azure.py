"""Azure Blob Storage container checks (anonymous HEAD/GET only).

Needs the storage account name plus the container name:
  Listing  GET  https://<account>.blob.core.windows.net/<container>?restype=container&comp=list
  ACL      GET  .../<container>?restype=container&comp=acl
           (x-ms-blob-public-access header: container | blob | absent=private)
  Object   HEAD https://<account>.blob.core.windows.net/<container>/<object>

States: ContainerNotFound/AccountNotFound -> not_found,
PublicAccessNotPermitted/403 -> exists_private, 200 EnumerationResults ->
public_listing, public-access header 'blob' + readable object -> public_read.
No PUT/DELETE is ever attempted to test write access.
"""
from __future__ import annotations

import urllib.parse

from ..http_client import Fetch, fetch as default_fetch
from ..models import BucketResult, Finding, Severity, State
from ..parsers import is_azure_listing, parse_azure_listing, parse_xml_error
from . import common

LABEL = "Azure Blob container"


def base_url(account: str, container: str) -> str:
    return f"https://{account}.blob.core.windows.net/{urllib.parse.quote(container, safe='')}"


def check(container: str, *, account: str, object_path: str | None = None,
          timeout: float = 10.0, fetch: Fetch = default_fetch) -> BucketResult:
    result = BucketResult(provider="azure", name=f"{account}/{container}")
    base = base_url(account, container)
    list_url = f"{base}?restype=container&comp=list"

    listing = fetch(list_url, "GET", timeout)
    if listing.status == 0:
        result.state = State.UNKNOWN
        result.findings.append(common.unknown(f"GET {list_url} failed: {listing.error}"))
        return result

    code = parse_xml_error(listing.body).get("code", "")

    if listing.status == 404 or code in ("ContainerNotFound", "AccountNotFound", "BlobNotFound"):
        result.state = State.NOT_FOUND
        result.findings.append(common.not_found(
            LABEL, f"GET {list_url} -> 404 {code or 'ContainerNotFound'}"))
        return result

    if listing.status == 200 and is_azure_listing(listing.body):
        names = parse_azure_listing(listing.body)
        result.state = State.PUBLIC_LISTING
        result.object_keys = names[:10]
        result.findings.append(common.public_listing(
            LABEL,
            f"GET {list_url} -> 200 EnumerationResults, {len(names)} blob(s) visible"
            + (f", e.g. {names[0]}" if names else " (empty container)")))
    elif listing.status == 403 or code in (
            "PublicAccessNotPermitted", "AuthorizationPermissionMismatch",
            "AuthenticationFailed"):
        result.state = State.EXISTS_PRIVATE
        result.findings.append(common.exists_private(
            LABEL, f"GET {list_url} -> 403 {code or 'PublicAccessNotPermitted'}"))
    elif listing.status == 409:
        # e.g. account-level public access disabled surfaces as conflict on some configs
        result.state = State.EXISTS_PRIVATE
        result.findings.append(common.exists_private(
            LABEL, f"GET {list_url} -> 409 {code}".strip()))
    else:
        result.state = State.UNKNOWN
        result.findings.append(common.unknown(
            f"GET {list_url} -> {listing.status} {code}".strip()))
        return result

    # Public-access level hint from the ACL endpoint header (read-only).
    acl = fetch(f"{base}?restype=container&comp=acl", "GET", timeout)
    access = acl.header("x-ms-blob-public-access").strip().lower()
    if access == "container":
        result.findings.append(Finding(
            id="public-access-container",
            title="Container public access level is 'container' (list + read)",
            severity=Severity.HIGH,
            evidence=f"GET {base}?restype=container&comp=acl -> "
                     "x-ms-blob-public-access: container (read-only check; no write attempted)",
            fix=common.FIX_PRIVATE,
        ))
    elif access == "blob":
        result.findings.append(Finding(
            id="public-access-blob",
            title="Container public access level is 'blob' (read if name known)",
            severity=Severity.MEDIUM,
            evidence=f"GET {base}?restype=container&comp=acl -> "
                     "x-ms-blob-public-access: blob (read-only check; no write attempted)",
            fix=common.FIX_PRIVATE,
        ))

    if object_path:
        path = urllib.parse.quote(object_path.lstrip("/"), safe="/")
        obj = fetch(f"{base}/{path}", "HEAD", timeout)
        if obj.status == 200:
            if result.state == State.EXISTS_PRIVATE:
                result.state = State.PUBLIC_READ
            result.findings.append(common.public_read(
                LABEL, f"HEAD {base}/{path} -> 200 (anonymous read)"))
        elif obj.status in (403, 404):
            result.notes.append(f"Object {object_path!r}: {obj.status} (not anonymously readable).")
    return result
