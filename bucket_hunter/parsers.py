"""Parsers for provider XML/JSON listing and error bodies (stdlib only)."""
from __future__ import annotations

import json
import xml.etree.ElementTree as ET


def _local(tag: str) -> str:
    """Strip an XML namespace: '{ns}Contents' -> 'Contents'."""
    return tag.rsplit("}", 1)[-1]


def parse_xml_error(body: str) -> dict:
    """Return {'code': ..., 'message': ...} from an S3/Azure error body.

    S3:    <Error><Code>NoSuchBucket</Code><Message>...</Message></Error>
    Azure: <Error><Code>ContainerNotFound</Code>...</Error>
    GCS XML API uses the same shape. Returns {} if unparseable.
    """
    if not body or "<" not in body:
        return {}
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        return {}
    out = {}
    for el in root.iter():
        name = _local(el.tag)
        if name == "Code" and el.text:
            out["code"] = el.text.strip()
        elif name == "Message" and el.text:
            out["message"] = el.text.strip()
    return out


def parse_s3_listing(body: str) -> list[str]:
    """Object keys from an S3/GCS-XML ListBucketResult body."""
    keys: list[str] = []
    if not body:
        return keys
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        return keys
    if _local(root.tag) != "ListBucketResult":
        return keys
    for contents in root:
        if _local(contents.tag) != "Contents":
            continue
        for child in contents:
            if _local(child.tag) == "Key" and child.text:
                keys.append(child.text)
    return keys


def is_s3_listing(body: str) -> bool:
    if not body:
        return False
    try:
        return _local(ET.fromstring(body).tag) == "ListBucketResult"
    except ET.ParseError:
        return False


def parse_azure_listing(body: str) -> list[str]:
    """Blob names from an Azure EnumerationResults body."""
    names: list[str] = []
    if not body:
        return names
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        return names
    if _local(root.tag) != "EnumerationResults":
        return names
    for el in root.iter():
        if _local(el.tag) == "Blob":
            for child in el:
                if _local(child.tag) == "Name" and child.text:
                    names.append(child.text)
    return names


def is_azure_listing(body: str) -> bool:
    if not body:
        return False
    try:
        return _local(ET.fromstring(body).tag) == "EnumerationResults"
    except ET.ParseError:
        return False


def parse_json(body: str):
    """Parsed JSON or None."""
    if not body:
        return None
    try:
        return json.loads(body)
    except (ValueError, TypeError):
        return None


def gcs_json_error(body: str) -> dict:
    """{'code': int, 'message': str} from a GCS JSON API error body."""
    data = parse_json(body)
    if isinstance(data, dict) and isinstance(data.get("error"), dict):
        err = data["error"]
        return {"code": err.get("code"), "message": err.get("message", "")}
    return {}


def gcs_json_listing(body: str) -> list[str] | None:
    """Object names from a GCS JSON objects.list body, or None if not one."""
    data = parse_json(body)
    if not isinstance(data, dict) or data.get("kind") != "storage#objects":
        return None
    items = data.get("items") or []
    return [i["name"] for i in items if isinstance(i, dict) and i.get("name")]


def acl_grants_public(body: str) -> bool:
    """True if an S3/GCS ACL XML body grants to AllUsers / allUsers."""
    return "AllUsers" in (body or "") or "allUsers" in (body or "")


def iam_grants_public(body: str) -> list[str]:
    """Public principals in a GCS IAM policy body ('allUsers', ...)."""
    data = parse_json(body)
    found: list[str] = []
    if not isinstance(data, dict):
        return found
    for binding in data.get("bindings") or []:
        for member in (binding or {}).get("members") or []:
            if member in ("allUsers", "allAuthenticatedUsers"):
                found.append(member)
    return found
