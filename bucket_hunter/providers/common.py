"""Shared finding builders so wording/severity stay consistent."""
from __future__ import annotations

from ..models import Finding, Severity

FIX_PRIVATE = (
    "Remove public access: block public access at account/project level, "
    "remove AllUsers/allUsers grants and public bucket/container policies, "
    "and serve objects through signed URLs or your application instead."
)


def public_listing(provider_label: str, evidence: str) -> Finding:
    return Finding(
        id="public-listing",
        title=f"{provider_label} allows anonymous listing",
        severity=Severity.HIGH,
        evidence=evidence,
        fix=FIX_PRIVATE,
    )


def public_read(provider_label: str, evidence: str) -> Finding:
    return Finding(
        id="public-read",
        title=f"{provider_label} allows anonymous object read",
        severity=Severity.MEDIUM,
        evidence=evidence,
        fix=FIX_PRIVATE,
    )


def public_acl(evidence: str) -> Finding:
    return Finding(
        id="public-acl",
        title="ACL/policy is readable anonymously and grants public access",
        severity=Severity.MEDIUM,
        evidence=evidence,
        fix=FIX_PRIVATE,
    )


def exists_private(provider_label: str, evidence: str) -> Finding:
    return Finding(
        id="exists-private",
        title=f"{provider_label} exists and appears private",
        severity=Severity.INFO,
        evidence=evidence,
        fix="No action needed; keep public access blocked and re-check after policy changes.",
    )


def not_found(provider_label: str, evidence: str) -> Finding:
    return Finding(
        id="not-found",
        title=f"{provider_label} not found",
        severity=Severity.INFO,
        evidence=evidence,
        fix="No action needed. Note: an unclaimed name may be registrable by someone else.",
    )


def unknown(evidence: str) -> Finding:
    return Finding(
        id="unknown",
        title="Could not determine exposure state",
        severity=Severity.LOW,
        evidence=evidence,
        fix="Re-run with network access to the provider, or check the bucket policy in the cloud console.",
    )
