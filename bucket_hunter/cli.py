"""Command-line entry point.

Examples:
  bucket-hunter my-bucket --provider s3
  bucket-hunter my-bucket --provider gcs --object backups/db.sql --json
  bucket-hunter my-container --provider azure --account mystorageacct
  bucket-hunter a b c --provider s3 --fail-on high   # CI gate

Exit codes: 0 = no finding at/above --fail-on, 1 = gate tripped,
2 = usage error.
"""
from __future__ import annotations

import argparse
import sys

from . import __version__
from .http_client import Fetch, fetch as default_fetch
from .models import BucketResult, Severity
from .providers import azure, gcs, s3
from .report import render_json, render_text

PROVIDERS = ("s3", "gcs", "azure")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="bucket-hunter",
        description="Cloud storage exposure checker for S3 / GCS / Azure Blob. "
                    "Read-only (HEAD/GET only). Only test buckets you own or "
                    "are authorised to test.",
    )
    p.add_argument("names", nargs="+", metavar="BUCKET",
                   help="bucket/container name(s) to check")
    p.add_argument("--provider", choices=(*PROVIDERS, "all"), default="s3",
                   help="cloud provider (default: s3; 'all' checks s3+gcs, "
                        "plus azure when --account is given)")
    p.add_argument("--account", help="Azure storage account name (required for azure)")
    p.add_argument("--region", help="AWS region for S3 (e.g. eu-west-1)")
    p.add_argument("--object", dest="object_path", metavar="PATH",
                   help="known object/blob path to test for anonymous read")
    p.add_argument("--json", action="store_true", help="emit JSON instead of text")
    p.add_argument("--fail-on", default="high",
                   choices=("info", "low", "medium", "high", "critical", "none"),
                   help="exit 1 if any finding is at/above this severity "
                        "(default: high; 'none' disables the gate)")
    p.add_argument("--timeout", type=float, default=10.0,
                   help="per-request timeout in seconds (default: 10)")
    p.add_argument("--version", action="version", version=f"bucket-hunter {__version__}")
    return p


def run_checks(names, provider, *, account=None, region=None, object_path=None,
               timeout=10.0, fetch: Fetch = default_fetch) -> list[BucketResult]:
    providers = list(PROVIDERS) if provider == "all" else [provider]
    results: list[BucketResult] = []
    for name in names:
        for prov in providers:
            if prov == "s3":
                results.append(s3.check(name, region=region, object_path=object_path,
                                        timeout=timeout, fetch=fetch))
            elif prov == "gcs":
                results.append(gcs.check(name, object_path=object_path,
                                         timeout=timeout, fetch=fetch))
            elif prov == "azure":
                if not account:
                    continue  # 'all' without --account: azure not applicable
                results.append(azure.check(name, account=account,
                                           object_path=object_path,
                                           timeout=timeout, fetch=fetch))
    return results


def main(argv: list[str] | None = None, fetch: Fetch = default_fetch) -> int:
    args = build_parser().parse_args(argv)
    if args.provider == "azure" and not args.account:
        print("error: --provider azure requires --account <storage-account>",
              file=sys.stderr)
        return 2
    results = run_checks(
        args.names, args.provider, account=args.account, region=args.region,
        object_path=args.object_path, timeout=args.timeout, fetch=fetch,
    )
    print(render_json(results) if args.json else render_text(results))
    if args.fail_on == "none":
        return 0
    threshold = Severity.parse(args.fail_on)
    tripped = any(f.severity.rank >= threshold.rank
                  for r in results for f in r.findings)
    return 1 if tripped else 0


if __name__ == "__main__":
    raise SystemExit(main())
