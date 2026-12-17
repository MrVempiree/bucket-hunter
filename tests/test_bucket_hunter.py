"""Offline test suite: stubbed fetch layer, canned provider responses.

Run:  python3 -m unittest discover -s tests -v
No live cloud calls are made anywhere in this suite.
"""
import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout

from bucket_hunter import cli, parsers
from bucket_hunter.http_client import fetch as real_fetch
from bucket_hunter.models import Severity, State
from bucket_hunter.providers import azure, gcs, s3
from bucket_hunter.report import render_json, render_text

from tests.fixtures import (
    AZURE_LISTING, AZURE_NOT_FOUND, AZURE_PRIVATE, FakeFetch,
    GCS_IAM_PRIVATE, GCS_IAM_PUBLIC, GCS_JSON_LISTING,
    S3_ACL_PUBLIC, S3_DENIED, S3_EMPTY_LISTING, S3_LISTING,
    S3_NO_SUCH, S3_REDIRECT, resp,
)


def ids(result):
    return [f.id for f in result.findings]


class TestParsers(unittest.TestCase):
    def test_s3_listing_keys(self):
        self.assertEqual(parsers.parse_s3_listing(S3_LISTING),
                         ["backups/db.sql", "public/logo.png"])

    def test_s3_error_code(self):
        self.assertEqual(parsers.parse_xml_error(S3_NO_SUCH)["code"], "NoSuchBucket")

    def test_azure_listing_names(self):
        self.assertEqual(parsers.parse_azure_listing(AZURE_LISTING),
                         ["invoice-001.pdf", "photo.jpg"])

    def test_gcs_json_listing(self):
        self.assertEqual(parsers.gcs_json_listing(GCS_JSON_LISTING),
                         ["exports/users.csv", "readme.txt"])

    def test_gcs_json_listing_rejects_error_body(self):
        self.assertIsNone(parsers.gcs_json_listing('{"error": {"code": 403}}'))

    def test_iam_public_principals(self):
        self.assertEqual(parsers.iam_grants_public(GCS_IAM_PUBLIC), ["allUsers"])
        self.assertEqual(parsers.iam_grants_public(GCS_IAM_PRIVATE), [])

    def test_malformed_bodies_do_not_raise(self):
        for body in ("", "not xml", "{broken json", "<Error><Code>X"):
            self.assertEqual(parsers.parse_xml_error(body), {})
            self.assertEqual(parsers.parse_s3_listing(body), [])
            self.assertEqual(parsers.parse_azure_listing(body), [])


class TestS3(unittest.TestCase):
    def test_public_listing_is_high(self):
        fake = FakeFetch([("s3.amazonaws.com/", "GET", resp(200, S3_LISTING))])
        r = s3.check("demo-bucket", fetch=fake)
        self.assertEqual(r.state, State.PUBLIC_LISTING)
        self.assertIn("public-listing", ids(r))
        self.assertEqual(r.max_severity, Severity.HIGH)
        self.assertEqual(r.object_keys[0], "backups/db.sql")

    def test_empty_public_listing_still_flagged(self):
        fake = FakeFetch([("s3.amazonaws.com/", "GET", resp(200, S3_EMPTY_LISTING))])
        r = s3.check("demo-bucket", fetch=fake)
        self.assertEqual(r.state, State.PUBLIC_LISTING)
        self.assertEqual(r.object_keys, [])

    def test_private_bucket(self):
        fake = FakeFetch([("s3.amazonaws.com/", "GET", resp(403, S3_DENIED))])
        r = s3.check("demo-bucket", fetch=fake)
        self.assertEqual(r.state, State.EXISTS_PRIVATE)
        self.assertEqual(r.max_severity, Severity.INFO)

    def test_not_found(self):
        fake = FakeFetch([("s3.amazonaws.com/", "GET", resp(404, S3_NO_SUCH))])
        r = s3.check("nope-bucket", fetch=fake)
        self.assertEqual(r.state, State.NOT_FOUND)
        self.assertIn("not-found", ids(r))

    def test_region_redirect(self):
        fake = FakeFetch([("s3.amazonaws.com/", "GET",
                           resp(301, S3_REDIRECT, {"x-amz-bucket-region": "eu-west-1"}))])
        r = s3.check("demo-bucket", fetch=fake)
        self.assertEqual(r.state, State.EXISTS)
        self.assertTrue(any("eu-west-1" in n for n in r.notes))

    def test_public_acl_hint_without_write_probe(self):
        fake = FakeFetch([
            ("?acl", "GET", resp(200, S3_ACL_PUBLIC)),
            ("s3.amazonaws.com/", "GET", resp(403, S3_DENIED)),
        ])
        r = s3.check("demo-bucket", fetch=fake)
        self.assertIn("public-acl", ids(r))
        self.assertTrue(all(m in ("HEAD", "GET") for m, _ in fake.calls))

    def test_public_object_read_on_private_listing(self):
        fake = FakeFetch([
            ("backups/db.sql", "HEAD", resp(200)),
            ("s3.amazonaws.com/", "GET", resp(403, S3_DENIED)),
        ])
        r = s3.check("demo-bucket", object_path="backups/db.sql", fetch=fake)
        self.assertEqual(r.state, State.PUBLIC_READ)
        self.assertIn("public-read", ids(r))
        self.assertEqual(r.max_severity, Severity.MEDIUM)

    def test_network_failure_is_unknown(self):
        fake = FakeFetch([("s3.amazonaws.com/", "GET",
                           resp(0, "", ))])
        fake.routes[0][2].error = "timed out"
        r = s3.check("demo-bucket", fetch=fake)
        self.assertEqual(r.state, State.UNKNOWN)


class TestGCS(unittest.TestCase):
    def test_public_listing_xml(self):
        fake = FakeFetch([("storage.googleapis.com/demo", "GET", resp(200, S3_LISTING))])
        r = gcs.check("demo", fetch=fake)
        self.assertEqual(r.state, State.PUBLIC_LISTING)
        self.assertEqual(r.max_severity, Severity.HIGH)

    def test_private_bucket(self):
        fake = FakeFetch([("storage.googleapis.com/demo", "GET", resp(403, S3_DENIED))])
        r = gcs.check("demo", fetch=fake)
        self.assertEqual(r.state, State.EXISTS_PRIVATE)

    def test_not_found(self):
        fake = FakeFetch([("storage.googleapis.com/demo", "GET", resp(404, S3_NO_SUCH))])
        r = gcs.check("demo", fetch=fake)
        self.assertEqual(r.state, State.NOT_FOUND)

    def test_json_listing_fallback(self):
        fake = FakeFetch([
            ("/storage/v1/b/demo/o", "GET", resp(200, GCS_JSON_LISTING)),
            ("storage.googleapis.com/demo", "GET", resp(400, "bad request")),
        ])
        r = gcs.check("demo", fetch=fake)
        self.assertEqual(r.state, State.PUBLIC_LISTING)
        self.assertEqual(r.object_keys[0], "exports/users.csv")

    def test_public_iam_policy_hint(self):
        fake = FakeFetch([
            ("/iam", "GET", resp(200, GCS_IAM_PUBLIC)),
            ("storage.googleapis.com/demo", "GET", resp(403, S3_DENIED)),
        ])
        r = gcs.check("demo", fetch=fake)
        self.assertIn("public-acl", ids(r))
        self.assertTrue(all(m in ("HEAD", "GET") for m, _ in fake.calls))

    def test_public_object_read(self):
        fake = FakeFetch([
            ("demo/exports/users.csv", "HEAD", resp(200)),
            ("storage.googleapis.com/demo", "GET", resp(403, S3_DENIED)),
        ])
        r = gcs.check("demo", object_path="exports/users.csv", fetch=fake)
        self.assertEqual(r.state, State.PUBLIC_READ)


class TestAzure(unittest.TestCase):
    def test_public_listing(self):
        fake = FakeFetch([("comp=list", "GET", resp(200, AZURE_LISTING))])
        r = azure.check("demo-container", account="acct", fetch=fake)
        self.assertEqual(r.state, State.PUBLIC_LISTING)
        self.assertEqual(r.object_keys, ["invoice-001.pdf", "photo.jpg"])
        self.assertEqual(r.max_severity, Severity.HIGH)

    def test_private_container(self):
        fake = FakeFetch([("comp=list", "GET", resp(403, AZURE_PRIVATE))])
        r = azure.check("demo-container", account="acct", fetch=fake)
        self.assertEqual(r.state, State.EXISTS_PRIVATE)

    def test_not_found(self):
        fake = FakeFetch([("comp=list", "GET", resp(404, AZURE_NOT_FOUND))])
        r = azure.check("demo-container", account="acct", fetch=fake)
        self.assertEqual(r.state, State.NOT_FOUND)

    def test_public_access_blob_header(self):
        fake = FakeFetch([
            ("comp=acl", "GET", resp(200, "", {"x-ms-blob-public-access": "blob"})),
            ("comp=list", "GET", resp(403, AZURE_PRIVATE)),
        ])
        r = azure.check("demo-container", account="acct", fetch=fake)
        self.assertIn("public-access-blob", ids(r))
        self.assertEqual(r.max_severity, Severity.MEDIUM)

    def test_public_access_container_header(self):
        fake = FakeFetch([
            ("comp=acl", "GET", resp(200, "", {"x-ms-blob-public-access": "container"})),
            ("comp=list", "GET", resp(200, AZURE_LISTING)),
        ])
        r = azure.check("demo-container", account="acct", fetch=fake)
        self.assertIn("public-access-container", ids(r))

    def test_public_object_read(self):
        fake = FakeFetch([
            ("demo-container/invoice-001.pdf", "HEAD", resp(200)),
            ("comp=list", "GET", resp(403, AZURE_PRIVATE)),
        ])
        r = azure.check("demo-container", account="acct",
                        object_path="invoice-001.pdf", fetch=fake)
        self.assertEqual(r.state, State.PUBLIC_READ)


class TestCliAndReport(unittest.TestCase):
    def _public_s3(self):
        return FakeFetch([("s3.amazonaws.com/", "GET", resp(200, S3_LISTING))])

    def test_fail_on_high_trips_gate(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = cli.main(["demo-bucket", "--provider", "s3", "--fail-on", "high"],
                            fetch=self._public_s3())
        self.assertEqual(code, 1)
        self.assertIn("public_listing", out.getvalue())

    def test_fail_on_none_never_trips(self):
        with redirect_stdout(io.StringIO()):
            code = cli.main(["demo-bucket", "--fail-on", "none"], fetch=self._public_s3())
        self.assertEqual(code, 0)

    def test_private_bucket_passes_gate(self):
        fake = FakeFetch([("s3.amazonaws.com/", "GET", resp(403, S3_DENIED))])
        with redirect_stdout(io.StringIO()):
            code = cli.main(["demo-bucket", "--fail-on", "low"], fetch=fake)
        self.assertEqual(code, 0)

    def test_json_output_shape(self):
        out = io.StringIO()
        with redirect_stdout(out):
            cli.main(["demo-bucket", "--json"], fetch=self._public_s3())
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["tool"], "bucket-hunter")
        self.assertEqual(payload["worst_severity"], "high")
        result = payload["results"][0]
        self.assertEqual(result["state"], "public_listing")
        self.assertTrue(result["findings"][0]["evidence"])
        self.assertTrue(result["findings"][0]["fix"])

    def test_azure_requires_account(self):
        err = io.StringIO()
        with redirect_stderr(err):
            code = cli.main(["demo-container", "--provider", "azure"],
                            fetch=FakeFetch([]))
        self.assertEqual(code, 2)
        self.assertIn("--account", err.getvalue())

    def test_all_provider_skips_azure_without_account(self):
        fake = FakeFetch([("/", "GET", resp(403, S3_DENIED))])
        results = cli.run_checks(["demo"], "all", fetch=fake)
        self.assertEqual([r.provider for r in results], ["s3", "gcs"])

    def test_text_report_has_severity_evidence_fix(self):
        results = cli.run_checks(["demo-bucket"], "s3", fetch=self._public_s3())
        text = render_text(results)
        for needle in ("[HIGH]", "evidence:", "fix:", "Summary:"):
            self.assertIn(needle, text)
        self.assertIn('"state": "public_listing"', render_json(results))

    def test_fetch_layer_refuses_write_methods(self):
        for method in ("PUT", "DELETE", "POST", "PATCH"):
            with self.assertRaises(ValueError):
                real_fetch("https://example.invalid/", method)


if __name__ == "__main__":
    unittest.main()
