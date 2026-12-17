"""Edge cases: hostile/malformed provider bodies and report boundaries.

Provider error bodies are attacker-influenced input for a checker like
this; parsers must degrade to "unknown", never raise or invent exposure.
All fetch behaviour is stubbed — no live cloud calls.
"""
import json
import unittest

from bucket_hunter.cli import run_checks
from bucket_hunter.http_client import Response, fetch
from bucket_hunter.models import BucketResult, Finding, Severity, State
from bucket_hunter.parsers import (
    acl_grants_public,
    gcs_json_listing,
    iam_grants_public,
    parse_azure_listing,
    parse_s3_listing,
    parse_xml_error,
)
from bucket_hunter.providers import s3
from bucket_hunter.report import render_json, render_text
from tests.fixtures import FakeFetch, resp


class ParserEdgeTests(unittest.TestCase):
    def test_s3_listing_skips_empty_keys_and_decodes_entities(self):
        body = (
            '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
            "<Contents><Key></Key></Contents>"
            "<Contents><Key>a&amp;b/ünïcode.txt</Key></Contents>"
            "</ListBucketResult>"
        )
        self.assertEqual(parse_s3_listing(body), ["a&b/ünïcode.txt"])

    def test_wrong_root_element_is_not_a_listing(self):
        self.assertEqual(parse_s3_listing("<EnumerationResults/>"), [])
        self.assertEqual(parse_azure_listing("<ListBucketResult/>"), [])
        self.assertEqual(parse_xml_error("plain text, no xml"), {})
        self.assertEqual(parse_xml_error(""), {})

    def test_gcs_listing_tolerates_malformed_items(self):
        body = json.dumps({
            "kind": "storage#objects",
            "items": [{"name": "ok.txt"}, {"no_name": 1}, "junk", {"name": ""}],
        })
        self.assertEqual(gcs_json_listing(body), ["ok.txt"])
        self.assertIsNone(gcs_json_listing('{"kind": "storage#bucket"}'))
        self.assertIsNone(gcs_json_listing("not json"))

    def test_iam_public_principals_and_malformed_bindings(self):
        body = json.dumps({"bindings": [
            None,
            {"members": ["allAuthenticatedUsers", "user:owner@example.com"]},
            {"members": "allUsers"},  # wrong type: must not match by substring
            {},
        ]})
        self.assertEqual(iam_grants_public(body), ["allAuthenticatedUsers"])
        self.assertEqual(iam_grants_public("[]"), [])
        self.assertFalse(acl_grants_public(""))
        self.assertFalse(acl_grants_public(None))


class ModelAndReportEdgeTests(unittest.TestCase):
    def test_severity_parse_normalises_and_rejects(self):
        self.assertIs(Severity.parse(" High "), Severity.HIGH)
        with self.assertRaises(ValueError):
            Severity.parse("severe")

    def test_empty_result_defaults_and_dict_isolation(self):
        result = BucketResult(provider="s3", name="demo")
        self.assertIs(result.max_severity, Severity.INFO)
        result.object_keys.append("k.txt")
        payload = result.to_dict()
        payload["object_keys_sample"].append("mutated")
        self.assertEqual(result.object_keys, ["k.txt"])

    def test_render_with_no_results(self):
        self.assertIn("0 target(s)", render_text([]))
        payload = json.loads(render_json([]))
        self.assertEqual(payload["worst_severity"], "info")
        self.assertEqual(payload["results"], [])

    def test_response_header_lookup_is_case_insensitive(self):
        response = Response(status=200, headers={"x-amz-bucket-region": "eu-west-1"})
        self.assertEqual(response.header("X-Amz-Bucket-Region"), "eu-west-1")
        self.assertEqual(response.header("missing", "fallback"), "fallback")


class ProviderEdgeTests(unittest.TestCase):
    def test_fetch_refuses_write_methods_case_insensitively(self):
        for method in ("put", "Delete", "POST", "PATCH"):
            with self.assertRaises(ValueError):
                fetch("https://example.invalid/", method=method)

    def test_s3_base_url_with_and_without_region(self):
        self.assertEqual(s3.base_url("demo"), "https://demo.s3.amazonaws.com")
        self.assertEqual(
            s3.base_url("demo", "eu-west-1"),
            "https://demo.s3.eu-west-1.amazonaws.com",
        )

    def test_object_path_is_quoted_and_leading_slash_stripped(self):
        fetch_stub = FakeFetch([
            ("?acl", "GET", resp(403)),
            ("/", "GET", resp(403, "<Error><Code>AccessDenied</Code></Error>")),
            ("my%20file.txt", "HEAD", resp(200)),
        ])
        result = s3.check("demo", object_path="/my file.txt", fetch=fetch_stub)
        self.assertIs(result.state, State.PUBLIC_READ)
        head_urls = [url for method, url in fetch_stub.calls if method == "HEAD"]
        self.assertTrue(head_urls and head_urls[0].endswith("/my%20file.txt"))

    def test_run_checks_all_with_account_includes_azure_in_order(self):
        fetch_stub = FakeFetch([])  # everything 403/private by default
        results = run_checks(["demo"], "all", account="acct", fetch=fetch_stub)
        self.assertEqual([r.provider for r in results], ["s3", "gcs", "azure"])
        # Duplicate names are checked as given, not silently deduplicated.
        results = run_checks(["demo", "demo"], "s3", fetch=fetch_stub)
        self.assertEqual(len(results), 2)

    def test_finding_dict_serialises_severity_as_value(self):
        finding = Finding("x", "t", Severity.MEDIUM, "e", "f")
        self.assertEqual(finding.to_dict()["severity"], "medium")
        json.dumps(finding.to_dict())  # must stay JSON-serialisable


if __name__ == "__main__":
    unittest.main()
