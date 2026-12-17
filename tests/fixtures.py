"""Canned provider responses + a stub fetch layer.

No test in this suite touches the network: every check runs against
FakeFetch, which replays the fixture bodies below.
"""
from bucket_hunter.http_client import Response

S3_LISTING = """<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>demo-bucket</Name><Prefix></Prefix><IsTruncated>false</IsTruncated>
  <Contents><Key>backups/db.sql</Key><Size>1234</Size></Contents>
  <Contents><Key>public/logo.png</Key><Size>99</Size></Contents>
</ListBucketResult>"""

S3_EMPTY_LISTING = """<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>demo-bucket</Name><IsTruncated>false</IsTruncated>
</ListBucketResult>"""

S3_NO_SUCH = """<?xml version="1.0" encoding="UTF-8"?>
<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message></Error>"""

S3_DENIED = """<?xml version="1.0" encoding="UTF-8"?>
<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>"""

S3_REDIRECT = """<?xml version="1.0" encoding="UTF-8"?>
<Error><Code>PermanentRedirect</Code><Message>Use the region endpoint</Message></Error>"""

S3_ACL_PUBLIC = """<?xml version="1.0"?>
<AccessControlPolicy xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <AccessControlList><Grant>
    <Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="Group">
      <URI>http://acs.amazonaws.com/groups/global/AllUsers</URI></Grantee>
    <Permission>READ</Permission>
  </Grant></AccessControlList>
</AccessControlPolicy>"""

GCS_JSON_LISTING = (
    '{"kind": "storage#objects", "items": '
    '[{"name": "exports/users.csv"}, {"name": "readme.txt"}]}'
)

GCS_IAM_PUBLIC = (
    '{"kind": "storage#policy", "bindings": '
    '[{"role": "roles/storage.objectViewer", "members": ["allUsers"]}]}'
)

GCS_IAM_PRIVATE = (
    '{"kind": "storage#policy", "bindings": '
    '[{"role": "roles/storage.objectViewer", "members": ["user:owner@example.com"]}]}'
)

AZURE_LISTING = """<?xml version="1.0" encoding="utf-8"?>
<EnumerationResults ServiceEndpoint="https://acct.blob.core.windows.net/"
    ContainerName="demo-container">
  <Blobs>
    <Blob><Name>invoice-001.pdf</Name></Blob>
    <Blob><Name>photo.jpg</Name></Blob>
  </Blobs>
</EnumerationResults>"""

AZURE_NOT_FOUND = """<?xml version="1.0" encoding="utf-8"?>
<Error><Code>ContainerNotFound</Code><Message>The specified container does not exist.</Message></Error>"""

AZURE_PRIVATE = """<?xml version="1.0" encoding="utf-8"?>
<Error><Code>PublicAccessNotPermitted</Code>
<Message>Public access is not permitted on this storage account.</Message></Error>"""


class FakeFetch:
    """Stub fetch: routes are (url-substring, method-or-None, Response).

    First match wins; unmatched requests return 403 with an empty body,
    which every provider treats as 'exists, private' — a safe default.
    Records calls so tests can assert only HEAD/GET were used.
    """

    def __init__(self, routes):
        self.routes = list(routes)
        self.calls = []

    def __call__(self, url, method="GET", timeout=10.0):
        self.calls.append((method, url))
        for needle, want_method, resp in self.routes:
            if needle in url and (want_method is None or want_method == method):
                return Response(status=resp.status, headers=dict(resp.headers),
                                body=resp.body, url=url, error=resp.error)
        return Response(status=403, headers={}, body="", url=url)


def resp(status, body="", headers=None):
    return Response(status=status, headers=headers or {}, body=body)
