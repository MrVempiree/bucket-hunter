# Security Policy

## Authorised use only

bucket-hunter checks cloud storage exposure. Only test buckets and
containers you own or are explicitly authorised to test. Checking
storage you do not own may violate the provider's terms and applicable
law. The tool does not enumerate or brute-force bucket names.

The tool is read-only by design: it issues anonymous HEAD/GET requests
only, never attempts uploads or deletes, and never downloads object
contents (the object check is a HEAD request).

## Reporting a vulnerability

If you find a security issue in bucket-hunter itself, please open a
GitHub issue on the repository or contact the maintainer,
Lavish Gangwar (https://github.com/MrVempiree). Do not include real
credentials or private bucket data in reports.
