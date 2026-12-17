"""bucket-hunter: cloud storage exposure checker (S3 / GCS / Azure Blob).

Safe, read-only checks only: HEAD/GET requests, no PUT/DELETE, no
destructive probes. Only test buckets you own or are authorised to test.
"""

__version__ = "0.1.0"
__all__ = ["__version__"]
