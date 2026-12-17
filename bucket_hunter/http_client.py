"""Fetch layer: the only place that touches the network.

Stdlib urllib only. Only HEAD/GET are ever issued (read-only by design);
any other method is refused here so no caller can accidentally probe with
PUT/DELETE. Tests stub this layer, so the suite makes no live cloud calls.
"""
from __future__ import annotations

import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Callable

ALLOWED_METHODS = ("HEAD", "GET")
USER_AGENT = "bucket-hunter/0.1.0 (authorised security testing)"


@dataclass
class Response:
    status: int                     # 0 means the request never completed
    headers: dict = field(default_factory=dict)  # lower-cased keys
    body: str = ""
    url: str = ""
    error: str = ""                 # transport error text when status == 0

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)


# A fetch callable: (url, method, timeout) -> Response
Fetch = Callable[[str, str, float], Response]


def fetch(url: str, method: str = "GET", timeout: float = 10.0) -> Response:
    method = method.upper()
    if method not in ALLOWED_METHODS:
        raise ValueError(
            f"bucket-hunter is read-only: refusing method {method!r} "
            f"(allowed: {', '.join(ALLOWED_METHODS)})"
        )
    req = urllib.request.Request(
        url, method=method, headers={"User-Agent": USER_AGENT}
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace") if method == "GET" else ""
            return Response(
                status=resp.status,
                headers={k.lower(): v for k, v in resp.headers.items()},
                body=body,
                url=url,
            )
    except urllib.error.HTTPError as exc:
        # 403/404 etc. are answers, not failures: providers encode the
        # exposure state in the status + XML/JSON error body.
        try:
            body = exc.read().decode("utf-8", errors="replace") if method == "GET" else ""
        except Exception:
            body = ""
        headers = {}
        if exc.headers is not None:
            headers = {k.lower(): v for k, v in exc.headers.items()}
        return Response(status=exc.code, headers=headers, body=body, url=url)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return Response(status=0, url=url, error=str(exc))
