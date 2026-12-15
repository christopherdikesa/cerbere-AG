#!/usr/bin/env python3
"""Black-box acceptance checks for a running Community self-hosted deployment.

Usage:
    python scripts/selfhost_smoke.py http://127.0.0.1:8080
"""

from __future__ import annotations

import json
import sys
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener



class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, new_url):
        return None


_OPENER = build_opener(_NoRedirect)


def request(base: str, path: str, *, method: str = "GET", headers=None, body=None):
    payload = None if body is None else json.dumps(body).encode("utf-8")
    req = Request(
        base + path,
        data=payload,
        headers=headers or {},
        method=method,
    )
    try:
        with _OPENER.open(req, timeout=10) as response:
            return response.status, dict(response.headers), response.read()
    except HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()
    except URLError as exc:
        raise RuntimeError(f"{method} {path}: service unreachable: {exc}") from exc


def main() -> int:
    if len(sys.argv) != 2:
        print(
            "Usage: python scripts/selfhost_smoke.py <collector-url>", file=sys.stderr
        )
        return 2

    base = sys.argv[1].rstrip("/")
    failures = []

    def check(name: str, condition: bool, detail: str = "") -> None:
        print(
            f"{'PASS' if condition else 'FAIL'} {name}"
            + (f" — {detail}" if detail else "")
        )
        if not condition:
            failures.append(name)

    print(f"Community self-hosted acceptance: {base}")

    status, _, body = request(base, "/healthz")
    try:
        health = json.loads(body or b"{}")
    except json.JSONDecodeError:
        health = {}
    check(
        "Collector health and database connectivity",
        status == 200 and health.get("status") == "ok",
        f"HTTP {status}; payload={health}",
    )

    status, _, _ = request(base, "/login")
    check("Login page is served", status == 200, f"HTTP {status}")

    for dashboard_path in ("/", "/legacy"):
        status, headers, _ = request(base, dashboard_path)
        redirected_to_login = status in (
            301,
            302,
            303,
            307,
            308,
        ) and "/login" in headers.get("Location", "")
        check(
            f"Dashboard route {dashboard_path} requires authentication",
            status == 401 or redirected_to_login,
            f"HTTP {status}; location={headers.get('Location', '')!r}",
        )

    status, _, _ = request(base, "/api/auth/me")
    check(
        "Human identity endpoint rejects anonymous access",
        status == 401,
        f"HTTP {status}",
    )

    status, _, _ = request(base, "/api/metrics")
    check("Metrics API rejects anonymous access", status == 401, f"HTTP {status}")

    status, _, _ = request(base, "/api/key?admin=changeme")
    check(
        "Legacy default admin secret is rejected",
        status in (403, 404),
        f"HTTP {status}",
    )

    status, _, _ = request(
        base,
        "/admin/customers",
        method="POST",
        headers={"Content-Type": "application/json"},
        body={"org_name": "selfhost-smoke-must-not-be-created"},
    )
    check(
        "Customer provisioning rejects anonymous access",
        status in (403, 404),
        f"HTTP {status}",
    )

    status, headers, _ = request(
        base,
        "/api/metrics",
        method="OPTIONS",
        headers={
            "Origin": "https://untrusted-origin.example",
            "Access-Control-Request-Method": "GET",
        },
    )
    allowed_origin = headers.get("Access-Control-Allow-Origin", "")
    check(
        "CORS does not allow an untrusted origin",
        status < 500
        and allowed_origin not in ("*", "https://untrusted-origin.example"),
        f"HTTP {status}; allow-origin={allowed_origin!r}",
    )

    print(f"\n{len(failures)} failed acceptance check(s).")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
