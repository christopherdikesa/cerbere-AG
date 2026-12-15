#!/usr/bin/env python3
"""Validate production secret configuration locally or against a live deployment.

CI:
    python scripts/check_prod_secrets.py --static

Before a production release:
    python scripts/check_prod_secrets.py https://collector.example.com
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[1]
REQUIRED_SECRETS = (
    "POSTGRES_PASSWORD",
    "AGENTGUARD_API_KEY",
    "AGENTGUARD_ADMIN_SECRET",
    "AGENTGUARD_FLASK_SECRET",
)


def check(name: str, condition: bool, detail: str = "") -> bool:
    status = "PASS" if condition else "FAIL"
    print(f"{status} {name}" + (f" — {detail}" if detail else ""))
    return condition


def static_checks() -> int:
    """Check that production startup and self-hosted config fail closed."""
    app = (ROOT / "collector/app.py").read_text(encoding="utf-8")
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    template = (ROOT / ".env.selfhost.example").read_text(encoding="utf-8")
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
    failures = []

    def verify(name: str, condition: bool, detail: str = "") -> None:
        if not check(name, condition, detail):
            failures.append(name)

    verify(
        "Production startup requires API key",
        'if not app.config["API_KEY"]' in app
        and "AGENTGUARD_API_KEY must be configured" in app,
    )
    verify(
        "Production startup requires admin secret",
        'if not app.config["ADMIN_SECRET"]' in app
        and "AGENTGUARD_ADMIN_SECRET must be configured" in app,
    )
    verify(
        "Production startup requires Flask signing secret",
        "if not flask_secret:" in app
        and "if is_production:" in app
        and "AGENTGUARD_FLASK_SECRET must be configured" in app,
    )

    for secret in REQUIRED_SECRETS:
        pattern = r"\$\{" + re.escape(secret) + r":\?"
        verify(
            f"Compose refuses missing {secret}",
            re.search(pattern, compose) is not None,
        )
        verify(
            f"Self-host template requires generated {secret}",
            re.search(
                r"^" + re.escape(secret) + r"=__GENERATE__$",
                template,
                re.MULTILINE,
            )
            is not None,
        )

    ignored = set(line.strip() for line in gitignore.splitlines())
    verify("Git ignores local .env files", ".env" in ignored and "*.env" in ignored)

    print(f"\n{len(failures)} production configuration check(s) failed.")
    return 1 if failures else 0


def live_checks(base: str) -> int:
    """Check externally observable controls on a running deployment."""
    base = base.rstrip("/")
    failures = []

    def verify(name: str, condition: bool, detail: str = "") -> None:
        if not check(name, condition, detail):
            failures.append(name)

    try:
        response = requests.get(
            f"{base}/api/metrics", timeout=10, allow_redirects=False
        )
        verify(
            "Metrics API rejects anonymous access",
            response.status_code == 401,
            f"HTTP {response.status_code}; expected 401",
        )

        response = requests.get(
            f"{base}/api/key",
            params={"admin": "changeme"},
            timeout=10,
            allow_redirects=False,
        )
        verify(
            "Legacy default admin secret is rejected",
            response.status_code in (403, 404),
            f"HTTP {response.status_code}",
        )

        response = requests.post(
            f"{base}/admin/customers",
            json={"org_name": "security-check-must-not-be-created"},
            timeout=10,
            allow_redirects=False,
        )
        verify(
            "Customer provisioning rejects anonymous access",
            response.status_code in (401, 403, 404),
            f"HTTP {response.status_code}",
        )

        response = requests.options(
            f"{base}/api/metrics",
            headers={
                "Origin": "https://untrusted-origin.example",
                "Access-Control-Request-Method": "GET",
            },
            timeout=10,
            allow_redirects=False,
        )
        allowed_origin = response.headers.get("Access-Control-Allow-Origin", "")
        verify(
            "CORS rejects an untrusted origin",
            allowed_origin not in ("*", "https://untrusted-origin.example"),
            f"HTTP {response.status_code}; allow-origin={allowed_origin!r}",
        )
    except requests.RequestException as exc:
        print(f"FAIL Could not reach deployment: {exc}")
        return 2

    print(f"\n{len(failures)} live production security check(s) failed.")
    return 1 if failures else 0


def main() -> int:
    if len(sys.argv) == 2 and sys.argv[1] == "--static":
        return static_checks()
    if len(sys.argv) == 2 and sys.argv[1].startswith(("http://", "https://")):
        return live_checks(sys.argv[1])
    print(
        "Usage:\n"
        "  python scripts/check_prod_secrets.py --static\n"
        "  python scripts/check_prod_secrets.py https://collector.example.com",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
