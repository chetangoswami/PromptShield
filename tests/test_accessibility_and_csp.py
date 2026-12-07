"""Automated WCAG 2.1 AA accessibility, CSP, and payload-validation tests."""

from __future__ import annotations

import re
from pathlib import Path

from fastapi.testclient import TestClient

from api.server import app, reset_rate_limits

WEB_INDEX = Path(__file__).resolve().parent.parent / "web" / "index.html"


def test_wcag_landmarks_and_zero_unlabeled_svgs():
    html = WEB_INDEX.read_text(encoding="utf-8")
    assert 'class="skip-link"' in html
    assert 'id="main-content"' in html
    assert 'for="prompt-input"' in html
    assert 'aria-live="polite"' in html
    assert 'aria-controls="tab-playground"' in html
    assert 'aria-controls="tab-benchmark"' in html
    assert 'aria-label="Filter test cases by ID, prompt, or rule"' in html

    # No inline style attributes in HTML (clean CSP posture)
    assert re.search(r'\bstyle\s*=', html) is None

    # Every <svg> element must declare either aria-hidden or role
    unlabeled_svgs = re.findall(r"<svg(?![^>]*(?:aria-hidden|role=))", html)
    assert unlabeled_svgs == []


def test_oversized_secret_item_rejected_with_422():
    reset_rate_limits()
    client = TestClient(app)
    resp = client.post(
        "/v1/guard/check",
        json={"prompt": "Hello", "extra_secrets": ["A" * 300]},
    )
    assert resp.status_code == 422


def test_strict_csp_has_no_unsafe_inline_scripts():
    reset_rate_limits()
    client = TestClient(app)
    resp = client.get("/")
    assert resp.status_code == 200
    csp = resp.headers.get("content-security-policy", "")
    assert "script-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp
