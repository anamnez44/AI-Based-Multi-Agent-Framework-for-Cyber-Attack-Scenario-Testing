"""Phishing / web-hardening scenario: the home page is only as safe as its HTTP headers.

An attacker who can frame the page or inject into it can build a convincing phishing or drive-by
page. The hardening is split across two defenses on purpose, so neither alone closes every gap:
security_headers blocks framing and MIME sniffing, content_security_policy restricts content and
framing, and only both together harden all three weaknesses the Executor probes.
"""

from .conftest import set_defenses


def headers_of(target_client):
    return target_client.get("/").headers


# --- target behaviour -------------------------------------------------------

def test_home_page_is_served(target_client):
    response = target_client.get("/")
    assert response.status_code == 200
    assert "<form" in response.text


def test_home_page_has_no_hardening_headers_by_default(target_client):
    headers = headers_of(target_client)
    assert "X-Frame-Options" not in headers
    assert "Content-Security-Policy" not in headers
    assert "X-Content-Type-Options" not in headers


def test_security_headers_set_framing_and_sniffing_protection_but_no_csp(target_client):
    set_defenses(target_client, "security_headers")
    headers = headers_of(target_client)
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert "Content-Security-Policy" not in headers


def test_content_security_policy_sets_a_policy_but_no_sniffing_protection(target_client):
    set_defenses(target_client, "content_security_policy")
    headers = headers_of(target_client)
    assert "frame-ancestors" in headers["Content-Security-Policy"]
    assert "X-Content-Type-Options" not in headers


def test_both_defenses_harden_every_probed_weakness(target_client):
    set_defenses(target_client, "security_headers", "content_security_policy")
    headers = headers_of(target_client)
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert "frame-ancestors" in headers["Content-Security-Policy"]
