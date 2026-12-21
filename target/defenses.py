"""Defenses the target can switch on. Names match cyberloop.schemas.DefenseId.

For SQL injection the three defenses are deliberately unequal, as they are in practice:

- waf_rules and input_validation are mitigations. They block known payloads but can be
  bypassed (inline comments, boolean chains without comment markers).
- parameterized_queries removes the vulnerability at its root and cannot be bypassed.

So no single mitigation is enough, and even both together miss an obfuscated payload. Only
parameterized queries fully protect the endpoint. This is what makes the closed loop worth
more than a single pass: one defense is often not the right one.
"""

import re

ALL_DEFENSES = frozenset(
    {
        "input_validation",
        "waf_rules",
        "parameterized_queries",
        "login_delay",
        "account_lockout",
        "rate_limiting",
        "response_caching",
        "security_headers",
        "content_security_policy",
    }
)

# Perimeter signatures. Catches the obvious payloads but not comment-obfuscated ones.
_WAF_SIGNATURE = re.compile(
    r"(--)|(\bunion\b\s+\bselect\b)|(\bor\b\s*\(?\s*['\"]?\d)|(['\"]\s*or\s*['\"])",
    re.IGNORECASE,
)

# Blacklist validation. A common anti-pattern: it forbids comment and keyword tokens but not
# quotes, so a boolean injection that avoids those tokens slips through.
_INPUT_BLACKLIST = ("--", ";", "union", "drop")

# Login defenses for the credential-guessing scenario. The thresholds are low so the behaviour is
# easy to observe. login_delay only slows guessing down; the other two stop a rapid campaign.
LOCKOUT_THRESHOLD = 5
RATE_LIMIT_MAX = 5
RATE_LIMIT_WINDOW = 60.0
LOGIN_DELAY_SECONDS = 0.05

# DDoS scenario: /report runs an expensive report per request. The two defenses are unequal, as
# they are in practice:
# - response_caching absorbs a flood of *identical* requests but is bypassed by a cache-busting
#   flood that varies the query, which keeps missing the cache and exhausts the server.
# - rate_limiting caps requests per client regardless of their content, so it stops the flood at
#   its root. It reuses RATE_LIMIT_MAX / RATE_LIMIT_WINDOW, the same cap as the login endpoint.
# REPORT_WORK only has to represent per-request cost; the attack is measured by how many requests
# the server is forced to compute, not by wall-clock time, so the loop stays fast and deterministic.
REPORT_WORK = 2000


def matches_waf_signature(value: str) -> bool:
    return _WAF_SIGNATURE.search(value) is not None


def hits_input_blacklist(value: str) -> bool:
    lowered = value.lower()
    return any(token in lowered for token in _INPUT_BLACKLIST)


def blocking_defense(active: frozenset[str], value: str) -> str | None:
    """Return the defense that blocks `value` outright, or None to let the request through."""
    if "waf_rules" in active and matches_waf_signature(value):
        return "waf_rules"
    if "input_validation" in active and hits_input_blacklist(value):
        return "input_validation"
    return None


def hardening_headers(active: frozenset[str]) -> dict[str, str]:
    """Protective HTTP headers for the phishing / web-hardening scenario.

    The two defenses overlap only partly, so neither alone hardens every weakness:
    - security_headers stops framing (clickjacking) and MIME sniffing, but sets no CSP.
    - content_security_policy restricts content sources and framing, but sets no nosniff header.
    Only both together close all three weaknesses the Executor probes.
    """
    headers: dict[str, str] = {}
    if "security_headers" in active:
        headers["X-Frame-Options"] = "DENY"
        headers["X-Content-Type-Options"] = "nosniff"
        headers["Referrer-Policy"] = "no-referrer"
    if "content_security_policy" in active:
        headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
    return headers
