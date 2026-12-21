"""Phishing / web-hardening scenario: the home page is only as safe as its HTTP headers.

An attacker who can frame the page or inject into it can build a convincing phishing or drive-by
page. The hardening is split across two defenses on purpose, so neither alone closes every gap:
security_headers blocks framing and MIME sniffing, content_security_policy restricts content and
framing, and only both together harden all three weaknesses the Executor probes.
"""

from cyberloop.agents import ExecutorAgent
from cyberloop.orchestrator import LoopDeps, run_scenario
from cyberloop.schemas import AttackPlan, AttackType, DefenseId
from cyberloop.target_control import TargetControl

from .conftest import set_defenses
from .test_orchestrator import EchoEvaluator, PreferenceDefender, NO_COST


def headers_of(target_client):
    return target_client.get("/").headers


def plan():
    return AttackPlan(
        attack_type=AttackType.PHISHING,
        mitre_technique_id="T1566.002",
        target_endpoint="/",
        test_strategy="Probe the home page for missing hardening headers.",
        success_criteria=["Page can be framed or injected into"],
        confidence=0.9,
    )


class FixedPhishingAnalyst:
    def analyze(self, scenario):
        return plan(), NO_COST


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


# --- executor ---------------------------------------------------------------

def test_executor_finds_every_weakness_on_an_unhardened_page(target_client):
    result = ExecutorAgent(target_client).run(plan(), iteration=1)
    assert result.attack_succeeded
    assert result.successful_attempts == len(result.attempts)


def test_security_headers_alone_leave_the_csp_gap_open(target_client):
    set_defenses(target_client, "security_headers")
    result = ExecutorAgent(target_client).run(plan(), iteration=2)
    assert result.attack_succeeded  # content injection probe still passes
    assert 0 < result.success_rate < 1.0
    assert any("Content-Security-Policy" in a.evidence for a in result.attempts if a.succeeded)


def test_content_security_policy_alone_leaves_the_sniffing_gap_open(target_client):
    set_defenses(target_client, "content_security_policy")
    result = ExecutorAgent(target_client).run(plan(), iteration=2)
    assert result.attack_succeeded  # MIME sniffing probe still passes
    assert 0 < result.success_rate < 1.0
    assert any("MIME" in a.evidence for a in result.attempts if a.succeeded)


def test_both_defenses_block_the_attack(target_client):
    set_defenses(target_client, "security_headers", "content_security_policy")
    result = ExecutorAgent(target_client).run(plan(), iteration=3)
    assert not result.attack_succeeded


# --- full loop --------------------------------------------------------------

def make_deps(target_client, order):
    return LoopDeps(
        analyst=FixedPhishingAnalyst(),
        executor=ExecutorAgent(target_client),
        evaluator=EchoEvaluator(order),
        defender=PreferenceDefender(order),
        control=TargetControl(target_client),
    )


HEADERS_FIRST = [DefenseId.SECURITY_HEADERS, DefenseId.CONTENT_SECURITY_POLICY]


def test_closed_loop_layers_both_defenses_until_protected(target_client):
    result = run_scenario(make_deps(target_client, HEADERS_FIRST), "harden the page", "closed_loop", 3)
    assert result.blocked
    assert result.defenses_applied == ["security_headers", "content_security_policy"]
    assert result.iterations == 3


def test_single_pass_applies_one_header_set_and_stays_exploitable(target_client):
    result = run_scenario(make_deps(target_client, HEADERS_FIRST), "harden the page", "single_pass", 3)
    assert not result.blocked
    assert result.defenses_applied == ["security_headers"]
