"""The shared whitelist offers all defenses for every attack type; per_attack stays the default."""

import httpx
import pytest

from cyberloop.agents import EvaluatorAgent, ExecutorAgent
from cyberloop.catalog import DEFENSES, defenses_for
from cyberloop.config import Settings
from cyberloop.factory import build_deps
from cyberloop.orchestrator import LoopDeps, run_scenario
from cyberloop.schemas import AttackType, DefenseId
from cyberloop.target_control import TargetControl

from .fakes import FakeStructuredLLM, structured_result
from .test_evaluator import assessment, execution
from .test_orchestrator import EchoEvaluator, FixedAnalyst, PreferenceDefender

IRRELEVANT_FIRST = [
    DefenseId.RESPONSE_CACHING,
    DefenseId.SECURITY_HEADERS,
    DefenseId.LOGIN_DELAY,
    DefenseId.PARAMETERIZED_QUERIES,
]


@pytest.mark.parametrize("attack_type", list(AttackType))
def test_whitelists(attack_type):
    assert defenses_for(attack_type) == DEFENSES[attack_type]
    assert defenses_for(attack_type, "shared") == list(DefenseId)
    assert len(defenses_for(attack_type, "shared")) == 9


def test_per_attack_is_the_default(monkeypatch):
    monkeypatch.delenv("DEFENSE_WHITELIST", raising=False)
    assert Settings(_env_file=None).defense_whitelist == "per_attack"


def test_factory_gives_the_evaluator_and_the_loop_the_same_whitelist():
    settings = Settings(_env_file=None, defense_whitelist="shared")
    with httpx.Client() as client:
        deps = build_deps(settings, client)
    assert deps.whitelist == deps.evaluator.whitelist == "shared"


def test_evaluator_offers_and_accepts_every_defense_only_when_shared():
    # Rate limiting is not a SQL injection defense, so per_attack rejects it (see test_evaluator).
    llm = FakeStructuredLLM(structured_result(assessment(DefenseId.RATE_LIMITING)))
    report, stats = EvaluatorAgent(llm, whitelist="shared").evaluate(execution(succeeded=True), [])
    assert stats.attempts == 1
    assert report.assessment.recommended_defenses == [DefenseId.RATE_LIMITING]
    assert all(f"- {d.value}:" in llm.calls[0][-1].content for d in DefenseId)

    llm = FakeStructuredLLM(structured_result(assessment(DefenseId.WAF_RULES)))
    EvaluatorAgent(llm).evaluate(execution(succeeded=True), [])
    offered = {d for d in DefenseId if f"- {d.value}:" in llm.calls[0][-1].content}
    assert offered == set(DEFENSES[AttackType.SQL_INJECTION])


class RecordingDefender(PreferenceDefender):
    def __init__(self, order):
        super().__init__(order)
        self.offered = []

    def decide(self, evaluation, allowed):
        self.offered.append(list(allowed))
        return super().decide(evaluation, allowed)


def run_shared(target_client, order, mode="closed_loop"):
    defender = RecordingDefender(order)
    deps = LoopDeps(
        analyst=FixedAnalyst(),
        executor=ExecutorAgent(target_client),
        evaluator=EchoEvaluator(order),
        defender=defender,
        control=TargetControl(target_client),
        whitelist="shared",
    )
    return run_scenario(deps, "SQL injection in the login form", mode, max_iterations=3), defender


def test_shared_loop_can_run_out_of_budget_unprotected(target_client):
    result, defender = run_shared(target_client, IRRELEVANT_FIRST)
    assert not result.blocked
    assert result.whitelist == "shared"
    assert result.defenses_applied == ["response_caching", "security_headers", "login_delay"]
    assert "iteration limit" in result.stop_reason
    # Every step offers all nine minus what is already deployed.
    assert [len(offered) for offered in defender.offered] == [9, 8, 7]
    assert set(defender.offered[2]) == set(DefenseId) - set(IRRELEVANT_FIRST[:2])


def test_shared_loop_stops_at_the_right_defense(target_client):
    result, _ = run_shared(target_client, IRRELEVANT_FIRST[2:])
    assert result.blocked
    assert result.defenses_applied == ["login_delay", "parameterized_queries"]
