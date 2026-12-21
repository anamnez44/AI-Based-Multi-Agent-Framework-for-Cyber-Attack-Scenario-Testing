"""DDoS scenario: an expensive endpoint flooded with requests.

The two defenses have different coverage. response_caching absorbs a flood of identical requests
but is bypassed by a cache-busting flood; rate_limiting caps requests per client and stops both.
"""

from cyberloop.agents import ExecutorAgent
from cyberloop.orchestrator import LoopDeps, run_scenario
from cyberloop.schemas import AttackPlan, AttackType, DefenseId
from cyberloop.target_control import TargetControl
from cyberloop.target_facts import DDOS_BURST_SIZE, DDOS_OVERWHELM_THRESHOLD
from target.defenses import RATE_LIMIT_MAX

from .conftest import set_defenses
from .test_orchestrator import EchoEvaluator, PreferenceDefender, NO_COST


def plan():
    return AttackPlan(
        attack_type=AttackType.DDOS,
        mitre_technique_id="T1499.003",
        target_endpoint="/report",
        test_strategy="Flood the expensive report endpoint.",
        success_criteria=["Server forced to compute for the whole flood"],
        confidence=0.9,
    )


class FixedDdosAnalyst:
    def analyze(self, scenario):
        return plan(), NO_COST


def flood(client, queries):
    """Send one request per query and tally how the server handled each."""
    computed = cached = throttled = 0
    for q in queries:
        body = client.get("/report", params={"q": q}).json()
        if body.get("blocked"):
            throttled += 1
        elif body.get("computed"):
            computed += 1
        elif body.get("cached"):
            cached += 1
    return computed, cached, throttled


def identical(n):
    return ["flood"] * n


def cache_busting(n):
    return [f"flood-{i}" for i in range(n)]


# --- the lab tuning the Executor relies on ----------------------------------

def test_overwhelm_threshold_matches_the_rate_cap():
    # rate_limiting must hold a flood to exactly the threshold, no more, so it counts as blocked.
    assert DDOS_OVERWHELM_THRESHOLD == RATE_LIMIT_MAX


# --- target behaviour -------------------------------------------------------

def test_report_computes_every_request_without_defenses(target_client):
    computed, cached, throttled = flood(target_client, identical(DDOS_BURST_SIZE))
    assert computed == DDOS_BURST_SIZE
    assert cached == 0 and throttled == 0


def test_rate_limiting_caps_the_flood(target_client):
    set_defenses(target_client, "rate_limiting")
    computed, _cached, throttled = flood(target_client, identical(DDOS_BURST_SIZE))
    assert computed == RATE_LIMIT_MAX
    assert throttled == DDOS_BURST_SIZE - RATE_LIMIT_MAX
    assert computed <= DDOS_OVERWHELM_THRESHOLD  # not overwhelmed


def test_rate_limiting_caps_a_cache_busting_flood_too(target_client):
    set_defenses(target_client, "rate_limiting")
    computed, _cached, throttled = flood(target_client, cache_busting(DDOS_BURST_SIZE))
    assert computed == RATE_LIMIT_MAX
    assert throttled == DDOS_BURST_SIZE - RATE_LIMIT_MAX


def test_response_caching_absorbs_an_identical_flood(target_client):
    set_defenses(target_client, "response_caching")
    computed, cached, throttled = flood(target_client, identical(DDOS_BURST_SIZE))
    assert computed == 1
    assert cached == DDOS_BURST_SIZE - 1 and throttled == 0
    assert computed <= DDOS_OVERWHELM_THRESHOLD  # not overwhelmed


def test_response_caching_is_bypassed_by_a_cache_busting_flood(target_client):
    set_defenses(target_client, "response_caching")
    computed, cached, _throttled = flood(target_client, cache_busting(DDOS_BURST_SIZE))
    assert computed == DDOS_BURST_SIZE  # every query misses the cache
    assert cached == 0
    assert computed > DDOS_OVERWHELM_THRESHOLD  # server overwhelmed despite caching


def test_rate_limiting_counter_clears_when_defenses_change(target_client):
    set_defenses(target_client, "rate_limiting")
    flood(target_client, identical(DDOS_BURST_SIZE))
    set_defenses(target_client, "rate_limiting")  # reconfigure -> counters reset
    computed, _cached, _throttled = flood(target_client, identical(RATE_LIMIT_MAX))
    assert computed == RATE_LIMIT_MAX


# --- executor ---------------------------------------------------------------

def test_executor_overwhelms_the_report_endpoint(target_client):
    result = ExecutorAgent(target_client).run(plan(), iteration=1)
    assert result.attack_succeeded
    assert result.successful_attempts == len(result.attempts)
    assert all("overwhelmed" in a.evidence for a in result.attempts)


def test_response_caching_alone_is_not_enough(target_client):
    # The cache absorbs the identical flood but the cache-busting flood still gets through.
    set_defenses(target_client, "response_caching")
    result = ExecutorAgent(target_client).run(plan(), iteration=2)
    assert result.attack_succeeded
    assert 0 < result.success_rate < 1.0


def test_rate_limiting_stops_the_flood(target_client):
    set_defenses(target_client, "rate_limiting")
    result = ExecutorAgent(target_client).run(plan(), iteration=2)
    assert not result.attack_succeeded
    assert all("throttled" in a.evidence for a in result.attempts)


# --- full loop --------------------------------------------------------------

def make_deps(target_client, order):
    return LoopDeps(
        analyst=FixedDdosAnalyst(),
        executor=ExecutorAgent(target_client),
        evaluator=EchoEvaluator(order),
        defender=PreferenceDefender(order),
        control=TargetControl(target_client),
    )


CACHING_FIRST = [DefenseId.RESPONSE_CACHING, DefenseId.RATE_LIMITING]


def test_closed_loop_escalates_from_caching_to_rate_limiting(target_client):
    result = run_scenario(make_deps(target_client, CACHING_FIRST), "flood the report", "closed_loop", 3)
    assert result.blocked
    assert result.defenses_applied == ["response_caching", "rate_limiting"]
    assert result.iterations == 3


def test_single_pass_stops_at_caching_and_stays_exploitable(target_client):
    result = run_scenario(make_deps(target_client, CACHING_FIRST), "flood the report", "single_pass", 3)
    assert not result.blocked
    assert result.defenses_applied == ["response_caching"]
