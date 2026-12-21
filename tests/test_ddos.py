"""DDoS scenario: an expensive endpoint flooded with requests.

The two defenses have different coverage. response_caching absorbs a flood of identical requests
but is bypassed by a cache-busting flood; rate_limiting caps requests per client and stops both.
"""

from cyberloop.target_facts import DDOS_BURST_SIZE, DDOS_OVERWHELM_THRESHOLD
from target.defenses import RATE_LIMIT_MAX

from .conftest import set_defenses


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
