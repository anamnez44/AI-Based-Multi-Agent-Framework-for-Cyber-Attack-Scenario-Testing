"""Random-choice baseline for the shared whitelist: all 9 defenses for every attack type.

The outcome of an attack depends only on the set of active defenses (the target clears its counters
on every change), so every set of up to MAX_ITERATIONS defenses is measured once per scenario. All
orders a random Defender could deploy are then derived from these measurements, each equally likely,
which makes the expectation exact. The attack type is set correctly and no LLM is involved.

Needs the target running (docker compose up -d --build).

Usage:
  python scripts/random_baseline_shared.py   # -> results/random_baseline_shared.csv and .md
"""

import argparse
import csv
from fractions import Fraction
from itertools import combinations, permutations
from typing import NamedTuple

from random_baseline import ScriptedAgents
from summarize_batch import table

from cyberloop.agents import ExecutorAgent
from cyberloop.catalog import DEFENSES
from cyberloop.config import Settings
from cyberloop.factory import target_client
from cyberloop.schemas import AttackType, DefenseId
from cyberloop.target_control import TargetControl

DEFENSE_IDS = [d.value for d in DefenseId]
Rates = dict[tuple[str, frozenset], float]  # (scenario, active defenses) -> attack success rate


class Draw(NamedTuple):
    """What one random order of defenses leads to in the closed loop."""

    first_correct: int  # the first defense alone blocks the attack
    first_relevant: int  # the first defense is on the per-attack whitelist of this attack type
    protected: int  # the attack is blocked within the budget
    steps: int  # defenses deployed; an order that never blocks the attack uses the whole budget


def measure(client, budget: int) -> Rates:
    executor, control = ExecutorAgent(client), TargetControl(client)
    rates = {}
    try:
        for attack_type in AttackType:
            plan, _ = ScriptedAgents(attack_type, ()).analyze("")
            for size in range(budget + 1):
                for active in combinations(DEFENSE_IDS, size):
                    control.set_active(active)
                    rates[(attack_type.value, frozenset(active))] = executor.run(plan, 1).success_rate
    finally:
        control.reset()
    return rates


def save(rates: Rates, path: str) -> None:
    with open(path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["scenario", "active_defenses", "attack_success_rate"])
        for (scenario, active), rate in rates.items():
            writer.writerow([scenario, "; ".join(d for d in DEFENSE_IDS if d in active), rate])


def load_rates(path: str) -> Rates:
    with open(path, encoding="utf-8", newline="") as handle:
        return {
            (row["scenario"], frozenset(filter(None, row["active_defenses"].split("; ")))):
                float(row["attack_success_rate"])
            for row in csv.DictReader(handle)
        }


def random_draws(rates: Rates, budget: int) -> dict[str, list[Draw]]:
    """Every equally likely order of `budget` defenses out of the whitelist, per scenario."""
    draws = {}
    for attack_type in AttackType:
        scenario = attack_type.value
        relevant = {d.value for d in DEFENSES[attack_type]}
        draws[scenario] = []
        for order in permutations(DEFENSE_IDS, budget):
            blocked = [rates[(scenario, frozenset(order[:n]))] == 0 for n in range(1, budget + 1)]
            draws[scenario].append(Draw(
                first_correct=int(blocked[0]),
                first_relevant=int(order[0] in relevant),
                protected=int(any(blocked)),
                steps=blocked.index(True) + 1 if any(blocked) else budget,
            ))
    return draws


def expectation(draws: list[Draw], field: str) -> Fraction:
    return Fraction(sum(getattr(d, field) for d in draws), len(draws))


def minimal_blocking_sets(rates: Rates, scenario: str) -> list[frozenset]:
    blocking = [active for (s, active), rate in rates.items() if s == scenario and rate == 0]
    return [active for active in blocking if not any(other < active for other in blocking)]


def render(rates: Rates, budget: int, source: str) -> str:
    draws = random_draws(rates, budget)

    def percent(value: Fraction) -> str:
        return f"{value} ({float(value):.1%})"

    sets, expected = [], []
    for scenario, orders in draws.items():
        minimal = " or ".join(
            " + ".join(d for d in DEFENSE_IDS if d in active) for active in minimal_blocking_sets(rates, scenario)
        )
        sets.append([scenario, f"{rates[(scenario, frozenset())]:.3f}", minimal])
        steps = expectation(orders, "steps")
        expected.append([
            scenario, percent(expectation(orders, "first_correct")), percent(expectation(orders, "first_relevant")),
            percent(expectation(orders, "protected")), f"{steps} ({float(steps):.2f})",
        ])
    count = len(next(iter(draws.values())))
    return "\n".join([
        "# Random-choice baseline with the shared whitelist",
        "",
        f"Generated by `scripts/random_baseline_shared.py`; measurements in `{source}`.",
        "",
        f"- Whitelist: all {len(DEFENSE_IDS)} defenses for every attack type; at most {budget} per run",
        f"- Measured on the target: every set of 0 to {budget} active defenses, {len(rates)} measurements "
        f"({len(rates) // len(draws)} per scenario)",
        f"- A random Defender deploys a new defense at each step with equal probability: {count} equally likely "
        "orders per scenario. The correct attack type is given; no LLM is involved",
        "",
        "## What blocks each attack",
        "",
        "Smallest sets of defenses with an attack success rate of 0. Every other measured set that blocks "
        "the attack contains one of them.",
        "",
        *table(["Scenario", "Success rate without defenses", "Blocked by"], "lrl", sets),
        "## Exact expectation of a random choice",
        "",
        "- **First defense correct**: the first defense alone blocks the attack.",
        "- **First defense relevant**: the first defense is on the per-attack whitelist of this attack type.",
        f"- **Protected in the end**: the closed loop blocks the attack with at most {budget} defenses.",
        f"- **Defenses deployed**: closed loop; an order that never blocks the attack counts as {budget}.",
        "",
        *table(["Scenario", "First defense correct", "First defense relevant", "Protected in the end",
                "Defenses deployed"], "lrrrr", expected),
    ]).rstrip("\n") + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description="Measure the random-choice baseline of the shared whitelist")
    parser.add_argument("--out", default="results/random_baseline_shared", help="output path without extension")
    args = parser.parse_args()

    settings = Settings()
    with target_client(settings) as client:
        client.get("/health").raise_for_status()
        rates = measure(client, settings.max_iterations)
    save(rates, f"{args.out}.csv")
    with open(f"{args.out}.md", "w", encoding="utf-8", newline="\n") as handle:
        handle.write(render(load_rates(f"{args.out}.csv"), settings.max_iterations, f"{args.out}.csv"))
    print(f"{len(rates)} measurements -> {args.out}.csv, {args.out}.md")


if __name__ == "__main__":
    main()
