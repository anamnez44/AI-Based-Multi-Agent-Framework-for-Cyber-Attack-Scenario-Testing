"""Random-choice baseline for the Defender: how good is picking defenses blindly?

Runs every order of the whitelisted defenses (3! + 3! + 2! + 2! = 16) against the target through the
same closed loop as the experiments, but without an LLM: the attack type is set correctly and the
defenses follow the given order. A random Defender picks each order with equal probability, so the
mean over the orders is its exact expectation, not an estimate.

The result is compared with the models of one experiment batch, read from its CSV export.

Needs the target running (docker compose up -d --build). No LLM provider is needed.

Usage:
  python scripts/random_baseline.py   # -> results/random_baseline.md
"""

import argparse
from collections import defaultdict
from fractions import Fraction
from itertools import permutations

from summarize_batch import code, load, share, table

from cyberloop.agents import ExecutorAgent
from cyberloop.catalog import MITRE_TECHNIQUES, defenses_for
from cyberloop.config import Settings
from cyberloop.factory import target_client
from cyberloop.orchestrator import LoopDeps, RunResult, run_scenario
from cyberloop.schemas import (
    Assessment,
    AttackPlan,
    AttackType,
    DefenseDecision,
    EvaluationReport,
    Severity,
)
from cyberloop.target_control import TargetControl

# The endpoints the Analyst chose in every run of batch 20261221T023932.
ENDPOINTS = {
    AttackType.SQL_INJECTION: "/login",
    AttackType.BRUTE_FORCE: "/login",
    AttackType.DDOS: "/report",
    AttackType.PHISHING: "/",
}


class ScriptedAgents:
    """Analyst, Evaluator and Defender of one run: the correct attack type and a fixed defense order."""

    def __init__(self, attack_type: AttackType, order: tuple):
        self.attack_type = attack_type
        self.order = order

    def analyze(self, scenario):
        return AttackPlan(
            attack_type=self.attack_type,
            mitre_technique_id=next(iter(MITRE_TECHNIQUES[self.attack_type])),
            target_endpoint=ENDPOINTS[self.attack_type],
            test_strategy="scripted",
            success_criteria=["scripted"],
            confidence=1.0,
        ), None

    def evaluate(self, execution, applied_defenses):
        return EvaluationReport(
            iteration=execution.iteration,
            attack_succeeded=execution.attack_succeeded,
            success_rate=execution.success_rate,
            assessment=Assessment(
                severity=Severity.LOW, findings=[], recommended_defenses=[], summary="scripted"
            ),
        ), None

    def decide(self, evaluation, allowed):
        choice = next(d for d in self.order if d in allowed)
        return DefenseDecision(defense_id=choice, rationale="scripted"), None


def measure(client, max_iterations: int) -> dict[str, list[tuple[tuple, RunResult]]]:
    runs = {}
    for attack_type in AttackType:
        runs[attack_type.value] = []
        for order in permutations(defenses_for(attack_type)):
            agents = ScriptedAgents(attack_type, order)
            deps = LoopDeps(agents, ExecutorAgent(client), agents, agents, TargetControl(client))
            result = run_scenario(deps, attack_type.value, "closed_loop", max_iterations)
            names = " > ".join(d.value for d in order)
            if not result.defenses_applied or not result.blocked:
                raise SystemExit(f"{attack_type.value}, {names}: {result.stop_reason}; expectation undefined")
            runs[attack_type.value].append((order, result))
            print(f"{attack_type.value:14} {names}: blocked after {len(result.defenses_applied)}")
    return runs


def at_least_as_good(draws: list[list[int]], observed: int) -> Fraction:
    """Exact probability that independent uniform draws, one from each list, sum to <= observed."""
    totals = {0: Fraction(1)}
    for options in draws:
        step: dict[int, Fraction] = defaultdict(Fraction)
        for total, probability in totals.items():
            for option in options:
                step[total + option] += probability / len(options)
        totals = step
    return sum((p for total, p in totals.items() if total <= observed), Fraction(0))


def average(values: list) -> Fraction:
    return Fraction(sum(values), len(values))


def exact(value: Fraction, as_share: bool = False) -> str:
    return f"{value} ({float(value):.0%})" if as_share else f"{value} ({float(value):.2f})"


def compare(rows: list[dict], needed: dict[str, list[int]]) -> dict:
    """Models vs the exact expectation of a random choice for the same mix of scenarios.

    `needed` maps a scenario to the number of defenses each order needed to block the attack.
    """
    first = [r for r in rows if r["mode"] == "single_pass"]
    loop = [r for r in rows if r["mode"] == "closed_loop" and r["blocked"] == "True"]
    misses = [[int(n > 1) for n in needed[r["intended_attack_type"]]] for r in first]
    counts = [needed[r["intended_attack_type"]] for r in loop]
    protected = sum(r["protected"] for r in first)
    used = sum(len(r["defenses_applied"].split("; ")) for r in loop)
    return {
        "protected": protected,
        "first_runs": len(first),
        "first_expected": len(first) - sum(average(m) for m in misses),
        "first_chance": at_least_as_good(misses, len(first) - protected),
        "used": used,
        "loop_runs": len(loop),
        "used_expected": sum(average(c) for c in counts),
        "used_chance": at_least_as_good(counts, used),
    }


def compare_row(name: str, c: dict) -> list[str]:
    if not c["first_runs"] or not c["loop_runs"]:
        return [name] + ["–"] * 6
    return [
        name,
        share(c["protected"], c["first_runs"]),
        f"{float(c['first_expected']):g}/{c['first_runs']} ({float(c['first_expected'] / c['first_runs']):.0%})",
        f"{float(c['first_chance']):.1%}",
        f"{c['used'] / c['loop_runs']:.2f}",
        f"{float(c['used_expected'] / c['loop_runs']):.2f}",
        f"{float(c['used_chance']):.1%}",
    ]


def compare_table(groups: list[tuple[str, list[dict]]], needed: dict) -> list[str]:
    header = ["", "Protected after 1st defense, models", "Random, expected", "P(random ≥ models)",
              "Defenses until blocked, models", "Random, expected", "P(random ≤ models)"]
    return table(header, "lrrrrrr", [compare_row(name, compare(rows, needed)) for name, rows in groups])


def verdict(c: dict) -> str:
    gap = float((c["protected"] - c["first_expected"]) / c["first_runs"]) * 100
    return (
        f"{share(c['protected'], c['first_runs'])} against "
        f"{float(c['first_expected'] / c['first_runs']):.0%} for a random choice ({gap:+.0f} pp; random does "
        f"at least as well with probability {float(c['first_chance']):.1%}), and "
        f"{c['used'] / c['loop_runs']:.2f} against {float(c['used_expected'] / c['loop_runs']):.2f} defenses "
        f"until blocked (probability {float(c['used_chance']):.1%})"
    )


def render(runs: dict, rows: list[dict], batch: str, source: str, budget: int) -> str:
    needed = {s: [len(result.defenses_applied) for _, result in group] for s, group in runs.items()}
    # Scenarios where every order needs the same number of defenses cannot tell a good choice from a bad one.
    flat = [s for s, counts in needed.items() if len(set(counts)) == 1]
    telling = [s for s in needed if s not in flat]
    without_flat = f"Without {', '.join(flat)}"
    models = sorted({r["model"] for r in rows})
    valid = [r for r in rows if not r["misclassified"]]
    wrong = [r for r in rows if r["misclassified"]]

    out = [
        "# Random-choice baseline for the Defender",
        "",
        f"Generated by `scripts/random_baseline.py`; models from `{source}` (batch {batch}).",
        "",
        f"- Measured on the target: all {sum(map(len, runs.values()))} orders of the whitelisted defenses, "
        "through the same closed loop and Executor as the experiments",
        f"- No LLM: the attack type is set correctly, the order is fixed; at most {budget} defenses per run",
        "- A random Defender picks every order with equal probability, so the mean over the orders is its "
        "exact expectation",
        "",
        "## Measured orders",
        "",
        "Attack success rate before any defense and after each deployed one. The loop stops at 0.000, so "
        "later defenses of the order are not deployed (dash).",
        "",
    ]
    width = max(len(order) for group in runs.values() for order, _ in group)
    lines = []
    for scenario, group in runs.items():
        for order, result in group:
            rates = [f"{record.execution.success_rate:.3f}" for record in result.records]
            lines.append([scenario, " → ".join(d.value for d in order),
                          *rates, *["–"] * (width + 1 - len(rates)), str(len(result.defenses_applied))])
    out += table(["Scenario", "Order", "Before", *(f"After {i}" for i in range(1, width + 1)),
                  "Defenses until blocked"], "ll" + "r" * (width + 2), lines)

    out += ["## Exact expectation of a random choice", ""]
    out += table(
        ["Scenario", "Orders", "Protected after 1st defense", "Mean defenses until blocked", "Blocked in the end"],
        "lrrrr",
        [[s, str(len(n)), exact(average([int(x == 1) for x in n]), as_share=True), exact(average(n)),
          share(len(n), len(n))] for s, n in needed.items()],
    )

    out += [
        "## Comparison with the models",
        "",
        "- **Protected after 1st defense**: single-pass runs of the batch, effective protection as in the "
        "summary (blocked and correctly classified).",
        "- **Defenses until blocked**: mean over the closed-loop runs of the batch.",
        "- **Random, expected**: the exact expectation for the same mix of scenarios as in the row.",
        "- **P(random ≥ models)**, **P(random ≤ models)**: exact probability that independent random "
        "choices do at least as well as the models did: protect as many runs, or need as few defenses "
        "in total. A high value means the result is easily reached by chance.",
    ]
    if flat:
        out.append(f"- In {', '.join(flat)} every order gives the same result, so the scenario cannot tell a good "
                   "choice from a bad one. It is left out of the tables by model.")
    out.append("")

    for title, note, subset in [
        ("All runs", f"Includes {len(wrong)} misclassified runs. They count as not protected. Their number of "
         "defenses is taken as recorded, but it is the number needed against the attack the Analyst chose; the "
         "intended attack was never tested in them. The random baseline always gets the correct type, so this "
         "comparison also charges the models for the Analyst's errors.", rows),
        ("Without misclassified runs", f"Only the {len(valid)} runs where the Analyst chose the intended type: "
         "the choice of defenses alone.", valid),
    ]:
        fair = [r for r in subset if r["intended_attack_type"] in telling]
        groups = [(s, [r for r in subset if r["intended_attack_type"] == s]) for s in needed]
        groups.append(("**All scenarios**", subset))
        if flat:
            groups.append((f"**{without_flat}**", fair))
        out += [f"### {title}", "", note, "", "By scenario:", ""]
        out += compare_table(groups, needed)
        out += [f"By model{', ' + without_flat.lower() if flat else ''}:", ""]
        out += compare_table([(code(m), [r for r in fair if r["model"] == m]) for m in models], needed)

    out += conclusions(rows, valid, needed, telling, models, budget)
    return "\n".join(out) + "\n"


def conclusions(rows, valid, needed, telling, models, budget) -> list[str]:
    def fair(subset: list[dict]) -> list[dict]:
        return [r for r in subset if r["intended_attack_type"] in telling]

    def closed(subset: list[dict]) -> str:
        loop = [r for r in subset if r["mode"] == "closed_loop"]
        return share(sum(r["protected"] for r in loop), len(loop))

    sides = defaultdict(list)
    for m in models:
        c = compare([r for r in fair(valid) if r["model"] == m], needed)
        gap = c["protected"] - c["first_expected"]
        sides["above" if gap > 0 else "below" if gap < 0 else "equal to"].append(
            f"{code(m)} {share(c['protected'], c['first_runs'])} against "
            f"{float(c['first_expected'] / c['first_runs']):.0%}, P = {float(c['first_chance']):.1%}")

    cells = defaultdict(set)
    for r in fair(rows):
        if r["mode"] == "single_pass":
            cells[(r["model"], r["intended_attack_type"])].add(r["defenses_applied"])
    same = sum(len(choices) == 1 for choices in cells.values())

    scope = ", ".join(telling)
    everything, classified = compare(fair(rows), needed), compare(fair(valid), needed)
    if min(c[key] for c in (everything, classified) for key in ("first_chance", "used_chance")) >= 0.05:
        overall = ("**Taken together, the models are not shown to choose better than random.** None of the four "
                   "overall probabilities below is under the usual 5% level.")
    else:
        overall = ("**At least one overall probability below is under the usual 5% level**, which speaks against "
                   "pure chance; read it together with the limits.")
    return [
        "## Conclusions",
        "",
        f"- **The final closed-loop protection does not show that the models choose well.** Every order blocks "
        f"the attack within {budget} defenses, so a random choice with the correct attack type ends protected in "
        f"100% of runs. The models ended protected in {closed(rows)} of all closed-loop runs and in "
        f"{closed(valid)} without the misclassified ones. The protection comes from re-testing and from a "
        "whitelist short enough to be tried in full.",
        f"- {overall}",
        f"- **All runs** ({scope}): {verdict(everything)}.",
        f"- **Without misclassified runs** ({scope}): {verdict(classified)}.",
        "- **By model**, first defense, without misclassified runs. "
        + ". ".join(f"{side.capitalize()} random: {'; '.join(names)}" for side, names in sides.items()) + ".",
        "- **Limits.** The probabilities treat runs as independent, but the repeats differ only in the seed: in "
        f"{same} of {len(cells)} model and scenario pairs all repeats deployed the same first defense. The "
        "effective sample is smaller than the number of runs, so the probabilities for results better than the "
        f"random expectation are likely too low. With {len(models)} models compared at once, one low probability "
        "is also weak evidence.",
    ]


def main() -> None:
    parser = argparse.ArgumentParser(description="Compare a random Defender with the models of a batch")
    parser.add_argument("--batch", default="20261221T023932", help="batch id to compare with")
    parser.add_argument("--csv", help="input CSV (default: results/history_<batch>.csv)")
    parser.add_argument("--out", default="results/random_baseline.md")
    args = parser.parse_args()

    source = args.csv or f"results/history_{args.batch}.csv"
    rows = [r for r in load(source) if r["batch"] == args.batch]
    if not rows:
        raise SystemExit(f"no runs of batch {args.batch} in {source}")
    settings = Settings()
    with target_client(settings) as client:
        client.get("/health").raise_for_status()
        runs = measure(client, settings.max_iterations)
    with open(args.out, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(render(runs, rows, args.batch, source, settings.max_iterations))
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
