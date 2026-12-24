"""Summarize a batch run with the shared whitelist, as planned in results/plan_shared_whitelist.md.

Compares the models with a random choice of defenses. The expectation of the random choice comes
from the measurements in results/random_baseline_shared.csv (scripts/random_baseline_shared.py), so
the summary can be regenerated from the repository alone.

Usage:
  python scripts/summarize_shared.py --batch <id>   # -> results/summary_<id>.md
"""

import argparse
import re
from collections import Counter, defaultdict
from fractions import Fraction
from typing import NamedTuple

from random_baseline_shared import DEFENSE_IDS, Rates, expectation, load_rates, random_draws
from summarize_batch import code, load, number, scenario_order, share, stats, table

from cyberloop.catalog import DEFENSES
from cyberloop.schemas import AttackType

BUDGET = 3
LEVEL = 0.05


class Metric(NamedTuple):
    title: str
    field: str  # field of a random Draw and key of a scored run
    mode: str
    lower_is_better: bool


METRICS = [
    Metric("Correct first defense", "first_correct", "single_pass", False),
    Metric("Final protection", "protected", "closed_loop", False),
    Metric("Number of steps", "steps", "closed_loop", True),
]


def score(rows: list[dict], rates: Rates) -> list[dict]:
    """Planned metrics of every run; a misclassified or failed run counts as the worst outcome."""
    for r in rows:
        scenario = r["intended_attack_type"]
        r["deployed"] = [d for d in r["defenses_applied"].split("; ") if d]
        r["valid"] = r["completed"] and not r["misclassified"]
        first = r["deployed"][0] if r["valid"] and r["deployed"] else None
        r["first_correct"] = int(first is not None and rates[(scenario, frozenset([first]))] == 0)
        r["first_relevant"] = int(first in {d.value for d in DEFENSES[AttackType(scenario)]})
        r["protected"] = int(r["protected"])
        r["steps"] = len(r["deployed"]) if r["protected"] else BUDGET
    return rows


def chance(parts: list[tuple[dict[int, Fraction], int]], observed: int, lower_is_better: bool) -> Fraction:
    """Exact probability that independent random draws, each counted `weight` times, do at least as well."""
    totals = {0: Fraction(1)}
    for distribution, weight in parts:
        step: dict[int, Fraction] = defaultdict(Fraction)
        for total, p in totals.items():
            for value, q in distribution.items():
                step[total + weight * value] += p * q
        totals = step
    return sum(
        (p for total, p in totals.items() if (total <= observed if lower_is_better else total >= observed)),
        Fraction(0),
    )


class Result(NamedTuple):
    runs: int
    observed: int
    expected: Fraction
    independent: Fraction  # one random choice per run
    cautious: Fraction  # one random choice per model and scenario, shared by its repeats


def evaluate(rows: list[dict], metric: Metric, draws: dict) -> Result | None:
    runs = [r for r in rows if r["mode"] == metric.mode]
    if metric.field == "first_correct":  # undefined where no single defense blocks the attack
        runs = [r for r in runs if expectation(draws[r["intended_attack_type"]], "first_correct")]
    if not runs:
        return None
    distributions = {
        s: {v: Fraction(n, len(d)) for v, n in Counter(getattr(x, metric.field) for x in d).items()}
        for s, d in draws.items()
    }
    observed = sum(r[metric.field] for r in runs)
    pairs = Counter((r["model"], r["intended_attack_type"]) for r in runs)
    return Result(
        len(runs), observed,
        sum(expectation(draws[r["intended_attack_type"]], metric.field) for r in runs),
        chance([(distributions[r["intended_attack_type"]], 1) for r in runs], observed, metric.lower_is_better),
        chance([(distributions[s], n) for (_, s), n in pairs.items()], observed, metric.lower_is_better),
    )


def shown(metric: Metric, r: Result) -> tuple[str, str]:
    if metric.field == "steps":
        return f"{r.observed / r.runs:.2f}", f"{float(r.expected / r.runs):.2f}"
    return share(r.observed, r.runs), f"{float(r.expected):.1f}/{r.runs} ({float(r.expected / r.runs):.0%})"


def probability(p: Fraction) -> str:
    return "<0.1%" if p < Fraction(1, 1000) else f"{float(p):.1%}"


def planned_table(rows: list[dict], draws: dict) -> list[str]:
    lines = []
    for metric in METRICS:
        r = evaluate(rows, metric, draws)
        lines.append([metric.title, *shown(metric, r), probability(r.independent), probability(r.cautious)])
    return table(["Metric", "Models", "Random, expected", "P, independent runs", "P, cautious"], "lrrrr", lines)


def group_table(groups: list[tuple[str, list[dict]]], draws: dict) -> list[str]:
    header = [""]
    for metric in METRICS:
        header += [metric.title, "Random", "P"]
    lines = []
    for name, rows in groups:
        line = [name]
        for metric in METRICS:
            r = evaluate(rows, metric, draws)
            line += [*shown(metric, r), probability(r.cautious)] if r else ["–"] * 3
        lines.append(line)
    return table(header, "l" + "r" * 9, lines)


def failure_reason(error: str) -> str:
    schema = re.search(r"No valid (\w+) after", error)
    if "is not allowed now" in error:
        return "the Defender kept choosing an already deployed defense"
    return f"no valid `{schema.group(1)}`" if schema else error.splitlines()[0][:80]


def conclusion(metric: Metric, main: Result, valid: Result | None) -> str:
    models, random_ = shown(metric, main)
    better = main.observed < main.expected if metric.lower_is_better else main.observed > main.expected
    if main.cautious < LEVEL:
        verdict = "**supported**, better than a random choice"
    else:
        verdict = "**not shown to be better than random**" + ("" if better else ", no better than the expectation")
    line = (f"- **{metric.title}**: {verdict}. Models {models}, random {random_}; probability "
            f"{probability(main.independent)} with independent runs, {probability(main.cautious)} in the cautious "
            "version.")
    if valid:
        models, random_ = shown(metric, valid)
        line += (f" Without misclassified and failed runs: {models} against {random_} "
                 f"({probability(valid.independent)} and {probability(valid.cautious)}).")
    return line


def by_model_conclusion(rows: list[dict], models: list[str], draws: dict) -> str:
    """Which models beat the random expectation: the pooled verdict can hide that some do not."""
    ahead, behind = [], []
    for model in models:
        results = [(m, evaluate([r for r in rows if r["model"] == model], m, draws)) for m in METRICS]
        lost = [
            f"{m.title.lower()} {shown(m, r)[0]} against {shown(m, r)[1]}" for m, r in results
            if not (r.observed < r.expected if m.lower_is_better else r.observed > r.expected)
        ]
        if lost:
            behind.append(f"{code(model)} is no better on: {', '.join(lost)}")
        else:
            ahead.append(code(model))
    text = ("- **By model** (all runs, descriptive): better than the random expectation on all metrics: "
            f"{', '.join(ahead) or 'none'}.")
    return text + (" " + ". ".join(behind) + "." if behind else "")


def render(rows: list[dict], rates: Rates, batch: str, source: str, baseline: str, deviations: str) -> str:
    draws = random_draws(rates, BUDGET)
    models = sorted({r["model"] for r in rows})
    scenarios = scenario_order(rows)
    valid = [r for r in rows if r["valid"]]
    failed = [r for r in rows if not r["completed"]]
    wrong = [r for r in rows if r["misclassified"]]
    seeds = sorted({int(r["seed"]) for r in rows})
    created = sorted(r["created_at"].replace("+00:00", "") for r in rows)
    main = [evaluate(rows, m, draws) for m in METRICS]

    out = [
        f"# Experiment summary: shared whitelist, batch {batch}",
        "",
        f"Generated by `scripts/summarize_shared.py` from `{source}` and `{baseline}`. Hypothesis, metrics and "
        "decision rule were fixed before the run in [`plan_shared_whitelist.md`](plan_shared_whitelist.md).",
        "",
        f"- Runs: {len(rows)} (completed {len(rows) - len(failed)}, failed {len(failed)}, misclassified "
        f"{len(wrong)})",
        f"- Whitelist: {', '.join(sorted({r['whitelist'] for r in rows}))} (all {len(DEFENSE_IDS)} defenses for "
        f"every attack type), at most {BUDGET} defenses per run",
        f"- Models ({len(models)}): " + ", ".join(code(m) for m in models),
        f"- Scenarios ({len(scenarios)}): {', '.join(scenarios)}; modes: single-pass, closed-loop",
        f"- Seeds {seeds[0]}–{seeds[-1]}, temperature {', '.join(sorted({r['temperature'] for r in rows}))}",
        f"- Runs recorded (UTC): {created[0]} – {created[-1]}",
        f"- Deviations from the plan: {deviations}",
        "",
        "## Conclusions",
        "",
        f"The hypothesis is that the models choose defenses better than a random choice. It counts as supported "
        f"for a metric if the cautious probability over all runs is below {LEVEL:.0%}.",
        "",
        *(conclusion(m, r, evaluate(valid, m, draws)) for m, r in zip(METRICS, main)),
        by_model_conclusion(rows, models, draws),
        "",
        "## Definitions",
        "",
        "- **Correct first defense**: the first defense alone blocks the attack. Single-pass runs without "
        "phishing, where no single defense is enough.",
        "- **Final protection**: closed-loop runs that end blocked and correctly classified.",
        f"- **Number of steps**: mean defenses deployed in closed-loop runs; a run that does not end protected "
        f"counts as {BUDGET}.",
        "- **All runs**: a misclassified or failed run counts as a wrong first defense, not protected, "
        f"{BUDGET} steps. The random choice always gets the correct attack type and never fails.",
        "- **Random**: exact expectation for the same mix of scenarios.",
        "- **P**: exact probability that a random choice does at least as well. *Independent runs*: a new random "
        "choice in every run. *Cautious*: one random choice per model and scenario, shared by its repeats.",
        "",
        "## All models together",
        "",
        "### All runs (main analysis)",
        "",
        *planned_table(rows, draws),
        f"### Without misclassified and failed runs ({len(valid)} of {len(rows)})",
        "",
        *planned_table(valid, draws),
        "## By model",
        "",
        "Descriptive; P is the cautious version.",
        "",
        "### All runs",
        "",
        *group_table([(code(m), [r for r in rows if r["model"] == m]) for m in models], draws),
        "### Without misclassified and failed runs",
        "",
        *group_table([(code(m), [r for r in valid if r["model"] == m]) for m in models], draws),
        "## By scenario",
        "",
        "Descriptive; P is the cautious version.",
        "",
        "### All runs",
        "",
        *group_table([(s, [r for r in rows if r["intended_attack_type"] == s]) for s in scenarios], draws),
        "### Without misclassified and failed runs",
        "",
        *group_table([(s, [r for r in valid if r["intended_attack_type"] == s]) for s in scenarios], draws),
    ]

    def cell(model: str | None, scenario: str | None, mode: str) -> list[dict]:
        return [r for r in rows if r["mode"] == mode and model in (None, r["model"])
                and scenario in (None, r["intended_attack_type"])]

    lines, choices = [], []
    for m, s in [*((m, s) for m in models for s in scenarios), (None, None)]:
        sp, cl = cell(m, s, "single_pass"), cell(m, s, "closed_loop")
        a, b = stats(sp), stats(cl)
        lines.append([
            code(m) if m else "**All**", s or "",
            share(sum(r["first_relevant"] for r in sp), len(sp)), share(a["protected"], a["runs"]),
            share(b["protected"], b["runs"]), f"{sum(r['steps'] for r in cl) / len(cl):.1f}",
            f"{a['misclassified']} / {b['misclassified']}", f"{a['failed']} / {b['failed']}",
            number(a["duration"]), number(b["duration"]),
        ])
        if m:
            first = Counter(r["deployed"][0] if r["deployed"] else "none (failed)" for r in sp)
            choices.append([code(m), s, ", ".join(f"{d} ×{n}" for d, n in first.most_common())])
    out += [
        "## By model, scenario and mode",
        "",
        "All runs. SP is single-pass, CL is closed-loop. Time covers completed, correctly classified runs.",
        "",
        *table(["Model", "Scenario", "First defense relevant, SP", "Protected, SP", "Protected, CL", "Steps, CL",
                "Misclassified (SP / CL)", "Failed (SP / CL)", "Time SP, s", "Time CL, s"], "llrrrrrrrr", lines),
        "First defense relevant: it is on the per-attack whitelist of the intended attack type. Expected for a "
        "random choice: " + ", ".join(f"{s} {float(expectation(draws[s], 'first_relevant')):.0%}" for s in scenarios)
        + ".",
        "",
        "## First defense chosen",
        "",
        "Single-pass runs, misclassified ones included. The prompts list the defenses in this order: "
        + ", ".join(DEFENSE_IDS) + ".",
        "",
        *table(["Model", "Scenario", "First defense"], "lll", choices),
        "## Classification errors and failed runs",
        "",
    ]
    if wrong:
        errors = Counter((r["model"], r["intended_attack_type"], r["attack_type"], r["mode"]) for r in wrong)
        out += table(["Model", "Intended", "Chosen by the Analyst", "Mode", "Runs"], "llllr",
                     [[code(m), i, c, mode, str(n)] for (m, i, c, mode), n in sorted(errors.items())])
    else:
        out += ["No misclassified runs.", ""]
    if failed:
        reasons = Counter(
            (r["model"], r["intended_attack_type"], r["mode"], failure_reason(r["error"])) for r in failed)
        out += table(["Model", "Scenario", "Mode", "Why the run failed", "Runs"], "llllr",
                     [[code(m), s, mode, why, str(n)] for (m, s, mode, why), n in sorted(reasons.items())])
    else:
        out += ["No failed runs.", ""]
    while out[-1] == "":
        out.pop()
    return "\n".join(out) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description="Summarize a shared-whitelist batch as Markdown")
    parser.add_argument("--batch", required=True)
    parser.add_argument("--csv", help="input CSV (default: results/history_<batch>.csv)")
    parser.add_argument("--baseline", default="results/random_baseline_shared.csv")
    parser.add_argument("--out", help="output path (default: results/summary_<batch>.md)")
    parser.add_argument("--deviations", default="none", help="deviations from the plan, for the report")
    args = parser.parse_args()

    source = args.csv or f"results/history_{args.batch}.csv"
    out = args.out or f"results/summary_{args.batch}.md"
    rows = [r for r in load(source) if r["batch"] == args.batch]
    if not rows:
        raise SystemExit(f"no runs of batch {args.batch} in {source}")
    if {r.get("whitelist") for r in rows} != {"shared"}:
        raise SystemExit(f"batch {args.batch} was not run with the shared whitelist")
    rates = load_rates(args.baseline)
    with open(out, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(render(score(rows, rates), rates, args.batch, source, args.baseline, args.deviations))
    print(f"summarized {len(rows)} run(s) of batch {args.batch} into {out}")


if __name__ == "__main__":
    main()
