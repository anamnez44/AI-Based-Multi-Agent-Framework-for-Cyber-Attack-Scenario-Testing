"""Summarize one experiment batch as Markdown for the experiments chapter.

Reads the dated CSV export (results/history_<batch>.csv, kept in git), so the summary can be
regenerated from the repository alone, without the history database.

"Protected" is effective protection, as in run_experiments.py: the final re-test found the attack
blocked and the Analyst classified the scenario correctly. Failed and misclassified runs stay in the
denominator but never count as protected.

The report ends with the Analyst's classification: confusion matrices of intended vs chosen attack
type, overall and per model, with precision and recall for each type. Sections are only ever
appended at the end, so tools reading the earlier tables keep working.

Usage:
  python scripts/summarize_batch.py --batch 20261221T023932   # -> results/summary_<batch>.md
"""

import argparse
import csv
from collections import Counter, defaultdict
from statistics import mean

from cyberloop.schemas import AttackType

MODES = ("single_pass", "closed_loop")

# Scenarios that single-pass cannot win by construction: each whitelisted defense closes only part
# of the weaknesses, so one defense never protects the target. Including them in the mode
# comparison would measure the scenario design, not the models.
SINGLE_PASS_CANNOT_WIN = {
    "phishing": (
        "security_headers and content_security_policy each leave one of the three probed "
        "weaknesses open, so only both together protect the page"
    ),
}


def load(path: str) -> list[dict]:
    with open(path, newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    for row in rows:
        row["completed"] = row["status"] == "completed"
        row["misclassified"] = row["misclassified"] == "True"
        row["protected"] = row["protected_effective"] == "True"
        row["iterations"] = int(row["iterations"])
        row["duration_s"] = float(row["duration_s"])
    return rows


def stats(runs: list[dict]) -> dict:
    # Means describe runs that tested the intended scenario: a misclassified run defended against
    # a different attack, so its iterations and time belong to another scenario.
    valid = [r for r in runs if r["completed"] and not r["misclassified"]]
    return {
        "runs": len(runs),
        "protected": sum(r["protected"] for r in runs),
        "misclassified": sum(r["misclassified"] for r in runs),
        "failed": sum(not r["completed"] for r in runs),
        "iterations": mean(r["iterations"] for r in valid) if valid else None,
        "duration": mean(r["duration_s"] for r in valid) if valid else None,
    }


def by_mode(runs: list[dict]) -> tuple[dict, dict]:
    return tuple(stats([r for r in runs if r["mode"] == mode]) for mode in MODES)


def code(text: str) -> str:
    return f"`{text}`"


def share(count: int, total: int) -> str:
    return f"{count}/{total} ({count / total:.0%})" if total else "–"


def number(value: float | None) -> str:
    return "–" if value is None else f"{value:.1f}"


def difference(sp: dict, cl: dict) -> str:
    if not sp["runs"] or not cl["runs"]:
        return "–"
    points = (cl["protected"] / cl["runs"] - sp["protected"] / sp["runs"]) * 100
    return f"{points:+.0f} pp"


def table(header: list[str], align: str, rows: list[list[str]]) -> list[str]:
    rule = ["---:" if a == "r" else "---" for a in align]
    return ["| " + " | ".join(line) + " |" for line in [header, rule, *rows]] + [""]


def scenario_order(rows: list[dict]) -> list[str]:
    known = [t.value for t in AttackType]
    present = {r["intended_attack_type"] for r in rows}
    return [s for s in known if s in present] + sorted(present - set(known))


def comparison(rows: list[dict], key: str, groups: list[str], label, all_label: str) -> list[str]:
    lines = []
    for group in [*groups, None]:
        subset = rows if group is None else [r for r in rows if r[key] == group]
        sp, cl = by_mode(subset)
        name = f"**{all_label}**" if group is None else label(group)
        lines.append([
            name, share(sp["protected"], sp["runs"]), share(cl["protected"], cl["runs"]),
            difference(sp, cl), f"{sp['misclassified']} / {cl['misclassified']}",
        ])
    return table(
        ["", "Protected, single-pass", "Protected, closed-loop", "Difference", "Misclassified (SP / CL)"],
        "lrrrr", lines,
    )


def type_order(rows: list[dict]) -> list[str]:
    known = [t.value for t in AttackType]
    present = {r["intended_attack_type"] for r in rows} | {r["attack_type"] for r in rows}
    return [t for t in known if t in present] + sorted(present - set(known))


def confusion(rows: list[dict], types: list[str]) -> list[str]:
    counts = Counter((r["intended_attack_type"], r["attack_type"]) for r in rows)
    intended = [t for t in types if any(r["intended_attack_type"] == t for r in rows)]
    lines = [
        [t, *(str(counts[(t, c)]) for c in types), str(sum(counts[(t, c)] for c in types))]
        for t in intended
    ]
    lines.append(["**Total**", *(str(sum(counts[(t, c)] for t in intended)) for c in types), str(len(rows))])
    return table(["Intended (row) / Analyst (column)", *types, "Total"], "l" + "r" * (len(types) + 1), lines)


def precision_recall(rows: list[dict], types: list[str]) -> list[str]:
    lines = []
    for t in types:
        hits = sum(r["intended_attack_type"] == t and r["attack_type"] == t for r in rows)
        chosen = sum(r["attack_type"] == t for r in rows)
        actual = sum(r["intended_attack_type"] == t for r in rows)
        lines.append([t, share(hits, chosen), share(hits, actual)])
    return table(["Attack type", "Precision", "Recall"], "lrr", lines)


def classification(rows: list[dict], models: list[str]) -> list[str]:
    # A failed run stores the intended type as its attack_type, so it has to be left out here or it
    # would look correctly classified.
    completed = [r for r in rows if r["completed"]]
    types = type_order(completed)
    out = [
        "## Classification by the Analyst",
        "",
        "Rows: the scenario a run was meant to test (`intended_attack_type`); columns: the attack "
        "type the Analyst chose (`attack_type`). Every run calls the Analyst once, so both modes are "
        "counted. Only completed runs are included, because a failed run has no Analyst answer "
        f"(failed runs left out: {len(rows) - len(completed)}).",
        "",
        "- **Precision** of a type: of the runs the Analyst put in that type, how many really were "
        "that type.",
        "- **Recall** of a type: of the runs of that type, how many the Analyst recognized.",
        "- A dash means there was nothing to divide by.",
        "",
    ]
    groups = [("All models", completed)]
    groups += [(code(m), [r for r in completed if r["model"] == m]) for m in models]
    for title, subset in groups:
        correct = sum(r["intended_attack_type"] == r["attack_type"] for r in subset)
        out += [f"### {title}", "", f"Correctly classified: {share(correct, len(subset))}.", ""]
        out += confusion(subset, types)
        out += precision_recall(subset, types)
    return out


def render(batch: str, source: str, rows: list[dict]) -> str:
    models = sorted({r["model"] for r in rows})
    scenarios = scenario_order(rows)
    cells: dict[tuple, list[dict]] = defaultdict(list)
    for r in rows:
        cells[(r["model"], r["intended_attack_type"], r["mode"])].append(r)
    sizes = {len(runs) for runs in cells.values()}
    seeds = sorted({int(r["seed"]) for r in rows if r["seed"]})
    created = sorted(r["created_at"].replace("+00:00", "") for r in rows)
    failed = sum(not r["completed"] for r in rows)

    out = [
        f"# Experiment summary: batch {batch}",
        "",
        f"Generated by `scripts/summarize_batch.py` from `{source}`.",
        "",
        f"- Runs: {len(rows)} (completed {len(rows) - failed}, failed {failed})",
        f"- Models ({len(models)}): " + ", ".join(code(m) for m in models),
        f"- Scenarios ({len(scenarios)}): " + ", ".join(scenarios) + "; modes: single-pass, closed-loop",
        "- Repeats per cell: " + (str(sizes.pop()) if len(sizes) == 1 else f"{min(sizes)}–{max(sizes)}")
        + (f", seeds {seeds[0]}–{seeds[-1]}" if seeds else "")
        + f", temperature {', '.join(sorted({r['temperature'] for r in rows}))}"
        + f", provider {', '.join(sorted({r['provider'] for r in rows}))}",
        f"- Runs recorded (UTC): {created[0]} – {created[-1]}",
        "",
        "## Definitions",
        "",
        "- **Protected**: the last re-test found the attack blocked and the Analyst classified the "
        "scenario correctly. Failed and misclassified runs count as not protected.",
        "- **Iterations**: attack executions in one run, the first test plus one re-test after each "
        "deployed defense.",
        "- **Time**: wall-clock seconds per run, all LLM calls included.",
        "- Iterations and time are averaged over completed runs that tested the intended scenario; "
        "misclassified runs are only counted. A dash means there was no such run.",
        "",
        "## Protection by model, scenario and mode",
        "",
    ]

    header = ["Model", "Scenario", "Protected, single-pass", "Protected, closed-loop",
              "Iterations, closed-loop", "Time single-pass, s", "Time closed-loop, s",
              "Misclassified (SP / CL)"]
    align = "llrrrrrr"
    if failed:
        header.append("Failed (SP / CL)")
        align += "r"
    main_rows = []
    for m in models:
        for s in scenarios:
            sp = stats(cells[(m, s, "single_pass")])
            cl = stats(cells[(m, s, "closed_loop")])
            if not sp["runs"] and not cl["runs"]:
                continue
            row = [code(m), s, share(sp["protected"], sp["runs"]), share(cl["protected"], cl["runs"]),
                   number(cl["iterations"]), number(sp["duration"]), number(cl["duration"]),
                   f"{sp['misclassified']} / {cl['misclassified']}"]
            if failed:
                row.append(f"{sp['failed']} / {cl['failed']}")
            main_rows.append(row)
    out += table(header, align, main_rows)

    excluded = [s for s in scenarios if s in SINGLE_PASS_CANNOT_WIN]
    compared = [s for s in scenarios if s not in SINGLE_PASS_CANNOT_WIN]
    fair = [r for r in rows if r["intended_attack_type"] in compared]
    title = "## Single-pass vs closed-loop"
    out += [title + (f" without {', '.join(excluded)}" if excluded else ""), ""]
    for s in excluded:
        out += [
            f"{s.capitalize()} is left out: {SINGLE_PASS_CANNOT_WIN[s]}. Single-pass cannot protect the target "
            "there under any model, so including it would measure the scenario design rather than "
            "the models. Its results are listed separately below.",
            "",
        ]
    out += ["### By model", ""]
    out += comparison(fair, "model", models, code, "All models")
    out += ["### By scenario", ""]
    out += comparison(fair, "intended_attack_type", compared, str, "All scenarios")

    for s in excluded:
        subset = [r for r in rows if r["intended_attack_type"] == s]
        out += [f"## {s.capitalize()} (single-pass loses by design)", ""]
        out += comparison(subset, "model", models, code, "All models")

    sp, cl = by_mode(rows)
    out += [
        "## All scenarios together",
        "",
        f"Single-pass {share(sp['protected'], sp['runs'])}, closed-loop "
        f"{share(cl['protected'], cl['runs'])}, difference {difference(sp, cl)}.",
    ]

    # New sections go only after this point: the tables above are read by a script.
    out += ["", *classification(rows, models)]
    while out[-1] == "":
        out.pop()
    return "\n".join(out) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description="Summarize an experiment batch as Markdown")
    parser.add_argument("--batch", required=True, help="batch id, e.g. 20261221T023932")
    parser.add_argument("--csv", help="input CSV (default: results/history_<batch>.csv)")
    parser.add_argument("--out", help="output path (default: results/summary_<batch>.md)")
    args = parser.parse_args()

    source = args.csv or f"results/history_{args.batch}.csv"
    out = args.out or f"results/summary_{args.batch}.md"
    rows = [r for r in load(source) if r["batch"] == args.batch]
    if not rows:
        raise SystemExit(f"no runs of batch {args.batch} in {source}")
    with open(out, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(render(args.batch, source, rows))
    print(f"summarized {len(rows)} run(s) of batch {args.batch} into {out}")


if __name__ == "__main__":
    main()
