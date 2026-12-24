# Plan: experiment with the shared defense whitelist

Written and committed before the first model run. It is not changed after the launch; any deviation is reported in the summary.

## Question

In batch 20261221T023932 the agents chose only among the 2–3 defenses meant for the attack type, so any order of defenses blocked the attack within the limit of 3 (`random_baseline.md`). Final protection said nothing about how well the models choose. Here the Evaluator and the Defender get all 9 defenses for every attack type and the limit stays 3.

**Hypothesis:** with the shared whitelist the models choose defenses better than a random choice.

## Runs

- 4 models × 4 scenarios × 2 modes × 5 repeats = 160 runs, `run_experiments.py --whitelist shared --repeats 5`
- Models: `qwen2.5:0.5b`, `qwen3.5:0.8b`, `qwen3.5:2b-q4_K_M`, `qwen3.5:4b`, local through Ollama; temperature 0.4, seeds 42–46
- Scenario texts, prompts, attacks and target are the same as in the first batch. Only the list of defenses and the number of repeats differ.

## Metrics

| Metric | Definition | Runs | Random choice |
| --- | --- | --- | ---: |
| Correct first defense | the first defense alone blocks the attack: `parameterized_queries` for SQL injection, `account_lockout` or `rate_limiting` for credential guessing, `rate_limiting` for DDoS | single-pass, without phishing (no single defense blocks it): 60 | 4/27 (14.8%) |
| Final protection | attack blocked at the end and scenario classified correctly (`protected_effective`) | closed-loop: 80 | 1/3 (33.3%) |
| Number of steps | defenses deployed; a run that does not end protected counts as 3 | closed-loop: 80 | 8/3 (2.67) |

Expectations per scenario are in `random_baseline_shared.md`; they were measured on the target before the run.

- **All runs** is the main analysis: misclassified and failed runs count as a wrong first defense, not protected, 3 steps. The same metrics **without misclassified and failed runs** are reported next to it.
- Reported without a test: results by model and by scenario, first defense relevant to the attack type, single-pass vs closed-loop, classification errors, which defenses are chosen first.

## Comparison with a random choice

For each metric, over all four models together, the exact probability that a random choice with the correct attack type does at least as well:

1. with an independent random choice in every run;
2. with one random choice per model and scenario, shared by its 5 repeats. The repeats differ only in the seed and often give the same answer, so this is the cautious version.

**Decision rule:** the hypothesis is supported for a metric if probability 2 is below 5% in the main analysis. Otherwise the result is "not shown to be better than random". Each metric is judged separately. The same probabilities by model are descriptive.

## Known limits

- The Defender's prompt does not name the attack type; it sees the Evaluator's findings and recommendations. The prompt is kept as it was so that only the whitelist changes.
- The 9 defenses are always listed in the same order, so a habit of picking by position can look like a choice. The distribution of first choices is reported for this reason.
- Both modes use the same seeds, so they are not independent samples and are not pooled.

## Rules for the run

The batch is run once. Failed runs stay in the results. Only if the process itself breaks off is the whole matrix repeated as a new batch, and the summary says so.

## Deviations

Added on 2026-12-24, after batch 20261224T195940 was stopped and before the new batch was started. The text above is unchanged.

**What happened.** The first launch, batch 20261224T195940, was stopped by hand. `qwen2.5:0.5b` sometimes fell into a loop and repeated the same phrase until Ollama cut the answer at 40,960 tokens (10 × `num_ctx`), 3–4 minutes per answer. This happened 5 times in 2 runs: DDoS, single-pass, seed 46 (183 s) and phishing, closed-loop, seed 44 (794 s). In the first of them LangChain repaired the broken-off JSON, so a cut-off answer was accepted as valid.

**What was changed.**

- An answer is limited to 1,024 tokens (`LLM_NUM_PREDICT`). In the Ollama logs and the run history the longest normal answers have 577 tokens (`qwen2.5:0.5b`), 698 (`qwen3.5:0.8b`), about 606 (`qwen3.5:2b-q4_K_M`) and 213 (`qwen3.5:4b`); medians are 96–150.
- A cut-off answer is always invalid and goes through the usual retries, also when its JSON could be repaired. The reason given in the existing retry message is then "the answer was cut off at the output token limit".
- A request fails if Ollama sends no data for 300 seconds (`LLM_TIMEOUT_S`). At 18 tokens/s `qwen3.5:4b` needs about 57 seconds for 1,024 tokens. A run that hits the timeout counts as failed.

The hypothesis, metrics, decision rule, models, scenarios, seeds, temperature, prompts and the analysis script are unchanged. The limits are the same for all models.

**What was already visible.** The decision to stop was made while the matrix was stuck on the second of these runs (from 21:06:47 local time), when the batch held 37 runs, all of `qwen2.5:0.5b`. That run then ended by itself, and before the process was stopped at 21:22:57 the batch also recorded 12 runs of `qwen3.5:0.8b` (SQL injection in both modes, 2 single-pass runs of credential guessing). So 52 runs were visible before the new launch: all 40 of `qwen2.5:0.5b` and 12 of 40 of `qwen3.5:0.8b`. No results of `qwen3.5:2b-q4_K_M` and `qwen3.5:4b` existed.

**What follows.** The whole matrix of 160 runs is started again as a new batch. The interrupted batch stays in the history database, is not used in the conclusions and is mentioned in the summary.
