# AI-Based Multi-Agent Framework for Cyber Attack Scenario Testing

Engineering thesis project, Politechnika Opolska: *Wieloagentowy system sztucznej inteligencji do testowania i neutralizacji scenariuszy ataków w cyberbezpieczeństwie*.

Four LLM-driven agents run a closed loop against a deliberately vulnerable web application in an isolated Docker lab: they analyse the scenario, attack, evaluate the result, deploy a defense and attack again to verify that the defense works.

> Lab use only. The framework attacks nothing but the bundled target running in local containers.

## How the loop works

```mermaid
flowchart LR
    S[Scenario description] --> A[Analyst]
    A -- AttackPlan --> X[Executor]
    X -- ExecutionResult --> E[Evaluator]
    E -- "attack blocked or iteration limit" --> R[Final report]
    E -- EvaluationReport --> D[Defender]
    D -- DefenseAction --> X
```

| Agent | Thesis name | Role | Decided by |
|---|---|---|---|
| Analyst | Analityk | classifies the scenario with MITRE ATT&CK and prepares the test plan | LLM |
| Executor | Wykonawca | runs the attack against the target and records every request | code |
| Evaluator | Ewaluator | computes whether the attack succeeded; the LLM adds severity, findings and recommendations | code + LLM |
| Defender | Obrońca | picks the next defense from a whitelist and applies it to the target | LLM + code |

Baseline for the experiments: **single-pass** mode applies one defense without re-testing, **closed-loop** mode re-attacks after every defense until the attack is blocked or `MAX_ITERATIONS` is reached.

## Design rules

- Agents exchange only the Pydantic models from `cyberloop/schemas.py`. Every LLM answer is validated against them and, if invalid, retried with the error as feedback.
- Facts are measured by code, judgements come from the LLM: whether an attack succeeded never depends on the model's opinion.
- The Defender chooses only from predefined defenses (`cyberloop/catalog.py`) and never writes arbitrary fixes.
- Reproducibility: by default temperature 0, a fixed seed and a pinned model version in `.env`. Repeats in the experiment matrix run at temperature 0.4, each with a different recorded seed.
- The LLM provider is a setting: a local model through Ollama by default, OpenAI or Anthropic as alternatives.

## Tech stack

Python 3.11+, LangGraph, LangChain integrations for Ollama / OpenAI / Anthropic, Pydantic, Docker, FastAPI (REST API), Streamlit (dashboard), SQLite (run history).

## Getting started (Windows, PowerShell)

Requirements: Python 3.11+, [Ollama](https://ollama.com), Docker Desktop (for the lab target).

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev,api,ui]"
Copy-Item .env.example .env
ollama pull qwen3.5:4b
pytest
python scripts/benchmark_llm.py
```

Run the vulnerable target the agents attack:

```powershell
docker compose up -d --build        # target on http://localhost:8080
python scripts/run_scenario.py      # run the loop, closed-loop vs single-pass
python scripts/run_experiments.py   # run the matrix into the history database
python scripts/run_experiments.py --whitelist shared --repeats 5  # second experiment: all 9 defenses for every attack type
                                    # both use LLM_MODEL from .env; pass --models a,b,... for several models
python scripts/export_results.py    # export the history to results/history.csv
python scripts/summarize_batch.py --batch <id>  # Markdown summary of a batch exported with --batch
uvicorn api.app:app                 # REST API on http://localhost:8000
streamlit run ui/app.py             # dashboard on http://localhost:8501
docker compose down
```

To use a cloud model instead, install the matching extra and edit `.env`:

```powershell
pip install -e ".[openai]"     # or ".[anthropic]"
```

```ini
LLM_PROVIDER=openai            # or anthropic
LLM_MODEL=<model name>
OPENAI_API_KEY=<key>           # or ANTHROPIC_API_KEY
```

## Project layout

```
cyberloop/
  config.py          settings from environment variables and .env
  schemas.py         handoff contracts between agents
  catalog.py         MITRE ATT&CK techniques, defense whitelist, target endpoints
  llm.py             chat model factory, structured calls with validation and retry
  target_facts.py    facts the framework uses to detect a successful attack
  target_control.py  enables and disables target defenses at runtime
  storage.py         SQLite history of runs
  factory.py         builds the agents and loop dependencies from settings
  agents/            Analyst, Executor, Evaluator, Defender
  orchestrator/      LangGraph closed loop and run state
target/              vulnerable web app under test (Flask + Docker)
api/                 FastAPI REST API over the run history
ui/                  Streamlit dashboard
scripts/
  benchmark_llm.py           latency and accuracy of the configured model on the Analyst task
  run_scenario.py            runs a scenario through the loop (closed-loop and single-pass)
  run_experiments.py         runs the scenario x mode x model matrix into the history
  export_results.py          exports the run history, or one batch, to CSV
  summarize_batch.py         Markdown summary of one batch from its CSV export
  summarize_shared.py        summary of a shared-whitelist batch against the random choice
  random_baseline.py         random choice among the defenses of each attack type (no LLM)
  random_baseline_shared.py  random choice among all 9 defenses (no LLM)
tests/
docker-compose.yml   runs the target in a container on http://localhost:8080
```

## Roadmap

- [x] Foundation: contracts, provider-independent LLM layer, Analyst agent, LLM benchmark
- [x] Vulnerable target application in Docker with switchable defenses
- [x] Executor agent: runs SQL injection and records the results
- [x] Evaluator and Defender agents, LangGraph closed loop on SQL injection
- [x] Credential-guessing scenario with layered login defenses
- [x] DDoS and phishing (web-hardening) scenarios
- [x] SQLite run history, FastAPI REST API, Streamlit dashboard
- [x] Experiments: closed-loop vs single-pass across models, with CSV export

### On closed-loop vs single-pass

The three SQL-injection defenses are deliberately unequal: `waf_rules` and `input_validation`
are mitigations that an obfuscated payload can bypass, while `parameterized_queries` removes the
vulnerability. So the closed loop pays off exactly when the first chosen defense is insufficient:
it re-tests, sees the attack still works, and escalates until the target is protected, whereas a
single pass stops after one defense and may stay exploitable. For textbook SQL injection a capable
model picks the root fix first, so both modes protect the target in one step; the measurable gap is
expected to grow with attack types that need layered defenses. It does not simply grow as the model
gets weaker, because the loop helps only if the model finds a suitable defense in a later step. In
the second experiment (see Results) the gap was widest for `qwen3.5:0.8b`, protected in 1/20
single-pass and 13/20 closed-loop runs, while the weakest model, `qwen2.5:0.5b`, had no gap at all:
0/20 and 0/20. The closed loop also always *verifies* the final state instead of assuming the
defense worked.

The other three scenarios repeat the same unequal-defense design. In credential guessing `login_delay`
only slows an attacker while `account_lockout` and `rate_limiting` stop the campaign. In the DDoS
scenario `response_caching` absorbs a flood of identical requests but is bypassed by a cache-busting
flood that varies the query, so `rate_limiting` is the root fix. Phishing is the clearest
layered-defense case: `security_headers` stop framing and MIME sniffing, `content_security_policy`
restricts content and framing, and only both together close every weakness the Executor probes — so
a single pass always leaves a gap open and the closed loop is what reaches full protection.

## Results

Two experiments on the same target, with the same 4 local models through Ollama, 4 scenarios and 2 modes. A run counts as protected when the last re-test found the attack blocked and the Analyst classified the scenario correctly.

Both are compared with a **random choice**: a Defender that gets the correct attack type and picks defenses at random. Its expected result is exact, calculated from measurements on the target without an LLM.

### Experiment 1: only the defenses meant for the attack type

Batch `20261221T023932`: 96 runs, 3 repeats. The Evaluator and the Defender see the 2–3 defenses that fit the attack type (the default mode).

- **Single-pass vs closed-loop without phishing:** 21/36 (58%) protected vs 33/36 (92%). This shows what re-testing and trying again gives, not how well the models choose: any order of these defenses blocks the attack within the limit of 3, so a random choice in closed-loop ends protected in 100% of runs.
- **The models are not shown to choose better than random.** The first defense blocked the attack in 21/36 (58%) runs against 50% for a random choice, which does at least as well with probability 19.3%. Closed-loop runs needed 1.61 defenses on average, the same as a random choice. Without misclassified runs the first defense gives 21/33 (64%) against 48%, probability 5.2%.
- **Phishing is reported separately.** `security_headers` and `content_security_policy` each leave one of the three probed weaknesses open, so the result is the same for any choice: 0/12 single-pass, 12/12 closed-loop.
- **Analyst classification:** 90/96 runs (94%) correct. All 6 errors are `qwen2.5:0.5b` classifying credential guessing as SQL injection.

### Experiment 2: all 9 defenses for every attack type

Batch `20261224T202619`: 160 runs, 5 repeats, `--whitelist shared`. The limit stays at 3 defenses, so a poor choice can leave the target unprotected. The hypothesis (the models choose better than random), the metrics and the decision rule were fixed before the run. Misclassified and failed runs count as the worst outcome.

| Metric | Models | Random choice | P |
| --- | ---: | ---: | ---: |
| Correct first defense (single-pass, without phishing) | 21/60 (35%) | 15% | 2.1% |
| Final protection (closed-loop) | 49/80 (61%) | 33% | 1.0% |
| Number of steps (closed-loop, fewer is better) | 2.26 | 2.67 | 1.2% |

P is the probability that a random choice does at least as well, in the cautious version with one random choice per model and scenario. The rule was P below 5%, so the hypothesis is supported on all three metrics for the four models together.

**This result rests on `qwen3.5:2b-q4_K_M` and `qwen3.5:4b`.** It does not hold for the two smaller models:

| Model | Correct first defense | Final protection | Number of steps |
| --- | ---: | ---: | ---: |
| `qwen2.5:0.5b` | 0/15 (0%) | 0/20 (0%) | 3.00 |
| `qwen3.5:0.8b` | 1/15 (7%) | 13/20 (65%) | 2.70 |
| `qwen3.5:2b-q4_K_M` | 8/15 (53%) | 16/20 (80%) | 1.95 |
| `qwen3.5:4b` | 12/15 (80%) | 20/20 (100%) | 1.40 |
| *Random choice* | *15%* | *33%* | *2.67* |

- `qwen2.5:0.5b` is worse than random on all three metrics. In 15 of its 20 closed-loop runs the Defender kept choosing an already deployed defense and the run failed.
- `qwen3.5:0.8b` is not better than random on the first defense and the number of steps. Its final protection is above the random expectation, but P is 9.0%.
- The results by model are descriptive. For the first defense of `qwen3.5:2b-q4_K_M` P is 5.6%, slightly above the 5% level.
- In credential guessing the four models together end protected in 11/20 (55%) runs, no better than a random choice (58%).

The first launch of this experiment was stopped after 52 runs because of endless generation by `qwen2.5:0.5b`. The answer length was then limited and all 160 runs were started again; see the Deviations section of the plan.

### Files

- Experiment 1: [summary](results/summary_20261221T023932.md), [runs (CSV)](results/history_20261221T023932.csv), [random choice](results/random_baseline.md)
- Experiment 2: [plan with deviations](results/plan_shared_whitelist.md), [summary](results/summary_20261224T202619.md), [runs (CSV)](results/history_20261224T202619.csv), [random choice](results/random_baseline_shared.md) and its [measurements (CSV)](results/random_baseline_shared.csv)
- [Model benchmark](results/benchmark_20261221.md): Analyst accuracy, latency and GPU memory. It uses its own short scenario descriptions, so its accuracy is not directly comparable with the experiments.

## License

MIT
