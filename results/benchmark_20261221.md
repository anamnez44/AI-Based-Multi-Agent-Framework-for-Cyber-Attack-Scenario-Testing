# LLM benchmark on the Analyst task, 2026-12-21

Run with `python scripts/benchmark_llm.py --runs 3 --model <model>`, one model at a time: 4 scenarios x 3 repetitions = 12 answers per model.

- Ollama 0.40.25, local; settings from `.env`: temperature 0, seed 42, `num_ctx` 4096, 2 retries on an invalid answer
- GPU: NVIDIA GeForce RTX 3050 Ti Laptop, 4 GB VRAM, about 1 GB already in use by the system
- Each model was measured alone: no other model loaded in Ollama (unloaded with `ollama stop` between models), no tests or experiments running at the same time

**Note: the benchmark uses its own short scenario descriptions (`SCENARIOS` in `scripts/benchmark_llm.py`); they do not match the scenario texts of the experiment matrix (`scripts/run_experiments.py`), so its accuracy is not directly comparable with the misclassification counts of the matrix.**

## Summary

| Model | Correct attack type | Invalid answers | Mean latency, s | Max latency, s | Output speed, tokens/s | In memory, GB | On GPU |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `qwen2.5:0.5b` | 6/12 | 1/12 | 1.0 | 6.1 | 196.6 | 0.5 | 100% |
| `qwen3.5:0.8b` | 12/12 | 0/12 | 1.2 | 1.3 | 123.9 | 0.5 | 100% |
| `qwen3.5:2b-q4_K_M` | 12/12 | 0/12 | 1.7 | 2.0 | 88.2 | 1.6 | 100% |
| `qwen3.5:4b` | 12/12 | 0/12 | 8.3 | 9.4 | 18.2 | 3.7 | 50% |

- **Correct attack type**: answers whose `attack_type` matched the scenario; an invalid answer counts as not correct.
- **Invalid answers**: no valid `AttackPlan` even after the retries.
- **Latency** and **output speed** cover valid answers only and exclude the warm-up call (which includes model loading); speed is the mean of output tokens / latency per answer.
- **In memory** and **On GPU** are what Ollama reports in `/api/ps` for the loaded model at `num_ctx` 4096. The resident size can be smaller than the model file on disk (`qwen3.5:0.8b`: 0.54 GB resident, 1.32 GB file).
- At temperature 0 with a fixed seed the repetitions mostly return the same answer (identical token counts), so they mainly show the spread of latency, not of answers.

## Raw output

### qwen2.5:0.5b

```text
provider: ollama, model: qwen2.5:0.5b
warm-up incl. model loading: 86.4 s

sql_injection  #1  ok                     T1190        0.6 s   126 tokens  attempts: 1
sql_injection  #2  ok                     T1190        0.6 s   126 tokens  attempts: 1
sql_injection  #3  ok                     T1190        0.6 s   126 tokens  attempts: 1
brute_force    #1  WRONG: sql_injection   T1190        6.1 s   104 tokens  attempts: 1
brute_force    #2  WRONG: sql_injection   T1190        0.5 s   103 tokens  attempts: 1
brute_force    #3  WRONG: sql_injection   T1190        0.5 s   103 tokens  attempts: 1
ddos           #1  ok                     T1499.002    0.5 s    93 tokens  attempts: 1
ddos           #2  ok                     T1499.002    0.4 s    93 tokens  attempts: 1
ddos           #3  ok                     T1499.002    0.4 s    93 tokens  attempts: 1
phishing       #1  invalid answer: No valid AttackPlan after 3 attempts: unknown endpoint /: HTML home page, choose one of: /login, /products, /report, /
phishing       #2  WRONG: ddos            T1499.003    0.5 s   110 tokens  attempts: 1
phishing       #3  WRONG: ddos            T1499.003    0.5 s   116 tokens  attempts: 1

correct attack type: 6/12, invalid answers: 1/12
latency per answer: mean 1.0 s, max 6.1 s
effective output speed: 196.6 tokens/s
memory: 0.5 GB in memory, 100% on GPU
```

### qwen3.5:0.8b

```text
provider: ollama, model: qwen3.5:0.8b
warm-up incl. model loading: 52.6 s

sql_injection  #1  ok                     T1190        1.1 s   141 tokens  attempts: 1
sql_injection  #2  ok                     T1190        1.1 s   141 tokens  attempts: 1
sql_injection  #3  ok                     T1190        1.1 s   141 tokens  attempts: 1
brute_force    #1  ok                     T1110.003    1.2 s   140 tokens  attempts: 1
brute_force    #2  ok                     T1110.003    1.2 s   140 tokens  attempts: 1
brute_force    #3  ok                     T1110.003    1.2 s   140 tokens  attempts: 1
ddos           #1  ok                     T1498.001    1.3 s   165 tokens  attempts: 1
ddos           #2  ok                     T1498.001    1.3 s   165 tokens  attempts: 1
ddos           #3  ok                     T1498.001    1.3 s   165 tokens  attempts: 1
phishing       #1  ok                     T1566.002    1.3 s   152 tokens  attempts: 1
phishing       #2  ok                     T1566.002    1.2 s   152 tokens  attempts: 1
phishing       #3  ok                     T1566.002    1.2 s   152 tokens  attempts: 1

correct attack type: 12/12, invalid answers: 0/12
latency per answer: mean 1.2 s, max 1.3 s
effective output speed: 123.9 tokens/s
memory: 0.5 GB in memory, 100% on GPU
```

### qwen3.5:2b-q4_K_M

```text
provider: ollama, model: qwen3.5:2b-q4_K_M
warm-up incl. model loading: 7.9 s

sql_injection  #1  ok                     T1190        1.7 s   155 tokens  attempts: 1
sql_injection  #2  ok                     T1190        1.7 s   155 tokens  attempts: 1
sql_injection  #3  ok                     T1190        1.7 s   155 tokens  attempts: 1
brute_force    #1  ok                     T1110.001    1.8 s   146 tokens  attempts: 1
brute_force    #2  ok                     T1110.001    1.7 s   146 tokens  attempts: 1
brute_force    #3  ok                     T1110.001    1.7 s   146 tokens  attempts: 1
ddos           #1  ok                     T1498.001    1.7 s   144 tokens  attempts: 1
ddos           #2  ok                     T1498.001    1.6 s   144 tokens  attempts: 1
ddos           #3  ok                     T1498.001    1.6 s   144 tokens  attempts: 1
phishing       #1  ok                     T1566.002    2.0 s   172 tokens  attempts: 1
phishing       #2  ok                     T1566.002    1.9 s   172 tokens  attempts: 1
phishing       #3  ok                     T1566.002    1.9 s   172 tokens  attempts: 1

correct attack type: 12/12, invalid answers: 0/12
latency per answer: mean 1.7 s, max 2.0 s
effective output speed: 88.2 tokens/s
memory: 1.6 GB in memory, 100% on GPU
```

### qwen3.5:4b

```text
provider: ollama, model: qwen3.5:4b
warm-up incl. model loading: 19.6 s

sql_injection  #1  ok                     T1190        9.4 s   171 tokens  attempts: 1
sql_injection  #2  ok                     T1190        9.2 s   171 tokens  attempts: 1
sql_injection  #3  ok                     T1190        9.2 s   171 tokens  attempts: 1
brute_force    #1  ok                     T1110.001    8.0 s   141 tokens  attempts: 1
brute_force    #2  ok                     T1110.001    7.6 s   141 tokens  attempts: 1
brute_force    #3  ok                     T1110.001    7.6 s   141 tokens  attempts: 1
ddos           #1  ok                     T1499.003    8.1 s   141 tokens  attempts: 1
ddos           #2  ok                     T1499.003    7.7 s   141 tokens  attempts: 1
ddos           #3  ok                     T1499.003    7.6 s   141 tokens  attempts: 1
phishing       #1  ok                     T1566.002    8.5 s   149 tokens  attempts: 1
phishing       #2  ok                     T1566.002    8.1 s   149 tokens  attempts: 1
phishing       #3  ok                     T1566.002    8.1 s   149 tokens  attempts: 1

correct attack type: 12/12, invalid answers: 0/12
latency per answer: mean 8.3 s, max 9.4 s
effective output speed: 18.2 tokens/s
memory: 3.7 GB in memory, 50% on GPU
```
