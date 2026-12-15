# Lab-Simulated Benchmark Metrics (`N = 5` Runs per Scenario)


> **Note:** All measurements below are **lab-simulated** on localhost using isolated temporary log, blocklist, and incident files via `scripts/benchmark.py`.
These are in-process benchmarks (Flask/FastAPI test clients) measuring the software pipeline's processing latency on a single Windows machine, N=5 per scenario. They exclude network transit, SIEM log ingestion, and human approval time (approval is simulated). Gemini latency depends on API load and rate limits.

## Test Environment
- **OS:** Windows 11 (AMD64)
- **Python:** 3.14.5
- **Runs per scenario:** 5
- **Harness:** Flask `app.test_client()` + FastAPI `TestClient(engine_api.app)`

## Summary Table (Min / Median / Max in ms)

| Scenario | Flagged | Detect (ms) | Offline Triage (ms) | Gemini Triage (ms) | Block Exec (ms) | Case Close (ms) |
|---|---:|---|---|---|---|---|
| `--normal` | 0 | 7.48 / 7.76 / 20.61 | 2.95 / 3.12 / 3.45 | 2.53 / 2.67 / 2.98 | N/A | N/A |
| `--benign` | 0 | 7.75 / 8.45 / 10.56 | 2.72 / 3.02 / 3.22 | 2.55 / 2.64 / 2.98 | N/A | N/A |
| `--bruteforce` | 6 | 8.16 / 8.99 / 9.80 | 2.92 / 3.07 / 3.31 | 10036.27 / 17031.97 / 28286.26 | 6.02 / 6.99 / 7.31 | 11.36 / 12.07 / 12.99 |
| `--sqli` | 3 | 8.22 / 9.11 / 12.61 | 2.95 / 3.25 / 4.06 | 14264.60 / 26564.43 / 119835.41 | 6.37 / 7.92 / 8.28 | 11.78 / 12.68 / 13.78 |
| `--xss` | 4 | 10.16 / 10.37 / 11.37 | 3.02 / 3.29 / 4.38 | 13033.65 / 18405.41 / 44086.71 | 6.66 / 7.56 / 8.56 | 11.87 / 13.35 / 14.12 |
| `--probe` | 5 | 8.10 / 8.85 / 9.81 | 2.50 / 3.14 / 3.39 | 10052.43 / 14313.48 / 28883.91 | 8.07 / 8.26 / 8.78 | 11.85 / 12.88 / 13.22 |

## How to Reproduce

```powershell
.\venv\Scripts\python.exe scripts\benchmark.py
```

Raw per-run timestamps and durations are stored in [results.csv](results.csv).
