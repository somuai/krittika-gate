# `krittika-gate` Benchmark Results

Deterministic evaluation of `audit_unified_diff` across a balanced corpus of clean vs. sloppy/vulnerable diffs (Python, JS/TS, GitHub Actions YAML) plus real open-source PR diffs (`dspy`, `prefect`, `opentelemetry-python-genai`) when present in `krittika-workspace`.

## Command

```bash
.venv/bin/python benchmarks/run_bench.py
```

## Summary Metrics (39 cases, 20 timed iterations per case)

| Metric | Value |
| --- | --- |
| Total cases | 39 (21 clean, 18 sloppy/vulnerable) |
| True Positives (TP) | 18 |
| False Positives (FP) | 0 |
| True Negatives (TN) | 21 |
| False Negatives (FN) | 0 |
| Precision | 1.0000 |
| Recall | 1.0000 |
| F1 | 1.0000 |
| False Positive Rate (FPR) | 0.0000 |
| Latency p50 | 0.065 ms |
| Latency p99 | 54.556 ms |

> Note: `p99` reflects multi-file real-world PR diffs (up to ~2,000 added lines across 21 files with full post-patch AST parsing on disk).

## Per-Category Breakdown

| Category | Clean (TN / FP) | Sloppy/Vulnerable (TP / FN) |
| --- | --- | --- |
| `python` | 6 TN / 0 FP | 6 TP / 0 FN |
| `js_ts` | 6 TN / 0 FP | 6 TP / 0 FN |
| `yaml` (`.github/workflows/*.yml`) | 6 TN / 0 FP | 6 TP / 0 FN |
| `real_pr` (`dspy`, `prefect`, `opentelemetry-python-genai`) | 3 TN / 0 FP | 0 TP / 0 FN |
