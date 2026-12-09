# `krittika-gate` Benchmark Results

Deterministic evaluation of `audit_unified_diff` across a balanced corpus of clean vs. sloppy/vulnerable diffs (Python, JS/TS, GitHub Actions YAML) plus real open-source PR diffs (`dspy`, `prefect`, `opentelemetry-python-genai`) when present in `krittika-workspace`.

## Command

```bash
.venv/bin/python benchmarks/run_bench.py
```

## Summary Metrics (45 cases, 20 timed iterations per case)

| Metric | Value |
| --- | --- |
| Total cases | 45 (26 clean, 19 sloppy/vulnerable) |
| True Positives (TP) | 19 |
| False Positives (FP) | 0 |
| True Negatives (TN) | 26 |
| False Negatives (FN) | 0 |
| Precision | 1.0000 |
| Recall | 1.0000 |
| F1 | 1.0000 |
| False Positive Rate (FPR) | 0.0000 |
| Latency p50 | 0.048 ms |
| Latency p99 | 32.542 ms |

> Note: `p99` reflects multi-file real-world PR diffs (up to ~2,000 added lines across 21 files with full post-patch AST parsing on disk).

## Baseline Ablation (`krittika-gate` vs. `NaiveRegexBaseline`)

`NaiveRegexBaseline` scans added `+` diff lines with regexes for `eval(`, `exec(`, sleep calls, `setTimeout(`, `setInterval(`, `pickle.loads(`, `yaml.load(`, `shell=True`, `except:`, `raise NotImplementedError`, placeholder stub markers, TypeScript `: any`/`as any`, empty `catch {}`, and `${{ github.event.* }}` without Python AST parsing, `--repo-dir` context, JS/TS comment stripping, or YAML `run:` block parsing.

| Detector | TP | FP | TN | FN | Precision | Recall | F1 | FPR | p50 | p99 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `krittika-gate` (AST + `--repo-dir` + YAML `run:`) | 19 | 0 | 26 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 0.042 ms | 33.436 ms |
| `NaiveRegexBaseline` (raw `+` line regex) | 19 | 12 | 14 | 0 | 0.6129 | 1.0000 | 0.7600 | 0.4615 | 0.007 ms | 0.151 ms |

### Where `NaiveRegexBaseline` Produces False Positives (12 FP)

- **Python AST vs. docstrings, string literals, comments, and safe kwargs (4 FP)**: `NaiveRegexBaseline` falsely flags `yaml.load(text, Loader=yaml.SafeLoader)`, docstrings mentioning `eval(code)` / sleep delays, string literals in linter rules (`"eval(user_input)"`, `"pickle.loads(raw)"`), and comments (`# Never invoke subprocess.run(cmd, shell=True)`). `krittika-gate` parses Python AST (`ast.parse` on full post-patch files via `--repo-dir` or normalized hunks) and inspects actual `ast.Call` nodes and `Loader` keyword arguments.
- **JS/TS comment stripping vs. raw line regex (3 FP)**: `NaiveRegexBaseline` falsely flags `// Avoid using x: any or setTimeout()`, JSDoc `* Avoid setTimeout(fn, ms) masks and x: any`, and `// Do not replace JSON.parse with eval(raw)`. `krittika-gate` skips `//` and JSDoc `*` comment lines and strips `/* ... */` blocks before empty-catch detection.
- **GitHub Actions YAML `run:` parsing vs. workflow expression regex (5 FP)**: `NaiveRegexBaseline` falsely flags `${{ github.event.* }}` inside safe `env:` indirection, `if:` conditions, `with:` inputs, and `#` comments. `krittika-gate` parses workflow YAML steps and only flags untrusted `${{ github.event.* }}` interpolation inside `run:` shell scripts.

## Per-Category Breakdown (`krittika-gate`)

| Category | Clean (TN / FP) | Sloppy/Vulnerable (TP / FN) |
| --- | --- | --- |
| `python` | 9 TN / 0 FP | 7 TP / 0 FN |
| `js_ts` | 8 TN / 0 FP | 6 TP / 0 FN |
| `yaml` (`.github/workflows/*.yml`) | 6 TN / 0 FP | 6 TP / 0 FN |
| `real_pr` (`dspy`, `prefect`, `opentelemetry-python-genai`) | 3 TN / 0 FP | 0 TP / 0 FN |
