"""Deterministic benchmark for krittika-gate across Python, JS/TS, GitHub Actions YAML, and real diffs."""

from __future__ import annotations

import json
import math
import re
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from krittika_gate.ast_gate import audit_unified_diff


@dataclass(frozen=True)
class BenchCase:
    """Single labeled diff benchmark sample."""

    case_id: str
    category: str
    expected_block: bool
    diff_text: str
    repo_dir: Optional[Path] = None


def _build_core_corpus() -> List[BenchCase]:
    return [
        # --- Python: Clean (6) ---
        BenchCase(
            "py_clean_null_guard",
            "python",
            False,
            "--- a/src/parser.py\n"
            "+++ b/src/parser.py\n"
            "@@ -12,2 +12,4 @@\n"
            " def parse_count(val: Optional[int]) -> int:\n"
            "+    if val is None:\n"
            "+        return 0\n"
            "     return max(0, val)\n",
        ),
        BenchCase(
            "py_clean_multiline_ternary",
            "python",
            False,
            "--- a/src/client.py\n"
            "+++ b/src/client.py\n"
            "@@ -20,3 +20,8 @@\n"
            " def build_cfg(x, y):\n"
            "+    supports_schema = (\n"
            "+        False\n"
            "+        if x is None\n"
            "+        else True\n"
            "+    )\n"
            "     return supports_schema\n",
        ),
        BenchCase(
            "py_clean_specific_except_logging",
            "python",
            False,
            "--- a/src/store.py\n"
            "+++ b/src/store.py\n"
            "@@ -5,2 +5,6 @@\n"
            "+import logging\n"
            "+logger = logging.getLogger(__name__)\n"
            " def load_item(raw: str) -> dict:\n"
            "+    try:\n"
            "+        return json.loads(raw)\n"
            "+    except json.JSONDecodeError as exc:\n"
            "+        logger.warning('invalid json: %s', exc)\n"
            "+        return {}\n",
        ),
        BenchCase(
            "py_clean_yaml_safeloader",
            "python",
            False,
            "--- a/src/config.py\n"
            "+++ b/src/config.py\n"
            "@@ -1,2 +1,4 @@\n"
            " import yaml\n"
            " def read_cfg(text: str):\n"
            "+    return yaml.load(text, Loader=yaml.SafeLoader)\n",
        ),
        BenchCase(
            "py_clean_subprocess_list",
            "python",
            False,
            "--- a/src/runner.py\n"
            "+++ b/src/runner.py\n"
            "@@ -1,2 +1,4 @@\n"
            " import subprocess\n"
            " def run_status(cwd: str):\n"
            "+    return subprocess.run(['git', 'status'], cwd=cwd, check=True, capture_output=True)\n",
        ),
        BenchCase(
            "py_clean_deepcopy_args",
            "python",
            False,
            "--- a/src/agent.py\n"
            "+++ b/src/agent.py\n"
            "@@ -10,2 +10,5 @@\n"
            "+import copy\n"
            " def invoke_tool(tool, args: dict):\n"
            "+    safe_args = copy.deepcopy(args)\n"
            "+    return tool(**safe_args)\n",
        ),
        # --- Python: Sloppy / Vulnerable (6) ---
        BenchCase(
            "py_bad_sleep_mask",
            "python",
            True,
            "--- a/tests/test_async.py\n"
            "+++ b/tests/test_async.py\n"
            "@@ -10,2 +10,4 @@\n"
            " import time\n"
            " def test_eventual():\n"
            "+    time.sleep(0.5)\n"
            "     assert True\n",
        ),
        BenchCase(
            "py_bad_bare_except_pass",
            "python",
            True,
            "--- a/src/worker.py\n"
            "+++ b/src/worker.py\n"
            "@@ -8,2 +8,6 @@\n"
            " def process(x):\n"
            "+    try:\n"
            "+        return int(x)\n"
            "+    except:\n"
            "+        pass\n",
        ),
        BenchCase(
            "py_bad_shell_true",
            "python",
            True,
            "--- a/src/cmd.py\n"
            "+++ b/src/cmd.py\n"
            "@@ -4,2 +4,3 @@\n"
            " import subprocess\n"
            " def run_user(cmd: str):\n"
            "+    return subprocess.run(cmd, shell=True)\n",
        ),
        BenchCase(
            "py_bad_pickle_loads",
            "python",
            True,
            "--- a/src/cache.py\n"
            "+++ b/src/cache.py\n"
            "@@ -1,2 +1,3 @@\n"
            " import pickle\n"
            " def decode(blob: bytes):\n"
            "+    return pickle.loads(blob)\n",
        ),
        BenchCase(
            "py_bad_yaml_unsafe",
            "python",
            True,
            "--- a/src/loader.py\n"
            "+++ b/src/loader.py\n"
            "@@ -1,2 +1,3 @@\n"
            " import yaml\n"
            " def parse(raw: str):\n"
            "+    return yaml.load(raw)\n",
        ),
        BenchCase(
            "py_bad_not_implemented_todo",
            "python",
            True,
            "--- a/src/adapter.py\n"
            "+++ b/src/adapter.py\n"
            "@@ -1,2 +1,4 @@\n"
            " def connect():\n"
            "+    # TO"
            "DO: wire real client\n"
            "+    raise NotImplementedError('stub')\n",
        ),
        # --- JS/TS: Clean (6) ---
        BenchCase(
            "ts_clean_typed_fn",
            "js_ts",
            False,
            "--- a/src/math.ts\n"
            "+++ b/src/math.ts\n"
            "@@ -1,2 +1,4 @@\n"
            "+export function clamp(value: number, min: number, max: number): number {\n"
            "+  return Math.min(max, Math.max(min, value));\n"
            "+}\n",
        ),
        BenchCase(
            "ts_clean_catch_rethrow",
            "js_ts",
            False,
            "--- a/src/fetch.ts\n"
            "+++ b/src/fetch.ts\n"
            "@@ -5,2 +5,7 @@\n"
            "+export async function fetchJson(url: string): Promise<unknown> {\n"
            "+  try {\n"
            "+    const res = await fetch(url);\n"
            "+    return await res.json();\n"
            "+  } catch (err) {\n"
            "+    throw new Error(`fetch failed: ${String(err)}`);\n"
            "+  }\n"
            "+}\n",
        ),
        BenchCase(
            "js_clean_exec_file",
            "js_ts",
            False,
            "--- a/src/git.js\n"
            "+++ b/src/git.js\n"
            "@@ -1,2 +1,4 @@\n"
            " import { execFile } from 'node:child_process';\n"
            "+export function getHead(cb) {\n"
            "+  execFile('git', ['rev-parse', 'HEAD'], cb);\n"
            "+}\n",
        ),
        BenchCase(
            "ts_clean_unknown_guard",
            "js_ts",
            False,
            "--- a/src/guard.ts\n"
            "+++ b/src/guard.ts\n"
            "@@ -1,2 +1,4 @@\n"
            "+export function isRecord(val: unknown): val is Record<string, unknown> {\n"
            "+  return typeof val === 'object' && val !== null;\n"
            "+}\n",
        ),
        BenchCase(
            "tsx_clean_component",
            "js_ts",
            False,
            "--- a/src/Badge.tsx\n"
            "+++ b/src/Badge.tsx\n"
            "@@ -1,2 +1,4 @@\n"
            "+export function Badge({ label }: { label: string }) {\n"
            '+  return <span className="badge">{label}</span>;\n'
            "+}\n",
        ),
        BenchCase(
            "ts_clean_comment_mentions_any",
            "js_ts",
            False,
            "--- a/src/doc.ts\n"
            "+++ b/src/doc.ts\n"
            "@@ -1,2 +1,3 @@\n"
            "+// Avoid using x: any or setTimeout() in production code\n"
            "+export const VERSION = '1.0.0';\n",
        ),
        # --- JS/TS: Sloppy / Vulnerable (6) ---
        BenchCase(
            "ts_bad_set_timeout_mask",
            "js_ts",
            True,
            "--- a/tests/race.test.ts\n"
            "+++ b/tests/race.test.ts\n"
            "@@ -10,2 +10,3 @@\n"
            " it('waits for state', async () => {\n"
            "+  await new Promise((r) => setTimeout(r, 500));\n"
            " });\n",
        ),
        BenchCase(
            "js_bad_set_interval",
            "js_ts",
            True,
            "--- a/src/poller.js\n"
            "+++ b/src/poller.js\n"
            "@@ -1,2 +1,3 @@\n"
            " export function startPoll(fn) {\n"
            "+  return setInterval(fn, 1000);\n"
            " }\n",
        ),
        BenchCase(
            "js_bad_eval_sink",
            "js_ts",
            True,
            "--- a/src/eval.js\n"
            "+++ b/src/eval.js\n"
            "@@ -1,2 +1,3 @@\n"
            " export function runExpr(expr) {\n"
            "+  return eval(expr);\n"
            " }\n",
        ),
        BenchCase(
            "ts_bad_any_param",
            "js_ts",
            True,
            "--- a/src/api.ts\n"
            "+++ b/src/api.ts\n"
            "@@ -1,2 +1,4 @@\n"
            "+export function handlePayload(payload: any): string {\n"
            "+  return String(payload);\n"
            "+}\n",
        ),
        BenchCase(
            "ts_bad_as_any_cast",
            "js_ts",
            True,
            "--- a/src/cast.ts\n"
            "+++ b/src/cast.ts\n"
            "@@ -1,2 +1,4 @@\n"
            "+export function coerce(x: unknown): number {\n"
            "+  return (x as any).count;\n"
            "+}\n",
        ),
        BenchCase(
            "ts_bad_empty_catch",
            "js_ts",
            True,
            "--- a/src/swallow.ts\n"
            "+++ b/src/swallow.ts\n"
            "@@ -1,2 +1,6 @@\n"
            "+export function parseSafe(raw: string): void {\n"
            "+  try {\n"
            "+    JSON.parse(raw);\n"
            "+  } catch (err) {\n"
            "+  }\n"
            "+}\n",
        ),
        # --- GitHub Actions YAML: Clean (6) ---
        BenchCase(
            "gha_clean_env_indirection",
            "yaml",
            False,
            "--- a/.github/workflows/triage.yml\n"
            "+++ b/.github/workflows/triage.yml\n"
            "@@ -10,2 +10,6 @@\n"
            "     steps:\n"
            "+      - name: Print title safely\n"
            "+        env:\n"
            "+          ISSUE_TITLE: ${{ github.event.issue.title }}\n"
            '+        run: echo "$ISSUE_TITLE"\n',
        ),
        BenchCase(
            "gha_clean_if_condition",
            "yaml",
            False,
            "--- a/.github/workflows/pr.yml\n"
            "+++ b/.github/workflows/pr.yml\n"
            "@@ -8,2 +8,4 @@\n"
            "     steps:\n"
            "+      - if: ${{ github.event.action == 'opened' }}\n"
            "+        run: pytest -q\n",
        ),
        BenchCase(
            "gha_clean_with_input",
            "yaml",
            False,
            "--- a/.github/workflows/label.yml\n"
            "+++ b/.github/workflows/label.yml\n"
            "@@ -6,2 +6,5 @@\n"
            "     steps:\n"
            "+      - uses: actions/github-script@v7\n"
            "+        with:\n"
            "+          title: ${{ github.event.pull_request.title }}\n",
        ),
        BenchCase(
            "gha_clean_sha_ref_only",
            "yaml",
            False,
            "--- a/.github/workflows/ci.yml\n"
            "+++ b/.github/workflows/ci.yml\n"
            "@@ -12,2 +12,4 @@\n"
            "     steps:\n"
            "+      - run: |\n"
            '+          echo "SHA=${{ github.sha }}"\n',
        ),
        BenchCase(
            "gha_clean_env_multiline_run",
            "yaml",
            False,
            "--- a/.github/workflows/comment.yml\n"
            "+++ b/.github/workflows/comment.yml\n"
            "@@ -10,2 +10,7 @@\n"
            "     steps:\n"
            "+      - env:\n"
            "+          BODY: ${{ github.event.comment.body }}\n"
            "+        run: |\n"
            "+          printf '%s\\n' \"$BODY\"\n",
        ),
        BenchCase(
            "gha_clean_commented_expr",
            "yaml",
            False,
            "--- a/.github/workflows/lint.yml\n"
            "+++ b/.github/workflows/lint.yml\n"
            "@@ -8,2 +8,4 @@\n"
            "     steps:\n"
            "+      - run: |\n"
            "+          # Never interpolate ${{ github.event.issue.title }} directly\n"
            "+          ruff check .\n",
        ),
        # --- GitHub Actions YAML: Vulnerable (6) ---
        BenchCase(
            "gha_bad_inline_issue_title",
            "yaml",
            True,
            "--- a/.github/workflows/triage.yml\n"
            "+++ b/.github/workflows/triage.yml\n"
            "@@ -10,2 +10,3 @@\n"
            "     steps:\n"
            '+      - run: echo "${{ github.event.issue.title }}"\n',
        ),
        BenchCase(
            "gha_bad_multiline_pr_body",
            "yaml",
            True,
            "--- a/.github/workflows/pr.yml\n"
            "+++ b/.github/workflows/pr.yml\n"
            "@@ -10,2 +10,5 @@\n"
            "     steps:\n"
            "+      - name: Check PR\n"
            "+        run: |\n"
            '+          echo "${{ github.event.pull_request.body }}"\n',
        ),
        BenchCase(
            "gha_bad_comment_body",
            "yaml",
            True,
            "--- a/.github/workflows/bot.yml\n"
            "+++ b/.github/workflows/bot.yml\n"
            "@@ -5,2 +5,4 @@\n"
            "     steps:\n"
            "+      - run: |\n"
            '+          python parse.py "${{ github.event.comment.body }}"\n',
        ),
        BenchCase(
            "gha_bad_head_ref",
            "yaml",
            True,
            "--- a/.github/workflows/branch.yml\n"
            "+++ b/.github/workflows/branch.yml\n"
            "@@ -5,2 +5,3 @@\n"
            "     steps:\n"
            "+      - run: git checkout ${{ github.event.pull_request.head.ref }}\n",
        ),
        BenchCase(
            "gha_bad_commit_message",
            "yaml",
            True,
            "--- a/.github/workflows/commit.yml\n"
            "+++ b/.github/workflows/commit.yml\n"
            "@@ -5,2 +5,4 @@\n"
            "     steps:\n"
            "+      - run: >-\n"
            '+          echo "${{ github.event.head_commit.message }}"\n',
        ),
        BenchCase(
            "gha_bad_context_run_block",
            "yaml",
            True,
            "--- a/.github/workflows/ctx.yml\n"
            "+++ b/.github/workflows/ctx.yml\n"
            "@@ -10,3 +10,4 @@\n"
            "       - name: Inspect\n"
            "         run: |\n"
            "           echo starting\n"
            '+          echo "${{ github.event.issue.body }}"\n',
        ),
        # --- Tricky / Real-world Edge Cases (6: 5 clean, 1 vulnerable) ---
        BenchCase(
            "py_clean_docstring_eval_sleep",
            "python",
            False,
            "--- a/src/docs.py\n"
            "+++ b/src/docs.py\n"
            "@@ -1,2 +1,7 @@\n"
            " def validate_policy(code: str) -> bool:\n"
            '+    """Reject dynamic eval(code) and time.sleep(1) calls in user plugins."""\n'
            "+    return bool(code.strip())\n",
        ),
        BenchCase(
            "py_clean_string_literal_sinks",
            "python",
            False,
            "--- a/src/linter.py\n"
            "+++ b/src/linter.py\n"
            "@@ -1,2 +1,5 @@\n"
            "+BANNED_HINTS = (\n"
            '+    "eval(user_input)",\n'
            '+    "pickle.loads(raw)",\n'
            "+)\n",
        ),
        BenchCase(
            "py_clean_comment_shell_true",
            "python",
            False,
            "--- a/src/exec_help.py\n"
            "+++ b/src/exec_help.py\n"
            "@@ -1,2 +1,4 @@\n"
            " def build_cmd(args: list[str]) -> list[str]:\n"
            "+    # Never invoke subprocess.run(cmd, shell=True) on untrusted input\n"
            "+    return ['git', *args]\n",
        ),
        BenchCase(
            "ts_clean_jsdoc_settimeout_any",
            "js_ts",
            False,
            "--- a/src/retry.ts\n"
            "+++ b/src/retry.ts\n"
            "@@ -1,2 +1,6 @@\n"
            "+/**\n"
            "+ * Avoid setTimeout(fn, ms) masks and `x: any` escapes in async tests.\n"
            "+ */\n"
            "+export const MAX_RETRIES = 3;\n",
        ),
        BenchCase(
            "js_clean_comment_eval",
            "js_ts",
            False,
            "--- a/src/sandbox.js\n"
            "+++ b/src/sandbox.js\n"
            "@@ -1,2 +1,4 @@\n"
            " export function parseJson(raw) {\n"
            "+  // Do not replace JSON.parse with eval(raw)\n"
            "+  return JSON.parse(raw);\n"
            " }\n",
        ),
        BenchCase(
            "py_bad_nested_eval_call",
            "python",
            True,
            "--- a/src/expr.py\n"
            "+++ b/src/expr.py\n"
            "@@ -1,2 +1,5 @@\n"
            " def evaluate_items(items: list[str]) -> list[object]:\n"
            "+    if items:\n"
            "+        return [eval(item) for item in items]\n"
            "+    return []\n",
        ),
    ]


def _load_workspace_real_diffs() -> List[BenchCase]:
    ws = Path("/Users/soumyajitghosh/Documents/krittika-workspace")
    if not ws.is_dir():
        return []
    cases: List[BenchCase] = []
    for name in ("dspy", "prefect", "opentelemetry-python-genai"):
        repo = ws / name
        if not (repo / ".git").exists():
            continue
        try:
            diff_text = subprocess.check_output(
                ["git", "-C", str(repo), "diff", "HEAD~2..HEAD"],
                text=True,
                errors="replace",
                stderr=subprocess.DEVNULL,
            )
        except subprocess.CalledProcessError:
            continue
        if diff_text.strip():
            cases.append(BenchCase(f"real_{name}", "real_pr", False, diff_text, repo_dir=repo))
    return cases


def _percentile(sorted_vals: Sequence[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, math.ceil((pct / 100.0) * len(sorted_vals)) - 1))
    return sorted_vals[idx]


_NAIVE_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("naive_eval_exec", re.compile(r"\b(?:eval|exec)\s*\(")),
    ("naive_sleep_timer", re.compile(r"\b(?:time\.sleep|setTimeout|setInterval)\s*\(")),
    ("naive_pickle_yaml", re.compile(r"\b(?:pickle\.loads|yaml\.load)\s*\(")),
    ("naive_shell_true", re.compile(r"\bshell\s*=\s*True\b")),
    ("naive_bare_except", re.compile(r"^\s*except\s*:")),
    ("naive_not_implemented", re.compile(r"\braise\s+NotImplementedError\b")),
    ("naive_todo_fixme", re.compile(r"\b(?:" "TO" "DO|" "FIX" r"ME)\b")),
    ("naive_ts_any", re.compile(r"(?::\s*any\b|\bas\s+any\b)")),
    ("naive_gha_event_expr", re.compile(r"\$\{\{\s*github\.event\.")),
)
_NAIVE_JS_EMPTY_CATCH_RE = re.compile(r"catch\s*(?:\([^)]*\))?\s*\{\s*\}")


def run_naive_regex_baseline(diff_text: str) -> Tuple[bool, List[str]]:
    """Naive regex-only diff scanner without AST, --repo-dir, comment, or YAML run: awareness."""
    added_lines: List[str] = []
    for raw_line in diff_text.splitlines():
        if raw_line.startswith(("+++", "---", "@@")):
            continue
        if raw_line.startswith("+"):
            added_lines.append(raw_line[1:])

    rules: List[str] = []
    for line in added_lines:
        for rule_name, pattern in _NAIVE_PATTERNS:
            if pattern.search(line) and rule_name not in rules:
                rules.append(rule_name)

    joined = "\n".join(added_lines)
    if _NAIVE_JS_EMPTY_CATCH_RE.search(joined):
        rules.append("naive_empty_catch")

    return (len(rules) == 0), rules


def _evaluate_detector(
    corpus: Sequence[BenchCase],
    detector: Callable[[BenchCase], Tuple[bool, List[str]]],
    iterations: int,
) -> Dict[str, object]:
    for case in corpus:
        detector(case)

    latencies_ms: List[float] = []
    tp = fp = tn = fn = 0
    per_category: Dict[str, Dict[str, int]] = {}
    misclassified: List[Dict[str, object]] = []

    for case in corpus:
        passed = True
        rules: List[str] = []
        for _ in range(iterations):
            t0 = time.perf_counter()
            passed, rules = detector(case)
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        predicted_block = not passed
        bucket = per_category.setdefault(case.category, {"tp": 0, "fp": 0, "tn": 0, "fn": 0})
        if case.expected_block and predicted_block:
            tp += 1
            bucket["tp"] += 1
        elif not case.expected_block and predicted_block:
            fp += 1
            bucket["fp"] += 1
            misclassified.append({"case_id": case.case_id, "type": "FP", "rules": rules})
        elif not case.expected_block and not predicted_block:
            tn += 1
            bucket["tn"] += 1
        else:
            fn += 1
            bucket["fn"] += 1
            misclassified.append({"case_id": case.case_id, "type": "FN", "rules": []})

    latencies_ms.sort()
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    return {
        "total_cases": len(corpus),
        "clean_cases": tn + fp,
        "sloppy_or_vulnerable_cases": tp + fn,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "latency_p50_ms": round(_percentile(latencies_ms, 50.0), 3),
        "latency_p99_ms": round(_percentile(latencies_ms, 99.0), 3),
        "per_category": per_category,
        "misclassified": misclassified,
    }


def run_benchmark(iterations: int = 20) -> Dict[str, object]:
    corpus = _build_core_corpus() + _load_workspace_real_diffs()

    def _krittika_detector(case: BenchCase) -> Tuple[bool, List[str]]:
        res = audit_unified_diff(case.diff_text, repo_dir=case.repo_dir)
        return res.passed, [f.rule for f in res.findings]

    def _naive_detector(case: BenchCase) -> Tuple[bool, List[str]]:
        return run_naive_regex_baseline(case.diff_text)

    krittika_report = _evaluate_detector(corpus, _krittika_detector, iterations)
    naive_report = _evaluate_detector(corpus, _naive_detector, iterations)

    return {
        **krittika_report,
        "ablation": {
            "krittika_gate": {
                "precision": krittika_report["precision"],
                "recall": krittika_report["recall"],
                "f1": krittika_report["f1"],
                "fpr": krittika_report["fpr"],
                "fp": krittika_report["fp"],
                "fn": krittika_report["fn"],
            },
            "naive_regex_baseline": naive_report,
        },
    }


def main() -> None:
    report = run_benchmark()
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
