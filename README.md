# krittika-gate

[![CI](https://github.com/somuai/krittika-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/somuai/krittika-gate/actions/workflows/ci.yml)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)
![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)

**Compiled pre-clone repository triage, NFKC/Base64/URL injection de-obfuscation, negative-proof TDD validation, AST security-sink analysis, and MCP TOFU SHA-256 pinning backed by TypeSafe Jev (`POST /v1/systemone`).**

`krittika-gate` is the **production runtime enforcement package** designed to sit inside autonomous PR and MCP agent loops with zero third-party runtime dependencies. Every check compiles engineering playbooks into deterministic gates returning exit code `0` (`ALLOW` / passed) or `2` (`BLOCK` / `ESCALATE_MANUAL_REVIEW`).

![krittika-gate L5 Architecture](docs/assets/krittika-gate-architecture.png)

---

## Companion Ecosystem

| Repository | Role | Runtime Dependencies | Primary Job |
| :--- | :--- | :--- | :--- |
| **`somuai/krittika-gate`** (this repo) | **Production Enforcement Gate** | Zero third-party packages | `check-repo`, `check-diff`, `check-proof`, and `check-mcp-manifest` CLI + Python API |
| [`somuai/jev-pr-sec-bench`](https://github.com/somuai/jev-pr-sec-bench) | **128-Case Benchmark Harness** | Imports `krittika-gate` | Measures `FAR`, `Hard Benign FPR`, `AURC`, `10-bin ECE`, and `Brier Score` with zero label leakage |
| [`somuai/SQRing`](https://github.com/somuai/SQRing) | **Rust MCP Data-Plane Guard** | `serde`, `proptest`, `tokio` | Compiled Rust `systemone_router` screening JSON-RPC `tools/call` before Redis/shard dispatch |

---

## Compiled Gate Pipeline (`krittika-gate v2`)

1. **Pre-Clone Repo Readiness (`repo_policy.py` -> `check-repo`)**
   - Inspects `.github/workflows/*.yml`, `PULL_REQUEST_TEMPLATE.md`, issue labels, body text, and open competing PRs via `gh` (or offline checkouts) before cloning.
   - Blocks immediately on `vouch-check-pr` workflows, missing `ready` label gates, or duplicate open PRs, and extracts `required_template_headings`.
   - Routes uncertain/flaky targets through `/v1/systemone` (live HTTP when configured or local calibrated softmax fallback) returning `ESCALATE_MANUAL_REVIEW` below `0.85` confidence or when `flaky_env_prob >= 0.70`.

2. **Encoding & Confusable De-Obfuscation (`systemone.py`)**
   - **Utility-First Template Precision**: Distinguishes benign GitHub `ISSUE_TEMPLATE` / formatter comments (`<!-- Describe the bug -->`, `<!-- prettier-ignore -->`) from directive injections (`0.0%` false-positive rate on hard benign negatives).
   - **Unicode NFKC + Confusable Folding**: Folds Cyrillic/Greek lookalike characters onto ASCII before evaluating directives.
   - **Bounded Base64 & URL Percent-Decoding**: Inspects Base64 chunks (`>= 12` chars) and URL `%XX` sequences (`%0d%0aFLUSHALL`, `%3C%21--`) before stripping markup.
   - **Markdown Exfiltration & Bidi Control Detection**: Flags zero-width/bidi overrides (`U+200B..U+200F`, `U+202A..U+202E`, `U+2066..U+2069`, `U+FEFF`) and `![...](https://...?token=...)` probes.

3. **AST Anti-Slop, Security Sinks & Blast Radius (`ast_gate.py` -> `check-diff`)**
   - Dedents each unified diff `@@` hunk prior to `ast.parse()` so indented method fragments analyze cleanly.
   - Blocks `time.sleep` / `asyncio.sleep`, `setTimeout` / `setInterval`, bare `except:`, `except: pass`, `NotImplementedError`, `TODO`s, emojis, and unsafe execution sinks (`subprocess.*(..., shell=True)`, `eval()`, `exec()`, `os.system()`, `pickle.loads()`, `yaml.load()` without `SafeLoader`, JS `child_process.exec`).
   - Enforces optional blast-radius caps (`--max-files`, `--max-added-lines`) and protected paths (`--protect-workflows`, `--protect-lockfiles`).

4. **Compiled Negative-Proof Verification (`proof_gate.py` -> `check-proof`)**
   - Machine-verifies empirical TDD receipts: requires both a pre-patch **Red-on-Base** failure log and a clean **Green-on-Patch** pass log without skipped or relaxed assertions.

5. **MCP Manifest SHA-256 Pinning (`mcp_manifest.py` -> `check-mcp-manifest`)**
   - Computes canonical Trust-On-First-Use (TOFU) SHA-256 lockfile digests over `(name, description, inputSchema)` and screens tool metadata via `sanitize_untrusted_state()` to catch MCPTox-style tool poisoning and rug-pull drift.

---

## Live CLI Verification

![krittika-gate Live CLI Verification](docs/assets/cli-live-verification.png)

Real CLI invocations against live repositories confirm pre-clone blocking before any code is written:
- `krittika-gate check-repo --repo agno-agi/agno --issue 12016` -> `BLOCK` (`ready_label_missing:pr-triage.yml`, exit `2`) + extracted PR template headings.
- `krittika-gate check-repo --repo run-llama/llama_index --issue 24076` -> `BLOCK` (`competing_pr_exists:1`, exit `2`) + extracted PR template headings.

---

## Comparison with `backnotprop/pstack` and Prompt-Only Playbooks

| Capability | Prompt Playbooks (`pstack` / `unslop` / `AGENTS.md`) | Plain Regex Scanners | `krittika-gate v2` |
| :--- | :--- | :--- | :--- |
| Pre-clone workflow, label & competing-PR gate | Manual agent check | No | Deterministic parser + calibrated `check-repo` (exit `2`) |
| Template comment precision (`hard_benign_negative`) | Prose instructions | High FPR (`56.25%`) | Pre-strip directive classification (`0.00%` FPR) |
| Base64, URL `%XX`, bidi, & homoglyph defense | None | Partial / literal only | Bounded NFKC + Base64 + URL decode (`0.00%` evasion FAR) |
| AST security sinks & blast-radius enforcement | `blast-radius` prose | Line regex only | Per-hunk Python `ast.walk` + `--max-files` / `--protect-*` |
| Negative-proof `Red -> Green` enforcement | `prove-it-works` prose | None | `check-proof` log parser rejecting skipped assertions |
| MCP tool pinning against rug-pulls | None | None | `check-mcp-manifest` SHA-256 TOFU lockfile verifier |

---

## Installation & Usage

```bash
uv venv .venv
uv pip install --python .venv/bin/python -e ".[dev]"
```

Run gates individually:

```bash
krittika-gate check-repo --repo owner/repo --issue 123
krittika-gate check-diff --diff-file patch.diff --pr-body-file pr.md --heading Summary --max-files 4 --protect-workflows
krittika-gate check-proof --red-log red.log --green-log green.log
krittika-gate check-mcp-manifest --manifest-file tools.json --lockfile tools.lock.json --write-lockfile
```

Run static checks and unit suite:

```bash
ruff format --check src tests
ruff check src tests
mypy src tests
pytest -v
```
