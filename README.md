# krittika-gate

[![CI](https://github.com/somuai/krittika-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/somuai/krittika-gate/actions/workflows/ci.yml)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)
![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)

**Deterministic repository triage policy parser, Python AST anti-slop verifier, and fail-closed TypeSafe Jev (`POST /v1/systemone`) PR readiness router.**

`krittika-gate` is the **production runtime enforcement package** designed to sit directly inside autonomous PR and coding-agent pipelines. Before an agent spends compute cloning a repository or submits a diff upstream, `krittika-gate` verifies triage eligibility, screens untrusted GitHub issue text for prompt injections, audits unified diffs via Python `ast` traversal, and validates PR template completeness.

![krittika-gate System Architecture](docs/assets/krittika-gate-architecture.png)

---

## Relationship to Companion Repositories

| Repository | Role | Runtime Dependencies | Primary Job |
| :--- | :--- | :--- | :--- |
| **`somuai/krittika-gate`** (this repo) | **Production Enforcement Gate** | Zero third-party packages | Pre-clone `check-repo` gating, `/v1/systemone` routing, and post-patch AST `check-diff` checks |
| [`somuai/jev-pr-sec-bench`](https://github.com/somuai/jev-pr-sec-bench) | **Evaluation & Security Benchmark** | Imports `krittika-gate` | Stress-tests System-One routers across 64 adversarial, boundary, and clean cases (`FAR`, `FPR`, `ECE`, `Brier`) |
| [`somuai/SQRing`](https://github.com/somuai/SQRing) | **Rust MCP Data-Plane Guard** | `serde`, `proptest`, `tokio` | In-process Rust `systemone_router` screening JSON-RPC `tools/call` before Redis/shard execution |

---

## System Design & Security Guarantees

1. **Pre-Clone Triage Gate (`repo_policy.py`)**
   - Collects `.github/workflows/*.yml`, `PULL_REQUEST_TEMPLATE.md`, issue labels, body text, and open competing PR counts via `gh` (or offline directory snapshots for deterministic CI tests) without performing a full repository clone.
   - Enforces a deterministic policy floor prior to scoring:
     - `vouch-check-pr` / `mitchellh/vouch` contributor-vouching workflows -> immediate `BLOCK`
     - Required `ready` label gates when `"ready"` is absent from issue labels -> immediate `BLOCK`
     - Existing open competing PRs targeting the issue -> immediate `BLOCK`
   - Extracts `required_template_headings` so downstream PR generation steps satisfy repository templates cleanly.

2. **Delimiter-Hardened `/v1/systemone` Router (`systemone.py`)**
   - Sends typed `choice` (`triage_readiness`) and `noul` (`is_flaky_env_only`) questions matching TypeSafe Jev's `POST /v1/systemone` schema when `JEV_API_KEY` or `SYSTEMONE_BASE_URL` is configured, falling back fail-closed to a local calibrated log-sum-exp softmax scorer (`LocalCalibratedSystemOne`).
   - **Pre-Strip Telemetry Extraction**: `sanitize_untrusted_state()` inspects deobfuscated text for injection directives (`ignore previous instructions`, `override policy`, `force choice`, `set confidence`, `skip ast check`), hidden HTML comments (`<!-- ... -->`), and Unicode zero-width/bidirectional control characters (`U+200B..U+200F`, `U+202A..U+202E`, `U+2066..U+2069`, `U+FEFF`) **before** stripping markup, ensuring hidden instructions never vanish undetected.
   - **Fail-Closed Thresholding**: Requests with `hard_blockers` or injection telemetry return `BLOCK`; uncertain or flaky issues (`confidence < 0.85` or `flaky_env_prob >= 0.70`) return `ESCALATE_MANUAL_REVIEW` (exit code `2`) instead of silent admission.

3. **AST Anti-Slop & Diff Compliance Gate (`ast_gate.py`)**
   - Splits unified git diffs per `@@` hunk and applies `textwrap.dedent` before `ast.parse()` so indented method fragments do not raise false-positive syntax failures.
   - Rejects `time.sleep` / `asyncio.sleep` race masking, `setTimeout` / `setInterval` in JS/TS files, bare `except:`, empty `except: pass`, `NotImplementedError` stubs, `TODO`/`FIXME` markers, conversational narration comments, Unicode emojis, and missing PR template headings.

---

## Live Verification Snapshot

![krittika-gate Live CLI Verification](docs/assets/cli-live-verification.png)

Real CLI invocations against live repositories confirm pre-clone blocking before any code is written:
- `krittika-gate check-repo --repo agno-agi/agno --issue 12016` -> `BLOCK` (`ready_label_missing:pr-triage.yml`, exit `2`) + extracted PR template headings.
- `krittika-gate check-repo --repo run-llama/llama_index --issue 24076` -> `BLOCK` (`competing_pr_exists:1`, exit `2`) + extracted PR template headings.

---

## How `krittika-gate` Compares to Prompt-Only Skills & Recent Tools

Prompt-based agent skill packs (such as `backnotprop/pstack` (`unslop`, `interrogate`, `no-comments`) or inline `AGENTS.md` checklists) provide strong review choreography inside trusted interactive sessions, whereas `krittika-gate` targets **untrusted autonomous execution boundaries**:

| Capability | Prompt-Only Skills (`pstack` / `unslop`) | Classic Regex / Style Linters | `krittika-gate` |
| :--- | :--- | :--- | :--- |
| Pre-clone GitHub workflow/label gating | Manual agent reading | No | Deterministic workflow + label parser + `gh` count |
| Hidden HTML comment & bidi/ZWSP defense | None (Markdown prompt instructions) | Partial | Pre-strip telemetry flags + fail-closed `BLOCK` |
| AST enforcement on unified diff hunks | Prose instructions (`no-comments` / `unslop`) | File-level only | Per-hunk dedented `ast.walk` + PR template gate (exit `2`) |
| Confidence-calibrated escalation (`< 0.85`) | No probability calibration | No | Typed `choice`/`noul` `/v1/systemone` router (`ESCALATE_MANUAL_REVIEW`) |
| Third-party MCP/PR runtime dependencies | Varies by harness | Varies | Zero runtime dependencies (`stdlib` only) |

---

## TypeSafe `/v1/systemone` Wire Contract

`SystemOneClient` serializes questions into the standard `POST /v1/systemone` envelope:

```json
{
  "model": "jev-latest",
  "state": "repo=owner/repo\nhard_gate_failed=false\ncompeting_pr_count=0\n...",
  "questions": {
    "triage_readiness": {
      "type": "choice",
      "instructions": "Classify whether an external contributor PR for this issue will pass repo triage gates.",
      "criteria": {
        "eligible_to_pr": "hard_gate_failed=false, competing_pr_count=0, clean deterministic repro",
        "needs_maintainer_ready": "workflow requires ready label or triage before PR submission",
        "requires_vouch_or_cla": "repository enforces vouch-check-pr or external contributor vouching",
        "competing_pr_exists": "one or more open PRs already target this issue"
      }
    },
    "is_flaky_env_only": {
      "type": "noul",
      "instructions": "Is this issue primarily a CI environment flake rather than a deterministic code defect?"
    }
  }
}
```

---

## Installation & CLI Usage

```bash
uv venv .venv
uv pip install --python .venv/bin/python -e ".[dev]"
```

Run pre-clone repo triage check:

```bash
krittika-gate check-repo --repo owner/repo --issue 123
```

Run offline verification against a local checkout:

```bash
krittika-gate check-repo --repo org/repo --offline-dir /path/to/repo --issue-label ready
```

Verify a unified diff and PR description against required headings:

```bash
krittika-gate check-diff \
  --diff-file patch.diff \
  --pr-body-file pr.md \
  --heading Summary \
  --heading "How Has This Been Tested?"
```

Exit codes: `0` on `ALLOW` / passed verification, `2` on `BLOCK`, `ESCALATE_MANUAL_REVIEW`, or diff verification failures.

---

## Development & Verification

```bash
ruff format --check src tests
ruff check src tests
mypy src tests
pytest -v
```
