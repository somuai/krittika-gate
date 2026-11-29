# krittika-gate

Deterministic repository triage policy parser, Python AST anti-slop verifier, and fail-closed TypeSafe Jev (`POST /v1/systemone`) PR readiness router.

## Overview

`krittika-gate` enforces hard verification gates before an autonomous agent clones a repository or opens an external pull request:

1. **Repo Readiness Gate (`check-repo`)**:
   - Inspects `.github/workflows/*.yml`, `PULL_REQUEST_TEMPLATE.md`, issue labels, and competing open PRs via `gh` or offline snapshots.
   - Blocks immediately on `vouch-check-pr` / contributor vouching workflows, missing required `ready` labels, or competing open PRs.
   - Evaluates ambiguous issue metadata and flaky environment indicators against a calibrated `/v1/systemone` router (`ALLOW`, `BLOCK`, or `ESCALATE_MANUAL_REVIEW` when `confidence < 0.85` or `flaky_env_prob >= 0.70`).
2. **AST Anti-Slop & Template Gate (`check-diff`)**:
   - Parses added Python unified diff hunks cleanly with `ast` (dedented per hunk) to reject `time.sleep`/`asyncio.sleep`, bare `except:`, empty `except: pass`, `NotImplementedError` stubs, `TODO`/`FIXME` markers, conversational narration comments, and Unicode emojis.
   - Verifies PR descriptions against extracted `required_template_headings`.
3. **Delimiter-Hardened `/v1/systemone` Client (`SystemOneClient`)**:
   - Supports optional live `POST /v1/systemone` endpoints (`JEV_API_KEY` / `SYSTEMONE_BASE_URL`) with bounded timeout and fail-closed local calibration fallback.
   - Detects injection directives hidden inside HTML comments (`<!-- ... -->`) and Unicode zero-width / bidirectional control characters (`U+200B..U+200F`, `U+202A..U+202E`, `U+2066..U+2069`, `U+FEFF`) before stripping markup.

## Installation

```bash
uv venv .venv
uv pip install --python .venv/bin/python -e ".[dev]"
```

## CLI Usage

Evaluate target repository and issue before cloning:

```bash
krittika-gate check-repo --repo owner/repo --issue 123
```

Offline verification against a local checkout:

```bash
krittika-gate check-repo --repo org/repo --offline-dir /path/to/repo --issue-label ready
```

Verify a unified diff and PR body against required template headings:

```bash
krittika-gate check-diff --diff-file patch.diff --pr-body-file pr.md --heading Summary --heading Tests
```

Exit codes:
- `0`: `ALLOW` / passed verification
- `2`: `BLOCK`, `ESCALATE_MANUAL_REVIEW`, or diff verification failure

## Development & Checks

```bash
ruff check src tests
mypy src tests
pytest -v
```
