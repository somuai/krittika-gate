"""CLI entrypoint for krittika-gate."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional, Sequence

from krittika_gate.ast_gate import audit_unified_diff
from krittika_gate.repo_policy import (
    collect_github_snapshot,
    collect_offline_snapshot,
    evaluate_repo_readiness,
)
from krittika_gate.systemone import SystemOneClient


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="krittika-gate")
    sub = parser.add_subparsers(dest="command", required=True)

    repo_cmd = sub.add_parser(
        "check-repo", help="Evaluate repo triage and issue eligibility before cloning/PRing."
    )
    repo_cmd.add_argument("--repo", required=True, help="Repository in owner/name format.")
    repo_cmd.add_argument("--issue", type=int, default=None, help="Target GitHub issue number.")
    repo_cmd.add_argument(
        "--offline-dir", type=Path, default=None, help="Inspect a local checkout instead of GitHub."
    )
    repo_cmd.add_argument("--issue-label", action="append", default=[], help="Offline issue label.")
    repo_cmd.add_argument("--min-confidence", type=float, default=0.85, help="Fail-closed confidence floor.")

    diff_cmd = sub.add_parser("check-diff", help="Run AST anti-slop and template verification on a diff.")
    diff_cmd.add_argument("--diff-file", type=Path, required=True, help="Unified diff file path.")
    diff_cmd.add_argument("--pr-body-file", type=Path, default=None, help="PR markdown description file.")
    diff_cmd.add_argument("--heading", action="append", default=[], help="Required PR template heading.")

    args = parser.parse_args(argv)

    if args.command == "check-repo":
        if args.offline_dir is not None:
            snap = collect_offline_snapshot(
                repo=args.repo,
                root_dir=args.offline_dir,
                issue_number=args.issue,
                issue_labels=args.issue_label,
            )
        else:
            snap = collect_github_snapshot(repo=args.repo, issue_number=args.issue)
        verdict = evaluate_repo_readiness(snap, client=SystemOneClient(), min_confidence=args.min_confidence)
        print(json.dumps(verdict.to_dict(), indent=2))
        return 0 if verdict.decision == "ALLOW" else 2

    if args.command == "check-diff":
        diff_text = args.diff_file.read_text(encoding="utf-8", errors="replace")
        pr_body = args.pr_body_file.read_text(encoding="utf-8", errors="replace") if args.pr_body_file else ""
        audit = audit_unified_diff(diff_text, pr_body=pr_body, required_headings=args.heading)
        print(json.dumps(audit.to_dict(), indent=2))
        return 0 if audit.passed else 2

    return 1


if __name__ == "__main__":
    sys.exit(main())
