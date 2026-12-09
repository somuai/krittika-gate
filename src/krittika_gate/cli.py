"""CLI entrypoint for krittika-gate."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Dict, Mapping, Optional, Sequence

from krittika_gate.ast_gate import DiffAuditResult, audit_unified_diff
from krittika_gate.mcp_manifest import ManifestAuditResult, verify_mcp_manifest
from krittika_gate.proof_gate import ProofAuditResult, audit_repro_proof, compute_bundle_sha256
from krittika_gate.repo_policy import (
    collect_github_snapshot,
    collect_offline_snapshot,
    evaluate_repo_readiness,
)
from krittika_gate.systemone import SystemOneClient


def _add_diff_arguments(cmd: argparse.ArgumentParser) -> None:
    cmd.add_argument("--diff-file", type=Path, required=True, help="Unified diff file path.")
    cmd.add_argument("--pr-body-file", type=Path, default=None, help="PR markdown description file.")
    cmd.add_argument("--heading", action="append", default=[], help="Required PR template heading.")
    cmd.add_argument("--max-files", type=int, default=None, help="Blast-radius file count cap.")
    cmd.add_argument("--max-added-lines", type=int, default=None, help="Blast-radius added line cap.")
    cmd.add_argument("--protect-workflows", action="store_true", help="Block .github/workflows edits.")
    cmd.add_argument("--protect-lockfiles", action="store_true", help="Block lockfile modifications.")
    cmd.add_argument(
        "--repo-dir",
        type=Path,
        default=None,
        help="Optional repo root directory to parse full post-patch files on disk.",
    )


def _run_diff_audit(args: argparse.Namespace) -> DiffAuditResult:
    diff_text = args.diff_file.read_text(encoding="utf-8", errors="replace")
    pr_body = args.pr_body_file.read_text(encoding="utf-8", errors="replace") if args.pr_body_file else ""
    return audit_unified_diff(
        diff_text,
        pr_body=pr_body,
        required_headings=args.heading,
        max_files=args.max_files,
        max_added_lines=args.max_added_lines,
        protect_workflows=args.protect_workflows,
        protect_lockfiles=args.protect_lockfiles,
        repo_dir=args.repo_dir,
    )


def _run_proof_audit(args: argparse.Namespace) -> ProofAuditResult:
    red_text = args.red_log.read_text(encoding="utf-8", errors="replace")
    green_text = args.green_log.read_text(encoding="utf-8", errors="replace")
    diff_file = getattr(args, "diff_file", None)
    diff_text = diff_file.read_text(encoding="utf-8", errors="replace") if diff_file is not None else ""
    return audit_repro_proof(red_text, green_text, allow_skipped=args.allow_skipped, diff_text=diff_text)


def _run_manifest_audit(
    manifest_file: Path,
    lockfile: Optional[Path] = None,
    write_lockfile: bool = False,
) -> ManifestAuditResult:
    raw_manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    tools_list = raw_manifest.get("tools", raw_manifest) if isinstance(raw_manifest, dict) else raw_manifest
    tools: Sequence[Mapping[str, object]] = tools_list if isinstance(tools_list, list) else []
    pins: Optional[Dict[str, str]] = None
    if lockfile is not None and lockfile.is_file() and not write_lockfile:
        pins = json.loads(lockfile.read_text(encoding="utf-8"))
    res = verify_mcp_manifest(tools, pinned_hashes=pins)
    if write_lockfile and lockfile is not None and res.passed:
        lockfile.write_text(json.dumps(res.hashes, indent=2), encoding="utf-8")
    return res


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="krittika-gate")
    sub = parser.add_subparsers(dest="command", required=True)

    repo_cmd = sub.add_parser("check-repo", help="Evaluate repo triage and issue eligibility before cloning.")
    repo_cmd.add_argument("--repo", required=True, help="Repository in owner/name format.")
    repo_cmd.add_argument("--issue", type=int, default=None, help="Target GitHub issue number.")
    repo_cmd.add_argument("--offline-dir", type=Path, default=None, help="Inspect local checkout.")
    repo_cmd.add_argument("--issue-label", action="append", default=[], help="Offline issue label.")
    repo_cmd.add_argument("--min-confidence", type=float, default=0.85, help="Fail-closed floor.")

    diff_cmd = sub.add_parser("check-diff", help="Run AST anti-slop, security, and template verification.")
    _add_diff_arguments(diff_cmd)

    proof_cmd = sub.add_parser("check-proof", help="Verify Red-on-Base -> Green-on-Patch transcripts.")
    proof_cmd.add_argument("--red-log", type=Path, required=True, help="Pre-patch failing log file.")
    proof_cmd.add_argument("--green-log", type=Path, required=True, help="Post-patch passing log file.")
    proof_cmd.add_argument(
        "--diff-file", type=Path, default=None, help="Optional unified diff to bind in receipt."
    )
    proof_cmd.add_argument("--allow-skipped", action="store_true", help="Allow skipped tests in green log.")

    mcp_cmd = sub.add_parser(
        "check-mcp-manifest", help="Screen MCP tools/list metadata and verify SHA-256 TOFU pins."
    )
    mcp_cmd.add_argument("--manifest-file", type=Path, required=True, help="JSON tools manifest path.")
    mcp_cmd.add_argument("--lockfile", type=Path, default=None, help="Optional pinned SHA-256 lockfile.")
    mcp_cmd.add_argument("--write-lockfile", action="store_true", help="Write clean hashes to lockfile.")

    bundle_cmd = sub.add_parser(
        "audit-bundle",
        help="Combine check-diff, check-proof, and optional check-mcp-manifest into one JSON verdict.",
    )
    _add_diff_arguments(bundle_cmd)
    bundle_cmd.add_argument("--red-log", type=Path, required=True, help="Pre-patch failing log file.")
    bundle_cmd.add_argument("--green-log", type=Path, required=True, help="Post-patch passing log file.")
    bundle_cmd.add_argument("--allow-skipped", action="store_true", help="Allow skipped tests in green log.")
    bundle_cmd.add_argument("--manifest-file", type=Path, default=None, help="Optional tools manifest JSON.")
    bundle_cmd.add_argument("--lockfile", type=Path, default=None, help="Optional pinned SHA-256 lockfile.")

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
        audit = _run_diff_audit(args)
        print(json.dumps(audit.to_dict(), indent=2))
        return 0 if audit.passed else 2

    if args.command == "check-proof":
        proof_res = _run_proof_audit(args)
        print(json.dumps(proof_res.to_dict(), indent=2))
        return 0 if proof_res.passed else 2

    if args.command == "check-mcp-manifest":
        res = _run_manifest_audit(
            args.manifest_file,
            lockfile=args.lockfile,
            write_lockfile=args.write_lockfile,
        )
        print(json.dumps(res.to_dict(), indent=2))
        return 0 if res.passed else 2

    if args.command == "audit-bundle":
        diff_text = args.diff_file.read_text(encoding="utf-8", errors="replace")
        red_text = args.red_log.read_text(encoding="utf-8", errors="replace")
        green_text = args.green_log.read_text(encoding="utf-8", errors="replace")
        audit = _run_diff_audit(args)
        proof_res = audit_repro_proof(
            red_text, green_text, allow_skipped=args.allow_skipped, diff_text=diff_text
        )
        manifest_res = (
            _run_manifest_audit(args.manifest_file, lockfile=args.lockfile)
            if args.manifest_file is not None
            else None
        )
        failed_gates = []
        if not audit.passed:
            failed_gates.append("diff")
        if not proof_res.passed:
            failed_gates.append("proof")
        if manifest_res is not None and not manifest_res.passed:
            failed_gates.append("mcp_manifest")
        bundle_passed = not failed_gates
        bundle_sha256 = compute_bundle_sha256(
            diff_text,
            red_text,
            green_text,
            manifest_hashes=manifest_res.hashes if manifest_res is not None else None,
        )
        payload = {
            "passed": bundle_passed,
            "bundle_sha256": bundle_sha256,
            "failed_gates": failed_gates,
            "diff": audit.to_dict(),
            "proof": proof_res.to_dict(),
            "mcp_manifest": manifest_res.to_dict() if manifest_res is not None else None,
        }
        print(json.dumps(payload, indent=2))
        return 0 if bundle_passed else 2

    return 1


if __name__ == "__main__":
    sys.exit(main())
