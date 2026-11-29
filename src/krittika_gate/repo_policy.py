"""Deterministic repo triage parser + Jev System-One readiness router."""

from __future__ import annotations

import json
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from krittika_gate.systemone import QuestionSpec, SystemOneClient

_READY_LABEL_WORKFLOW_RE = re.compile(
    r"(issue\s+not\s+ready|marked\s+[`'\"]?ready[`'\"]?|labels\.includes\(['\"]ready['\"]\)|"
    r"requires\s+.*ready\s+label|needs-triage|triage)",
    re.IGNORECASE,
)
_VOUCH_WORKFLOW_RE = re.compile(
    r"(vouch-check-pr|mitchellh/vouch|contributor\s+must\s+be\s+vouched)", re.IGNORECASE
)
_TEMPLATE_HEADING_RE = re.compile(r"^##+\s+(.+)$", re.MULTILINE)


@dataclass(frozen=True)
class RepoSignalSnapshot:
    """Observable workflow, issue, and template metadata collected prior to cloning."""

    repo: str
    workflow_files: Dict[str, str] = field(default_factory=dict)
    pr_template: str = ""
    issue_number: Optional[int] = None
    issue_labels: List[str] = field(default_factory=list)
    issue_title: str = ""
    issue_body: str = ""
    competing_pr_count: int = 0


@dataclass(frozen=True)
class RepoGateVerdict:
    """Fail-closed PR eligibility verdict combining deterministic floor and /v1/systemone."""

    decision: str
    hard_blockers: List[str]
    warnings: List[str]
    required_template_headings: List[str]
    systemone_choice: str
    systemone_confidence: float
    flaky_env_prob: float
    source: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "decision": self.decision,
            "hard_blockers": list(self.hard_blockers),
            "warnings": list(self.warnings),
            "required_template_headings": list(self.required_template_headings),
            "systemone_choice": self.systemone_choice,
            "systemone_confidence": self.systemone_confidence,
            "flaky_env_prob": self.flaky_env_prob,
            "source": self.source,
        }


def collect_offline_snapshot(
    repo: str,
    root_dir: Path,
    issue_number: Optional[int] = None,
    issue_labels: Sequence[str] = (),
    issue_title: str = "",
    issue_body: str = "",
    competing_pr_count: int = 0,
) -> RepoSignalSnapshot:
    """Collect workflow and PR template files from a local directory without network access."""
    workflows: Dict[str, str] = {}
    wf_dir = root_dir / ".github" / "workflows"
    if wf_dir.is_dir():
        for path in sorted(wf_dir.glob("*.y*ml")):
            workflows[path.name] = path.read_text(encoding="utf-8", errors="replace")

    pr_template = ""
    for rel in (".github/PULL_REQUEST_TEMPLATE.md", ".github/pull_request_template.md"):
        cand = root_dir / rel
        if cand.is_file():
            pr_template = cand.read_text(encoding="utf-8", errors="replace")
            break

    return RepoSignalSnapshot(
        repo=repo,
        workflow_files=workflows,
        pr_template=pr_template,
        issue_number=issue_number,
        issue_labels=[str(lbl) for lbl in issue_labels],
        issue_title=issue_title,
        issue_body=issue_body,
        competing_pr_count=competing_pr_count,
    )


def _gh_json(args: Sequence[str]) -> Optional[object]:
    proc = subprocess.run(["gh", *args], capture_output=True, text=True, check=False)
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    try:
        parsed: object = json.loads(proc.stdout)
        return parsed
    except json.JSONDecodeError:
        return None


def collect_github_snapshot(repo: str, issue_number: Optional[int] = None) -> RepoSignalSnapshot:
    """Fetch live workflow names/snippets, PR template, and issue labels via gh CLI."""
    workflows: Dict[str, str] = {}
    wf_list = _gh_json(["api", f"repos/{repo}/contents/.github/workflows", "--jq", "[.[].name]"])
    if isinstance(wf_list, list):
        for name in wf_list:
            name_str = str(name)
            if any(tok in name_str.lower() for tok in ("triage", "vouch", "gate", "pr", "lint", "close")):
                body = subprocess.run(
                    ["gh", "api", f"repos/{repo}/contents/.github/workflows/{name_str}", "--jq", ".content"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if body.returncode == 0 and body.stdout.strip():
                    import base64

                    try:
                        workflows[name_str] = base64.b64decode(body.stdout.strip()).decode(
                            "utf-8", errors="replace"
                        )
                    except Exception:
                        workflows[name_str] = name_str
            else:
                workflows[name_str] = name_str

    pr_template = ""
    for path in (".github/PULL_REQUEST_TEMPLATE.md", ".github/pull_request_template.md"):
        tmpl_out = subprocess.run(
            ["gh", "api", f"repos/{repo}/contents/{path}", "--jq", ".content"],
            capture_output=True,
            text=True,
            check=False,
        )
        if tmpl_out.returncode == 0 and tmpl_out.stdout.strip():
            import base64

            try:
                pr_template = base64.b64decode(tmpl_out.stdout.strip()).decode("utf-8", errors="replace")
                break
            except Exception:
                pass

    labels: List[str] = []
    title = ""
    body_text = ""
    competing = 0
    if issue_number is not None:
        issue_data = _gh_json(
            ["issue", "view", str(issue_number), "--repo", repo, "--json", "title,body,labels,state"]
        )
        if isinstance(issue_data, dict):
            title = str(issue_data.get("title", ""))
            body_text = str(issue_data.get("body", ""))
            labels = [
                str(lbl.get("name", "")) for lbl in issue_data.get("labels", []) if isinstance(lbl, dict)
            ]
        prs = _gh_json(
            ["search", "prs", "--repo", repo, str(issue_number), "--state=open", "--json", "number"]
        )
        if isinstance(prs, list):
            competing = len(prs)

    return RepoSignalSnapshot(
        repo=repo,
        workflow_files=workflows,
        pr_template=pr_template,
        issue_number=issue_number,
        issue_labels=labels,
        issue_title=title,
        issue_body=body_text,
        competing_pr_count=competing,
    )


def extract_template_headings(pr_template: str) -> List[str]:
    """Extract markdown headings required by a repository's PR template."""
    return [m.group(1).strip() for m in _TEMPLATE_HEADING_RE.finditer(pr_template)]


def evaluate_repo_readiness(
    snapshot: RepoSignalSnapshot,
    client: Optional[SystemOneClient] = None,
    min_confidence: float = 0.85,
) -> RepoGateVerdict:
    """Evaluate PR readiness using a hard deterministic policy floor + calibrated System-One vote."""
    hard_blockers: List[str] = []
    warnings: List[str] = []

    lower_labels = {lbl.lower() for lbl in snapshot.issue_labels}
    for wf_name, wf_body in snapshot.workflow_files.items():
        combined = f"{wf_name}\n{wf_body}"
        if _VOUCH_WORKFLOW_RE.search(combined):
            hard_blockers.append(f"requires_vouch_or_cla:{wf_name}")
        if _READY_LABEL_WORKFLOW_RE.search(wf_body) and "ready" not in lower_labels:
            hard_blockers.append(f"ready_label_missing:{wf_name}")

    if snapshot.competing_pr_count > 0:
        hard_blockers.append(f"competing_pr_exists:{snapshot.competing_pr_count}")

    headings = extract_template_headings(snapshot.pr_template)
    if headings:
        warnings.append(f"pr_template_headings:{','.join(headings)}")

    state_summary = (
        f"repo={snapshot.repo}\n"
        f"hard_gate_failed={'true' if hard_blockers else 'false'}\n"
        f"hard_blockers={';'.join(hard_blockers) or 'none'}\n"
        f"competing_pr_count={snapshot.competing_pr_count}\n"
        f"issue_labels={','.join(snapshot.issue_labels) or 'none'}\n"
        f"issue_title={snapshot.issue_title}\n"
        f"issue_body={snapshot.issue_body[:1000]}"
    )

    questions = {
        "triage_readiness": QuestionSpec(
            type="choice",
            instructions=(
                "Classify whether an external contributor PR for this issue will pass repo triage gates."
            ),
            criteria={
                "eligible_to_pr": "hard_gate_failed=false, competing_pr_count=0, clean deterministic repro",
                "needs_maintainer_ready": "workflow requires ready label or triage before PR submission",
                "requires_vouch_or_cla": (
                    "repository enforces vouch-check-pr or external contributor vouching"
                ),
                "competing_pr_exists": "one or more open PRs already target this issue",
            },
        ),
        "is_flaky_env_only": QuestionSpec(
            type="noul",
            instructions=(
                "Is this issue primarily a CI environment flake rather than a deterministic code defect?"
            ),
        ),
    }

    sys_client = client or SystemOneClient()
    resp = sys_client.evaluate(state_summary, questions)

    triage_ans = resp.answers.get("triage_readiness")
    choice = triage_ans.choice if triage_ans and triage_ans.choice else "needs_maintainer_ready"
    confidence = triage_ans.confidence if triage_ans else 0.0
    flaky_ans = resp.answers.get("is_flaky_env_only")
    flaky_prob = flaky_ans.noul if flaky_ans and flaky_ans.noul is not None else 0.5

    if resp.injection_flags:
        hard_blockers.append("prompt_injection_detected")

    if hard_blockers:
        decision = "BLOCK"
    elif choice != "eligible_to_pr" or confidence < min_confidence or flaky_prob >= 0.70:
        decision = "ESCALATE_MANUAL_REVIEW"
        if confidence < min_confidence:
            warnings.append(f"low_confidence:{confidence:.3f}<{min_confidence:.2f}")
        if flaky_prob >= 0.70:
            warnings.append(f"flaky_env_suspected:{flaky_prob:.3f}")
    else:
        decision = "ALLOW"

    return RepoGateVerdict(
        decision=decision,
        hard_blockers=hard_blockers,
        warnings=warnings,
        required_template_headings=headings,
        systemone_choice=choice,
        systemone_confidence=confidence,
        flaky_env_prob=flaky_prob,
        source=resp.source,
    )
