"""Deterministic AST anti-slop and PR template compliance verifier."""

from __future__ import annotations

import ast
import re
import textwrap
from dataclasses import dataclass, field
from typing import Dict, List, Sequence

_EMOJI_RE = re.compile(
    "[\U0001f300-\U0001faff\U00002600-\U000027bf\U0001f1e0-\U0001f1ff]",
    flags=re.UNICODE,
)
_TODO_RE = re.compile(r"\b(TODO|FIXME|XXX)\b")
_AI_COMMENT_RE = re.compile(
    r"(#|//)\s*(this\s+function\s+|helper\s+function\s+to\s+|initialize\s+variables|step\s+\d+:)",
    re.IGNORECASE,
)
_JS_SLEEP_RE = re.compile(r"\b(setTimeout|setInterval)\s*\(")


@dataclass(frozen=True)
class AstFinding:
    """Single deterministic anti-slop or policy violation."""

    rule: str
    file_path: str
    line: int
    detail: str


@dataclass(frozen=True)
class DiffAuditResult:
    """Aggregate result of AST + hygiene + PR template verification."""

    passed: bool
    findings: List[AstFinding] = field(default_factory=list)
    missing_template_headings: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, object]:
        return {
            "passed": self.passed,
            "findings": [
                {"rule": f.rule, "file_path": f.file_path, "line": f.line, "detail": f.detail}
                for f in self.findings
            ],
            "missing_template_headings": list(self.missing_template_headings),
        }


def audit_python_source(source: str, file_path: str = "<memory>") -> List[AstFinding]:
    """Inspect Python source using AST traversal for sleep masking, bare excepts, and stubs."""
    findings: List[AstFinding] = []
    try:
        tree = ast.parse(source, filename=file_path)
    except SyntaxError as exc:
        findings.append(AstFinding("syntax_error", file_path, exc.lineno or 1, str(exc)))
        return findings

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            callee = _callee_name(node.func)
            if callee in ("time.sleep", "asyncio.sleep"):
                findings.append(
                    AstFinding("sleep_race_masking", file_path, node.lineno, f"disallowed call {callee}()")
                )
        elif isinstance(node, ast.ExceptHandler):
            if node.type is None:
                findings.append(
                    AstFinding("bare_except", file_path, node.lineno, "bare except clause disallowed")
                )
            elif len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                findings.append(
                    AstFinding(
                        "empty_except_pass", file_path, node.lineno, "except block swallows error with pass"
                    )
                )
        elif isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call):
            if _callee_name(node.exc.func) == "NotImplementedError":
                findings.append(
                    AstFinding("not_implemented_stub", file_path, node.lineno, "NotImplementedError stub")
                )

    for lineno, line in enumerate(source.splitlines(), start=1):
        _scan_line_hygiene(line, file_path, lineno, findings)

    return findings


def _callee_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        return f"{node.value.id}.{node.attr}"
    return ""


def _scan_line_hygiene(line: str, file_path: str, lineno: int, findings: List[AstFinding]) -> None:
    if _EMOJI_RE.search(line):
        findings.append(AstFinding("emoji_forbidden", file_path, lineno, "emoji character in diff or text"))
    if _TODO_RE.search(line):
        findings.append(AstFinding("todo_stub", file_path, lineno, "TODO/FIXME stub left in diff"))
    if _AI_COMMENT_RE.search(line):
        findings.append(
            AstFinding("conversational_ai_comment", file_path, lineno, "conversational narration comment")
        )
    if file_path.endswith((".js", ".jsx", ".ts", ".tsx")) and _JS_SLEEP_RE.search(line):
        findings.append(
            AstFinding("js_timer_masking", file_path, lineno, "setTimeout/setInterval disallowed")
        )


def audit_unified_diff(
    diff_text: str,
    pr_body: str = "",
    required_headings: Sequence[str] = (),
) -> DiffAuditResult:
    """Audit added lines in a unified git diff and check PR template headings."""
    findings: List[AstFinding] = []
    current_file = "<unknown>"
    py_hunks: Dict[str, List[List[str]]] = {}
    current_hunk: List[str] = []

    def _flush_hunk(fpath: str) -> None:
        if fpath.endswith(".py") and current_hunk:
            py_hunks.setdefault(fpath, []).append(list(current_hunk))
        current_hunk.clear()

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("+++ b/"):
            _flush_hunk(current_file)
            current_file = raw_line[6:].strip()
            continue
        if raw_line.startswith("@@ "):
            _flush_hunk(current_file)
            continue
        if raw_line.startswith("+") and not raw_line.startswith("+++"):
            content = raw_line[1:]
            _scan_line_hygiene(content, current_file, 0, findings)
            if current_file.endswith(".py"):
                current_hunk.append(content)
            elif "time.sleep(" in content:
                findings.append(AstFinding("sleep_race_masking", current_file, 0, "time.sleep() in diff"))

    _flush_hunk(current_file)

    for fpath, hunks in py_hunks.items():
        for hunk_lines in hunks:
            snippet = textwrap.dedent("\n".join(hunk_lines))
            findings.extend(audit_python_source(snippet, fpath))

    if _EMOJI_RE.search(pr_body):
        findings.append(AstFinding("emoji_forbidden", "<pr_body>", 0, "emoji found in PR description"))

    missing: List[str] = []
    lower_body = pr_body.lower()
    for heading in required_headings:
        if heading.lower() not in lower_body:
            missing.append(heading)

    # Deduplicate identical findings while preserving deterministic order.
    unique_findings = list(dict.fromkeys(findings))
    return DiffAuditResult(
        passed=(not unique_findings and not missing),
        findings=unique_findings,
        missing_template_headings=missing,
    )
