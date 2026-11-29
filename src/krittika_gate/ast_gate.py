"""Deterministic AST anti-slop, security-sink, blast-radius, and PR template verifier."""

from __future__ import annotations

import ast
import re
import textwrap
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence

_EMOJI_RE = re.compile(
    "[\U0001f300-\U0001faff\u2600-\u27bf\U0001f1e0-\U0001f1ff]",
    flags=re.UNICODE,
)
_TODO_RE = re.compile(r"\b(TODO|FIXME|XXX)\b")
_AI_COMMENT_RE = re.compile(
    r"(#|//)\s*(this\s+function\s+|helper\s+function\s+to\s+|initialize\s+variables|step\s+\d+:)",
    re.IGNORECASE,
)
_JS_SLEEP_RE = re.compile(r"\b(setTimeout|setInterval)\s*\(")
_JS_DANGEROUS_RE = re.compile(r"\b(eval\s*\(|child_process\.(?:exec|execSync)\s*\()")
_LOCKFILE_SUFFIXES = (
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "Cargo.lock",
    "poetry.lock",
    "uv.lock",
)


@dataclass(frozen=True)
class AstFinding:
    """Single deterministic anti-slop, security-sink, or blast-radius violation."""

    rule: str
    file_path: str
    line: int
    detail: str


@dataclass(frozen=True)
class DiffAuditResult:
    """Aggregate result of AST + security + blast-radius + PR template verification."""

    passed: bool
    findings: List[AstFinding] = field(default_factory=list)
    missing_template_headings: List[str] = field(default_factory=list)
    files_changed: int = 0
    added_lines: int = 0

    def to_dict(self) -> Dict[str, object]:
        return {
            "passed": self.passed,
            "files_changed": self.files_changed,
            "added_lines": self.added_lines,
            "findings": [
                {"rule": f.rule, "file_path": f.file_path, "line": f.line, "detail": f.detail}
                for f in self.findings
            ],
            "missing_template_headings": list(self.missing_template_headings),
        }


def audit_python_source(source: str, file_path: str = "<memory>") -> List[AstFinding]:
    """Inspect Python source using AST traversal for sleep masking, stubs, and unsafe sinks."""
    findings: List[AstFinding] = []
    try:
        tree = ast.parse(source, filename=file_path)
    except SyntaxError as exc:
        findings.append(AstFinding("syntax_error", file_path, exc.lineno or 1, str(exc)))
        return findings

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            _check_call_node(node, file_path, findings)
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


def _check_call_node(node: ast.Call, file_path: str, findings: List[AstFinding]) -> None:
    callee = _callee_name(node.func)
    if callee in ("time.sleep", "asyncio.sleep"):
        findings.append(AstFinding("sleep_race_masking", file_path, node.lineno, f"disallowed {callee}()"))
        return

    if callee in ("eval", "exec", "os.system"):
        findings.append(
            AstFinding("unsafe_dynamic_exec", file_path, node.lineno, f"dangerous sink {callee}()")
        )
        return

    if callee in ("pickle.loads", "pickle.load"):
        findings.append(
            AstFinding("unsafe_deserialization", file_path, node.lineno, f"untrusted {callee}() disallowed")
        )
        return

    if callee.startswith("subprocess."):
        for kw in node.keywords:
            if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                findings.append(
                    AstFinding(
                        "unsafe_shell_true",
                        file_path,
                        node.lineno,
                        f"{callee}(..., shell=True) disallowed",
                    )
                )

    if callee == "yaml.load":
        has_safe_loader = any(
            kw.arg == "Loader" and _callee_name(kw.value) == "yaml.SafeLoader" for kw in node.keywords
        )
        if not has_safe_loader:
            findings.append(
                AstFinding(
                    "unsafe_yaml_load",
                    file_path,
                    node.lineno,
                    "yaml.load() without SafeLoader disallowed",
                )
            )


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
    if file_path.endswith((".js", ".jsx", ".ts", ".tsx")):
        if _JS_SLEEP_RE.search(line):
            findings.append(
                AstFinding("js_timer_masking", file_path, lineno, "setTimeout/setInterval disallowed")
            )
        if _JS_DANGEROUS_RE.search(line):
            findings.append(
                AstFinding("unsafe_js_sink", file_path, lineno, "eval()/child_process.exec() disallowed")
            )


def audit_unified_diff(
    diff_text: str,
    pr_body: str = "",
    required_headings: Sequence[str] = (),
    max_files: Optional[int] = None,
    max_added_lines: Optional[int] = None,
    protect_workflows: bool = False,
    protect_lockfiles: bool = False,
) -> DiffAuditResult:
    """Audit added diff hunks for AST anti-slop, security sinks, blast radius, and PR template."""
    findings: List[AstFinding] = []
    current_file = "<unknown>"
    py_hunks: Dict[str, List[List[str]]] = {}
    current_hunk: List[str] = []
    touched_files: List[str] = []
    total_added = 0

    def _flush_hunk(fpath: str) -> None:
        if fpath.endswith(".py") and current_hunk:
            py_hunks.setdefault(fpath, []).append(list(current_hunk))
        current_hunk.clear()

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("+++ b/"):
            _flush_hunk(current_file)
            current_file = raw_line[6:].strip()
            if current_file not in touched_files:
                touched_files.append(current_file)
            continue
        if raw_line.startswith("@@ "):
            _flush_hunk(current_file)
            continue
        if raw_line.startswith("+") and not raw_line.startswith("+++"):
            content = raw_line[1:]
            total_added += 1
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

    if max_files is not None and len(touched_files) > max_files:
        findings.append(
            AstFinding(
                "blast_radius_files_exceeded",
                "<diff>",
                0,
                f"touched {len(touched_files)} files > cap {max_files}",
            )
        )
    if max_added_lines is not None and total_added > max_added_lines:
        findings.append(
            AstFinding(
                "blast_radius_lines_exceeded",
                "<diff>",
                0,
                f"added {total_added} lines > cap {max_added_lines}",
            )
        )
    if protect_workflows:
        for fpath in touched_files:
            if ".github/workflows/" in fpath:
                findings.append(
                    AstFinding(
                        "protected_workflow_modified", fpath, 0, "workflow modification disallowed by policy"
                    )
                )
    if protect_lockfiles:
        for fpath in touched_files:
            if fpath.endswith(_LOCKFILE_SUFFIXES):
                findings.append(
                    AstFinding(
                        "protected_lockfile_modified", fpath, 0, "lockfile modification disallowed by policy"
                    )
                )

    if _EMOJI_RE.search(pr_body):
        findings.append(AstFinding("emoji_forbidden", "<pr_body>", 0, "emoji found in PR description"))

    missing: List[str] = []
    lower_body = pr_body.lower()
    for heading in required_headings:
        if heading.lower() not in lower_body:
            missing.append(heading)

    unique_findings = list(dict.fromkeys(findings))
    return DiffAuditResult(
        passed=(not unique_findings and not missing),
        findings=unique_findings,
        missing_template_headings=missing,
        files_changed=len(touched_files),
        added_lines=total_added,
    )
