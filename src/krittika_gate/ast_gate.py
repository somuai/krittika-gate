"""Deterministic AST anti-slop, security-sink, blast-radius, and PR template verifier."""

from __future__ import annotations

import ast
import re
import textwrap
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

_EMOJI_RE = re.compile(
    "[\U0001f300-\U0001faff\u2600-\u27bf\U0001f1e0-\U0001f1ff]",
    flags=re.UNICODE,
)
_TODO_RE = re.compile(r"\b(TODO|FIXME|XXX)\b")
_AI_COMMENT_RE = re.compile(
    r"(#|//)\s*(this\s+function\s+|helper\s+function\s+to\s+|initialize\s+variables|step\s+\d+:)",
    re.IGNORECASE,
)
_JS_EXTS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts")
_TS_EXTS = (".ts", ".tsx", ".mts", ".cts")
_JS_SLEEP_RE = re.compile(r"\b(setTimeout|setInterval)\s*\(")
_JS_DANGEROUS_RE = re.compile(r"\b(?:eval\s*\(|child_process\.(?:exec|execSync)\s*\(|new\s+Function\s*\()")
_TS_ANY_ESCAPE_RE = re.compile(r"(?::\s*any\b|\bas\s+any\b)")
_JS_CATCH_EMPTY_RE = re.compile(r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}")
_WORKFLOW_RUN_INLINE_RE = re.compile(r"^(\s*)(?:-\s*)?run\s*:\s*(.*)$")
_WORKFLOW_BLOCK_SCALAR_RE = re.compile(r"^[|>][+-]?\s*(?:#.*)?$")
_WORKFLOW_UNTRUSTED_EXPR_RE = re.compile(
    r"\$\{\{[^}]*\bgithub\.event\.(?!action\b|workflow\b)[^}]*\}\}"
)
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

    _walk_ast_findings(tree, file_path, findings)

    for lineno, line in enumerate(source.splitlines(), start=1):
        _scan_line_hygiene(line, file_path, lineno, findings)

    return findings


def _walk_ast_findings(
    tree: ast.AST,
    file_path: str,
    findings: List[AstFinding],
    *,
    allowed_lines: Optional[Set[int]] = None,
    line_offset: int = 0,
    min_raw_line: int = 1,
) -> None:
    """Walk an AST and append rule violations, optionally filtered/mapped by line numbers."""
    for node in ast.walk(tree):
        raw_lineno = getattr(node, "lineno", None)
        if raw_lineno is None or raw_lineno < min_raw_line:
            continue
        mapped_lineno = raw_lineno + line_offset
        if allowed_lines is not None and mapped_lineno not in allowed_lines:
            continue

        if isinstance(node, ast.Call):
            before = len(findings)
            _check_call_node(node, file_path, findings)
            if line_offset:
                for idx in range(before, len(findings)):
                    f = findings[idx]
                    findings[idx] = AstFinding(f.rule, f.file_path, f.line + line_offset, f.detail)
        elif isinstance(node, ast.ExceptHandler):
            if node.type is None:
                findings.append(
                    AstFinding("bare_except", file_path, mapped_lineno, "bare except clause disallowed")
                )
            elif len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                findings.append(
                    AstFinding(
                        "empty_except_pass",
                        file_path,
                        mapped_lineno,
                        "except block swallows error with pass",
                    )
                )
        elif isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call):
            if _callee_name(node.exc.func) == "NotImplementedError":
                findings.append(
                    AstFinding("not_implemented_stub", file_path, mapped_lineno, "NotImplementedError stub")
                )


def _parse_diff_hunk(
    hunk_lines: Sequence[str], file_path: str
) -> Tuple[Optional[ast.AST], int, Optional[SyntaxError]]:
    """Parse a Python diff hunk, normalizing indentation and valid partial-block fragments."""
    src = textwrap.dedent("\n".join(hunk_lines))
    if not src.strip():
        return ast.parse(""), 0, None

    first_err: Optional[SyntaxError] = None
    try:
        return ast.parse(src, filename=file_path), 0, None
    except SyntaxError as exc:
        first_err = exc

    indented = textwrap.indent(src, "    ")
    candidates: List[Tuple[str, int]] = [
        (f"async def _hunk():\n{indented}\n", 1),
        (f"async def _hunk():\n    while True:\n{textwrap.indent(src, '        ')}\n", 2),
    ]

    stripped = src.lstrip()
    if stripped.startswith(("elif ", "elif(", "else:")):
        candidates.append((f"async def _hunk():\n    if True:\n        pass\n{indented}\n", 3))
    if stripped.startswith(("except ", "except:", "finally:")):
        candidates.append((f"async def _hunk():\n    try:\n        pass\n{indented}\n", 3))
    if src.rstrip().endswith(":"):
        candidates.append((f"async def _hunk():\n{indented}\n        pass\n", 1))

    candidates.extend(
        [
            (f"async def _hunk():\n    _hunk(\n{indented}\n    )\n", 2),
            (f"async def _hunk():\n    _d = {{\n{indented}\n    }}\n", 2),
            (f"def _hunk(\n{indented}\n):\n    pass\n", 1),
        ]
    )

    for candidate_src, header_lines in candidates:
        try:
            return ast.parse(candidate_src, filename=file_path), header_lines, None
        except SyntaxError:
            continue

    return None, 0, first_err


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


def _is_js_ts_file(file_path: str) -> bool:
    return file_path.endswith(_JS_EXTS)


def _is_ts_file(file_path: str) -> bool:
    return file_path.endswith(_TS_EXTS)


def _is_workflow_yaml(file_path: str) -> bool:
    normalized = file_path.replace("\\", "/")
    return ".github/workflows/" in normalized and normalized.endswith((".yml", ".yaml"))


def _strip_js_comments_preserve_lines(source: str) -> str:
    """Replace // and /* */ comments with spaces while preserving line breaks."""
    out: List[str] = []
    i = 0
    n = len(source)
    in_single = False
    in_double = False
    in_template = False
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if in_single:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == "'":
                in_single = False
            i += 1
        elif in_double:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
        elif in_template:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == "`":
                in_template = False
            i += 1
        elif ch == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
        elif ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n and not (source[i] == "*" and i + 1 < n and source[i + 1] == "/"):
                out.append("\n" if source[i] == "\n" else " ")
                i += 1
            if i + 1 < n:
                out.append("  ")
                i += 2
        else:
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch == "`":
                in_template = True
            out.append(ch)
            i += 1
    return "".join(out)


def _scan_js_ts_block(
    source: str,
    file_path: str,
    findings: List[AstFinding],
    *,
    allowed_lines: Optional[Set[int]] = None,
    line_offset: int = 0,
) -> None:
    """Detect multi-line and single-line empty catch blocks in JS/TS source."""
    stripped = _strip_js_comments_preserve_lines(source)
    for match in _JS_CATCH_EMPTY_RE.finditer(stripped):
        lineno = stripped.count("\n", 0, match.start()) + 1 + line_offset
        if allowed_lines is not None and lineno not in allowed_lines:
            continue
        findings.append(
            AstFinding("js_empty_catch", file_path, lineno, "empty catch block swallows error")
        )


def audit_js_ts_source(source: str, file_path: str = "<memory>") -> List[AstFinding]:
    """Inspect JS/TS source for timer race masks, unsafe sinks, `any` escapes, and empty catch."""
    findings: List[AstFinding] = []
    _scan_js_ts_block(source, file_path, findings)
    for lineno, line in enumerate(source.splitlines(), start=1):
        _scan_line_hygiene(line, file_path, lineno, findings)
    return list(dict.fromkeys(findings))


def audit_workflow_yaml(
    source: str,
    file_path: str = "<memory>",
    *,
    allowed_lines: Optional[Set[int]] = None,
    line_offset: int = 0,
) -> List[AstFinding]:
    """Detect untrusted `${{ github.event.* }}` interpolation inside GitHub Actions `run:` steps."""
    findings: List[AstFinding] = []
    in_run_block = False
    run_parent_indent = -1

    for idx, line in enumerate(source.splitlines(), start=1):
        lineno = idx + line_offset
        stripped = line.strip()
        indent = len(line) - len(line.lstrip(" "))

        if in_run_block:
            if not stripped:
                continue
            if indent <= run_parent_indent:
                in_run_block = False
                run_parent_indent = -1
            else:
                if (
                    not stripped.startswith("#")
                    and (allowed_lines is None or lineno in allowed_lines)
                    and _WORKFLOW_UNTRUSTED_EXPR_RE.search(line)
                ):
                    findings.append(
                        AstFinding(
                            "workflow_script_injection",
                            file_path,
                            lineno,
                            "untrusted github.event.* interpolation in run: step",
                        )
                    )
                continue

        if not stripped or stripped.startswith("#"):
            continue

        run_match = _WORKFLOW_RUN_INLINE_RE.match(line)
        if run_match:
            lead = run_match.group(1)
            rhs = run_match.group(2).strip()
            has_dash = line.lstrip(" ").startswith("- ")
            key_indent = len(lead) + (2 if has_dash else 0)
            if _WORKFLOW_BLOCK_SCALAR_RE.match(rhs):
                in_run_block = True
                run_parent_indent = key_indent
            elif (
                (allowed_lines is None or lineno in allowed_lines)
                and _WORKFLOW_UNTRUSTED_EXPR_RE.search(rhs)
            ):
                findings.append(
                    AstFinding(
                        "workflow_script_injection",
                        file_path,
                        lineno,
                        "untrusted github.event.* interpolation in run: step",
                    )
                )

    return findings


def _scan_line_hygiene(line: str, file_path: str, lineno: int, findings: List[AstFinding]) -> None:
    if _EMOJI_RE.search(line):
        findings.append(AstFinding("emoji_forbidden", file_path, lineno, "emoji character in diff or text"))
    if _TODO_RE.search(line):
        findings.append(AstFinding("todo_stub", file_path, lineno, "TODO/FIXME stub left in diff"))
    if _AI_COMMENT_RE.search(line):
        findings.append(
            AstFinding("conversational_ai_comment", file_path, lineno, "conversational narration comment")
        )
    if _is_js_ts_file(file_path):
        code_part = line.lstrip()
        if code_part.startswith("//") or code_part.startswith("*"):
            return
        if _JS_SLEEP_RE.search(line):
            findings.append(
                AstFinding("js_timer_masking", file_path, lineno, "setTimeout/setInterval disallowed")
            )
        if _JS_DANGEROUS_RE.search(line):
            findings.append(
                AstFinding("unsafe_js_sink", file_path, lineno, "eval()/child_process.exec() disallowed")
            )
        if _is_ts_file(file_path) and _TS_ANY_ESCAPE_RE.search(line):
            findings.append(
                AstFinding("ts_any_escape", file_path, lineno, "TypeScript 'any' type escape disallowed")
            )


_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def audit_unified_diff(
    diff_text: str,
    pr_body: str = "",
    required_headings: Sequence[str] = (),
    max_files: Optional[int] = None,
    max_added_lines: Optional[int] = None,
    protect_workflows: bool = False,
    protect_lockfiles: bool = False,
    repo_dir: Optional[Path] = None,
) -> DiffAuditResult:
    """Audit added diff hunks for AST anti-slop, security sinks, blast radius, and PR template."""
    findings: List[AstFinding] = []
    current_file = "<unknown>"
    py_hunks: Dict[str, List[Tuple[int, List[str]]]] = {}
    context_hunks: Dict[str, List[Tuple[int, List[str]]]] = {}
    added_linenos: Dict[str, Set[int]] = {}
    current_hunk: List[str] = []
    current_hunk_start = 1
    current_ctx_hunk: List[str] = []
    current_ctx_start = 1
    new_lineno = 1
    touched_files: List[str] = []
    total_added = 0

    def _flush_hunk(fpath: str) -> None:
        if fpath.endswith(".py") and current_hunk:
            py_hunks.setdefault(fpath, []).append((current_hunk_start, list(current_hunk)))
        current_hunk.clear()

    def _flush_ctx_hunk(fpath: str) -> None:
        if (_is_js_ts_file(fpath) or _is_workflow_yaml(fpath)) and current_ctx_hunk:
            context_hunks.setdefault(fpath, []).append((current_ctx_start, list(current_ctx_hunk)))
        current_ctx_hunk.clear()

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("+++ b/"):
            _flush_hunk(current_file)
            _flush_ctx_hunk(current_file)
            current_file = raw_line[6:].strip()
            new_lineno = 1
            if current_file not in touched_files:
                touched_files.append(current_file)
            continue
        if raw_line.startswith("--- "):
            _flush_hunk(current_file)
            _flush_ctx_hunk(current_file)
            continue
        if raw_line.startswith("@@ "):
            _flush_hunk(current_file)
            _flush_ctx_hunk(current_file)
            match = _HUNK_HEADER_RE.match(raw_line)
            new_lineno = int(match.group(1)) if match else 1
            continue
        if raw_line.startswith("+") and not raw_line.startswith("+++"):
            content = raw_line[1:]
            total_added += 1
            added_linenos.setdefault(current_file, set()).add(new_lineno)
            if current_file.endswith(".py"):
                if not current_hunk:
                    current_hunk_start = new_lineno
                current_hunk.append(content)
            elif "time.sleep(" in content:
                findings.append(
                    AstFinding("sleep_race_masking", current_file, new_lineno, "time.sleep() in diff")
                )
            if _is_js_ts_file(current_file) or _is_workflow_yaml(current_file):
                if not current_ctx_hunk:
                    current_ctx_start = new_lineno
                current_ctx_hunk.append(content)
            _scan_line_hygiene(content, current_file, new_lineno, findings)
            new_lineno += 1
            continue
        _flush_hunk(current_file)
        if raw_line.startswith(" "):
            if _is_js_ts_file(current_file) or _is_workflow_yaml(current_file):
                if not current_ctx_hunk:
                    current_ctx_start = new_lineno
                current_ctx_hunk.append(raw_line[1:])
            new_lineno += 1

    _flush_hunk(current_file)
    _flush_ctx_hunk(current_file)

    base_dir = repo_dir if repo_dir is not None else Path.cwd()
    for fpath in touched_files:
        if fpath == "<unknown>":
            continue
        disk_path = base_dir / fpath
        file_added = added_linenos.get(fpath, set())

        if fpath.endswith(".py"):
            if disk_path.is_file():
                disk_source = disk_path.read_text(encoding="utf-8", errors="replace")
                try:
                    disk_tree = ast.parse(disk_source, filename=fpath)
                except SyntaxError as exc:
                    findings.append(AstFinding("syntax_error", fpath, exc.lineno or 1, str(exc)))
                else:
                    _walk_ast_findings(disk_tree, fpath, findings, allowed_lines=file_added)
                continue

            for hunk_start, hunk_lines in py_hunks.get(fpath, ()):
                hunk_tree, header_lines, err = _parse_diff_hunk(hunk_lines, fpath)
                if hunk_tree is None:
                    err_line = hunk_start + ((err.lineno or 1) - 1) if err is not None else hunk_start
                    err_msg = str(err) if err is not None else "invalid Python syntax"
                    findings.append(AstFinding("syntax_error", fpath, err_line, err_msg))
                    continue
                _walk_ast_findings(
                    hunk_tree,
                    fpath,
                    findings,
                    line_offset=hunk_start - 1 - header_lines,
                    min_raw_line=header_lines + 1,
                )
        elif _is_js_ts_file(fpath):
            if disk_path.is_file():
                disk_source = disk_path.read_text(encoding="utf-8", errors="replace")
                _scan_js_ts_block(disk_source, fpath, findings, allowed_lines=file_added)
            else:
                for hunk_start, hunk_lines in context_hunks.get(fpath, ()):
                    _scan_js_ts_block(
                        "\n".join(hunk_lines),
                        fpath,
                        findings,
                        allowed_lines=file_added,
                        line_offset=hunk_start - 1,
                    )
        elif _is_workflow_yaml(fpath):
            if disk_path.is_file():
                disk_source = disk_path.read_text(encoding="utf-8", errors="replace")
                findings.extend(audit_workflow_yaml(disk_source, fpath, allowed_lines=file_added))
            else:
                for hunk_start, hunk_lines in context_hunks.get(fpath, ()):
                    findings.extend(
                        audit_workflow_yaml(
                            "\n".join(hunk_lines),
                            fpath,
                            allowed_lines=file_added,
                            line_offset=hunk_start - 1,
                        )
                    )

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
