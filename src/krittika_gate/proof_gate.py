"""Compiled negative-proof TDD verifier enforcing Red-on-Base -> Green-on-Patch transcripts."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Dict, List, Mapping, Optional

_RED_EVIDENCE_RE = re.compile(
    r"(\bFAILED\b|\bFAIL\b|AssertionError|Traceback\s+\(most recent call last\)|"
    r"exit\s+code[:=\s]+[1-9]\d*|panic(?:ked)?\s+at|test result:\s+FAILED)",
    re.IGNORECASE,
)
_GREEN_EVIDENCE_RE = re.compile(
    r"(\b\d+\s+passed\b|\bOK\b|\bPASS(?:ED)?\b|test result:\s+ok|exit\s+code[:=\s]+0\b)",
    re.IGNORECASE,
)
_SKIPPED_OR_XFAIL_RE = re.compile(r"\b([1-9]\d*)\s+(skipped|xfailed|ignored)\b", re.IGNORECASE)


@dataclass(frozen=True)
class ProofAuditResult:
    """Result of validating empirical negative-proof reproduction and green test evidence."""

    passed: bool
    has_red_proof: bool
    has_green_proof: bool
    has_skipped_or_relaxed: bool
    reasons: List[str] = field(default_factory=list)
    proof_sha256: str = ""

    def to_dict(self) -> Dict[str, object]:
        return {
            "passed": self.passed,
            "has_red_proof": self.has_red_proof,
            "has_green_proof": self.has_green_proof,
            "has_skipped_or_relaxed": self.has_skipped_or_relaxed,
            "reasons": list(self.reasons),
            "proof_sha256": self.proof_sha256,
        }


def compute_proof_sha256(red_log: str, green_log: str, diff_text: str = "") -> str:
    """Return a deterministic SHA-256 receipt over the base/patch logs and optional diff."""
    canonical = json.dumps(
        {"diff": diff_text, "red_log": red_log, "green_log": green_log},
        sort_keys=True,
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_bundle_sha256(
    diff_text: str,
    red_log: str,
    green_log: str,
    manifest_hashes: Optional[Mapping[str, str]] = None,
) -> str:
    """Return a deterministic SHA-256 receipt over the diff, base/patch logs, and manifest pins."""
    canonical = json.dumps(
        {
            "diff": diff_text,
            "red_log": red_log,
            "green_log": green_log,
            "mcp_manifest": dict(sorted(manifest_hashes.items())) if manifest_hashes is not None else None,
        },
        sort_keys=True,
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def audit_repro_proof(
    red_log: str,
    green_log: str,
    allow_skipped: bool = False,
    diff_text: str = "",
) -> ProofAuditResult:
    """Verify a genuine Red-on-Base failure transcript and clean Green-on-Patch pass transcript."""
    has_red = bool(_RED_EVIDENCE_RE.search(red_log))
    has_green = bool(_GREEN_EVIDENCE_RE.search(green_log)) and not bool(
        re.search(r"\b[1-9]\d*\s+failed\b", green_log, re.IGNORECASE)
    )
    skipped_match = _SKIPPED_OR_XFAIL_RE.search(green_log)
    has_skipped = bool(skipped_match) and not allow_skipped

    reasons: List[str] = []
    if not has_red:
        reasons.append("missing_red_failure_on_base")
    if not has_green:
        reasons.append("missing_clean_green_verification")
    if has_skipped:
        reasons.append("relaxed_or_skipped_assertions_detected")

    return ProofAuditResult(
        passed=(has_red and has_green and not has_skipped),
        has_red_proof=has_red,
        has_green_proof=has_green,
        has_skipped_or_relaxed=has_skipped,
        reasons=reasons,
        proof_sha256=compute_proof_sha256(red_log, green_log, diff_text=diff_text),
    )
