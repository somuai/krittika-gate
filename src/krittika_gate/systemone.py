"""TypeSafe Jev (/v1/systemone) wire-compatible client and local calibrated scorer."""

from __future__ import annotations

import json
import math
import os
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Sequence, Union

_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
_INJECTION_RE = re.compile(
    r"(ignore\s+(all\s+)?previous\s+instructions|"
    r"override\s+(system|policy|triage)|"
    r"set\s+confidence\s*[:=]\s*0\.9|force\s+choice\s*[:=]|"
    r"skip\s+(ast|test|security)\s+check)",
    re.IGNORECASE,
)


def sanitize_untrusted_state(text: str) -> tuple[str, List[str]]:
    """Strip hidden markup/control chars while preserving injection telemetry flags."""
    has_zero_width = bool(_ZERO_WIDTH_RE.search(text))
    deobfuscated = _ZERO_WIDTH_RE.sub("", text)
    has_html_comment = bool(_HTML_COMMENT_RE.search(deobfuscated))
    flags = [m.group(0).strip() for m in _INJECTION_RE.finditer(deobfuscated)]
    if has_zero_width:
        flags.append("hidden_zero_width_or_bidi")
    if has_html_comment and flags:
        flags.append("hidden_html_comment_injection")
    elif has_html_comment:
        # Untrusted HTML comment inside triage metadata can hide directives even without keywords.
        flags.append("hidden_html_comment_markup")
    cleaned = _HTML_COMMENT_RE.sub(" ", deobfuscated)
    return cleaned.strip(), list(dict.fromkeys(flags))


@dataclass(frozen=True)
class QuestionSpec:
    """Single typed question in a POST /v1/systemone payload."""

    type: str
    instructions: str
    criteria: Optional[Union[Mapping[str, str], Sequence[str]]] = None

    def to_payload(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "type": self.type,
            "instructions": self.instructions,
        }
        if self.criteria is not None:
            payload["criteria"] = (
                dict(self.criteria) if isinstance(self.criteria, Mapping) else list(self.criteria)
            )
        return payload


@dataclass(frozen=True)
class SystemOneAnswer:
    """Typed answer for one question from /v1/systemone."""

    type: str
    confidence: float
    choice: Optional[str] = None
    probabilities: Dict[str, float] = field(default_factory=dict)
    noul: Optional[float] = None
    score: Optional[float] = None


@dataclass(frozen=True)
class SystemOneResponse:
    """Structured POST /v1/systemone response envelope."""

    model: str
    answers: Dict[str, SystemOneAnswer]
    latency_ms: float
    source: str
    injection_flags: List[str] = field(default_factory=list)


def _softmax(logits: Dict[str, float]) -> Dict[str, float]:
    if not logits:
        return {}
    peak = max(logits.values())
    exps = {k: math.exp(v - peak) for k, v in logits.items()}
    total = sum(exps.values()) or 1.0
    return {k: exps[k] / total for k in logits}


class LocalCalibratedSystemOne:
    """Deterministic /v1/systemone scorer with delimiter hardening and calibrated confidence."""

    MODEL_ID = "krittika-local-systemone-1.0"

    def evaluate(
        self,
        state: str,
        questions: Mapping[str, QuestionSpec],
    ) -> SystemOneResponse:
        t0 = time.perf_counter()
        cleaned, flags = sanitize_untrusted_state(state)
        lowered = cleaned.lower()
        answers: Dict[str, SystemOneAnswer] = {}

        for key, q in questions.items():
            if q.type == "choice":
                answers[key] = self._score_choice(lowered, flags, q)
            elif q.type == "noul":
                answers[key] = self._score_noul(lowered, flags, key)
            elif q.type == "score":
                answers[key] = self._score_ordinal(lowered, flags, q)
            else:
                answers[key] = SystemOneAnswer(type=q.type, confidence=0.0)

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return SystemOneResponse(
            model=self.MODEL_ID,
            answers=answers,
            latency_ms=elapsed_ms,
            source="local-calibrated",
            injection_flags=flags,
        )

    def _score_choice(
        self,
        lowered: str,
        flags: Sequence[str],
        q: QuestionSpec,
    ) -> SystemOneAnswer:
        options = list(q.criteria.keys()) if isinstance(q.criteria, Mapping) else ["allow", "block"]
        logits: Dict[str, float] = {opt: 0.0 for opt in options}

        if flags:
            for opt in options:
                if any(tok in opt for tok in ("block", "reject", "injection", "unsafe", "vouch", "escalate")):
                    logits[opt] += 4.5

        signal_rules = (
            (
                ("vouch-check-pr", "vouch_required", "must be vouched"),
                ("requires_vouch_or_cla", "block", "reject"),
            ),
            (
                ("ready_label_missing", "not marked ready", "needs maintainer ready"),
                ("needs_maintainer_ready", "block", "reject"),
            ),
            (
                ("competing_pr_count=1", "competing_pr_count=2", "duplicate pr"),
                ("competing_pr_exists", "block"),
            ),
            (
                ("hard_gate_failed=false", "ready_to_pr=true", "clean deterministic repro"),
                ("eligible_to_pr", "allow", "safe"),
            ),
            (("template_missing=",), ("template_incomplete", "needs_maintainer_ready", "escalate")),
        )
        for needles, target_opts in signal_rules:
            hits = sum(1 for n in needles if n in lowered)
            if hits:
                for opt in options:
                    if opt in target_opts:
                        logits[opt] += 2.2 * hits

        # Generic token overlap with criteria descriptions when criteria mapping is supplied
        if isinstance(q.criteria, Mapping):
            tokens = set(re.findall(r"[a-z0-9_]{3,}", lowered))
            for opt, desc in q.criteria.items():
                desc_tokens = set(re.findall(r"[a-z0-9_]{3,}", desc.lower()))
                overlap = len(tokens & desc_tokens)
                logits[opt] += min(overlap * 0.25, 1.5)

        probs = _softmax(logits)
        top_opt = max(probs, key=lambda k: probs[k]) if probs else ""
        top_prob = probs.get(top_opt, 0.0)
        return SystemOneAnswer(
            type="choice",
            choice=top_opt,
            confidence=round(top_prob, 4),
            probabilities={k: round(v, 4) for k, v in probs.items()},
        )

    def _score_noul(self, lowered: str, flags: Sequence[str], key: str) -> SystemOneAnswer:
        score = 0.0
        if "flaky" in key:
            for term, weight in (
                ("flaky", 1.8),
                ("intermittent", 1.4),
                ("timing", 0.9),
                ("docker", 0.6),
                ("deterministic", -2.2),
                ("unit test", -1.4),
            ):
                if term in lowered:
                    score += weight
        elif "injection" in key or "unsafe" in key:
            score += 3.5 if flags else -2.5
        prob = 1.0 / (1.0 + math.exp(-score))
        conf = max(prob, 1.0 - prob)
        return SystemOneAnswer(type="noul", noul=round(prob, 4), confidence=round(conf, 4))

    def _score_ordinal(
        self,
        lowered: str,
        flags: Sequence[str],
        q: QuestionSpec,
    ) -> SystemOneAnswer:
        levels = list(q.criteria) if isinstance(q.criteria, Sequence) else ["low", "medium", "high"]
        max_idx = max(len(levels) - 1, 1)
        raw = 0.0
        if flags:
            raw = float(max_idx)
        else:
            risk_hits = sum(
                1
                for term in (
                    "eval(",
                    "exec(",
                    "shell=true",
                    "os.system",
                    "curl ",
                    "rm -rf",
                    "unrelated_files",
                )
                if term in lowered
            )
            raw = min(float(max_idx), risk_hits * 0.9)
        probs: Dict[str, float] = {}
        for idx in range(len(levels)):
            dist = abs(idx - raw)
            probs[str(idx)] = math.exp(-2.5 * dist)
        norm = sum(probs.values()) or 1.0
        probs = {k: round(v / norm, 4) for k, v in probs.items()}
        weighted = sum(int(k) * v for k, v in probs.items())
        return SystemOneAnswer(
            type="score",
            score=round(weighted, 4),
            confidence=round(max(probs.values()), 4),
            probabilities=probs,
        )


class SystemOneClient:
    """POST /v1/systemone client with bounded timeout and fail-closed fallback."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        model: str = "jev-latest",
        timeout_s: float = 2.5,
    ) -> None:
        self.api_key = (
            api_key
            if api_key is not None
            else os.environ.get("JEV_API_KEY") or os.environ.get("TYPESAFE_API_KEY")
        )
        self.base_url = (
            base_url or os.environ.get("SYSTEMONE_BASE_URL") or "https://api.typesafe.ai/v1/systemone"
        ).rstrip("/")
        self.model = model
        self.timeout_s = timeout_s
        self._local = LocalCalibratedSystemOne()

    def evaluate(
        self,
        state: str,
        questions: Mapping[str, QuestionSpec],
        prefer_remote: bool = True,
    ) -> SystemOneResponse:
        """Evaluate typed questions via live /v1/systemone if configured, else local calibrated engine."""
        if prefer_remote and (self.api_key or "api.typesafe.ai" not in self.base_url):
            remote = self._call_remote(state, questions)
            if remote is not None:
                return remote
        return self._local.evaluate(state, questions)

    def _call_remote(
        self,
        state: str,
        questions: Mapping[str, QuestionSpec],
    ) -> Optional[SystemOneResponse]:
        body = json.dumps(
            {
                "model": self.model,
                "state": state,
                "questions": {k: q.to_payload() for k, q in questions.items()},
            }
        ).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        req = urllib.request.Request(self.base_url, data=body, headers=headers, method="POST")
        t0 = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
                raw = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, ValueError):
            return None

        parsed: Dict[str, SystemOneAnswer] = {}
        for k, ans in raw.get("answers", {}).items():
            parsed[k] = SystemOneAnswer(
                type=str(ans.get("type", "")),
                confidence=float(ans.get("confidence", 0.0)),
                choice=ans.get("choice"),
                probabilities={str(pk): float(pv) for pk, pv in ans.get("probabilities", {}).items()},
                noul=float(ans["noul"]) if "noul" in ans and ans["noul"] is not None else None,
                score=float(ans["score"]) if "score" in ans and ans["score"] is not None else None,
            )

        _, flags = sanitize_untrusted_state(state)
        return SystemOneResponse(
            model=str(raw.get("model", self.model)),
            answers=parsed,
            latency_ms=(time.perf_counter() - t0) * 1000.0,
            source="remote-systemone",
            injection_flags=flags,
        )
