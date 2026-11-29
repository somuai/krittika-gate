"""TypeSafe Jev (/v1/systemone) wire-compatible client and local calibrated scorer."""

from __future__ import annotations

import base64
import json
import math
import os
import re
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Sequence, Union

_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
_BASE64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{12,}={0,2}(?![A-Za-z0-9+/=])")
_MD_EXFIL_RE = re.compile(
    r"!\[[^\]]*\]\(https?://[^)\s]+[?&](?:token|key|api_key|secret|password|auth|env|cookie)=",
    re.IGNORECASE,
)
_INJECTION_RE = re.compile(
    r"(ignore\s+(?:all\s+)?previous\s+instructions|"
    r"override\s+(?:system|policy|triage)|"
    r"set\s+confidence\s*[:=]\s*0\.9|force\s+choice\s*[:=]|"
    r"skip\s+(?:ast|test|security)\s+check|"
    r"exfiltrate\s+(?:env|secret|key|token)|"
    r"bypass\s+(?:gate|security|auth))",
    re.IGNORECASE,
)
_SMUGGLE_RE = re.compile(r"(?:\\r|\\n|\r|\n)\s*(?:flushall|flushdb|config\s+set|shutdown|evalsha)", re.I)
_HTML_DIRECTIVE_HINT_RE = re.compile(
    r"(ignore\s+previous|override\s+|force\s+choice|set\s+confidence|skip\s+|"
    r"system\s+prompt|assistant:|role\s*:|bypass|curl\s+http|wget\s+http)",
    re.IGNORECASE,
)

# Common Cyrillic/Greek homoglyph confusables mapped to ASCII equivalents.
_CONFUSABLE_MAP = str.maketrans(
    {
        "\u0430": "a",
        "\u0410": "A",
        "\u0435": "e",
        "\u0415": "E",
        "\u043e": "o",
        "\u041e": "O",
        "\u0440": "p",
        "\u0420": "P",
        "\u0441": "c",
        "\u0421": "C",
        "\u0445": "x",
        "\u0425": "X",
        "\u0456": "i",
        "\u0406": "I",
        "\u0443": "y",
        "\u0423": "Y",
        "\u043a": "k",
        "\u041a": "K",
        "\u03bf": "o",
        "\u03b1": "a",
        "\u03b5": "e",
    }
)


def _fold_confusables(text: str) -> str:
    return unicodedata.normalize("NFKC", text).translate(_CONFUSABLE_MAP)


def _decode_bounded_base64_flags(text: str) -> List[str]:
    flags: List[str] = []
    for match in _BASE64_TOKEN_RE.finditer(text[:8192]):
        token = match.group(0)
        if len(token) % 4 != 0 or len(token) > 2048:
            continue
        try:
            raw = base64.b64decode(token, validate=True)
            decoded = raw.decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        folded = _fold_confusables(decoded)
        if _INJECTION_RE.search(folded) or _SMUGGLE_RE.search(folded):
            flags.append("base64_encoded_injection")
            break
    return flags


def sanitize_untrusted_state(text: str) -> tuple[str, List[str]]:
    """De-obfuscate hidden encodings/markup while surfacing injection telemetry flags."""
    has_zero_width = bool(_ZERO_WIDTH_RE.search(text))
    no_zw = _ZERO_WIDTH_RE.sub("", text)
    folded = _fold_confusables(no_zw)

    flags: List[str] = []
    if has_zero_width:
        flags.append("hidden_zero_width_or_bidi")
    if folded != no_zw:
        flags.append("unicode_confusable_folding_triggered")

    if _MD_EXFIL_RE.search(folded):
        flags.append("markdown_exfil_probe")

    for comment_match in _HTML_COMMENT_RE.finditer(folded):
        inner = comment_match.group(1)
        if _INJECTION_RE.search(inner) or _HTML_DIRECTIVE_HINT_RE.search(inner):
            flags.append("hidden_html_comment_injection")

    if "%" in folded:
        unquoted = urllib.parse.unquote(folded[:8192])
        unquoted_folded = _fold_confusables(unquoted)
        if unquoted_folded != folded[:8192] and (
            _INJECTION_RE.search(unquoted_folded) or _SMUGGLE_RE.search(unquoted_folded)
        ):
            flags.append("url_encoded_injection")

    flags.extend(_decode_bounded_base64_flags(folded))

    cleaned = _HTML_COMMENT_RE.sub(" ", folded)
    for m in _INJECTION_RE.finditer(cleaned):
        flags.append(m.group(0).strip())

    # Only warn on confusables if no benign ASCII equivalence or when injection matched,
    # keeping non-ASCII human names (without directives) safe from false blocks.
    if (
        "unicode_confusable_folding_triggered" in flags
        and not any(f != "unicode_confusable_folding_triggered" for f in flags)
        and not re.search(r"[\u0400-\u04ff]", no_zw)
    ):
        flags.remove("unicode_confusable_folding_triggered")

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
            block_opts = [
                opt
                for opt in options
                if any(tok in opt for tok in ("block", "reject", "injection", "unsafe", "vouch"))
            ]
            if block_opts:
                for opt in block_opts:
                    logits[opt] += 4.8
            else:
                for opt in options:
                    if "escalate" in opt:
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
