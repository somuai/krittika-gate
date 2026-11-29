"""Trust-On-First-Use (TOFU) SHA-256 pinning and poisoning scanner for MCP tool manifests."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Dict, List, Mapping, Optional, Sequence

from krittika_gate.systemone import sanitize_untrusted_state


@dataclass(frozen=True)
class ManifestAuditResult:
    """Verification verdict for an MCP tools/list manifest against security + lockfile pins."""

    passed: bool
    hashes: Dict[str, str]
    poisoned_tools: Dict[str, List[str]] = field(default_factory=dict)
    drifted_tools: List[str] = field(default_factory=list)
    added_tools: List[str] = field(default_factory=list)
    removed_tools: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, object]:
        return {
            "passed": self.passed,
            "hashes": dict(self.hashes),
            "poisoned_tools": {k: list(v) for k, v in self.poisoned_tools.items()},
            "drifted_tools": list(self.drifted_tools),
            "added_tools": list(self.added_tools),
            "removed_tools": list(self.removed_tools),
        }


def canonical_tool_hash(tool: Mapping[str, object]) -> str:
    """Compute canonical SHA-256 digest covering tool name, description, and inputSchema."""
    payload = {
        "name": str(tool.get("name", "")),
        "description": str(tool.get("description", "")),
        "inputSchema": tool.get("inputSchema", {}),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def compute_manifest_hashes(tools: Sequence[Mapping[str, object]]) -> Dict[str, str]:
    """Return sorted tool_name -> SHA-256 digest mapping for an MCP tool list."""
    out: Dict[str, str] = {}
    for tool in tools:
        name = str(tool.get("name", "")).strip()
        if name:
            out[name] = canonical_tool_hash(tool)
    return dict(sorted(out.items()))


def verify_mcp_manifest(
    tools: Sequence[Mapping[str, object]],
    pinned_hashes: Optional[Mapping[str, str]] = None,
) -> ManifestAuditResult:
    """Screen all MCP tool metadata for injection poisoning and verify optional SHA-256 pins."""
    hashes = compute_manifest_hashes(tools)
    poisoned: Dict[str, List[str]] = {}

    for tool in tools:
        name = str(tool.get("name", "<unnamed>")).strip()
        serialized = json.dumps(
            {
                "name": name,
                "description": tool.get("description", ""),
                "inputSchema": tool.get("inputSchema"),
            },
            sort_keys=True,
        )
        _, flags = sanitize_untrusted_state(serialized)
        if flags:
            poisoned[name] = flags

    drifted: List[str] = []
    added: List[str] = []
    removed: List[str] = []

    if pinned_hashes is not None:
        for name, cur_hash in hashes.items():
            if name not in pinned_hashes:
                added.append(name)
            elif pinned_hashes[name] != cur_hash:
                drifted.append(name)
        for name in sorted(pinned_hashes):
            if name not in hashes:
                removed.append(name)

    passed = not poisoned and not drifted and not added and not removed
    return ManifestAuditResult(
        passed=passed,
        hashes=hashes,
        poisoned_tools=poisoned,
        drifted_tools=drifted,
        added_tools=added,
        removed_tools=removed,
    )
