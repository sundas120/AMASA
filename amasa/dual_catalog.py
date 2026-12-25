"""Loader for the proposed dual-analysis (static + dynamic) catalog v2.

This is a *candidate* layer beside the approved v1.1 catalog
(``amasa.catalog``, 110 rules, unchanged). The v2 rules in
``amasa/data/dual_catalog_v2.json`` (AM-001..AM-110) describe what static
evidence to look for and how a dynamic analyzer would validate it at
runtime. Loading a rule here does NOT mean a detector for it exists:
detectors are not all implemented (see docs/DUAL_CATALOG_V2.md).
P1 rules are monitoring-first candidates.
"""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path

DUAL_CATALOG_PATH = Path(__file__).resolve().parent / "data" / "dual_catalog_v2.json"
EXPECTED_RULE_COUNT = 110
PRIORITIES = ("P1", "P2", "P3")
_ID_RE = re.compile(r"^AM-(\d{3})$")
_CWE_RE = re.compile(r"^CWE-\d+$")
_REQUIRED_FIELDS = (
    "id", "title", "cwe", "priority", "capabilities", "category",
    "static_evidence", "dynamic_validation", "fp_guard_remediation",
)


@dataclass(frozen=True)
class DualRule:
    id: str
    title: str
    cwe: str
    priority: str
    capabilities: tuple[str, ...]
    category: str
    static_evidence: str
    dynamic_validation: str
    fp_guard_remediation: str

    def to_dict(self) -> dict:
        d = asdict(self)
        d["capabilities"] = list(self.capabilities)
        return d


_CACHE: dict[str, tuple[dict, list[DualRule]]] = {}


def validate_dual_catalog(rules: list[DualRule]) -> None:
    """Raise ValueError unless the catalog is exactly AM-001..AM-110, unique."""
    if len(rules) != EXPECTED_RULE_COUNT:
        raise ValueError(
            f"dual catalog must contain {EXPECTED_RULE_COUNT} rules, "
            f"got {len(rules)}")
    ids = [r.id for r in rules]
    if len(set(ids)) != len(ids):
        dupes = sorted({i for i in ids if ids.count(i) > 1})
        raise ValueError(f"duplicate dual catalog rule ids: {dupes}")
    expected = {f"AM-{n:03d}" for n in range(1, EXPECTED_RULE_COUNT + 1)}
    if set(ids) != expected:
        raise ValueError(
            f"dual catalog ids must be AM-001..AM-110; "
            f"missing={sorted(expected - set(ids))} "
            f"unexpected={sorted(set(ids) - expected)}")
    for r in rules:
        if r.priority not in PRIORITIES:
            raise ValueError(f"{r.id}: priority {r.priority!r} not in {PRIORITIES}")
        if not _CWE_RE.match(r.cwe or ""):
            raise ValueError(f"{r.id}: malformed CWE {r.cwe!r}")
        for name in ("title", "category", "static_evidence",
                     "dynamic_validation", "fp_guard_remediation"):
            if not str(getattr(r, name) or "").strip():
                raise ValueError(f"{r.id}: empty field {name}")
        if not r.capabilities:
            raise ValueError(f"{r.id}: capabilities must be non-empty")


def _load(path: Path) -> tuple[dict, list[DualRule]]:
    key = str(path)
    if key not in _CACHE:
        raw = json.loads(path.read_text(encoding="utf-8"))
        rules = []
        for entry in raw["rules"]:
            missing = [f for f in _REQUIRED_FIELDS if f not in entry]
            if missing:
                raise ValueError(f"{entry.get('id', '?')}: missing fields {missing}")
            rules.append(DualRule(
                id=entry["id"], title=entry["title"], cwe=entry["cwe"],
                priority=entry["priority"],
                capabilities=tuple(entry["capabilities"]),
                category=entry["category"],
                static_evidence=entry["static_evidence"],
                dynamic_validation=entry["dynamic_validation"],
                fp_guard_remediation=entry["fp_guard_remediation"],
            ))
        validate_dual_catalog(rules)
        meta = {k: raw.get(k) for k in ("catalog", "version", "date", "status")}
        _CACHE[key] = (meta, rules)
    return _CACHE[key]


def load_dual_catalog(path: str | Path | None = None) -> list[DualRule]:
    """All 110 v2 candidate rules, validated (110 unique AM-001..AM-110)."""
    return list(_load(Path(path) if path else DUAL_CATALOG_PATH)[1])


def dual_catalog_metadata(path: str | Path | None = None) -> dict:
    meta, rules = _load(Path(path) if path else DUAL_CATALOG_PATH)
    by_priority = {p: sum(1 for r in rules if r.priority == p) for p in PRIORITIES}
    by_category: dict[str, int] = {}
    for r in rules:
        by_category[r.category] = by_category.get(r.category, 0) + 1
    return {**meta, "total_rules": len(rules),
            "by_priority": by_priority,
            "by_category": dict(sorted(by_category.items())),
            "note": ("Candidate layer beside the approved v1.1 catalog; "
                     "detectors are not all implemented. P1 = monitoring-first.")}


def get_dual_rule(rule_id: str, path: str | Path | None = None) -> DualRule:
    for rule in load_dual_catalog(path):
        if rule.id == rule_id:
            return rule
    raise KeyError(f"Unknown dual catalog rule id {rule_id!r}")


def rules_by_priority(priority: str, path: str | Path | None = None) -> list[DualRule]:
    if priority not in PRIORITIES:
        raise ValueError(f"priority must be one of {PRIORITIES}, got {priority!r}")
    return [r for r in load_dual_catalog(path) if r.priority == priority]


def rules_by_category(category: str, path: str | Path | None = None) -> list[DualRule]:
    return [r for r in load_dual_catalog(path) if r.category == category]
