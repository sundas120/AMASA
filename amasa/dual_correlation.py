"""Static <-> dynamic correlation contract for dual catalog v2.

Inputs are plain dicts (extra keys are preserved in the output):

- static finding: ``rule_id`` (v1 ``AMASA-<CAT>-NNN`` or v2 ``AM-NNN``,
  both accepted as-is; no v1<->v2 mapping is invented), plus any of
  ``instance`` / ``component`` / ``method`` / ``sink`` / ``asset``,
  optional ``root_cause``, ``title``, ``signal``, ``tags``, ``evidence``.
- dynamic event: same identity fields, e.g. from DynaHook.

Correlation key is ``rule_id + instance`` where instance is the explicit
``instance`` value or the joined component/method/sink/asset present.
Items sharing a ``root_cause`` merge into one finding even across rule
ids, retaining every rule id/tag. Each merged finding is classified:

- ``runtime_validated``: static finding AND dynamic event agree.
- ``dynamic_only``:      observed at runtime, no static counterpart.
- ``static_only``:       static indicator, not observed at runtime
                         (absence of a dynamic event is not proof of
                         safety; the path may simply not have run).

Exclusions: weak signals *alone* are informational, never scored —
permission-only, API-usage-only, public identifier, JavaScript-enabled,
reflection use, native-library presence, Firebase URL presence. If the
other side corroborates the same key/root cause, the item is scored
normally (it is no longer "alone").
"""
from __future__ import annotations

import re
from collections import Counter

_INSTANCE_FIELDS = ("component", "method", "sink", "asset")

# (reason, explicit signal/tag values, text pattern on title+signal+evidence)
_EXCLUSIONS = (
    ("permission-only signal",
     {"permission", "permission_only", "permission-only", "dangerous_permission"},
     re.compile(r"^(dangerous )?permission (declared|requested|present|only)\b", re.I)),
    ("API-usage-only signal",
     {"api_usage", "api-usage", "api_call", "api-usage-only"},
     re.compile(r"\bapi usage( only| alone)?\b", re.I)),
    ("public identifier alone",
     {"public_id", "public-id", "public_identifier"},
     re.compile(r"\bpublic (identifier|id)\b", re.I)),
    ("JavaScript-enabled alone",
     {"js_enabled", "js-enabled", "javascript_enabled"},
     re.compile(r"javascript enabled|setjavascriptenabled\s*\(\s*true\s*\)|js[- ]enabled", re.I)),
    ("reflection use alone",
     {"reflection", "reflection_only", "reflection-only"},
     re.compile(r"\breflection (used|usage|detected|present)\b", re.I)),
    ("native-library presence alone",
     {"native_lib", "native-lib", "native_library"},
     re.compile(r"native librar|system\.loadlibrary|loads? [^\s]*\.so\b", re.I)),
    ("Firebase URL alone",
     {"firebase_url", "firebase-url", "firebase"},
     re.compile(r"firebase[^\n]*\burl\b|\.firebaseio\.com", re.I)),
)


def _get(item, *names):
    for name in names:
        value = item.get(name) if isinstance(item, dict) else getattr(item, name, None)
        if value not in (None, ""):
            return value
    return None


def _rule_id(item) -> str:
    return str(_get(item, "rule_id", "id") or "UNKNOWN")


def _instance(item) -> str:
    explicit = _get(item, "instance")
    if explicit:
        return str(explicit).strip().lower()
    parts = [str(_get(item, f)).strip().lower()
             for f in _INSTANCE_FIELDS if _get(item, f)]
    return "|".join(parts)


def _root_cause(item):
    value = _get(item, "root_cause")
    return str(value).strip().lower() if value else None


def _group_key(item):
    root = _root_cause(item)
    if root:
        return ("root_cause", root)
    return ("rule_instance", _rule_id(item), _instance(item))


def exclusion_reason(item) -> str | None:
    """Reason this item is a weak signal alone, or None if it is scorable."""
    if _get(item, "corroborated", "exclusion_override"):
        return None
    signal = str(_get(item, "signal", "kind", "type") or "").strip().lower()
    tags = {str(t).strip().lower() for t in (_get(item, "tags") or [])}
    text = " ".join(str(_get(item, f) or "")
                    for f in ("title", "signal", "evidence", "description")).strip()
    # A text match is only "alone" when nothing shows actual harm/data flow.
    harm = any(_get(item, f) for f in
               ("sink", "sensitive_data", "data_exposed", "exploitable", "validated"))
    for reason, signals, pattern in _EXCLUSIONS:
        if signal in signals or tags & signals:
            return reason
        if not harm and pattern.search(text):
            return reason
    return None


def correlate(static_findings, dynamic_events) -> dict:
    """Correlate static findings with dynamic events (see module docstring)."""
    groups: dict[tuple, dict] = {}

    def group_for(item):
        key = _group_key(item)
        if key not in groups:
            groups[key] = {
                "key": key,
                "root_cause": _root_cause(item),
                "instance": _instance(item),
                "rule_ids": [], "tags": [],
                "static": [], "dynamic": [],
            }
        return groups[key]

    for source, items in (("static", static_findings or []),
                          ("dynamic", dynamic_events or [])):
        for item in items:
            g = group_for(item)
            g[source].append(item)
            rid = _rule_id(item)
            if rid not in g["rule_ids"]:
                g["rule_ids"].append(rid)
            for tag in (_get(item, "tags") or []):
                if tag not in g["tags"]:
                    g["tags"].append(tag)
            if not g["instance"]:
                g["instance"] = _instance(item)

    findings, informational = [], []
    for g in groups.values():
        corroborated = bool(g["static"]) and bool(g["dynamic"])
        reasons = [exclusion_reason(i) for i in g["static"] + g["dynamic"]]
        weak_only = bool(reasons) and all(reasons)
        base = {
            "rule_id": g["rule_ids"][0] if g["rule_ids"] else None,
            "rule_ids": g["rule_ids"],
            "tags": g["tags"],
            "instance": g["instance"] or None,
            "root_cause": g["root_cause"],
            "static": g["static"],
            "dynamic": g["dynamic"],
        }
        if weak_only and not corroborated:
            informational.append({**base, "classification": "informational",
                                  "scored": False,
                                  "exclusion_reason": reasons[0]})
            continue
        if corroborated:
            cls = "runtime_validated"
        elif g["dynamic"]:
            cls = "dynamic_only"
        else:
            cls = "static_only"
        findings.append({**base, "classification": cls, "scored": True,
                         "exclusion_reason": None})

    order = {"runtime_validated": 0, "dynamic_only": 1, "static_only": 2}
    findings.sort(key=lambda f: (order[f["classification"]], f["rule_ids"]))
    counts = Counter(f["classification"] for f in findings)
    return {
        "findings": findings,
        "informational": informational,
        "summary": {
            "runtime_validated": counts.get("runtime_validated", 0),
            "dynamic_only": counts.get("dynamic_only", 0),
            "static_only": counts.get("static_only", 0),
            "informational_excluded": len(informational),
            "scored_findings": len(findings),
            "note": ("Weak signals alone (permission/API-usage/public-id/"
                     "JS-enabled/reflection/native-lib/Firebase-URL) are "
                     "informational and not scored. static_only is not "
                     "proof of safety; runtime_validated means both sides "
                     "reported the same rule+instance or root cause."),
        },
    }
