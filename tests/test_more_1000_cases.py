"""Another 1,200 parametrized cases (owner-requested expansion).

- 800 cases: every APK x every rule category (8) — all injected rules
  of that category in that APK were detected, none missed.
- 400 cases: every APK x every severity level present in the catalog
  (CRITICAL/HIGH/MEDIUM/LOW) — same assertion per severity.

Combined suite total: 1,173 + 1,200 = 2,373 tests.
"""
from __future__ import annotations

import pytest

from amasa.catalog import get_catalog
from amasa.dataset import evaluate_dataset, generate_dataset

CATALOG = get_catalog()
RULE_BY_ID = {r.rule_id: r for r in CATALOG}
CATEGORIES = sorted({r.category for r in CATALOG})          # 8 categories
SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]           # 4 levels
APK_INDEXES = list(range(1, 101))


@pytest.fixture(scope="module")
def evaluation(tmp_path_factory):
    out = tmp_path_factory.mktemp("amasa-dataset-more")
    generate_dataset(out, count=100)
    return evaluate_dataset(out)


@pytest.mark.parametrize("category", CATEGORIES)
@pytest.mark.parametrize("index", APK_INDEXES, ids=lambda i: f"apk-{i:03d}")
def test_apk_category_injected_rules_detected(evaluation, index, category):
    item = evaluation["per_apk"][index - 1]
    injected = [r for r in item["injected_rules"]
                if RULE_BY_ID[r].category == category]
    # Every injected rule of this category was detected; none missed.
    assert set(injected) <= set(item["detected_rules"])
    assert not [r for r in item["missed_rules"]
                if RULE_BY_ID[r].category == category]
    # Category exists in the catalog with at least one active rule.
    assert any(r.category == category for r in CATALOG)


@pytest.mark.parametrize("severity", SEVERITIES)
@pytest.mark.parametrize("index", APK_INDEXES, ids=lambda i: f"apk-{i:03d}")
def test_apk_severity_injected_rules_detected(evaluation, index, severity):
    item = evaluation["per_apk"][index - 1]
    injected = [r for r in item["injected_rules"]
                if RULE_BY_ID[r].severity == severity]
    assert set(injected) <= set(item["detected_rules"])
    assert not [r for r in item["missed_rules"]
                if RULE_BY_ID[r].severity == severity]
    assert any(r.severity == severity for r in CATALOG)
