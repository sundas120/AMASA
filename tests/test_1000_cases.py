"""~1,000-case parametrized test suite for AMASA.

Breakdown (each parametrized case is an individual pytest test):
- 100 APKs: injected vulnerabilities detected
- 100 APKs: label/hash integrity
- 100 APKs: APK container structure
- 300 APK x engine scans: applicable injected rules detected per engine
- 110 rules: covered by the dataset and detected
- 110 rules: detector example matches its pattern
- 330 rule x engine pairs: active detector / correct applicability status
Total: 1,150 cases in this file (plus the core suite in test_amasa.py).

The dataset is generated and evaluated once (module-scoped fixtures);
each case then asserts its own slice of the real scan results. The
underlying scan work is 100 APKs x 110 rules x 3 engines = 33,000 rule
evaluations.
"""
from __future__ import annotations

import hashlib
import re
import zipfile

import pytest

from amasa.catalog import get_catalog
from amasa.dataset import evaluate_dataset, generate_dataset
from amasa.engines import (ABSENCE_DETECTORS, ALL_DETECTORS,
                           PRESENCE_DETECTORS, scan_artifact_tree)
from amasa.models import ENGINES, ResultStatus

CATALOG = get_catalog()
RULE_IDS = [r.rule_id for r in CATALOG]
RULE_BY_ID = {r.rule_id: r for r in CATALOG}
APK_INDEXES = list(range(1, 101))
SHA = hashlib.sha256(b"clean-fixture").hexdigest()


@pytest.fixture(scope="module")
def dataset(tmp_path_factory):
    out = tmp_path_factory.mktemp("amasa-dataset")
    payload = generate_dataset(out, count=100)
    return out, payload


@pytest.fixture(scope="module")
def evaluation(dataset):
    out, _payload = dataset
    return evaluate_dataset(out)


@pytest.fixture(scope="module")
def clean_scans(tmp_path_factory):
    """One clean-artifact scan per engine (all controls present)."""
    root = tmp_path_factory.mktemp("clean")
    controls = "\n".join(ex for _p, ex, _n in ABSENCE_DETECTORS.values())
    (root / "Clean.java").write_text(
        "class Clean { String password; String token; void login() {} "
        "// https://api OkHttp getIntent analytics }\n" + controls,
        encoding="utf-8")
    scans = {}
    for engine in ENGINES:
        results, _cov = scan_artifact_tree(
            engine, root, job_id="clean-fixture-001", apk_sha256=SHA)
        scans[engine] = {r.rule_id: r for r in results}
    return scans


# ------------------------------------------------------------- 100 APK cases
@pytest.mark.parametrize("index", APK_INDEXES, ids=lambda i: f"apk-{i:03d}")
def test_apk_injected_vulnerabilities_detected(evaluation, index):
    item = evaluation["per_apk"][index - 1]
    assert item["missed_rules"] == []
    assert set(item["detected_rules"]) == set(item["injected_rules"])


@pytest.mark.parametrize("index", APK_INDEXES, ids=lambda i: f"apk-{i:03d}")
def test_apk_label_and_hash_integrity(dataset, index):
    out, payload = dataset
    label = payload["labels"][index - 1]
    data = (out / label["apk"]).read_bytes()
    assert hashlib.sha256(data).hexdigest() == label["sha256"]
    assert len(data) == label["size_bytes"]
    assert label["injected_rules"]
    assert all(r in RULE_BY_ID for r in label["injected_rules"])


@pytest.mark.parametrize("index", APK_INDEXES, ids=lambda i: f"apk-{i:03d}")
def test_apk_container_structure(dataset, index):
    out, payload = dataset
    label = payload["labels"][index - 1]
    with zipfile.ZipFile(out / label["apk"]) as apk:
        names = set(apk.namelist())
        assert apk.testzip() is None
    assert "AndroidManifest.xml" in names
    assert any(n.endswith(".smali") for n in names)
    assert "res/values/strings.xml" in names


# ------------------------------------------------- 300 APK x engine cases
@pytest.mark.parametrize("engine", ENGINES)
@pytest.mark.parametrize("index", APK_INDEXES, ids=lambda i: f"apk-{i:03d}")
def test_apk_engine_scan_detects_applicable_injected(evaluation, index, engine):
    item = evaluation["per_apk"][index - 1]
    found = set(item["found_by_engine"][engine])
    for rule_id in item["injected_rules"]:
        if engine in RULE_BY_ID[rule_id].applicable_engines:
            assert rule_id in found, f"{engine} missed {rule_id} in {item['apk']}"


# ------------------------------------------------------------- 110 rule cases
@pytest.mark.parametrize("rule_id", RULE_IDS)
def test_rule_covered_and_detected_in_dataset(evaluation, rule_id):
    assert any(rule_id in item["injected_rules"] for item in evaluation["per_apk"])
    assert any(rule_id in item["detected_rules"] for item in evaluation["per_apk"])


@pytest.mark.parametrize("rule_id", RULE_IDS)
def test_rule_detector_example_matches(rule_id):
    assert rule_id in ALL_DETECTORS
    if rule_id in PRESENCE_DETECTORS:
        pattern, example = PRESENCE_DETECTORS[rule_id]
    else:
        pattern, example, _name = ABSENCE_DETECTORS[rule_id]
    assert re.search(pattern, example), f"{rule_id} example does not match"


# ---------------------------------------------- 330 rule x engine cases
@pytest.mark.parametrize("engine", ENGINES)
@pytest.mark.parametrize("rule_id", RULE_IDS)
def test_rule_engine_active_and_applicability(clean_scans, rule_id, engine):
    result = clean_scans[engine][rule_id]
    if engine in RULE_BY_ID[rule_id].applicable_engines:
        # Actively evaluated on a clean artifact: presence rules clear,
        # missing-control rules clear because every control is present.
        assert result.status == ResultStatus.NOT_FOUND
    else:
        assert result.status == ResultStatus.NOT_APPLICABLE
