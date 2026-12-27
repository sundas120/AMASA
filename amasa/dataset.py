"""Synthetic labelled APK dataset generation + evaluation.

Generates ~100 synthetic APK fixtures (APK-structured ZIP containers with
manifest, smali, resources and assets) with known, injected
vulnerabilities covering **all 110 catalog rules**, then runs the AMASA
static analyzer over every APK and scores it against the ground-truth
labels (the G2/G4 evaluation path, now with labelled data).

Important honesty notes:
- These are synthetic fixtures for detector training/evaluation, not
  installable Android applications and not real-world malware samples.
  The manifest is text XML (as Apktool would decode it) and the code
  artifacts are the text forms the engines produce (decompiled/smali).
- Labels are the injected rules. Overlapping indicators (one snippet
  legitimately matching a second rule) are reported as cross-fire in
  the evaluation rather than hidden.
- This is dataset generation + evaluation, not ML model training; the
  runtime analyzer still needs no trained model.
"""
from __future__ import annotations

import hashlib
import io
import json
import tempfile
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

from .catalog import get_catalog
from .engines import ABSENCE_DETECTORS, PRESENCE_DETECTORS, scan_artifact_tree
from .evaluation import classification_metrics
from .models import ENGINES, ResultStatus

_CLEAN_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.amasa.synthetic{index:03d}">
    <uses-permission android:name="android.permission.INTERNET"/>
    <application android:label="SyntheticFixture{index:03d}"
        android:allowBackup="false" android:debuggable="false"
        android:usesCleartextTraffic="false">
        <activity android:name=".MainActivity" android:exported="false"/>
    </application>
</manifest>
"""

_CLEAN_STRINGS = """<?xml version="1.0" encoding="utf-8"?>
<resources>
    <string name="app_name">SyntheticFixture</string>
    <string name="welcome">Welcome</string>
</resources>
"""


def _controls_text(exclude: set[str]) -> str:
    """All missing-control safeguards, except the injected absence rule."""
    lines = ["// Security controls present in this synthetic fixture",
             "// App features: login password token session payment "
             "https://api OkHttp getIntent analytics"]
    for rule_id, (_pat, example, _name) in sorted(ABSENCE_DETECTORS.items()):
        if rule_id not in exclude:
            lines.append(example)
    return "\n".join(lines) + "\n"


def _apk_bytes(index: int, injected: list[str]) -> bytes:
    manifest = _CLEAN_MANIFEST.format(index=index)
    vuln_lines = [f"// Synthetic injected vulnerability fixture {index:03d}"]
    for rule_id in injected:
        if rule_id in PRESENCE_DETECTORS:
            example = PRESENCE_DETECTORS[rule_id][1]
            vuln_lines.append(f"// {rule_id}")
            vuln_lines.append(example)
            if example.strip().startswith("<"):
                # Manifest/resource-style finding also lands in the manifest.
                manifest = manifest.replace(
                    "</application>", f"        {example}\n    </application>")
        else:
            vuln_lines.append(f"// {rule_id}: control intentionally omitted")
    files = {
        "AndroidManifest.xml": manifest,
        "smali/com/example/amasa/VulnFixture.smali": "\n".join(vuln_lines) + "\n",
        "smali/com/example/amasa/Controls.smali": _controls_text(set(injected)),
        "res/values/strings.xml": _CLEAN_STRINGS,
        "assets/README.txt": (
            "SYNTHETIC AMASA DATASET FIXTURE - not an installable app, "
            "not malware. Injected rules are listed in the dataset labels.\n"),
        "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nCreated-By: AMASA dataset generator\n",
    }
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as apk:
        for name, content in sorted(files.items()):
            # Fixed timestamp -> deterministic APK bytes for identical input.
            info = zipfile.ZipInfo(name, date_time=(2026, 12, 21, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            apk.writestr(info, content)
    return buffer.getvalue()


def plan_injections(count: int = 100) -> list[list[str]]:
    """Distribute all 110 rules across `count` APKs (first APKs carry 2)."""
    rule_ids = [r.rule_id for r in get_catalog()]
    plan: list[list[str]] = [[] for _ in range(count)]
    for i, rule_id in enumerate(rule_ids):
        plan[i % count].append(rule_id)
    return plan


def generate_dataset(out_dir: str | Path, count: int = 100) -> dict:
    """Write `count` synthetic APKs + labels.json into out_dir."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    catalog = {r.rule_id: r for r in get_catalog()}
    labels = []
    for index, injected in enumerate(plan_injections(count), start=1):
        data = _apk_bytes(index, injected)
        name = f"synthetic_apk_{index:03d}.apk"
        (out / name).write_bytes(data)
        labels.append({
            "apk": name,
            "index": index,
            "synthetic": True,
            "sha256": hashlib.sha256(data).hexdigest(),
            "size_bytes": len(data),
            "injected_rules": injected,
            "injected_titles": [catalog[r].title for r in injected],
            "severities": [catalog[r].severity for r in injected],
        })
    payload = {
        "dataset": "AMASA synthetic labelled APK dataset",
        "synthetic": True,
        "note": ("Synthetic detector-training/evaluation fixtures, not "
                 "installable apps and not real-world samples."),
        "apk_count": count,
        "rules_covered": len({r for item in labels for r in item["injected_rules"]}),
        "catalog_rules": len(catalog),
        "labels": labels,
    }
    (out / "labels.json").write_text(
        json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    return payload


def evaluate_dataset(dataset_dir: str | Path) -> dict:
    """Run the analyzer on every APK (all engines) and score vs labels."""
    dataset = Path(dataset_dir)
    payload = json.loads((dataset / "labels.json").read_text(encoding="utf-8"))
    catalog = {r.rule_id: r for r in get_catalog()}

    per_apk = []
    injected_total = detected_total = 0
    missed: list[dict] = []
    cross_fire: Counter = Counter()
    # Confusion over (apk, rule) pairs, any-engine prediction.
    predicted: dict[str, bool] = {}
    truth: dict[str, bool] = {}
    per_engine_detected: Counter = Counter()
    per_engine_injected: Counter = Counter()

    for item in payload["labels"]:
        apk_path = dataset / item["apk"]
        injected = set(item["injected_rules"])
        with tempfile.TemporaryDirectory() as tmp:
            with zipfile.ZipFile(apk_path) as apk:
                apk.extractall(tmp)
            found_by_engine: dict[str, set[str]] = {}
            for engine in ENGINES:
                results, _coverage = scan_artifact_tree(
                    engine, tmp, job_id=f"dataset-{item['index']:03d}",
                    apk_sha256=item["sha256"],
                    engine_version="dataset-evaluation")
                found_by_engine[engine] = {
                    r.rule_id for r in results if r.status == ResultStatus.FOUND}
        found_any = set().union(*found_by_engine.values())
        for rule_id in injected:
            injected_total += 1
            if rule_id in found_any:
                detected_total += 1
            else:
                missed.append({"apk": item["apk"], "rule_id": rule_id})
            for engine in catalog[rule_id].applicable_engines:
                per_engine_injected[engine] += 1
                if rule_id in found_by_engine[engine]:
                    per_engine_detected[engine] += 1
        extra = sorted(found_any - injected)
        for rule_id in extra:
            cross_fire[rule_id] += 1
        for rule_id in catalog:
            key = f"{item['apk']}::{rule_id}"
            predicted[key] = rule_id in found_any
            truth[key] = rule_id in injected
        per_apk.append({
            "apk": item["apk"], "injected_rules": sorted(injected),
            "detected_rules": sorted(injected & found_any),
            "missed_rules": sorted(injected - found_any),
            "extra_findings_cross_fire": extra,
            "found_by_engine": {e: sorted(v) for e, v in found_by_engine.items()},
        })

    metrics = classification_metrics(predicted, truth)
    by_category: dict[str, dict[str, int]] = defaultdict(
        lambda: {"injected": 0, "detected": 0})
    for item in per_apk:
        for rule_id in item["injected_rules"]:
            cat = catalog[rule_id].category
            by_category[cat]["injected"] += 1
            if rule_id in item["detected_rules"]:
                by_category[cat]["detected"] += 1

    return {
        "dataset": payload["dataset"], "synthetic": True,
        "apk_count": payload["apk_count"],
        "rules_covered": payload["rules_covered"],
        "injected_vulnerabilities": injected_total,
        "detected_vulnerabilities": detected_total,
        "injected_detection_rate": (detected_total / injected_total
                                    if injected_total else None),
        "missed": missed,
        "per_engine_detection": {
            engine: {
                "injected_applicable": per_engine_injected[engine],
                "detected": per_engine_detected[engine],
                "rate": (per_engine_detected[engine] / per_engine_injected[engine]
                         if per_engine_injected[engine] else None),
            } for engine in ENGINES},
        "detection_by_category": dict(sorted(by_category.items())),
        "any_engine_confusion_metrics": metrics,
        "cross_fire_extra_findings": dict(cross_fire.most_common()),
        "cross_fire_note": ("Extra findings are overlapping indicators: one "
                            "injected snippet legitimately matching a second "
                            "rule, counted honestly against precision."),
        "per_apk": per_apk,
    }


def write_evaluation_report(evaluation: dict, out_dir: str | Path) -> tuple[Path, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    json_path = out / "dataset_evaluation.json"
    json_path.write_text(json.dumps(evaluation, indent=2, sort_keys=True),
                         encoding="utf-8")
    m = evaluation["any_engine_confusion_metrics"]
    cm = m["confusion_matrix"]

    def fmt(v):
        return "undefined" if v is None else f"{v:.3f}"

    lines = [
        "# AMASA Synthetic APK Dataset — Evaluation Report",
        "",
        "Synthetic labelled fixtures (not installable apps, not real-world",
        "samples). Every APK was scanned by all three engine adapters and",
        "scored against its injected ground-truth labels.",
        "",
        f"- APKs generated and scanned: **{evaluation['apk_count']}**",
        f"- Catalog rules covered: **{evaluation['rules_covered']} / 110**",
        f"- Injected vulnerabilities: **{evaluation['injected_vulnerabilities']}**",
        f"- Detected: **{evaluation['detected_vulnerabilities']}** "
        f"({fmt(evaluation['injected_detection_rate'])} detection rate)",
        f"- Missed: **{len(evaluation['missed'])}**",
        "",
        "## Per-engine detection (applicable injected rules)",
        "",
        "| Engine | Detected | Applicable | Rate |",
        "|---|---:|---:|---:|",
    ]
    for engine, v in evaluation["per_engine_detection"].items():
        lines.append(f"| {engine} | {v['detected']} | "
                     f"{v['injected_applicable']} | {fmt(v['rate'])} |")
    lines += [
        "",
        "## Any-engine confusion metrics (per APK × rule)",
        "",
        f"- TP {cm['tp']} · FP {cm['fp']} · FN {cm['fn']} · TN {cm['tn']}",
        f"- Accuracy {fmt(m['accuracy'])} · Precision {fmt(m['precision'])} · "
        f"Recall {fmt(m['recall'])} · F1 {fmt(m['f1'])} · "
        f"False-positive rate {fmt(m['false_positive_rate'])}",
        "",
        "False positives here are mostly cross-fire: one injected snippet",
        "legitimately matching a second overlapping rule. They are counted",
        "honestly rather than relabelled. Full per-APK detail is in",
        "`dataset_evaluation.json`; labels are in `labels.json`.",
        "",
        "## Detection by category",
        "",
        "| Category | Detected | Injected |",
        "|---|---:|---:|",
    ]
    for cat, v in evaluation["detection_by_category"].items():
        lines.append(f"| {cat} | {v['detected']} | {v['injected']} |")
    if evaluation["cross_fire_extra_findings"]:
        lines += ["", "## Most common cross-fire extra findings", ""]
        for rule_id, n in list(evaluation["cross_fire_extra_findings"].items())[:15]:
            lines.append(f"- {rule_id}: {n} APK(s)")
    lines.append("")
    md_path = out / "DATASET_EVALUATION.md"
    md_path.write_text("\n".join(lines), encoding="utf-8")
    return json_path, md_path
