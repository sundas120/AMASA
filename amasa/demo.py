"""Deterministic synthetic demo job (fixtures, not a real APK scan).

Used by the dashboard demo, the sample PDFs and the test-suite. Every
surface that renders this job labels it SYNTHETIC.
"""
from __future__ import annotations

import hashlib

from .catalog import get_catalog
from .models import ENGINES, EngineResult, Evidence, Job, ResultStatus

DEMO_JOB_ID = "demo-synthetic-001"
_LOCATION_BY_CATEGORY = {
    "STORAGE": "LocalStorageManager.java", "CRYPTO": "CryptoManager.java",
    "AUTH": "AuthRepository.java", "NETWORK": "NetworkClient.kt",
    "PLATFORM": "AndroidManifest.xml", "CODE": "DataAccessLayer.java",
    "RESILIENCE": "SecurityChecks.java", "PRIVACY": "AnalyticsManager.java",
}
_ENGINE_VERSIONS = {"jadx": "1.5.0 (synthetic fixture)",
                    "apktool": "2.9.3 (synthetic fixture)",
                    "androguard": "4.1.2 (synthetic fixture)"}
_ENGINE_DURATIONS = {"jadx": 42.6, "apktool": 18.3, "androguard": 11.9}


def build_demo_job() -> Job:
    catalog = get_catalog()
    apk_sha = hashlib.sha256(b"AMASA synthetic demo APK fixture v1").hexdigest()
    job = Job(
        job_id=DEMO_JOB_ID,
        apk_name="synthetic_demo_banking_v4.5.2_release.apk",
        apk_sha256=apk_sha,
        package="com.example.amasa.demo",
        apk_size_mb=48.2,
        android_api="Android 14 (API 34)",
        created_at="2026-12-21T00:00:00+00:00",
        status="completed",
        synthetic=True,
        engine_versions=dict(_ENGINE_VERSIONS),
        engine_durations=dict(_ENGINE_DURATIONS),
        artifact_coverage={
            "jadx": {"decompiled_sources": "available (synthetic)", "classes": 1240,
                     "manifest": "available"},
            "apktool": {"smali": "available (synthetic)", "resources": "available",
                        "manifest": "available"},
            "androguard": {"dex_analysis": "available (synthetic)",
                           "permissions": 18, "components": 47},
        },
        raw_outputs={"note": "Synthetic fixture; original engine outputs would be "
                             "preserved here for real jobs."},
    )

    for idx, rule in enumerate(catalog):
        pattern = idx % 25
        for engine in ENGINES:
            base = dict(job_id=job.job_id, apk_sha256=apk_sha, engine=engine,
                        engine_version=_ENGINE_VERSIONS[engine], rule_id=rule.rule_id,
                        artifact_location=f"synthetic/{engine}",
                        timestamp="2026-12-21T00:00:00+00:00",
                        duration_seconds=_ENGINE_DURATIONS[engine])
            if engine not in rule.applicable_engines:
                job.results.append(EngineResult(
                    status=ResultStatus.NOT_APPLICABLE, **base))
                continue
            found = (
                pattern == 0
                or (pattern == 1 and engine in ("jadx", "androguard"))
                or (pattern == 2 and engine == "jadx")
                or (pattern == 3 and engine in ("apktool", "androguard"))
            )
            if pattern == 8 and engine == "jadx":
                job.results.append(EngineResult(
                    status=ResultStatus.INCONCLUSIVE,
                    error="Decompiled code was ambiguous for this rule (synthetic).",
                    **base))
            elif pattern == 9 and engine == "apktool":
                job.results.append(EngineResult(
                    status=ResultStatus.NOT_EVALUATED,
                    error="No Apktool detector for this rule yet (synthetic).", **base))
            elif found:
                location = _LOCATION_BY_CATEGORY[rule.category]
                # Every 20th rule: Apktool points elsewhere -> ambiguous match.
                if idx % 20 == 0 and engine == "apktool":
                    location = "res/values/strings.xml"
                excerpt = f"Indicator for {rule.title} (synthetic excerpt)"
                if rule.rule_id == "AMASA-NETWORK-014":
                    excerpt = 'api_key = "AIzaSySYNTHETICDEMOKEY000000000000"  # synthetic'
                job.results.append(EngineResult(
                    status=ResultStatus.FOUND,
                    evidence=[Evidence(
                        reference=f"{location}:{(idx * 7) % 180 + 12}",
                        location=location, excerpt=excerpt, kind="observed")],
                    confidence=0.82,
                    explanation=f"{engine} reported an indicator matching "
                                f"'{rule.title}' (synthetic fixture).",
                    **base))
            else:
                job.results.append(EngineResult(
                    status=ResultStatus.NOT_FOUND, **base))
    return job


# Synthetic build trend for the dashboard chart (labelled as demo data in UI).
DEMO_TREND = [
    {"build": "v4.1.0", "findings": 92}, {"build": "v4.2.0", "findings": 78},
    {"build": "v4.3.0", "findings": 64}, {"build": "v4.4.0", "findings": 51},
    {"build": "v4.5.1", "findings": 39}, {"build": "v4.5.2", "findings": 31},
]
DEMO_COMPONENTS = {"Activities": 24, "Services": 12, "Receivers": 8, "Providers": 3}
DEMO_PERMISSIONS = [
    {"name": "READ_SMS", "risk": "CRITICAL", "level": 95},
    {"name": "ACCESS_FINE_LOCATION", "risk": "HIGH", "level": 80},
    {"name": "RECORD_AUDIO", "risk": "HIGH", "level": 75},
    {"name": "WRITE_EXTERNAL_STORAGE", "risk": "HIGH", "level": 70},
]
