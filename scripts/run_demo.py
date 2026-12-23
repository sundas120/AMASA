"""Generate the synthetic demo job + 4 PDF reports into sample_output/.

Usage: python scripts/run_demo.py
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from amasa.catalog import export_catalog_json          # noqa: E402
from amasa.correlation import correlation_statistics   # noqa: E402
from amasa.demo import build_demo_job                  # noqa: E402
from amasa.reports import generate_all_reports         # noqa: E402

if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    out = root / "sample_output"
    job = build_demo_job()
    written = generate_all_reports(job, out)
    export_catalog_json(root / "amasa" / "data" / "rules.json")
    (out / "demo_job.json").write_text(
        json.dumps(job.to_dict(), indent=2, sort_keys=True), encoding="utf-8")
    (out / "correlation_statistics.json").write_text(
        json.dumps(correlation_statistics(job), indent=2, sort_keys=True),
        encoding="utf-8")
    for name, path in written.items():
        print(f"{name}: {path} ({path.stat().st_size} bytes)")
    print("Synthetic demo only - not a real APK scan.")
