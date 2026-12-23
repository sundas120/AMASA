"""Generate 100 synthetic labelled APKs and run AMASA on every one.

Usage: python scripts/generate_and_test_dataset.py [count]
Writes dataset/ (APKs + labels.json + evaluation report).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from amasa.dataset import (evaluate_dataset, generate_dataset,  # noqa: E402
                           write_evaluation_report)

if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 100
    out = root / "dataset"
    payload = generate_dataset(out, count=count)
    print(f"Generated {payload['apk_count']} synthetic APKs covering "
          f"{payload['rules_covered']} rules -> {out}")
    evaluation = evaluate_dataset(out)
    write_evaluation_report(evaluation, out)
    m = evaluation["any_engine_confusion_metrics"]
    print(f"Injected: {evaluation['injected_vulnerabilities']}  "
          f"Detected: {evaluation['detected_vulnerabilities']}  "
          f"Missed: {len(evaluation['missed'])}")
    print(f"Detection rate: {evaluation['injected_detection_rate']:.3f}  "
          f"Precision: {m['precision']:.3f}  Recall: {m['recall']:.3f}  "
          f"F1: {m['f1']:.3f}  FPR: {m['false_positive_rate']:.4f}")
    for engine, v in evaluation["per_engine_detection"].items():
        print(f"  {engine}: {v['detected']}/{v['injected_applicable']} "
              f"({v['rate']:.3f})")
    print("Report: dataset/DATASET_EVALUATION.md")
