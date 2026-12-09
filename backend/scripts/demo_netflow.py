"""Verify frozen NetFlow predictions against the version's recorded evaluation."""

import argparse
import json
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.config import PROJECT_DIR, settings
from app.core.model_manifest import model_version_dir
from app.core.predictor import check_feature_set, load_artifact, predict
from app.lanes.netflow.features import COMPATIBLE_FEATURE_SETS
from app.lanes.netflow.iot23 import MANIFEST, load_captures, sources
from app.lanes.netflow.relearning import file_digest


def run(version):
    if Path(version).name != version or version in {"", ".", ".."}:
        raise ValueError("Use a single version name")
    model = load_artifact(model_version_dir(settings.models_path, "netflow", version))
    check_feature_set(model, COMPATIBLE_FEATURE_SETS)
    report = json.loads(
        (PROJECT_DIR / "outputs/evaluation" / version / "results.json").read_text()
    )
    for key, path in (
        ("model_sha256", model.model_dir / "model.json"),
        ("manifest_sha256", model.model_dir / "manifest.json"),
    ):
        if file_digest(path) != report[key]:
            raise ValueError(f"Frozen artifact changed: {path.name}")
    if "capture_digests" in report:
        available = {entry["capture"]: entry["sha256"] for entry in sources()}
        if any(available.get(k) != v for k, v in report["capture_digests"].items()):
            raise ValueError("A source capture differs from the frozen evaluation")
    elif file_digest(MANIFEST) != report["sources_sha256"]:
        raise ValueError("The original capture manifest has changed")
    print(
        f"Candidate {model.manifest.version} | "
        f"attack threshold {model.manifest.attack_threshold}"
    )
    print("Capture     Rows   Binary accuracy    Attacks caught     False alarms")
    captures = {
        name: data
        for role in ("regression", "followup", "final")
        for name, data in load_captures(role, names=report["captures"]).items()
    }
    for name, (matrix, truth, _) in captures.items():
        predicted = predict(model, matrix, shap_top_k=0)
        alerts = predicted.predicted_class.ne("BENIGN").to_numpy()
        actual = truth.ne("BENIGN").to_numpy()
        counts = {
            "tp": int(sum(alerts & actual)),
            "fp": int(sum(alerts & ~actual)),
            "tn": int(sum(~alerts & ~actual)),
            "fn": int(sum(~alerts & actual)),
        }
        saved = report["captures"][name]["candidate"]
        if any(saved[key] != value for key, value in counts.items()):
            raise ValueError(f"Rehearsal differs from the frozen evaluation on {name}")
        caught = f"{counts['tp']}/{actual.sum()}" if actual.any() else "no attacks"
        false = (
            f"{counts['fp']}/{(~actual).sum()}"
            if (~actual).any()
            else "no benign flows"
        )
        print(
            f"{name:<8}{len(matrix):>8,}{np.mean(alerts == actual):>17.2%}"
            f"{caught:>17}{false:>17}"
        )
    print(
        f"Release criteria failed: {len(report['failed_release_checks'])}. "
        f"Deployed version during evaluation: {report['active']}."
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    run(parser.parse_args().version)
