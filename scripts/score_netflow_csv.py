#!/usr/bin/env python3
"""Score a canonical NetFlow CSV using the project's saved XGBoost lane model.

Run from the project root:
  python scripts/score_netflow_csv.py --data flows.csv
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import pandas as pd
import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from app.core.lane_spec import LaneSpec  # noqa: E402
from app.core.model_manifest import model_version_dir  # noqa: E402
from app.core.predictor import load_model, predict, resolve_model_dir  # noqa: E402
from app.core.validator import validate  # noqa: E402
from app.lanes.netflow.features import build_features  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Score a NetFlow CSV with the saved lane model."
    )
    parser.add_argument(
        "--data", type=Path, required=True, help="Canonical NetFlow CSV to score."
    )
    parser.add_argument(
        "--version",
        help="Local artifact version. Defaults to the active registry version.",
    )
    parser.add_argument(
        "--output", type=Path, default=None, help="Output prediction CSV path."
    )
    args = parser.parse_args()

    if args.version:
        model_dir = model_version_dir(PROJECT_ROOT / "models", "netflow", args.version)
    else:
        from app.db.repositories.model_versions import get_active_model_per_lane
        from app.db.session import SessionLocal

        with SessionLocal() as session:
            active = get_active_model_per_lane(session).get("netflow")
            if active is None:
                parser.error("NetFlow has no active model. Supply a local --version.")
            model_dir = resolve_model_dir(active.model_path)
    required_artifacts = [
        "model.json",
        "feature_list.json",
        "class_labels.json",
        "train_stats.json",
    ]
    missing = [name for name in required_artifacts if not (model_dir / name).is_file()]
    if missing:
        raise FileNotFoundError(f"Missing model artifacts in {model_dir}: {missing}")

    data_path = args.data if args.data.is_absolute() else (Path.cwd() / args.data)
    if not data_path.is_file():
        raise FileNotFoundError(f"Input CSV not found: {data_path}")

    raw = pd.read_csv(data_path)
    spec_data = yaml.safe_load(
        (PROJECT_ROOT / "app/lanes/netflow/spec.yaml").read_text(encoding="utf-8")
    )
    spec = LaneSpec(**spec_data)
    validated = validate(raw, spec)
    if validated.status == "rejected":
        raise ValueError(
            f"CSV rejected; missing required columns: {validated.missing_required}"
        )

    feature_frame = build_features(validated.clean_df, spec)
    model = load_model(model_dir)
    scored = predict(model, feature_frame.X, shap_top_k=0)
    class_labels = model.class_labels
    results = raw.copy().reset_index(drop=True)
    results[["predicted_class", "confidence"]] = scored[
        ["predicted_class", "confidence"]
    ]
    for label in class_labels:
        safe_label = "".join(ch.lower() if ch.isalnum() else "_" for ch in label).strip(
            "_"
        )
        results[f"probability_{safe_label}"] = scored["class_probabilities"].str[label]

    output_path = args.output
    if output_path is None:
        output_path = PROJECT_ROOT / "outputs" / f"{data_path.stem}_predictions.csv"
    elif not output_path.is_absolute():
        output_path = Path.cwd() / output_path
    output_path.parent.mkdir(parents=True, exist_ok=True)
    results.to_csv(output_path, index=False)

    print(f"Rows scored: {len(results)}")
    print("Predicted class counts:")
    print(results["predicted_class"].value_counts().to_string())
    print(f"Predictions saved to: {output_path}")

    if "label" in raw.columns:
        known_actual = raw["label"].astype(str).str.strip()
        if known_actual.nunique() < 2:
            print("Only one ground-truth class is present in this capture.")
        else:
            from sklearn.metrics import classification_report, confusion_matrix

            print("\nClassification report by native label")
            print(
                classification_report(
                    known_actual, results["predicted_class"], zero_division=0
                )
            )
            print("Confusion matrix labels:", class_labels)
            print(
                confusion_matrix(
                    known_actual, results["predicted_class"], labels=class_labels
                )
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
