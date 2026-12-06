#!/usr/bin/env python3
"""Annotate an exported NetFlow CSV using the project's saved XGBoost lane model.

Run from the project root:
  python scripts/score_netflow_csv.py --data flows.csv
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from app.core.job_service import missing_columns_message, score_frame  # noqa: E402
from app.core.model_manifest import model_version_dir  # noqa: E402
from app.core.predictor import load_model, resolve_model_dir  # noqa: E402
from app.core.validator import validate  # noqa: E402
from app.lanes.netflow.adapters import to_canonical  # noqa: E402
from app.lanes.netflow.features import COMPATIBLE_FEATURE_SETS, build_features  # noqa: E402
from app.lanes.netflow.parser import read_raw  # noqa: E402
from app.lanes.netflow.train import canonical_labels, load_spec  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Score a NetFlow CSV with the saved lane model."
    )
    parser.add_argument(
        "--data",
        type=Path,
        required=True,
        help="NetFlow CSV in a supported exporter format.",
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
    data_path = args.data if args.data.is_absolute() else (Path.cwd() / args.data)
    if not data_path.is_file():
        raise FileNotFoundError(f"Input CSV not found: {data_path}")

    raw = read_raw(data_path, preserve_columns=True)
    converted, source_format = to_canonical(raw)
    spec = load_spec()
    validated = validate(converted, spec)
    if validated.status == "rejected":
        parser.exit(1, missing_columns_message(validated, spec) + "\n")

    feature_frame = build_features(validated.clean_df, spec)
    scored, compatibility = score_frame(
        feature_frame,
        "netflow",
        model_dir,
        shap_top_k=0,
        lane_feature_set=COMPATIBLE_FEATURE_SETS,
    )
    class_labels = load_model(model_dir).class_labels
    results = raw.loc[validated.clean_df.index].reset_index(drop=True)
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
    if output_path.resolve() == data_path.resolve():
        parser.error("Choose an output path different from the input CSV.")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    results.to_csv(output_path, index=False)

    print(f"Source format: {source_format}")
    print(f"Model: {compatibility['model']}")
    for reason in compatibility["reasons"]:
        print(f"Compatibility warning: {reason}")
    print(f"Rows scored: {len(results)}")
    print("Predicted class counts:")
    print(results["predicted_class"].value_counts().to_string())
    print(f"Predictions saved to: {output_path}")

    if {"label", "attack_type", "scenario"}.intersection(converted):
        actual = (
            canonical_labels(converted)
            .loc[validated.clean_df.index]
            .reset_index(drop=True)
        )
        known = actual.isin(class_labels)
        print(f"Mapped ground-truth labels: {int(known.sum())}/{len(actual)}")
        if known.any():
            from sklearn.metrics import classification_report, confusion_matrix

            truth, predicted = actual[known], results.loc[known, "predicted_class"]
            print("\nClassification report by native label")
            print(
                classification_report(
                    truth, predicted, labels=class_labels, zero_division=0
                )
            )
            print("Confusion matrix labels:", class_labels)
            print(confusion_matrix(truth, predicted, labels=class_labels))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
