"""Train or evaluate one cloud model without writing to the application database."""

import argparse
import hashlib
from dataclasses import dataclass, replace
from pathlib import Path

import pandas as pd

from app.core.contracts import FeatureFrame
from app.core.discovery import discover_lanes
from app.core.job_service import missing_columns_message, score_frame
from app.core.lane_spec import LaneSpec
from app.core.model_manifest import model_version_dir
from app.core.taxonomy import load_taxonomy_yaml
from app.core.training import PROJECT_DIR, classification_metrics, train_and_save
from app.core.validator import validate
from app.lanes.cloud_entity.features import (
    COMPACT_COLUMNS,
    COMPACT_FEATURE_SET,
    COMPATIBLE_FEATURE_SETS,
    FEATURE_SET_VERSION,
    FOCUSED_FEATURE_SET,
    HISTORY,
    INVENTORY_COLUMNS,
    INVENTORY_FEATURE_SET,
    KEYS,
    PAIRED_COLUMNS,
    PAIRED_FEATURE_SET,
    RESOURCE_MODEL_COLUMNS,
    STANDARD_COLUMNS,
    prepare_events,
    window_features,
)
from app.lanes.cloud_entity.parser import parse
from app.lanes.cloud_entity.recordings import (
    SHA256,
    open_archive,
    recordings,
    training_windows,
)

LANE = "cloud_entity"
DEFAULT_VERSION = "1.2.0"
# Scenario membership is weaker supervision than a directly labeled event.
SCENARIO_WEIGHT = 0.5
# A single request provides weak evidence about the intent of an entire trace.
INVENTORY_WEIGHT = 0.05
# Lab setup and teardown can be identical in both attack and control runs.
AMBIGUOUS_SCENARIO_WEIGHT = 0.75 * SCENARIO_WEIGHT
# Small numbers of independent lab scenarios limit reliable interactions.
FAMILY_TREE_DEPTH = 3


@dataclass(frozen=True)
class Capture:
    frame: FeatureFrame
    ids: set[str]
    weights: pd.Series
    digest: str
    mixed_family_windows: int

    def check_disjoint(self, other: "Capture") -> None:
        if self.ids & other.ids:
            raise ValueError("Captures share event IDs")
        keys = ["entity_value", "window_start"]
        if not self.frame.meta.merge(other.frame.meta, on=keys, how="inner").empty:
            raise ValueError("Captures share principal windows")


def read_capture(path: Path) -> Capture:
    digest = _digest(path)
    spec = discover_lanes()[LANE]
    data = _labeled_events(path, spec)
    frame = window_features(data, spec)
    # One labeled event in a busy background window gives weak supervision.
    # Only training consumes these weights. Evaluation counts every window.
    fraction = data.assign(attack=data.label.ne("BENIGN")).groupby(KEYS).attack.mean()
    weights = fraction.mask(fraction.eq(0), 1.0).reset_index(drop=True)
    if digest != _digest(path):
        raise ValueError("Cloud recording changed while reading")
    family_counts = data.loc[data.label.ne("BENIGN")].groupby(KEYS).label.nunique()
    return Capture(
        frame,
        set(data.event_id.dropna()),
        weights,
        digest,
        int(family_counts.gt(1).sum()),
    )


def _labeled_events(path: Path, spec: LaneSpec) -> pd.DataFrame:
    result = validate(parse(path, path.suffix.lower()[1:]), spec)
    if result.status == "rejected":
        raise ValueError(missing_columns_message(result, spec))
    if result.rows_valid != len(result.clean_df) or result.rows_rejected:
        raise ValueError("Labeled cloud captures require every event to be valid")
    data = prepare_events(result.clean_df)
    allowed = load_taxonomy_yaml(LANE)["classes"]
    data["label"] = data.label.astype("string").str.strip()
    if not data.label.isin(allowed).all():
        raise ValueError(f"Every event needs a label from {sorted(allowed)}")
    ids = data.event_id.dropna()
    if ids.duplicated().any():
        raise ValueError(f"Repeated event ID in {path.name}")
    return data


def _inventory_views(
    path: Path, source: Capture, benchmark: Capture, *, all_families: bool = False
) -> tuple[FeatureFrame, str]:
    """Pair homogeneous inventory windows with sparse first-request views."""
    spec = discover_lanes()[LANE]
    digest = _digest(path)
    events = _labeled_events(path, spec)
    if digest != _digest(path) or events.event_id.isna().any():
        raise ValueError("Inventory replay needs stable, identified events")
    for known in (source, benchmark):
        if (
            events.event_id.isin(known.ids).any()
            or events.principal_name.isin(known.frame.meta.entity_value).any()
        ):
            raise ValueError("Inventory replay overlaps a reference capture")
    only = (
        events.label.eq("Discovery").groupby([events[k] for k in KEYS]).transform("all")
    )
    if not only.any():
        raise ValueError("Inventory replay needs Discovery windows")
    eligible = only
    # This view simulates an exporter with only mandatory columns and no history.
    first = events.loc[only].drop_duplicates(KEYS)[
        ["timestamp", "principal_name", "action", "label"]
    ]
    isolated = prepare_events(validate(first, spec).clean_df)
    sparse = window_features(isolated, spec, isolated=True)
    if all_families:
        # Preserve entire non-inventory windows. A single request can be a
        # routine prelude to a sensitive operation much later in the window.
        homogeneous = (
            events.label.groupby([events[k] for k in KEYS]).transform("nunique").eq(1)
        )
        extra = homogeneous & ~only & events.label.ne("BENIGN")
        if not extra.any():
            raise ValueError("Family replay needs additional labeled attack windows")
        eligible = only | extra
    # Compute history before filtering so earlier activity is visible regardless
    # of its label, just as it is during scoring.
    capture = window_features(events, spec)
    keep = eligible.groupby([events[k] for k in KEYS]).all().to_numpy()
    full = FeatureFrame(
        X=capture.X.loc[keep].reset_index(drop=True),
        meta=capture.meta.loc[keep].reset_index(drop=True),
        y=capture.y.loc[keep].reset_index(drop=True),
    )
    return _join_frames(full, sparse), digest


def _join_frames(left: FeatureFrame, right: FeatureFrame) -> FeatureFrame:
    return FeatureFrame(
        X=pd.concat([left.X, right.X], ignore_index=True),
        meta=pd.concat([left.meta, right.meta], ignore_index=True),
        y=pd.concat([left.y, right.y], ignore_index=True),
    )


def labeled_capture(path: Path) -> tuple[FeatureFrame, set[str]]:
    capture = read_capture(path)
    return capture.frame, capture.ids


def _digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _with_trials(
    source: Capture, archive_path: Path | None, *, adjust_weak_labels: bool = False
) -> tuple[FeatureFrame, pd.Series, pd.Series]:
    with open_archive(archive_path) as archive:
        raw, _ = recordings(archive)
    extra, scenarios = training_windows(raw, discover_lanes()[LANE])
    base = source.frame
    combined = _join_frames(base, extra)
    groups = pd.concat(
        ["principal-" + base.meta.entity_value, "scenario-" + scenarios],
        ignore_index=True,
    )
    lab_weights = pd.Series(SCENARIO_WEIGHT, index=extra.X.index)
    if adjust_weak_labels:
        ambiguous = extra.y.ne("BENIGN") & extra.X.audit_path.eq(0)
        lab_weights.loc[ambiguous] = AMBIGUOUS_SCENARIO_WEIGHT
    weights = pd.concat([source.weights, lab_weights], ignore_index=True)
    return combined, groups, weights


def train(
    data: Path,
    holdout: Path,
    version: str,
    models_dir: Path = PROJECT_DIR / "models",
    *,
    compact: bool = False,
    paired: bool = False,
    archive_path: Path | None = None,
    inventory: Path | None = None,
    all_families: bool = False,
) -> dict:
    if all_families and not inventory:
        raise ValueError("Family replay requires an inventory capture")
    if (compact and paired) or ((archive_path or inventory) and not paired):
        raise ValueError("Paired training requires its own feature set and archive")
    source = read_capture(data)
    benchmark = read_capture(holdout)
    source.check_disjoint(benchmark)
    training, test = source.frame, benchmark.frame
    families = set(load_taxonomy_yaml(LANE)["classes"])
    if set(training.y) != families:
        raise ValueError("Training must cover all cloud families including BENIGN")
    if "BENIGN" not in set(test.y) or test.y.nunique() < 2:
        raise ValueError("Holdout needs benign and attack windows")
    principals = training.meta.entity_value
    if principals.nunique() < 2 or training.y.value_counts().min() < 2:
        raise ValueError("Need multiple principals and at least two windows per class")
    groups, weights = principals, source.weights
    columns = COMPACT_COLUMNS if compact else STANDARD_COLUMNS
    feature_set = COMPACT_FEATURE_SET if compact else FEATURE_SET_VERSION
    notes = [
        f"Holdout {holdout.name} sha256={benchmark.digest}",
        "Mixed attack training windows weighted by attack event fraction.",
        f"Earlier principal windows from the same file only, lookback {HISTORY}.",
        "Original windows grouped by principal. Attack labels outrank background.",
        "Rare classes require independent verification before deployment.",
    ]
    if paired:
        training, groups, weights = _with_trials(
            source, archive_path, adjust_weak_labels=all_families
        )
        columns, feature_set = PAIRED_COLUMNS, PAIRED_FEATURE_SET
        notes.extend(
            [
                f"Supplementary AWS lab recordings sha256={SHA256}",
                f"{len(training.X) - len(principals)} lab windows grouped by scenario, "
                f"weight {SCENARIO_WEIGHT}. Excluded clean exports, every fifth trial "
                "starting at zero and overlapping training pairs.",
            ]
        )
    reference_rows = None
    if inventory:
        views, digest = _inventory_views(
            inventory, source, benchmark, all_families=all_families
        )
        sparse_count = int(views.y.eq("Discovery").sum()) // 2
        training = _join_frames(training, views)
        groups = pd.concat(
            [groups, "replay-" + views.meta.entity_value], ignore_index=True
        )
        replay_weights = pd.Series(INVENTORY_WEIGHT, index=views.X.index)
        replay_weights.loc[views.y.ne("Discovery")] = SCENARIO_WEIGHT
        weights = pd.concat([weights, replay_weights], ignore_index=True)
        reference_rows = training.X.index < len(training.X) - sparse_count
        columns = [*PAIRED_COLUMNS, *INVENTORY_COLUMNS]
        feature_set = INVENTORY_FEATURE_SET
        notes.extend(
            [
                f"Inventory replay sha256={digest}",
                f"{len(views.X) - sparse_count} complete windows plus "
                f"{sparse_count} Discovery first-event views, "
                f"Discovery weight {INVENTORY_WEIGHT}, other replay families "
                f"{SCENARIO_WEIGHT}. All views grouped by principal.",
            ]
        )
    if all_families:
        columns = RESOURCE_MODEL_COLUMNS
        feature_set = FOCUSED_FEATURE_SET
        notes.append(
            f"Override weak lab attack weight to {AMBIGUOUS_SCENARIO_WEIGHT} when "
            "no sensitive operation path is present. "
            "Grouped validation includes augmented Discovery views. "
            "Pool sustained provisioning failures with recovery risk and "
            "successful inventory-to-read sequences with outbound operations. "
            "Use focused access and enumeration evidence in mixed object workloads. "
            "Retain the broad audit path for weak-label weighting."
        )
    return train_and_save(
        replace(training, X=training.X[columns]),
        lane_id=LANE,
        version=version,
        models_dir=models_dir,
        sample_weight=weights.to_numpy(),
        reference_rows=reference_rows,
        groups=groups.to_numpy(),
        cv_folds=min(5, groups.nunique()),
        max_depth=FAMILY_TREE_DEPTH if all_families else None,
        eval_frame=test,
        eval_description="Separate capture, disjoint 15-minute principal windows",
        data_source=f"{data.name} sha256={source.digest}",
        feature_set_version=feature_set,
        notes=notes,
    )["metrics"]


def evaluate(data: Path, version: str) -> dict:
    frame, _ = labeled_capture(data)
    return score_capture(frame, version)


def score_capture(
    frame: FeatureFrame,
    version: str,
    models_dir: Path = PROJECT_DIR / "models",
    *,
    by_history: bool = False,
) -> dict:
    predictions, _ = score_frame(
        frame,
        LANE,
        model_version_dir(models_dir, LANE, version),
        lane_feature_set=COMPATIBLE_FEATURE_SETS,
        shap_top_k=0,
    )
    classes = list(predictions.class_probabilities.iloc[0])
    if not frame.y.isin(classes).all():
        raise ValueError("Evaluation labels outside trained classes")
    index = {label: i for i, label in enumerate(classes)}
    actual = frame.y.map(index).to_numpy()
    predicted = predictions.predicted_class.map(index).to_numpy()
    metrics = classification_metrics(actual, predicted, classes)
    if by_history:
        available = frame.X.prior_event_count.gt(0).to_numpy()
        metrics["by_history"] = {
            key: classification_metrics(actual[mask], predicted[mask], classes)
            for key, mask in (("cold", ~available), ("recent", available))
            if mask.any()
        }
    return metrics


def attack_summary(metrics: dict) -> dict:
    """Include missed alerts in the denominator and give each observed family a vote."""
    classes = metrics["confusion_matrix_class_order"]
    benign = classes.index("BENIGN")
    matrix = metrics["confusion_matrix"]
    rows = [i for i, name in enumerate(classes) if name != "BENIGN" and sum(matrix[i])]
    total = sum(sum(matrix[i]) for i in rows)
    correct = sum(matrix[i][i] for i in rows)
    return {
        "windows": total,
        "detected": total - sum(matrix[i][benign] for i in rows),
        "correct_family": correct,
        "family_accuracy": correct / total if total else None,
        "families_present": len(rows),
        "macro_recall": (
            sum(matrix[i][i] / sum(matrix[i]) for i in rows) / len(rows)
            if rows
            else None
        ),
    }


def report(metrics: dict) -> None:
    scores = metrics["per_class"]
    print(f"Windows: {sum(s['support'] for s in scores.values()):,}")
    name = "Accuracy" if scores["BENIGN"]["support"] else "Attack family accuracy"
    if not scores["BENIGN"]["support"]:
        print("Attack-only capture. False alarms cannot be measured.")
    print(f"{name} {metrics['accuracy']:.2%}   Macro-F1 {metrics['macro_f1']:.2%}")
    print(f"{'Class':16} {'Precision':>10} {'Recall':>10} {'F1':>10} {'Support':>8}")
    for name, row in scores.items():
        if not row["support"]:
            print(f"{name:16} {'no examples':>43}")
            continue
        print(
            f"{name:16} {row['precision']:10.2%} {row['recall']:10.2%} "
            f"{row['f1']:10.2%} {row['support']:8}"
        )
    print("Confusion matrix (rows actual, columns predicted in class order)")
    for row in metrics["confusion_matrix"]:
        print(" ".join(f"{cell:6}" for cell in row))
    for key, value in metrics["attack_vs_benign"].items():
        if value is not None:
            print(f"{key}: {value:.2%}")
    classes = metrics["confusion_matrix_class_order"]
    benign = classes.index("BENIGN")
    matrix = metrics["confusion_matrix"]
    normal = sum(matrix[benign])
    if normal:
        print(f"False alarms {normal - matrix[benign][benign]}/{normal} benign windows")
    attacks = attack_summary(metrics)
    if total := attacks["windows"]:
        print(
            f"Attacks flagged {attacks['detected']}/{total}   "
            f"Correct family {attacks['correct_family']}/{total} "
            f"({attacks['family_accuracy']:.2%})"
        )
        print(
            f"Mean recall across {attacks['families_present']}/{len(classes) - 1} "
            f"observed attack families: {attacks['macro_recall']:.2%}"
        )
    for key, subset in metrics.get("by_history", {}).items():
        description = "No recent activity" if key == "cold" else "With earlier activity"
        correct = sum(row[i] for i, row in enumerate(subset["confusion_matrix"]))
        print(f"{description} in this file: {correct}/{subset['rows']} correct")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--version")
    recipe = parser.add_mutually_exclusive_group()
    recipe.add_argument(
        "--compact",
        action="store_true",
        help="Fit the experimental reduced feature set under a new version",
    )
    recipe.add_argument(
        "--paired", action="store_true", help="Include matched AWS lab trials"
    )
    parser.add_argument("--archive", type=Path, help="Local pinned ZIP for --paired")
    parser.add_argument(
        "--inventory", type=Path, help="Reviewed Discovery replay for --paired"
    )
    parser.add_argument(
        "--all-families",
        action="store_true",
        help="Include other homogeneous attack windows from --inventory",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--holdout", type=Path, help="Separate labeled evaluation file")
    mode.add_argument("--evaluate", action="store_true", help="Score only")
    args = parser.parse_args()
    if args.all_families and not args.inventory:
        parser.error("--all-families requires --inventory")
    if (args.archive or args.inventory) and not args.paired:
        parser.error("--archive and --inventory require --paired")
    if (args.compact or args.paired) and (
        args.evaluate or not args.version or args.version == DEFAULT_VERSION
    ):
        parser.error("Feature experiments need --holdout and a separate --version")
    args.version = args.version or DEFAULT_VERSION
    if args.evaluate:
        data = read_capture(args.data)
        meta = data.frame.meta
        print(f"Cloud Entity XGBoost {args.version} | {args.data.name}")
        print(
            f"{meta.event_count.sum():,} events | "
            f"{meta.entity_value.nunique():,} principals"
        )
        print(
            f"Window range (UTC) {meta.window_start.min()} to {meta.window_end.max()}"
        )
        report(score_capture(data.frame, args.version, by_history=True))
    else:
        report(
            train(
                args.data,
                args.holdout,
                args.version,
                compact=args.compact,
                paired=args.paired,
                archive_path=args.archive,
                inventory=args.inventory,
                all_families=args.all_families,
            )
        )


if __name__ == "__main__":
    main()
