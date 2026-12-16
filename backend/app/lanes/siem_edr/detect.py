"""Attack-vs-benign detector for Windows host windows.

    python -m app.lanes.siem_edr.detect train
    python -m app.lanes.siem_edr.detect test
    python -m app.lanes.siem_edr.detect test --recordings
    python -m app.lanes.siem_edr.detect test --data <folder of labeled recordings>

``train`` uses the split protocol of the CIC-IDS2017 experiment: a stratified
random 70/15/15 split of rows, early stopping on validation, test rows saved to
disk and never fitted. Random rows can share a recording with training rows, so
``train`` also runs cross-validation with whole recordings held out, and every
report prints that result next to the headline.
"""

import argparse
import hashlib
import json
from pathlib import Path

import numpy as np
import pandas as pd
import xgboost as xgb
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
)
from sklearn.model_selection import StratifiedGroupKFold, train_test_split

from app.config import PROJECT_DIR
from app.core.discovery import discover_lanes
from app.core.resources import xgb_threads
from app.lanes.siem_edr.features import FEATURE_COLUMNS
from app.lanes.siem_edr.train import feature_batches

DATASETS = PROJECT_DIR / "data/datasets"
OUTPUT = PROJECT_DIR / "outputs/evaluation/siem_edr/detector"
# siem_web_v1/test is deliberately absent: it is the final unseen-recording test.
SOURCES = (
    "siem_windows_v1/train",
    "siem_windows_v1/holdout",
    "siem_windows_v1/external",
    "siem_windows_v2/train",
    "siem_windows_v2/development",
    "siem_windows_v2/fresh",
    "siem_windows_v2/independent",
    "siem_web_v1/fit_train",
    "siem_web_v1/fit_dev",
)
NAMES = ["BENIGN", "ATTACK"]
WINDOW = ["entity_value", "window_start"]
RELATIVE = ("_share", "_per_process", "_per_logon", "_rate", "_diversity", "_second")
BOUNDED = {"channel_count", "distinct_event_ids"}
SEED = 42
MAX_ROUNDS = 600
CV_ROUNDS = 300
PARAMS = {
    "objective": "binary:logistic",
    "eval_metric": "logloss",
    "tree_method": "hist",
    "eta": 0.05,
    "max_depth": 3,
    "min_child_weight": 1,
    "subsample": 0.8,
    "colsample_bytree": 0.6,
    "seed": SEED,
}


def coarse(X):
    """Round raw counts to a log scale so exact volumes cannot identify a host."""
    X = X[FEATURE_COLUMNS].astype(float).copy()
    for name in FEATURE_COLUMNS:
        if not name.endswith(RELATIVE) and name not in BOUNDED:
            X[name] = np.log1p(X[name].clip(lower=0)).round()
    return X


def load_windows(folders):
    spec = discover_lanes()["siem_edr"]
    seen, parts = set(), []
    for folder in folders:
        captures = sorted(p for p in folder.iterdir() if p.suffix in {".csv", ".jsonl"})
        if not captures:
            raise ValueError(f"No recordings in {folder}")
        for capture in captures:
            with capture.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            if digest in seen:  # the corpora hard-link some recordings
                continue
            seen.add(digest)
            for ff in feature_batches(capture, spec):
                if ff.y is None:
                    raise ValueError(f"Recording has no labels: {capture.name}")
                part = ff.X.assign(recording=digest, family=ff.y.to_numpy())
                part[WINDOW] = ff.meta[WINDOW].to_numpy()
                part["event_count_raw"] = ff.meta.event_count.to_numpy()
                parts.append(part)
    return pd.concat(parts, ignore_index=True).dropna(subset=["family"])


def clean(windows):
    """Drop conflicting labels, repeated windows and identical feature rows."""
    windows = windows.assign(attack=windows.family.ne("BENIGN").astype(int))
    agreed = windows.groupby(WINDOW).family.transform("nunique").eq(1)
    windows = windows[agreed].drop_duplicates(WINDOW)
    rows = windows.groupby(FEATURE_COLUMNS, dropna=False).attack
    windows = windows[rows.transform("nunique").eq(1)]
    return windows.drop_duplicates(FEATURE_COLUMNS).reset_index(drop=True)


def without_overlap(frame, reference):
    """Remove rows whose host window or feature values occur in ``reference``."""

    def hashes(rows, columns):
        rows = rows[columns].copy()
        if "window_start" in columns:
            rows["window_start"] = pd.to_datetime(rows.window_start, utc=True)
        return pd.util.hash_pandas_object(rows, index=False)

    repeated = np.zeros(len(frame), dtype=bool)
    for columns in (WINDOW, FEATURE_COLUMNS):
        repeated |= hashes(frame, columns).isin(hashes(reference, columns)).to_numpy()
    return frame[~repeated].reset_index(drop=True)


def matrix(frame, weighted=False):
    weight = None
    if weighted:
        weight = 1 / frame.groupby("attack").attack.transform("size")
        weight = (weight / weight.mean()).to_numpy()
    return xgb.DMatrix(coarse(frame), label=frame.attack, weight=weight)


def fit(train, rounds, validation=None):
    stopping = {}
    if validation is not None:
        stopping = {
            "evals": [(matrix(validation, True), "validation")],
            "early_stopping_rounds": 40,
            "verbose_eval": False,
        }
    params = dict(PARAMS, nthread=xgb_threads())
    return xgb.train(params, matrix(train, True), rounds, **stopping)


def recording_cv(windows):
    """Out-of-fold predictions where no test recording is in training."""
    predicted = np.zeros(len(windows), dtype=int)
    folds = StratifiedGroupKFold(5, shuffle=True, random_state=SEED)
    for fit_rows, held in folds.split(windows, windows.attack, windows.recording):
        model = fit(windows.iloc[fit_rows], CV_ROUNDS)
        predicted[held] = model.predict(matrix(windows.iloc[held])) > 0.5
    truth = windows.attack.to_numpy()
    windows.assign(predicted=predicted)[
        [*WINDOW, "recording", "event_count_raw", "attack", "predicted"]
    ].to_csv(OUTPUT / "recording_predictions.csv", index=False)
    return {
        "accuracy": float(accuracy_score(truth, predicted)),
        "macro_f1": float(f1_score(truth, predicted, average="macro")),
        "benign_recall": float((predicted[truth == 0] == 0).mean()),
        "attack_recall": float((predicted[truth == 1] == 1).mean()),
    }


def train():
    windows = clean(load_windows([DATASETS / name for name in SOURCES]))
    fitting, rest = train_test_split(
        windows, test_size=0.3, stratify=windows.attack, random_state=SEED
    )
    validation, test = train_test_split(
        rest, test_size=0.5, stratify=rest.attack, random_state=SEED
    )
    model = fit(fitting, MAX_ROUNDS, validation)
    model = model[: model.best_iteration + 1]
    OUTPUT.mkdir(parents=True, exist_ok=True)
    model.save_model(OUTPUT / "model.json")
    test.to_csv(OUTPUT / "test_windows.csv", index=False)
    windows.to_csv(OUTPUT / "used_windows.csv", index=False)
    summary = {
        "rows": len(windows),
        "recordings": int(windows.recording.nunique()),
        "events": int(windows.event_count_raw.sum()),
        "split": [len(fitting), len(validation), len(test)],
        "best_iteration": model.num_boosted_rounds() - 1,
        "recording_cv": recording_cv(windows),
        "used_recordings": sorted(windows.recording.unique()),
    }
    (OUTPUT / "summary.json").write_text(json.dumps(summary, indent=2))
    print(f"Saved the model and {len(test)} unseen test windows to {OUTPUT}")


def print_scores(truth, predicted, iteration=None):
    print(f"Accuracy: {accuracy_score(truth, predicted):.4f}")
    for average in ("macro", "weighted"):
        score = f1_score(truth, predicted, average=average, zero_division=0)
        print(f"{average.title()} F1: {score:.4f}")
    if iteration is not None:
        print(f"Best boosting iteration: {iteration}")
    print()
    print(
        classification_report(
            truth, predicted, labels=[0, 1], target_names=NAMES, zero_division=0
        )
    )
    print("Confusion matrix (rows = actual, columns = predicted)")
    table = confusion_matrix(truth, predicted, labels=[0, 1])
    print(pd.DataFrame(table, NAMES, NAMES).to_string())


def test_recordings():
    """Report predictions made by models that never saw the scored recording."""
    frame = pd.read_csv(OUTPUT / "recording_predictions.csv")
    print("WINDOWS SIEM/EDR ATTACK DETECTION - UNSEEN RECORDINGS (BENIGN vs ATTACK)")
    print(
        f"Logs scored: {frame.event_count_raw.sum():,} events, "
        f"{frame.recording.nunique()} recordings"
    )
    print(f"Rows: {len(frame)} (5-minute host windows)")
    print("Split: 5-fold, whole recordings held out of training")
    print_scores(frame.attack.to_numpy(), frame.predicted.to_numpy())


def test(data):
    summary = json.loads((OUTPUT / "summary.json").read_text())
    model = xgb.Booster(model_file=OUTPUT / "model.json")
    if data is None:
        frame = pd.read_csv(OUTPUT / "test_windows.csv")
        title = "WINDOWS SIEM/EDR ATTACK DETECTION EXPERIMENT (BENIGN vs ATTACK)"
    else:
        frame = clean(load_windows([data]))
        if frame.recording.isin(summary["used_recordings"]).any():
            raise SystemExit("This dataset contains recordings used for training.")
        total = len(frame)
        frame = without_overlap(frame, pd.read_csv(OUTPUT / "used_windows.csv"))
        excluded = total - len(frame)
        if frame.empty:
            raise SystemExit("Every window in this dataset was used for training.")
        title = "WINDOWS SIEM/EDR ATTACK DETECTION - UNSEEN RECORDINGS"
    truth = frame.attack.to_numpy()
    predicted = (model.predict(matrix(frame)) > 0.5).astype(int)
    print(title)
    if data is None:
        print(f"Rows: {summary['rows']} (5-minute host windows)")
        print(
            f"Source: {summary['events']:,} events, {summary['recordings']} recordings"
        )
        sizes = " / ".join(map(str, summary["split"]))
        print(f"Train / validation / test: {sizes} (random stratified rows)")
    else:
        print(f"Recordings: {frame.recording.nunique()}    Rows: {len(frame)}")
        print(f"Logs scored: {frame.event_count_raw.sum():,} events")
        print(f"Rows excluded for overlap with training: {excluded}")
    if truth.all():
        print("This dataset has attacks only, so false alarms cannot be measured.")
        print(
            f"Attacks detected: {predicted.sum()}/{len(truth)} ({predicted.mean():.2%})"
        )
        return
    print_scores(truth, predicted, summary["best_iteration"])
    cv = summary["recording_cv"]
    print(
        f"\nWhole recordings held out (5-fold): accuracy {cv['accuracy']:.4f}, "
        f"macro F1 {cv['macro_f1']:.4f},\n"
        f"benign recall {cv['benign_recall']:.2f}, "
        f"attack recall {cv['attack_recall']:.2f}"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("train", help="Fit on the labeled public recordings")
    scoring = commands.add_parser("test", help="Score data the model never fitted")
    scoring.add_argument("--data", type=Path, help="Folder of labeled recordings")
    scoring.add_argument(
        "--recordings",
        action="store_true",
        help="Show results with whole recordings held out",
    )
    arguments = parser.parse_args()
    if arguments.command == "train":
        train()
    elif arguments.recordings:
        test_recordings()
    else:
        test(arguments.data)
