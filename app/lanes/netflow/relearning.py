"""Fit with reviewed examples and compare both boosters on identical validation rows."""

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pandas as pd

from app.core import predictor
from app.core.contracts import FeatureFrame
from app.core.training import classification_metrics, train_and_save
from app.core.validator import validate
from app.lanes.netflow.features import (
    FEATURE_COLUMNS,
    FEATURE_SET_VERSION,
    build_features,
)
from app.lanes.netflow.parser import parse, read_raw
from app.lanes.netflow.train import (
    BENIGN,
    SEED,
    augment_missing_groups,
    canonical_labels,
    load_file_features,
    load_labeled_features,
    load_spec,
)


class NoEligiblePatternsError(ValueError):
    """All available reviewed examples are reserved for evaluation."""


def file_digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def reviewed_frame(path, ddos2019=False):
    spec = load_spec()
    raw = parse(path, "jsonl" if path.suffix.lower() == ".jsonl" else "csv")
    labels = canonical_labels(raw)
    if ddos2019:
        # These names identify attacks only in the publisher's labeled capture.
        labels = labels.fillna(
            raw["label"].map(
                dict.fromkeys(["DrDoS_DNS", "DrDoS_NTP", "LDAP", "NetBIOS"], "DDoS")
            )
        )
    if labels.empty or labels.isna().any():
        raise ValueError(
            "Each reviewed flow needs a supported, independently verified label"
        )
    checked = validate(raw.assign(label=labels), spec)
    if checked.status == "rejected":
        raise ValueError(f"Missing required columns: {checked.missing_required}")
    return build_features(checked.clean_df, spec)


def infer(model, X):
    matrix = predictor.prepare_matrix(model, X)
    probs = model.booster.inplace_predict(matrix)
    return np.asarray(model.class_labels)[probs.argmax(axis=1)]


def memory_rows(frame, digest):
    features = frame.X[FEATURE_COLUMNS].astype("float64")
    groups = {}
    for vector, label in zip(features.to_numpy(), frame.y, strict=True):
        values = [float(v) if np.isfinite(v) else None for v in vector]
        fingerprint = hashlib.sha256(json.dumps(values).encode()).hexdigest()
        if fingerprint in groups:
            entry = groups[fingerprint]
            entry["observations"] += 1
            if entry["reviewed_label"] != label:
                entry["reviewed_label"] = None
            continue
        groups[fingerprint] = {
            "feature_version": FEATURE_SET_VERSION,
            "fingerprint": fingerprint,
            "features": values,
            "reviewed_label": label,
            "last_batch": digest,
            "observations": 1,
        }
    return [r for r in groups.values() if r["reviewed_label"] is not None]


def benchmark_sets(root, independent):
    spec = load_spec()
    manifest = json.loads((root / "sources.json").read_text())
    expected_roles = {
        "test": 3,
        "final": 1,
        "iot-test": 1,
        "train": 6,
        "train-2018": 4,
        "iot-train": 1,
    }
    if {
        role: sum(e["role"] == role for e in manifest) for role in expected_roles
    } != expected_roles:
        raise ValueError("Incomplete pinned benchmark manifest")
    for entry in manifest:
        path = root / entry["role"] / entry["file"]
        if file_digest(path) != entry["sha256"]:
            raise ValueError(f"Benchmark digest mismatch: {path.name}")
    tests = {}
    for role in ("test", "final", "iot-test"):
        for path in sorted((root / role).glob("*.csv")):
            data, _ = load_file_features(path, spec)
            tests[path.name] = (data.X, data.y, False)
    path = root / "independent/unsw-nb15.csv"
    if (
        file_digest(path)
        != "bec7dd5ec88dc2a0ccc7a07879d338395ed7421750f675fd0339e07dfe0648fa"
    ):
        raise ValueError("Independent UNSW benchmark digest mismatch")
    raw = read_raw(path)
    checked = validate(parse(path, "csv"), spec)
    binary = raw["label"]
    if not binary.isin([0, 1]).all() or len(checked.clean_df) != len(binary):
        raise ValueError("Invalid UNSW binary ground truth")
    tests["UNSW-NB15"] = (
        build_features(checked.clean_df, spec).X,
        binary.map({0: BENIGN, 1: "attack"}),
        True,
    )
    data = reviewed_frame(independent, ddos2019=True)
    tests["CIC-DDoS2019 LDAP"] = (data.X, data.y, False)
    return tests


def compare(model, tests):
    scores = {}
    for name, (X, labels, binary) in tests.items():
        predictions = infer(model, X)
        if binary:
            predictions = np.where(predictions == BENIGN, BENIGN, "attack")
        classes = [BENIGN, "attack"] if binary else model.class_labels
        mapping = {v: i for i, v in enumerate(classes)}
        m = classification_metrics(
            labels.map(mapping), pd.Series(predictions).map(mapping), classes
        )
        scores[name] = dict(
            rows=len(labels),
            accuracy=m["accuracy"],
            macro_f1=m["macro_f1"],
            **m["attack_vs_benign"],
        )
    return scores


def passes_gate(old, new, target):
    """Every capture meets its accuracy floor without worse recall, FPR or macro-F1."""
    if not old or new.keys() != old.keys():
        raise ValueError("Both models must be scored on every capture")
    failures = []
    for capture, before in old.items():
        after = new[capture]
        if after["rows"] != before["rows"] or after["rows"] <= 0:
            raise ValueError("Benchmark denominators must match")
        if any(
            value is not None and not np.isfinite(value) for value in after.values()
        ):
            raise ValueError("Non-finite evaluation metric")
        if after["accuracy"] < max(target, before["accuracy"]):
            failures.append(f"{capture}: accuracy")
        for metric in ("macro_f1", "detection_rate", "false_positive_rate"):
            if before[metric] is None:
                continue
            worse = (
                after[metric] > before[metric]
                if metric == "false_positive_rate"
                else after[metric] < before[metric]
            )
            if worse:
                failures.append(f"{capture}: {metric}")
    return failures


def split_memory(memory):
    """Keep a pattern on the same side of every future review split."""
    train, validation = [], []
    for row in memory:
        target = validation if int(row[2][:8], 16) % 5 == 0 else train
        target.append(row)
    X = pd.DataFrame(
        [row[0] for row in validation], columns=FEATURE_COLUMNS, dtype=float
    )
    labels = pd.Series([row[1] for row in validation], dtype="object")
    return train, (X, labels, False)


def feature_hashes(frame):
    return pd.util.hash_pandas_object(frame.astype("float64"), index=False)


@dataclass
class ReplayData:
    X: pd.DataFrame
    labels: pd.Series
    weights: np.ndarray
    original: np.ndarray
    reviewed_errors: np.ndarray
    reviewed_count: int


def prepare_replay(root, memory, tests, incumbent=None):
    spec = load_spec()
    base = load_labeled_features(
        [root / r for r in ("train", "train-2018", "iot-train")], spec, verbose=False
    )
    corrections = pd.DataFrame(
        [row[0] for row in memory], columns=FEATURE_COLUMNS, dtype=float
    )
    truth = pd.Series([row[1] for row in memory], dtype="object")

    # Remove matching feature vectors across the training/evaluation boundary.
    reserved = pd.concat([feature_hashes(t[0]) for t in tests.values()]).unique()
    allowed = ~feature_hashes(corrections).isin(reserved)
    corrections, truth = corrections.loc[allowed], truth.loc[allowed]
    if corrections.empty:
        raise NoEligiblePatternsError(
            "All reviewed patterns overlap the evaluation sets"
        )
    keep = ~feature_hashes(base.X).isin(
        np.concatenate([reserved, feature_hashes(corrections)])
    )
    eligible = np.flatnonzero(keep)
    indices = np.random.default_rng(SEED).choice(
        eligible, min(100_000, len(eligible)), replace=False
    )
    errors = np.zeros(len(indices) + len(corrections), dtype=bool)
    if incumbent is not None:
        errors[len(indices) :] = infer(incumbent, corrections) != truth.to_numpy()
    X = pd.concat([base.X.iloc[indices], corrections], ignore_index=True)
    y = pd.concat([base.y.iloc[indices], truth], ignore_index=True)
    augmented, weights, _, original = augment_missing_groups(X, np.arange(len(X)))
    train_labels = pd.concat([y, y], ignore_index=True)
    allowed = ~feature_hashes(augmented).isin(reserved).to_numpy()
    return ReplayData(
        augmented.loc[allowed].reset_index(drop=True),
        train_labels.loc[allowed].reset_index(drop=True),
        weights[allowed],
        original[allowed],
        np.tile(errors, 2)[allowed],
        len(corrections),
    )


def fit(root, memory, tests, destination, version, incumbent=None):
    replay = prepare_replay(root, memory, tests, incumbent)
    mistakes = int((replay.reviewed_errors & replay.original).sum())
    headline = [entry for entry in tests.values() if not entry[2]]
    eval_frame = FeatureFrame(
        pd.concat([t[0] for t in headline], ignore_index=True),
        pd.DataFrame(),
        pd.concat([t[1] for t in headline], ignore_index=True),
    )
    result = train_and_save(
        FeatureFrame(
            replay.X,
            pd.DataFrame(index=replay.X.index),
            replay.labels,
        ),
        lane_id="netflow",
        version=version,
        models_dir=destination,
        cv_folds=0,
        sample_weight=replay.weights * np.where(replay.reviewed_errors, 2.0, 1.0),
        reference_rows=replay.original,
        eval_frame=eval_frame,
        eval_description="Pooled mapped family validation flows",
        data_source="Public 100k replay sample and reviewed PostgreSQL patterns",
        feature_set_version=FEATURE_SET_VERSION,
        notes=[
            f"{replay.reviewed_count} reviewed patterns used",
            f"{mistakes} incumbent errors weighted twice",
        ],
    )
    return Path(result["artifact_dir"])
