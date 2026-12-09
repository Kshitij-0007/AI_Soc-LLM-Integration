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
from app.lanes.netflow import exporter_profiles
from app.lanes.netflow.features import (
    FEATURE_COLUMNS,
    FEATURE_SET_VERSION,
    V2_COLUMNS,
    V3_COLUMNS,
    build_features,
)
from app.lanes.netflow.parser import parse, read_raw
from app.lanes.netflow.train import (
    BENIGN,
    SEED,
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


def reviewed_frame(path, ddos2019=False, published_labels=None):
    spec = load_spec()
    raw = parse(path, "jsonl" if path.suffix.lower() == ".jsonl" else "csv")
    labels = (
        raw["label"].str.strip().map(published_labels)
        if published_labels is not None
        else canonical_labels(raw)
    )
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


def infer(model: predictor.LoadedModel, X: pd.DataFrame) -> np.ndarray:
    matrix = predictor.prepare_matrix(model, X)
    _, indices = predictor.score_matrix(model, matrix)
    return np.asarray(model.class_labels)[indices]


def family_outcomes(labels, predictions, classes):
    """Separate a missed attack from an alert assigned the wrong native family."""
    actual = np.asarray(labels)
    predicted = np.asarray(predictions)
    outcomes = {}
    for family in classes:
        selected = predicted[actual == family]
        if family != BENIGN and len(selected):
            outcomes[family] = {
                "actual": len(selected),
                "detected": int((selected != BENIGN).sum()),
                "correct": int((selected == family).sum()),
            }
    return outcomes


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
        families = family_outcomes(labels, predictions, model.class_labels)
        attacks = labels.ne(BENIGN).to_numpy()
        rates = (
            pd.Series(predictions[attacks] != BENIGN)
            .groupby(labels.to_numpy()[attacks])
            .mean()
        )
        if binary:
            predictions = np.where(predictions == BENIGN, BENIGN, "attack")
            labels = labels.where(labels.eq(BENIGN), "attack")
        classes = [BENIGN, "attack"] if binary else model.class_labels
        mapping = {v: i for i, v in enumerate(classes)}
        m = classification_metrics(
            labels.map(mapping), pd.Series(predictions).map(mapping), classes
        )
        scores[name] = dict(
            rows=len(labels),
            accuracy=m["accuracy"],
            macro_f1=m["macro_f1"],
            worst_family_detection_rate=float(rates.min()) if len(rates) else None,
            worst_named_family_recall=min(
                (f["correct"] / f["actual"] for f in families.values()), default=None
            ),
            **m["attack_vs_benign"],
        )
    return scores


def passes_gate(old, new, target, min_recall=0, max_fpr=1, min_family_recall=0):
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
        if after["detection_rate"] is not None and after["detection_rate"] < min_recall:
            failures.append(f"{capture}: minimum attack recall")
        worst = after.get("worst_family_detection_rate")
        if worst is not None and worst < min_recall:
            failures.append(f"{capture}: minimum per-family attack recall")
        named = after.get("worst_named_family_recall")
        if named is not None and named < max(
            min_family_recall, before.get("worst_named_family_recall") or 0
        ):
            failures.append(f"{capture}: correct attack family recall")
        if (
            after["false_positive_rate"] is not None
            and after["false_positive_rate"] > max_fpr
        ):
            failures.append(f"{capture}: false alarm budget")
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


def _memory_frame(rows):
    vectors = []
    for values, *_ in rows:
        if len(values) in {len(V2_COLUMNS), len(V3_COLUMNS)}:
            values = list(values) + [None] * (len(FEATURE_COLUMNS) - len(values))
        if len(values) != len(FEATURE_COLUMNS):
            raise ValueError("Unrecognized reviewed feature vector")
        vectors.append(values)
    return pd.DataFrame(vectors, columns=FEATURE_COLUMNS, dtype=float)


def split_memory(memory):
    """Keep a pattern on the same side of every future review split."""
    train, validation = [], []
    for row in memory:
        target = validation if int(row[2][:8], 16) % 5 == 0 else train
        target.append(row)
    X = _memory_frame(validation)
    labels = pd.Series([row[1] for row in validation], dtype="object")
    return train, (X, labels, False)


def feature_hashes(frame):
    # Compare on the common feature space so a v2 review cannot leak into v3 evaluation.
    return pd.util.hash_pandas_object(frame[V2_COLUMNS].astype("float32"), index=False)


@dataclass
class ReplayData:
    X: pd.DataFrame
    labels: pd.Series
    weights: np.ndarray
    original: np.ndarray
    reviewed_errors: np.ndarray
    reviewed_count: int
    wrong_family: np.ndarray
    missed_attack: np.ndarray
    paired_flow_only: int


def prepare_replay(root, memory, tests, incumbent=None, extra_train=None):
    spec = load_spec()
    base = load_labeled_features(
        exporter_profiles.training_paths(root), spec, verbose=False
    )
    corrections = _memory_frame(memory)
    truth = pd.Series([row[1] for row in memory], dtype="object")

    # Remove matching feature vectors across the training/evaluation boundary.
    reserved = pd.concat([feature_hashes(t[0]) for t in tests.values()]).unique()
    allowed = ~feature_hashes(corrections).isin(reserved)
    corrections, truth = corrections.loc[allowed], truth.loc[allowed]
    if corrections.empty and not extra_train:
        raise NoEligiblePatternsError(
            "All reviewed patterns overlap the evaluation sets"
        )
    keep = ~feature_hashes(base.X).isin(
        np.concatenate([reserved, feature_hashes(corrections)])
    )
    available = base.subset(keep)
    if len(available):
        available = available.sample_training_rows(100_000, up_to=True)
    X = pd.concat([available.X, corrections], ignore_index=True)
    y = pd.concat([available.y, truth], ignore_index=True)
    support_weights = [np.ones(len(y))]
    if extra_train:
        extra_X, extra_y = [], []
        for matrix, labels, _ in extra_train.values():
            identities = pd.util.hash_pandas_object(
                matrix.assign(_label=labels), index=False
            )
            distinct = ~identities.duplicated()
            frequency = identities.value_counts()
            mapped = (
                distinct & labels.ne("attack") & ~feature_hashes(matrix).isin(reserved)
            )
            for _, group in labels[mapped].groupby(labels[mapped]):
                selected = group.sample(min(16000, len(group)), random_state=SEED).index
                extra_X.append(matrix.loc[selected])
                extra_y.append(labels.loc[selected])
                # A frequent observed pattern counts more without copying the row
                # or giving one burst linear influence on the loss.
                support_weights.append(
                    np.sqrt(identities.loc[selected].map(frequency).to_numpy())
                )
        X = pd.concat([X, *extra_X], ignore_index=True)
        y = pd.concat([y, *extra_y], ignore_index=True)
    augmented, weights, parents, original, paired = (
        exporter_profiles.paired_training_views(X)
    )
    weights *= np.concatenate(support_weights)[parents]
    train_labels = y.iloc[parents].reset_index(drop=True)
    allowed = ~feature_hashes(augmented).isin(reserved).to_numpy()
    # Measure mistakes on the actual input view; an incumbent can detect a
    # flow with timestamps and miss the very same flow without them.
    selected = allowed & (parents >= len(available))
    missed = np.zeros(len(augmented), dtype=bool)
    wrong_family = missed.copy()
    errors = missed.copy()
    if incumbent is not None and selected.any():
        predicted = infer(incumbent, augmented.loc[selected])
        actual = train_labels.loc[selected].to_numpy()
        errors[selected] = predicted != actual
        missed[selected] = (actual != BENIGN) & (predicted == BENIGN)
        wrong_family[selected] = (
            (actual != BENIGN) & (predicted != BENIGN) & (predicted != actual)
        )
    return ReplayData(
        augmented.loc[allowed].reset_index(drop=True),
        train_labels.loc[allowed].reset_index(drop=True),
        weights[allowed],
        original[allowed],
        errors[allowed],
        len(corrections),
        wrong_family[allowed],
        missed[allowed],
        int(allowed[paired].sum()),
    )


def fit(
    root,
    memory,
    tests,
    destination,
    version,
    incumbent=None,
    *,
    extra_train=None,
    development=None,
    max_fpr=0.01,
    device="cpu",
    replay=None,
):
    if replay is None:
        replay = prepare_replay(
            root, memory, {**tests, **(development or {})}, incumbent, extra_train
        )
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
        attack_threshold=0.5,
        decision_validation=development,
        max_fpr=max_fpr,
        device=device,
        sample_weight=replay.weights
        * np.where(
            replay.wrong_family, 1.5, np.where(replay.reviewed_errors, 2.0, 1.0)
        ),
        reference_rows=replay.original,
        eval_frame=eval_frame,
        eval_description="Pooled mapped family validation flows",
        data_source="Public capture replay and reviewed PostgreSQL patterns"
        + (" with labeled IoT-23 captures" if extra_train else ""),
        feature_set_version=FEATURE_SET_VERSION,
        notes=[
            f"{replay.reviewed_count} reviewed patterns used",
            f"{mistakes} incumbent errors on original reviewed/publisher flows",
            "Missed attacks and false alerts weighted 2x; wrong attack family 1.5x",
            f"{replay.paired_flow_only} explicit flow-only examples included",
        ],
    )
    return Path(result["artifact_dir"])
