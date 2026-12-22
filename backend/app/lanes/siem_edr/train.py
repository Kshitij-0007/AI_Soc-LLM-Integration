"""Fit one SIEM booster using disjoint training and evaluation captures."""

import argparse
import hashlib
import tempfile
from dataclasses import replace
from pathlib import Path

import numpy as np
import pandas as pd
import xgboost as xgb

from app.core.contracts import FeatureFrame
from app.core.discovery import discover_lanes
from app.core.predictor import LoadedModel, prepare_matrix
from app.core.resources import xgb_threads
from app.core.taxonomy import load_taxonomy_yaml
from app.core.training import BASE_PARAMS, train_and_save
from app.core.validator import validate
from app.lanes.siem_edr.context import normalize_context
from app.lanes.siem_edr.features import FEATURE_SET_VERSION, build_features
from app.lanes.siem_edr.parser import parse


def validated_capture(raw, capture, spec):
    checked = validate(raw, spec)
    if checked.status == "rejected":
        raise ValueError(f"Invalid capture {capture.name}: {checked.validation_report}")
    return checked.clean_df


def feature_batches(capture, spec, *, shard_bytes=48 * 1024 * 1024):
    if capture.suffix.lower() != ".csv" or capture.stat().st_size <= shard_bytes:
        yield build_features(
            validated_capture(
                parse(capture, capture.suffix[1:].lower()), capture, spec
            ),
            spec,
        )
        return
    # Arbitrary CSV chunks can split a host window. Partition on its complete
    # key first so every count and time span agrees with ordinary upload scoring.
    with tempfile.TemporaryDirectory() as scratch:
        directory = Path(scratch)
        for part in pd.read_csv(capture, dtype=str, chunksize=50_000):
            frame = validated_capture(normalize_context(part), capture, spec)
            keys = pd.DataFrame(
                {
                    "host": frame.host_name.astype("string").str.strip().str.casefold(),
                    "window": pd.to_datetime(
                        frame.timestamp, utc=True, format="mixed", errors="coerce"
                    ).dt.floor("5min"),
                }
            )
            bucket = pd.util.hash_pandas_object(keys, index=False) % 32
            for number, group in frame.groupby(bucket):
                path = directory / f"{number:02d}.csv"
                group.to_csv(path, index=False, mode="a", header=not path.exists())
        for path in sorted(directory.glob("*.csv")):
            yield build_features(pd.read_csv(path, dtype=str), spec)


def read_captures(path, spec, digests):
    paths = (
        sorted(p for p in path.iterdir() if p.suffix.lower() in {".csv", ".jsonl"})
        if path.is_dir()
        else [path]
    )
    if not paths:
        raise ValueError(f"No CSV or JSONL captures in {path}")
    frames = []
    for capture in paths:
        with capture.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        if digest in digests:
            raise ValueError(f"Repeated capture: {capture.name}")
        digests.add(digest)
        for ff in feature_batches(capture, spec):
            if ff.y is None or ff.y.isna().any():
                raise ValueError(
                    f"Every host window needs one verified label: {capture.name}"
                )
            ff.meta["capture_sha256"] = digest
            frames.append(ff)
    return FeatureFrame(
        *(
            pd.concat([getattr(f, field) for f in frames], ignore_index=True)
            for field in ("X", "meta", "y")
        )
    )


def unique_training_windows(frame, keys):
    # Separate exports can cover the same host at the same time. A window
    # assigned conflicting scenario labels cannot teach an unambiguous family.
    windows = frame.meta[keys].assign(label=frame.y)
    consistent = windows.groupby(keys).label.transform("nunique").eq(1)
    duplicate = pd.concat([windows, frame.X], axis=1).duplicated()
    return consistent & ~duplicate


def refine_families(
    base: LoadedModel, training: FeatureFrame, rounds: int
) -> LoadedModel:
    """Append attack-family rounds while retaining the original detection prefix."""
    if rounds < 1 or training.y is None or base.manifest.detection_rounds is not None:
        raise ValueError(
            "Expected a base detector, labeled windows and positive rounds"
        )
    labels = base.class_labels
    benign = base.manifest.benign_label
    if training.y.isna().any() or not training.y.isin(labels).all():
        raise ValueError("Unknown or missing SIEM family")
    attack = training.y.ne(benign)
    truth = training.y.loc[attack]
    if set(truth) != set(labels) - {benign}:
        raise ValueError("Family refinement requires every attack class")
    groups = training.meta.loc[attack, "capture_sha256"]
    if groups.isna().any():
        raise ValueError("Missing capture identifier")
    # Balance recordings within each family, then temper class imbalance.
    weight = groups.groupby(groups).transform("size").pow(-0.5)
    weight /= weight.groupby(truth).transform("mean")
    weight /= np.sqrt(truth.groupby(truth).transform("size"))
    data = xgb.DMatrix(
        prepare_matrix(base, training.X.loc[attack]),
        label=pd.Categorical(truth, categories=labels).codes,
        weight=weight.to_numpy() / weight.mean(),
    )
    # Confident errors have very small Hessians. Allow their leaves to split
    # while limiting each update to a single unit of log odds.
    params = dict(
        BASE_PARAMS,
        num_class=len(labels),
        nthread=xgb_threads(),
        min_child_weight=0.1,
        max_delta_step=1,
    )
    booster = xgb.train(params, data, num_boost_round=rounds, xgb_model=base.booster)
    manifest = base.manifest.model_copy(
        update={"detection_rounds": base.booster.num_boosted_rounds()}
    )
    return replace(base, booster=booster, manifest=manifest, metrics={})


def rebalance_techniques(
    base: LoadedModel, training: FeatureFrame, rounds: int
) -> LoadedModel:
    """Give each family equal weight and each technique equal weight within it."""
    if base.manifest.detection_rounds is None or rounds < 1:
        raise ValueError("Expected a refined detector and positive rounds")
    truth = training.y
    families = set(base.class_labels) - {base.manifest.benign_label}
    if truth is None or truth.isna().any() or set(truth) != families:
        raise ValueError("Supply labeled attack windows covering every family")
    techniques = training.meta["technique"]
    if not truth.index.equals(techniques.index) or not training.X.index.equals(
        truth.index
    ):
        raise ValueError("Training rows, groups and labels must align")
    if techniques.isna().any() or techniques.astype(str).str.strip().eq("").any():
        raise ValueError("Every window needs a technique group")
    weights = 1 / truth.groupby([truth, techniques]).transform("size")
    weights /= weights.groupby(truth).transform("sum")
    matrix = xgb.DMatrix(
        prepare_matrix(base, training.X),
        label=pd.Categorical(truth, categories=base.class_labels).codes,
        weight=(weights / weights.mean()).to_numpy(),
    )
    params = dict(
        BASE_PARAMS,
        num_class=len(base.class_labels),
        nthread=xgb_threads(),
        min_child_weight=0.1,
        max_delta_step=1,
        max_depth=2,
        colsample_bytree=1.0,
        subsample=1.0,
    )
    booster = xgb.train(params, matrix, num_boost_round=rounds, xgb_model=base.booster)
    stats = dict(
        base.train_stats,
        num_boost_round=booster.num_boosted_rounds(),
        technique_rounds=rounds,
        technique_windows=len(truth),
        technique_params=params,
    )
    stats.pop("training_macro_f1", None)
    return replace(base, booster=booster, train_stats=stats, metrics={})


def main(data_path: Path, holdout: Path, version: str):
    if Path(version).name != version or version in {"", ".", ".."}:
        raise ValueError("Expected a single model version name")
    spec = discover_lanes()["siem_edr"]
    digests = set()
    train = read_captures(data_path, spec, digests)
    training_digests = sorted(digests)
    test = read_captures(holdout, spec, digests)
    keys = ["entity_value", "window_start"]
    allowed = ~pd.MultiIndex.from_frame(train.meta[keys]).isin(
        pd.MultiIndex.from_frame(test.meta[keys])
    )
    overlap_count = int(sum(~allowed))
    unique = unique_training_windows(train, keys)
    ambiguous_or_repeated = int((allowed & ~unique).sum())
    allowed = allowed & unique
    train = FeatureFrame(
        *(
            field.loc[allowed].reset_index(drop=True)
            for field in (train.X, train.meta, train.y)
        )
    )
    expected = set(load_taxonomy_yaml("siem_edr")["classes"])
    if set(train.y) != expected or set(test.y) != expected:
        raise ValueError("Both partitions must cover all five SIEM classes")
    # Correlated windows from a long recording should not dominate a tactic.
    # Preserve total weight per class, then apply the shared class balancing.
    sizes = train.meta.groupby("capture_sha256").capture_sha256.transform("size")
    weights = sizes.pow(-0.5)
    weights /= weights.groupby(train.y).transform("mean")
    return train_and_save(
        train,
        lane_id="siem_edr",
        version=version,
        cv_folds=0,
        sample_weight=weights.to_numpy(),
        eval_frame=test,
        eval_description="Separate capture files and disjoint host-time windows",
        data_source=str(data_path.parent.name) + "/" + data_path.name,
        feature_set_version=FEATURE_SET_VERSION,
        notes=[
            "Capture-size weighting normalized within each class",
            f"{len(digests)} source files",
            f"{overlap_count} overlapping training windows excluded",
            f"{ambiguous_or_repeated} conflicting or repeated windows excluded",
            "Training content SHA256: "
            + hashlib.sha256("".join(training_digests).encode()).hexdigest(),
            "Evaluation content SHA256: "
            + hashlib.sha256(
                "".join(sorted(digests.difference(training_digests))).encode()
            ).hexdigest(),
        ],
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", required=True, type=Path)
    parser.add_argument("--holdout", required=True, type=Path)
    parser.add_argument("--version", required=True)
    args = parser.parse_args()
    result = main(args.data, args.holdout, args.version)
    print(f"Saved SIEM model and evaluation metrics to {result['artifact_dir']}")
