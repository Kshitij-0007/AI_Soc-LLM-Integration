"""Adapt one SIEM booster to additional labeled Windows recordings."""

import argparse
import hashlib
from dataclasses import replace
from pathlib import Path

import pandas as pd
import xgboost as xgb

from app.core.contracts import FeatureFrame
from app.core.discovery import discover_lanes
from app.core.model_manifest import model_version_dir
from app.core.predictor import LoadedModel, load_artifact
from app.core.resources import xgb_threads
from app.core.training import PROJECT_DIR
from app.lanes.siem_edr.activity import FAMILY_COLUMNS
from app.lanes.siem_edr.features import FEATURE_COLUMNS, build_features
from app.lanes.siem_edr.parser import parse, recording_hashes
from app.lanes.siem_edr.refinement import (
    KEYS,
    LANE,
    _combine,
    _context_loss,
    _evidence_training,
    _recording_weights,
    _save_candidate,
    _select,
    distinct_attack_patterns,
    parent_partitions,
)
from app.lanes.siem_edr.release import refinement_hashes
from app.lanes.siem_edr.train import validated_capture

SIGNAL_ROUNDS = 10
ADAPTATION_ROUNDS = 20
ANCHOR_CURVATURE = 10.0
SAMPLE_FRACTION = 0.8


def security_views(folder: Path, allowed: FeatureFrame) -> FeatureFrame:
    """Project eligible multichannel attacks onto the Security channel only."""
    spec = discover_lanes()[LANE]
    selected = allowed.y.ne("BENIGN") & allowed.X.channel_count.gt(1)
    eligible = allowed.meta.loc[selected].assign(label=allowed.y)
    views = []
    for path in sorted(folder.glob("*.csv")):
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        keys = eligible.loc[eligible.capture_sha256.eq(digest), KEYS + ["label"]]
        if keys.empty:
            continue
        data = validated_capture(parse(path), path, spec)
        with path.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise ValueError("Security capture changed while reading")
        security = data.channel.str.strip().str.casefold().eq("security")
        if not security.any():
            continue
        frame = build_features(data.loc[security], spec)
        frame.meta["capture_sha256"] = digest
        # A projected view must match both the original label and host window.
        permitted = pd.MultiIndex.from_frame(keys)
        actual = pd.MultiIndex.from_frame(frame.meta[KEYS].assign(label=frame.y))
        views.append(_select(frame, actual.isin(permitted)))
    if not views:
        raise ValueError("No eligible multichannel Security recordings")
    result = FeatureFrame(
        *(
            pd.concat([getattr(v, attr) for v in views], ignore_index=True)
            for attr in ("X", "meta", "y")
        )
    )
    if result.X.empty:
        raise ValueError("No matching Security windows")
    return _select(result, result.meta.sort_values(["capture_sha256", *KEYS]).index)


def _fit_rounds(
    base: LoadedModel, frame: FeatureFrame, *, anchors: int = 0
) -> LoadedModel:
    """Learn pooled signals first, then penalize changes on previous patterns."""
    labels = base.class_labels
    family_only = anchors == 0
    columns = FAMILY_COLUMNS if family_only else FEATURE_COLUMNS
    rounds = SIGNAL_ROUNDS if family_only else ADAPTATION_ROUNDS
    weights = _recording_weights(frame.y, frame.meta.capture_sha256)
    matrix = xgb.DMatrix(
        frame.X,
        label=pd.Categorical(frame.y, categories=labels).codes,
        weight=weights / weights.mean(),
        feature_weights=frame.X.columns.isin(columns).astype(float)
        if family_only
        else None,
        nthread=xgb_threads(),
    )
    observed = frame.X[columns].gt(0).any(axis=1).to_numpy()
    benign = labels.index("BENIGN")

    def objective(margins, data):
        gradient, curvature = _context_loss(margins, data, observed, benign)
        # Historic examples limit the size of shared leaf updates. They
        # contribute no new gradient toward a previously learned label.
        gradient[:anchors] = 0
        curvature[:anchors] = ANCHOR_CURVATURE
        return gradient, curvature

    params = dict(
        base.train_stats["family_evidence_params"],
        max_depth=2 if family_only else 4,
        min_child_weight=1,
        colsample_bytree=SAMPLE_FRACTION * len(columns) / len(FEATURE_COLUMNS),
        nthread=xgb_threads(),
    )
    booster = xgb.train(
        params,
        matrix,
        num_boost_round=rounds,
        obj=objective,
        xgb_model=base.booster.copy(),
    )
    splits = booster[base.booster.num_boosted_rounds() :].get_score()
    if not splits or set(splits).difference(columns):
        raise ValueError("Invalid SIEM adaptation splits")
    stage = "pooled_signals" if family_only else "channel_adaptation"
    stats = dict(base.train_stats, num_boost_round=booster.num_boosted_rounds())
    stats[stage] = {
        "rounds": rounds,
        "params": params,
        "anchors": anchors,
        "examples": len(frame.X) - anchors,
    }
    return replace(base, booster=booster, train_stats=stats, metrics={})


def adapt(
    base: LoadedModel,
    previous: FeatureFrame,
    incoming: FeatureFrame,
    views: FeatureFrame,
) -> LoadedModel:
    if (
        base.manifest.lane_id != LANE
        or not base.manifest.detection_rounds
        or base.feature_list != FEATURE_COLUMNS
        or "family_evidence_params" not in base.train_stats
    ):
        raise ValueError("Expected a compatible SIEM parent with family rounds")
    families = set(base.class_labels) - {"BENIGN"}
    for frame in (previous, incoming, views):
        if (
            frame.y is None
            or frame.X.empty
            or "capture_sha256" not in frame.meta
            or frame.meta.capture_sha256.isna().any()
            or list(frame.X) != FEATURE_COLUMNS
            or not frame.X.index.equals(frame.y.index)
            or not frame.X.index.equals(frame.meta.index)
            or not frame.y.isin(families).all()
        ):
            raise ValueError("Expected aligned attack windows with known labels")
    if set(incoming.y) != families:
        raise ValueError("New recordings must cover all four attack families")
    if incoming.meta.capture_sha256.isin(previous.meta.capture_sha256).any():
        raise ValueError("New recordings overlap training history")
    if not views.meta.capture_sha256.isin(previous.meta.capture_sha256).all():
        raise ValueError("Security views must come from historical training recordings")
    prior, _ = distinct_attack_patterns(previous)
    pooled, counts = distinct_attack_patterns(_combine(previous, incoming))
    if prior.X.empty or set(pooled.y) != families:
        raise ValueError("Insufficient distinct SIEM training patterns")
    model = _fit_rounds(base, pooled)
    combined = _combine(prior, _combine(incoming, views))
    model = _fit_rounds(model, combined, anchors=len(prior.X))
    model.train_stats["adaptation_patterns"] = counts
    model.train_stats["channel_adaptation"].update(
        new_class_counts=incoming.y.value_counts().to_dict(),
        security_views=len(views.X),
        anchor_curvature=ANCHOR_CURVATURE,
    )
    return model


def main() -> None:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--base-version", required=True)
    cli.add_argument("--version", required=True)
    cli.add_argument("--data", required=True, type=Path)
    cli.add_argument("--development", required=True, type=Path)
    cli.add_argument("--history", required=True, type=Path, nargs="+")
    cli.add_argument("--incoming", required=True, type=Path)
    args = cli.parse_args()
    base = load_artifact(
        model_version_dir(PROJECT_DIR / "models", LANE, args.base_version)
    )
    original, dev = parent_partitions(base, args.data, args.development)
    training, digests = _evidence_training(
        original, dev, [*args.history, args.incoming]
    )
    known = refinement_hashes(base.manifest.notes)
    if not set(digests[:-1]).issubset(known) or digests[-1] in known:
        raise ValueError("Supply parent replay files and one new attack export")
    extra = training.meta.capture_sha256.isin(recording_hashes(args.incoming))
    prior = _select(training, ~extra & training.y.ne("BENIGN"))
    incoming = _select(training, extra)
    views = security_views(args.data, prior)
    candidate = adapt(base, prior, incoming, views)
    notes = [
        *base.manifest.notes,
        f"Parent version: {args.base_version}",
        f"Replay SHA256: {digests[-1]}",
        "Security projections use training windows only. Detector unchanged.",
    ]
    result = _save_candidate(
        base,
        candidate,
        dev,
        args.version,
        notes,
        f"{args.base_version} + {args.incoming.name} and Security training views",
    )
    print(f"Saved offline candidate to {result.model_dir}")


if __name__ == "__main__":
    main()
