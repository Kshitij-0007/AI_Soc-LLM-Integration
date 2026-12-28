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
from app.lanes.siem_edr.activity import ACTIVITY_COLUMNS, FAMILY_COLUMNS
from app.lanes.siem_edr.context import CONTEXT_COLUMNS
from app.lanes.siem_edr.features import (
    FAMILY_SCHEMA,
    FEATURE_COLUMNS,
    PROCESS_SCHEMA,
    build_features,
)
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
ADAPTATION_ROUNDS = 30
ANCHOR_CURVATURE = 5.0
SAMPLE_FRACTION = 0.8
# Let the frozen trees handle generic volume. Adapt using channel-specific
# activity, process context and correlated family evidence.
ADAPTATION_COLUMNS = [*ACTIVITY_COLUMNS, *CONTEXT_COLUMNS, *FAMILY_COLUMNS]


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


def fit_family_rounds(
    base: LoadedModel,
    frame: FeatureFrame,
    *,
    stage: str,
    columns: list[str],
    rounds: int,
    depth: int = 2,
    anchors: int = 0,
    penalty: float = 0.0,
    weights: pd.Series | None = None,
) -> LoadedModel:
    """Append conditional family trees with splits restricted to selected inputs."""
    labels = base.class_labels
    if weights is None:
        weights = _recording_weights(frame.y, frame.meta.capture_sha256)
        weights = weights / weights.mean()
    matrix = xgb.DMatrix(
        frame.X,
        label=pd.Categorical(frame.y, categories=labels).codes,
        weight=weights,
        feature_weights=frame.X.columns.isin(columns).astype(float),
        nthread=xgb_threads(),
    )
    observed = frame.X[columns].gt(0).any(axis=1).to_numpy()
    benign = labels.index("BENIGN")

    def objective(margins, data):
        gradient, curvature = _context_loss(margins, data, observed, benign)
        # Replay historical errors while damping large changes to shared
        # leaves. Preserve the stronger penalty on rows with missing context.
        curvature[:anchors] += penalty
        return gradient, curvature

    params = dict(
        base.train_stats["family_evidence_params"],
        max_depth=depth,
        min_child_weight=1,
        colsample_bytree=SAMPLE_FRACTION * len(columns) / len(base.feature_list),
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
    stats = dict(base.train_stats, num_boost_round=booster.num_boosted_rounds())
    stats[stage] = {
        "rounds": rounds,
        "params": params,
        "anchors": anchors,
        "anchor_curvature": penalty,
        "examples": len(frame.X) - anchors,
        "eligible_features": list(columns),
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
        or base.feature_list not in (FAMILY_SCHEMA, PROCESS_SCHEMA, FEATURE_COLUMNS)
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
    # Preserve the parent's input width when replaying an older recipe.
    previous, incoming, views = (
        replace(frame, X=frame.X[base.feature_list])
        for frame in (previous, incoming, views)
    )
    prior, _ = distinct_attack_patterns(previous)
    pooled, counts = distinct_attack_patterns(_combine(previous, incoming))
    if prior.X.empty or set(pooled.y) != families:
        raise ValueError("Insufficient distinct SIEM training patterns")
    model = fit_family_rounds(
        base,
        pooled,
        stage="pooled_signals",
        columns=FAMILY_COLUMNS,
        rounds=SIGNAL_ROUNDS,
    )
    combined = _combine(prior, _combine(incoming, views))
    model = fit_family_rounds(
        model,
        combined,
        stage="channel_adaptation",
        columns=ADAPTATION_COLUMNS,
        rounds=ADAPTATION_ROUNDS,
        depth=4,
        anchors=len(prior.X),
        penalty=ANCHOR_CURVATURE,
    )
    model.train_stats["adaptation_patterns"] = counts
    model.train_stats["channel_adaptation"].update(
        new_class_counts=incoming.y.value_counts().to_dict(),
        security_views=len(views.X),
        replay_historical_errors=True,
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
        "Replay distinct historical attack patterns with additive curvature.",
        "Restrict new splits to Windows activity, context and family evidence.",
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
