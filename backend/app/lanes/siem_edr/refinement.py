"""Extend the family classifier while retaining the saved SIEM detector."""

import argparse
import hashlib
import json
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import numpy as np
import pandas as pd
import xgboost as xgb

from app.core.contracts import FeatureFrame
from app.core.discovery import discover_lanes
from app.core.model_manifest import (
    model_version_dir,
    publish_model_directory,
    write_manifest,
)
from app.core.predictor import LoadedModel, load_artifact, prepare_matrix, score_matrix
from app.core.resources import xgb_threads
from app.core.training import (
    BASE_PARAMS,
    PROJECT_DIR,
    classification_metrics,
    feature_statistics,
)
from app.lanes.siem_edr.activity import EVENT_NAMES, FAMILY_COLUMNS
from app.lanes.siem_edr.context import CONTEXT_COLUMNS
from app.lanes.siem_edr.features import (
    CONTEXT_FEATURE_SET,
    CONTEXT_SCHEMA,
    FAMILY_FEATURE_SET,
    FAMILY_SCHEMA,
    FEATURE_COLUMNS,
    FEATURE_SET_VERSION,
    OTHER_CHANNELS,
    PROCESS_FEATURE_SET,
    PROCESS_SCHEMA,
    SECURITY,
    SYSMON,
    build_features,
)
from app.lanes.siem_edr.operations import attach_operations
from app.lanes.siem_edr.parser import parse, recording_hashes
from app.lanes.siem_edr.train import (
    read_captures,
    unique_training_windows,
    validated_capture,
)

LANE = "siem_edr"
KEYS = ["entity_value", "window_start"]
OPTIONAL_DETAILS = [
    "network_logon",
    "network_logon_per_logon",
    "remote_interactive_logon",
    "authority_process_access",
]
ROUNDS = 30
SUPPLEMENT_ROUNDS = 5
CONTEXT_ROUNDS = 30
CONTEXT_REPLAY_ROUNDS = 60
FAMILY_ROUNDS = 40
REBUILD_ROUNDS = 60
REBUILD_PARAMS = {"max_depth": 3, "min_child_weight": 3}
FAMILY_SAMPLE_RATIO = 0.8
CONTEXT_SAMPLE_RATIO = 0.18
NO_CONTEXT_CURVATURE = 100_000.0
ACTIVITY_SCHEMA = CONTEXT_SCHEMA[: -len(CONTEXT_COLUMNS)]
EVIDENCE = [*SECURITY, *SYSMON, *OTHER_CHANNELS, *EVENT_NAMES]


def _select(frame: FeatureFrame, mask) -> FeatureFrame:
    return FeatureFrame(
        *(
            field.loc[mask].reset_index(drop=True)
            for field in (frame.X, frame.meta, frame.y)
        )
    )


def _combine(left: FeatureFrame, right: FeatureFrame) -> FeatureFrame:
    return FeatureFrame(
        *(
            pd.concat([getattr(left, name), getattr(right, name)], ignore_index=True)
            for name in ("X", "meta", "y")
        )
    )


def read_replay(path: Path, operations: pd.DataFrame | None = None) -> FeatureFrame:
    """Read a combined labeled export. Recording digests are for weights only."""
    spec = discover_lanes()[LANE]
    raw = parse(path, "csv")
    if (
        "recording" not in raw
        or not raw.recording.str.fullmatch("[0-9a-f]{64}", na=False).all()
    ):
        raise ValueError("Replay requires a recording SHA-256 per event")
    if operations is not None:
        raw = attach_operations(raw, operations)
    data = validated_capture(raw, path, spec)
    frame = build_features(data, spec)
    if frame.y is None or frame.y.isna().any():
        raise ValueError("Incomplete or ambiguous family in replay")
    host = data.host_name.astype("string").str.strip().str.casefold()
    time = pd.to_datetime(data.timestamp, utc=True, format="mixed").dt.floor("5min")
    # Multiple channels may contribute to the same window. Use the first
    # originating recording for weighting, keeping all events together.
    frame.meta["capture_sha256"] = (
        raw.recording.groupby([host, time]).first().to_numpy()
    )
    return frame


def _training_rows(
    training: FeatureFrame, replay: FeatureFrame, dev: FeatureFrame
) -> FeatureFrame:
    eligible = unique_training_windows(training, KEYS)
    eligible &= ~pd.MultiIndex.from_frame(training.meta[KEYS]).isin(
        pd.MultiIndex.from_frame(dev.meta[KEYS])
    )
    for source in (training, dev):
        if not replay.meta.merge(source.meta, on=KEYS, how="inner").empty:
            raise ValueError("Replay overlaps original host windows")
        if replay.meta.capture_sha256.isin(source.meta.capture_sha256).any():
            raise ValueError("Replay repeats a reserved capture")
    return _combine(_select(training, eligible), replay)


def filter_supplement(
    supplement: FeatureFrame, training: FeatureFrame, dev: FeatureFrame
) -> FeatureFrame:
    """Keep distinct, informative attack windows from scenario-labeled logs."""
    if (
        supplement.y is None
        or supplement.y.isna().any()
        or supplement.y.eq("BENIGN").any()
        or not supplement.X.index.equals(supplement.meta.index)
        or not supplement.X.index.equals(supplement.y.index)
    ):
        raise ValueError("Supplement requires aligned attack windows")
    for reserved in (training, dev):
        if not supplement.meta.merge(reserved.meta, on=KEYS, how="inner").empty:
            raise ValueError("Supplement overlaps a reserved host window")
        if supplement.meta.capture_sha256.isin(reserved.meta.capture_sha256).any():
            raise ValueError("Supplement repeats a reserved recording")

    # Compare the float precision used by XGBoost. Conflicting scenario
    # labels cannot teach a distinction when the inputs are identical.
    def fingerprints(frame: FeatureFrame) -> pd.Series:
        return pd.util.hash_pandas_object(
            frame.X[ACTIVITY_SCHEMA].astype("float32"), index=False
        )

    codes = fingerprints(supplement)
    unambiguous = supplement.y.groupby(codes).transform("nunique").eq(1)
    distinct = ~codes.duplicated() & ~codes.isin(fingerprints(training))
    # Singletons and unrecognized event types give little evidence about
    # the whole recording's tactic. Evaluation still includes every window.
    informative = supplement.X.event_count.gt(1) & supplement.X[EVIDENCE].sum(
        axis=1
    ).gt(0)
    accepted = _select(supplement, unambiguous & distinct & informative)
    if accepted.X.empty:
        raise ValueError("No usable supplemental windows")
    return accepted


def _family_matrix(frame: FeatureFrame, labels: list[str]) -> xgb.DMatrix:
    if (
        frame.y is None
        or frame.y.isna().any()
        or set(frame.y) != set(labels) - {"BENIGN"}
    ):
        raise ValueError("Family training needs labeled attacks from all four families")
    groups = frame.meta.capture_sha256
    if (
        groups.isna().any()
        or not frame.X.index.equals(frame.y.index)
        or not groups.index.equals(frame.y.index)
    ):
        raise ValueError("Training features, labels and recording groups must align")
    # Reuse windows with observed details to represent collectors omitting
    # both fields. Never generate additional evaluation observations.
    missing = _select(frame, frame.X[OPTIONAL_DETAILS].notna().any(axis=1))
    missing.X[OPTIONAL_DETAILS] = np.nan
    fit = _combine(frame, missing)
    truth = fit.y
    return xgb.DMatrix(
        fit.X,
        label=pd.Categorical(truth, categories=labels).codes,
        weight=_recording_weights(truth, fit.meta.capture_sha256),
    )


def refine_activity(
    base: LoadedModel, training: FeatureFrame, *, rounds: int = ROUNDS
) -> LoadedModel:
    if rounds < 1:
        raise ValueError("Expected positive refinement rounds")
    if not base.manifest.detection_rounds or base.manifest.lane_id != LANE:
        raise ValueError("Expected a SIEM model with a fixed detection prefix")
    if (
        training.y is None
        or not training.y.isin(base.class_labels).all()
        or not training.X.index.equals(training.meta.index)
        or not training.X.index.equals(training.y.index)
    ):
        raise ValueError("Expected aligned windows and known SIEM labels")
    columns = list(training.X.columns)
    if (
        columns not in (CONTEXT_SCHEMA, ACTIVITY_SCHEMA)
        or columns[: len(base.feature_list)] != base.feature_list
    ):
        raise ValueError("Existing features must match the start of the new schema")
    attack = _select(training, training.y.ne("BENIGN"))
    matrix = _family_matrix(attack, base.class_labels)
    # Existing trees reference columns by position. Append columns on a copy
    # so concurrent scoring of the parent cannot see a changed feature schema.
    booster = base.booster.copy()
    booster.set_param({"num_feature": len(columns)})
    booster.feature_names = columns
    booster.feature_types = ["float"] * len(columns)
    params = dict(
        BASE_PARAMS,
        num_class=len(base.class_labels),
        nthread=xgb_threads(),
        max_depth=2,
        min_child_weight=0.1,
        max_delta_step=1,
        eta=0.08,
        subsample=0.9,
        colsample_bytree=0.85,
    )
    updated = xgb.train(params, matrix, num_boost_round=rounds, xgb_model=booster)
    stats = dict(
        base.train_stats,
        features=len(columns),
        num_boost_round=updated.num_boosted_rounds(),
        activity_rounds=rounds,
        activity_windows=len(attack.X),
        activity_class_counts=attack.y.value_counts().to_dict(),
        masked_training_views=matrix.num_row() - len(attack.X),
        activity_params=params,
        medians=training.X.median().fillna(0).to_dict(),
        feature_stats=feature_statistics(training.X),
    )
    return replace(
        base, booster=updated, feature_list=columns, train_stats=stats, metrics={}
    )


def _context_loss(
    margins: np.ndarray,
    data: xgb.DMatrix,
    observed: np.ndarray,
    benign: int | None = None,
) -> tuple[np.ndarray, np.ndarray]:
    """Optimize the same conditional softmax that the scorer uses on alerts."""
    if benign is not None:
        margins = margins.copy()
        margins[:, benign] = -np.inf
    probabilities = np.exp(margins - margins.max(axis=1, keepdims=True))
    probabilities /= probabilities.sum(axis=1, keepdims=True)
    weights = data.get_weight()[:, None]
    curvature = 2 * weights * probabilities * (1 - probabilities)
    probabilities[np.arange(len(margins)), data.get_label().astype(int)] -= 1
    gradient = weights * probabilities
    # Keep leaves shared with missing-context windows close to a zero update.
    gradient[~observed] = 0
    curvature[~observed] = NO_CONTEXT_CURVATURE
    return gradient, curvature


def _recording_weights(labels: pd.Series, captures: pd.Series) -> pd.Series:
    """Temper long recordings within each family, then balance families."""
    if captures.isna().any() or not captures.index.equals(labels.index):
        raise ValueError("Each family window must have an aligned recording digest")
    count = labels.groupby([labels, captures]).transform("size")
    weights = count.pow(-0.5)
    weights /= weights.groupby(labels).transform("sum")
    weights *= labels.groupby(labels).transform("size").pow(0.5)
    return weights / weights.mean()


def distinct_attack_patterns(
    alerts: FeatureFrame,
) -> tuple[FeatureFrame, dict[str, int]]:
    """Keep one observation per unambiguous input at XGBoost precision."""
    if alerts.y is None or not alerts.X.index.equals(alerts.y.index):
        raise ValueError("Pattern selection requires aligned labels")
    codes = pd.util.hash_pandas_object(alerts.X.astype("float32"), index=False)
    ambiguous = alerts.y.groupby(codes).transform("nunique").gt(1)
    repeated = codes.duplicated() & ~ambiguous
    selected = _select(alerts, ~(ambiguous | repeated))
    return selected, {
        "input": len(alerts.X),
        "ambiguous": int(ambiguous.sum()),
        "repeated": int(repeated.sum()),
        "retained": len(selected.X),
    }


def refine_evidence(
    base: LoadedModel, examples: FeatureFrame, *, rebuild: bool = False
) -> LoadedModel:
    """Fit corrections for alert families without changing the detection prefix."""
    expected = (
        (FAMILY_SCHEMA, PROCESS_SCHEMA, FEATURE_COLUMNS)
        if rebuild
        else (CONTEXT_SCHEMA,)
    )
    previous_params = "family_evidence_params" if rebuild else "activity_params"
    if (
        base.feature_list not in expected
        or list(examples.X) != FEATURE_COLUMNS
        or previous_params not in base.train_stats
    ):
        raise ValueError(
            "Incompatible SIEM parent or incomplete training feature schema"
        )
    if (
        examples.y is None
        or not examples.y.isin(base.class_labels).all()
        or not examples.X.index.equals(examples.y.index)
        or not examples.X.index.equals(examples.meta.index)
        or "capture_sha256" not in examples.meta
    ):
        raise ValueError(
            "Expected aligned SIEM examples with labels and recording digests"
        )
    alerts = _select(examples, examples.y.ne("BENIGN"))
    if not rebuild:
        return _refine_columns(base, alerts, FAMILY_ROUNDS, conditional=True)
    retained, counts = distinct_attack_patterns(alerts)
    model = _refine_columns(
        base, retained, REBUILD_ROUNDS, conditional=True, rebuild=True
    )
    model.train_stats["pattern_selection"] = counts
    return model


def refine_context(
    base: LoadedModel, examples: FeatureFrame, *, rounds: int = CONTEXT_ROUNDS
) -> LoadedModel:
    """Learn only from the new behavioral columns within the same booster."""
    if (
        base.feature_list not in (ACTIVITY_SCHEMA, CONTEXT_SCHEMA)
        or list(examples.X) not in (CONTEXT_SCHEMA, FEATURE_COLUMNS)
        or base.manifest.lane_id != LANE
        or not base.manifest.detection_rounds
        or rounds < 1
    ):
        raise ValueError("Context refinement requires a compatible SIEM detector")
    return _refine_columns(base, examples, rounds, conditional=False)


def _refine_columns(
    base: LoadedModel,
    examples: FeatureFrame,
    rounds: int,
    *,
    conditional: bool,
    rebuild: bool = False,
) -> LoadedModel:
    if base.manifest.lane_id != LANE or not base.manifest.detection_rounds:
        raise ValueError("SIEM family updates require a frozen attack detector")
    truth = examples.y
    if (
        truth is None
        or not truth.index.equals(examples.X.index)
        or set(truth) != set(base.class_labels) - {"BENIGN"}
    ):
        raise ValueError("Context refinement requires every attack family")
    columns = FEATURE_COLUMNS if conditional else CONTEXT_SCHEMA
    selected = FEATURE_COLUMNS if conditional else CONTEXT_COLUMNS
    context = examples.X[FAMILY_COLUMNS if conditional else CONTEXT_COLUMNS]
    observed = context.gt(0).any(axis=1).to_numpy()
    if not observed.any():
        raise ValueError("No optional Windows context in the training exports")
    if conditional:
        # Older event counts still carry information when audit details are absent.
        observed = np.ones(len(truth), dtype=bool)
        weights = _recording_weights(truth, examples.meta.capture_sha256)
        benign = base.class_labels.index("BENIGN")
    else:
        weights = truth.groupby(truth).transform("size").pow(-0.5)
        benign = None
    matrix = xgb.DMatrix(
        examples.X[columns],
        label=pd.Categorical(truth, categories=base.class_labels).codes,
        feature_weights=None
        if rebuild
        else pd.Index(columns).isin(selected).astype(float),
        weight=weights / weights.mean(),
    )
    # Slicing preserves the detector but removes all legacy family corrections.
    booster = (
        base.booster[: base.manifest.detection_rounds]
        if rebuild
        else base.booster.copy()
    )
    booster.set_param({"num_feature": len(columns)})
    booster.feature_names = columns
    booster.feature_types = ["float"] * len(columns)
    params = dict(
        base.train_stats["family_evidence_params" if rebuild else "activity_params"],
        max_depth=4 if conditional else 3,
        colsample_bytree=FAMILY_SAMPLE_RATIO if conditional else CONTEXT_SAMPLE_RATIO,
        nthread=xgb_threads(),
    )
    if rebuild:
        params.update(REBUILD_PARAMS)
    updated = xgb.train(
        params,
        matrix,
        num_boost_round=rounds,
        xgb_model=booster,
        obj=lambda margins, data: _context_loss(margins, data, observed, benign),
    )
    new_splits = updated[booster.num_boosted_rounds() :].get_score()
    if not new_splits or set(new_splits).difference(selected):
        raise ValueError("No splits or unexpected columns in the refinement rounds")
    inherited = base.train_stats
    if rebuild:
        # The removed rounds and their sample counts no longer describe this fit.
        inherited = {
            k: v
            for k, v in inherited.items()
            if not k.startswith(("family_", "activity_", "context_", "technique_"))
            and k not in {"supplement", "masked_training_views"}
        }
    stats = dict(
        inherited,
        features=len(columns),
        num_boost_round=updated.num_boosted_rounds(),
        feature_stats={**base.feature_stats, **feature_statistics(context)},
        medians={**base.medians, **context.median().to_dict()},
    )
    prefix = "family_evidence" if conditional else "context"
    stats[f"{prefix}_rounds"] = inherited.get(f"{prefix}_rounds", 0) + rounds
    stats[f"{prefix}_windows"] = int(observed.sum())
    stats[f"{prefix}_class_counts"] = truth.loc[observed].value_counts().to_dict()
    stats[f"{prefix}_params"] = params
    return replace(base, booster=updated, feature_list=columns, train_stats=stats)


def compare(base: LoadedModel, candidate: LoadedModel, frame: FeatureFrame) -> dict:
    labels = base.class_labels
    if (
        labels != candidate.class_labels
        or frame.y is None
        or not frame.y.isin(labels).all()
    ):
        raise ValueError(
            "Expected aligned model classes and verified evaluation labels"
        )
    truth = pd.Categorical(frame.y, categories=labels).codes
    before, old = score_matrix(base, prepare_matrix(base, frame.X))
    after, new = score_matrix(candidate, prepare_matrix(candidate, frame.X))
    benign = labels.index("BENIGN")
    if not np.array_equal(before[:, benign], after[:, benign]) or not np.array_equal(
        old == benign, new == benign
    ):
        raise ValueError("Family refinement changed the underlying attack detector")
    return {
        "base": classification_metrics(truth, old, labels),
        "candidate": classification_metrics(truth, new, labels),
    }


def _verified_replay(
    path: Path, operations: pd.DataFrame | None = None
) -> tuple[FeatureFrame, str]:
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    frame = read_replay(path, operations)
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
            raise ValueError("Replay changed during training")
    return frame, digest


def _evidence_training(
    original: FeatureFrame,
    dev: FeatureFrame,
    paths: list[Path],
    *,
    operations: dict[Path, pd.DataFrame] | None = None,
) -> tuple[FeatureFrame, list[str]]:
    """Keep all windows of the same recording together, including secondary sources."""
    frames = []
    digests = []
    seen = set(original.meta.capture_sha256) | set(dev.meta.capture_sha256)
    for path in paths:
        frame, digest = _verified_replay(path, (operations or {}).get(path))
        hashes = recording_hashes(path)
        if digest in digests or hashes & seen:
            raise ValueError("Family replay repeats a recording")
        if frame.y.eq("BENIGN").any():
            raise ValueError("Family replays require labeled attack windows")
        seen.update(hashes)
        digests.append(digest)
        frames.append(frame)
    if not frames:
        raise ValueError("Missing family recordings")
    replay = frames[0]
    for frame in frames[1:]:
        replay = _combine(replay, frame)
    if replay.meta.duplicated(KEYS).any():
        raise ValueError("Family replays overlap a host window")
    return _training_rows(original, replay, dev), digests


def _family_notes(notes: list[str], digests: list[str], rebuild: bool) -> list[str]:
    result = list(notes)
    for digest in digests:
        if not any(note.endswith(f"SHA256: {digest}") for note in result):
            result.append(f"Replay SHA256: {digest}")
    result.append(
        "Four-family conditional loss across all SIEM features. Inverse "
        "square-root recording and class weighting."
    )
    if rebuild:
        result.append(
            "Replaced all post-detector rounds using distinct, "
            "unambiguous attack patterns."
        )
    return result


def publish(
    base: LoadedModel,
    original: FeatureFrame,
    dev: FeatureFrame,
    version: str,
    replay_path: Path,
    supplement: Path | None = None,
    *,
    context_only: bool = False,
    family_replays: list[Path] | None = None,
    rebuild: bool = False,
) -> LoadedModel:
    if rebuild and family_replays is None:
        raise ValueError("Rebuilding families requires --family-replays")
    if supplement is not None and base.train_stats.get("context_rounds"):
        raise ValueError(
            "Use the original pre-context parent for supplemental training"
        )
    if set(dev.y) != set(base.class_labels):
        raise ValueError("Development must cover every SIEM class")
    notes = [*base.manifest.notes, f"Parent version: {base.manifest.version}"]
    if family_replays is not None:
        if context_only or supplement:
            raise ValueError("Select only one SIEM refinement mode")
        paths = [replay_path, *family_replays]
        training, digests = _evidence_training(original, dev, paths)
        notes = _family_notes(notes, digests, rebuild)
        model = refine_evidence(base, training, rebuild=rebuild)
        model.train_stats["family_training_counts"] = model.train_stats[
            "family_evidence_class_counts"
        ]
        source = f"{base.manifest.version} + family evidence from " + ", ".join(
            path.name for path in paths
        )
        return _save_candidate(base, model, dev, version, notes, source)
    replay, replay_digest = _verified_replay(replay_path)
    training = _training_rows(original, replay, dev)
    if context_only and (
        supplement is not None
        or base.feature_list != CONTEXT_SCHEMA
        or f"Replay SHA256: {replay_digest}" in notes
        or f"Supplement SHA256: {replay_digest}" in notes
    ):
        raise ValueError(
            "Context-only updates require a new replay and a context model"
        )
    if f"Replay SHA256: {replay_digest}" not in notes:
        notes.append(f"Replay SHA256: {replay_digest}")
    rounds = ROUNDS
    use_context = False
    if supplement is not None:
        incoming, digest = _verified_replay(supplement)
        use_context = incoming.X[CONTEXT_COLUMNS].gt(0).any().any()
        accepted = filter_supplement(incoming, training, dev)
        training = _combine(training, accepted)
        rounds = SUPPLEMENT_ROUNDS
        notes.append(f"Supplement SHA256: {digest}")
    activity = replace(training, X=training.X[CONTEXT_SCHEMA])
    if use_context:
        activity = replace(training, X=training.X[ACTIVITY_SCHEMA])
    if context_only:
        model = refine_context(base, replay, rounds=CONTEXT_REPLAY_ROUNDS)
        notes.append(f"Context-only update using {CONTEXT_REPLAY_ROUNDS} rounds.")
    else:
        model = refine_activity(base, activity, rounds=rounds)
    if supplement is not None:
        model.train_stats["supplement"] = {
            "windows": len(incoming.X),
            "accepted": len(accepted.X),
            "class_counts": accepted.y.value_counts().to_dict(),
        }
        if use_context:
            # Reuse only the replay and supplemental sources for context.
            model = refine_context(model, _combine(replay, incoming))
    addition = replay_path.name if context_only else "masked optional-detail replay"
    source = (
        (base.manifest.data_source or LANE)
        + " + "
        + (supplement.name if supplement else addition)
    )
    return _save_candidate(base, model, dev, version, notes, source)


def _save_candidate(
    base: LoadedModel,
    model: LoadedModel,
    dev: FeatureFrame,
    version: str,
    notes: list[str],
    source: str,
) -> LoadedModel:
    target = model_version_dir(base.model_dir.parents[1], LANE, version)
    comparison = compare(base, model, dev)
    scores = comparison["candidate"]
    for metric in ("accuracy", "macro_f1"):
        if scores[metric] < comparison["base"][metric]:
            raise ValueError(f"Development {metric} regressed")
    feature_set = {
        tuple(FEATURE_COLUMNS): FEATURE_SET_VERSION,
        tuple(PROCESS_SCHEMA): PROCESS_FEATURE_SET,
        tuple(FAMILY_SCHEMA): FAMILY_FEATURE_SET,
        tuple(CONTEXT_SCHEMA): CONTEXT_FEATURE_SET,
    }[tuple(model.feature_list)]
    manifest = base.manifest.model_copy(
        update={
            "version": version,
            "feature_set_version": feature_set,
            "trained_at": datetime.now(UTC).isoformat(),
            "data_source": source,
            "notes": [
                *notes,
                "Development used for model selection. "
                "Exclude all replay captures from release tests.",
            ],
        }
    )
    metrics = dict(
        scores,
        holdout=scores,
        class_counts=base.metrics["class_counts"],
        data_source=source,
        evaluation="Development recordings, used for selection",
    )
    with publish_model_directory(target) as staged:
        model.booster.save_model(staged / "model.json")
        write_manifest(staged, manifest)
        for filename, value in (
            ("train_stats", model.train_stats),
            ("metrics", metrics),
            ("feature_list", model.feature_list),
            ("class_labels", model.class_labels),
        ):
            (staged / f"{filename}.json").write_text(
                json.dumps(value, indent=2, allow_nan=False), encoding="utf-8"
            )
        if compare(base, load_artifact(staged), dev) != comparison:
            raise ValueError("Reloaded SIEM results differ from in-memory scores")
    return load_artifact(target)


def parent_partitions(
    base: LoadedModel, training: Path, development: Path
) -> tuple[FeatureFrame, FeatureFrame]:
    """Require the exact capture split recorded by the parent."""
    spec = discover_lanes()[LANE]
    digests = set()
    frames = []
    for role, path in (("Training", training), ("Evaluation", development)):
        previous = digests.copy()
        frames.append(read_captures(path, spec, digests))
        digest = hashlib.sha256(
            "".join(sorted(digests - previous)).encode()
        ).hexdigest()
        if f"{role} content SHA256: {digest}" not in base.manifest.notes:
            raise ValueError(f"{role} captures differ from the parent model")
    return frames[0], frames[1]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-version", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument(
        "--rebuild-families",
        action="store_true",
        help="Replace the family rounds using distinct training patterns",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--family-replays",
        type=Path,
        nargs="+",
        help="Additional reviewed recordings for conditional family training",
    )
    mode.add_argument(
        "--context-only",
        action="store_true",
        help="Update optional event context on a context-aware parent",
    )
    mode.add_argument("--supplement", type=Path, help="Additional attack recording CSV")
    for option in ("data", "development", "replay"):
        parser.add_argument("--" + option, type=Path, required=True)
    args = parser.parse_args()
    if args.rebuild_families and args.family_replays is None:
        parser.error("--rebuild-families requires --family-replays")
    base = load_artifact(
        model_version_dir(PROJECT_DIR / "models", LANE, args.base_version)
    )
    original, dev = parent_partitions(base, args.data, args.development)
    model = publish(
        base,
        original,
        dev,
        args.version,
        args.replay,
        args.supplement,
        context_only=args.context_only,
        family_replays=args.family_replays,
        rebuild=args.rebuild_families,
    )
    print(f"Saved offline candidate to {model.model_dir}")


if __name__ == "__main__":
    main()
