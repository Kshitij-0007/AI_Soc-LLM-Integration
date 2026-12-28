"""Update SIEM family margins using the parent's verified Windows recordings."""

import argparse
import hashlib
import io
from dataclasses import replace
from pathlib import Path

import pandas as pd

from app.core.contracts import FeatureFrame
from app.core.model_manifest import model_version_dir
from app.core.predictor import LoadedModel, load_artifact
from app.core.training import PROJECT_DIR, feature_statistics
from app.lanes.siem_edr.adaptation import fit_family_rounds
from app.lanes.siem_edr.features import FAMILY_SCHEMA, FEATURE_COLUMNS, PROCESS_SCHEMA
from app.lanes.siem_edr.operations import CORROBORATION_COLUMNS, OPERATION_COLUMNS
from app.lanes.siem_edr.parser import recording_hashes
from app.lanes.siem_edr.refinement import (
    LANE,
    _combine,
    _evidence_training,
    _recording_weights,
    _save_candidate,
    _select,
    distinct_attack_patterns,
    parent_partitions,
)
from app.lanes.siem_edr.release import refinement_hashes

EVENT_SIGNALS = {
    "Credential Access": [
        "authority_process_access",
        "logon_failure",
        "credential_read",
        "identity_path",
        "raw_read",
        "sql_login_failure",
    ],
    "Defense Evasion": [
        "audit_clear",
        "audit_policy",
        "firewall_policy",
        "system_clear",
        "process_tamper",
        "unsigned_module",
        "security_path",
        "file_time_change",
    ],
    "Lateral Movement": [
        "remote_interactive_logon",
        "session_reconnect",
        "remote_service_port",
        "share_access",
        "explicit_credentials",
    ],
    "Persistence": [
        "account_change",
        "group_membership",
        "account_credentials",
        "startup_path",
        "wmi_subscription",
        "task_change",
        "task_registered",
        "service_install",
        "service_created",
    ],
}
PROCESS_SIGNALS = {
    "Credential Access": ["cmd_identity"],
    "Defense Evasion": ["cmd_control"],
    "Lateral Movement": ["cmd_remote"],
    "Persistence": ["cmd_autostart"],
}
CORROBORATED_SIGNALS = {
    "Credential Access": ["credential_evidence"],
    "Defense Evasion": ["cmd_control"],
    "Lateral Movement": ["session_evidence"],
    "Persistence": ["access_modification"],
}
CORROBORATED_INPUTS = [
    *CORROBORATION_COLUMNS,
    "cmd_control",
    "cmd_module",
    "cmd_registry_write",
]
EVIDENCE_WEIGHT = 2.0
EVENT_ROUNDS = 30
EVENT_PENALTY = 2.0
PROCESS_ROUNDS = 120
CORROBORATED_ROUNDS = 80
CORROBORATED_WEIGHT = 4.0
REPLAY_ROUNDS = 30
HISTORY_CURVATURE = 10.0


def evidence_weights(
    frame: FeatureFrame,
    signals: dict[str, list[str]],
    *,
    factor: float = EVIDENCE_WEIGHT,
) -> pd.Series:
    """Temper scenario labels on ambiguous background windows without relabeling."""
    weights = _recording_weights(frame.y, frame.meta.capture_sha256)
    observed = pd.DataFrame(
        {name: frame.X[columns].gt(0).any(axis=1) for name, columns in signals.items()}
    )
    # Only one supporting family is interpretable. Multiple families or
    # absent signals retain the normal recording and class weights.
    single = observed.sum(axis=1).eq(1)
    agrees = observed.idxmax(axis=1).eq(frame.y)
    weights.loc[single & agrees] *= factor
    weights.loc[single & ~agrees] /= factor
    return weights


def _attack_windows(
    base: LoadedModel, training: FeatureFrame, expected_schema: list[str]
) -> FeatureFrame:
    if (
        base.manifest.lane_id != LANE
        or not base.manifest.detection_rounds
        or base.feature_list != expected_schema
        or "family_evidence_params" not in base.train_stats
        or set(base.class_labels) != {"BENIGN", *EVENT_SIGNALS}
    ):
        raise ValueError("Incompatible SIEM family booster for this update")
    if (
        training.y is None
        or not training.X.index.equals(training.y.index)
        or not training.X.index.equals(training.meta.index)
        or "capture_sha256" not in training.meta
        or training.meta.capture_sha256.isna().any()
        or list(training.X) != FEATURE_COLUMNS
        or not training.y.isin(base.class_labels).all()
    ):
        raise ValueError("Expected aligned labeled SIEM windows with recording hashes")
    return _select(training, training.y.ne("BENIGN"))


def refine_processes(
    base: LoadedModel, training: FeatureFrame, *, corroborate: bool = False
) -> LoadedModel:
    attacks = _attack_windows(base, training, FAMILY_SCHEMA)
    distinct, counts = distinct_attack_patterns(
        replace(attacks, X=attacks.X[FAMILY_SCHEMA])
    )
    if set(distinct.y) != set(EVENT_SIGNALS):
        raise ValueError("Training needs all four attack families")
    if not attacks.X[OPERATION_COLUMNS].gt(0).any(axis=0).all():
        raise ValueError("Training needs coverage of each process operation")
    if corroborate and not attacks.X[CORROBORATION_COLUMNS].gt(0).any(axis=0).all():
        raise ValueError("Training needs credential, session and access evidence")
    events = fit_family_rounds(
        base,
        distinct,
        stage="event_evidence",
        columns=[col for group in EVENT_SIGNALS.values() for col in group],
        rounds=EVENT_ROUNDS,
        penalty=EVENT_PENALTY,
        anchors=len(distinct.X),
        weights=evidence_weights(distinct, EVENT_SIGNALS),
    )

    return _fit_operations(events, attacks, counts, corroborate=corroborate)


def _fit_operations(
    events: LoadedModel,
    attacks: FeatureFrame,
    counts: dict[str, int],
    *,
    corroborate: bool,
) -> LoadedModel:
    # Expand only after the event correction so all earlier splits keep their
    # original feature indices, including when reproducing the previous fit.
    schema = FEATURE_COLUMNS if corroborate else PROCESS_SCHEMA
    columns = CORROBORATED_INPUTS if corroborate else OPERATION_COLUMNS
    signals = CORROBORATED_SIGNALS if corroborate else PROCESS_SIGNALS
    factor = CORROBORATED_WEIGHT if corroborate else EVIDENCE_WEIGHT
    rounds = CORROBORATED_ROUNDS if corroborate else PROCESS_ROUNDS
    booster = events.booster.copy()
    booster.set_param({"num_feature": len(schema)})
    booster.feature_names = schema
    booster.feature_types = ["float"] * len(schema)
    inputs = attacks.X[schema[len(events.feature_list) :]]
    stats = dict(
        events.train_stats,
        features=len(schema),
        feature_stats={**events.feature_stats, **feature_statistics(inputs)},
        medians={**events.medians, **inputs.median().to_dict()},
        process_training_patterns=counts,
        evidence_weight=EVIDENCE_WEIGHT,
        process_evidence_weight=factor,
        process_signals=signals,
    )
    expanded = replace(events, booster=booster, feature_list=schema, train_stats=stats)
    return fit_family_rounds(
        expanded,
        replace(attacks, X=attacks.X[schema]),
        stage="process_evidence",
        columns=columns,
        rounds=rounds,
        weights=evidence_weights(attacks, signals, factor=factor),
    )


def refine_recordings(
    base: LoadedModel, training: FeatureFrame, incoming: set[str]
) -> LoadedModel:
    """Continue the family fit on disjoint recording groups and historical examples."""
    alerts = _attack_windows(base, training, FEATURE_COLUMNS)
    distinct, counts = distinct_attack_patterns(alerts)
    recent = distinct.meta.capture_sha256.isin(incoming)
    if not recent.any() or set(distinct.y[~recent]) != set(EVENT_SIGNALS):
        raise ValueError("Need new attack patterns and history for all four families")
    # Keep historical rows together so only those rows receive the extra
    # curvature penalty. Give each source the same total training weight.
    history = _select(distinct, ~recent)
    extra = _select(distinct, recent)
    weights = pd.concat(
        [
            _recording_weights(group.y, group.meta.capture_sha256) / len(group.X)
            for group in (history, extra)
        ],
        ignore_index=True,
    )
    model = fit_family_rounds(
        base,
        _combine(history, extra),
        stage="recording_update",
        columns=FEATURE_COLUMNS,
        rounds=REPLAY_ROUNDS,
        depth=3,
        anchors=len(history.X),
        penalty=HISTORY_CURVATURE,
        weights=weights / weights.mean(),
    )
    model.train_stats["recording_update"].update(
        patterns=counts, new_class_counts=extra.y.value_counts().to_dict()
    )
    return model


def main() -> None:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--base-version", required=True)
    cli.add_argument("--version", required=True)
    cli.add_argument("--training", type=Path, required=True)
    cli.add_argument("--development", type=Path, required=True)
    cli.add_argument("--history", type=Path, nargs="+", required=True)
    cli.add_argument("--source", type=Path, required=True)
    cli.add_argument("--operations", type=Path, required=True)
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument(
        "--corroborate",
        action="store_true",
        help="Pool process and event evidence in the shorter feature set 8 fit",
    )
    mode.add_argument(
        "--incoming",
        type=Path,
        help="Additional labeled Windows export for a feature set 8 parent",
    )
    args = cli.parse_args()
    parent = load_artifact(
        model_version_dir(PROJECT_DIR / "models", LANE, args.base_version)
    )
    payload = args.operations.read_bytes()
    operations = pd.read_csv(
        io.BytesIO(payload), compression="gzip", dtype=str, keep_default_na=False
    )
    original, dev = parent_partitions(parent, args.training, args.development)
    paths = [*args.history, args.source]
    if args.incoming:
        paths.append(args.incoming)
    training, digests = _evidence_training(
        original,
        dev,
        paths,
        operations={args.source: operations},
    )
    known = refinement_hashes(parent.manifest.notes)
    if not set(digests[: len(args.history) + 1]).issubset(known):
        raise ValueError("Use only verified training recordings from the parent")
    notes = [*parent.manifest.notes, f"Parent version: {args.base_version}"]
    operation_digest = f"Operations SHA256: {hashlib.sha256(payload).hexdigest()}"
    if args.incoming:
        if digests[-1] in known or operation_digest not in notes:
            raise ValueError("Supply a new export and the parent's process summaries")
        model = refine_recordings(parent, training, recording_hashes(args.incoming))
        notes.append(f"Replay SHA256: {digests[-1]}")
    else:
        model = refine_processes(parent, training, corroborate=args.corroborate)
        notes.append(operation_digest)
    notes.append("Conditional Windows family fit. Detection prefix unchanged.")
    if args.corroborate:
        notes.append("Joint credential, remote session and access-change evidence.")
    saved = _save_candidate(
        parent,
        model,
        dev,
        args.version,
        notes,
        f"{args.base_version} + process evidence for {paths[-1].name}",
    )
    print(f"Saved offline candidate to {saved.model_dir}")


if __name__ == "__main__":
    main()
