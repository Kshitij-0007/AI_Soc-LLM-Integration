"""SIEM family refinement invariants, independent of downloaded artifacts."""

import hashlib
import json

import numpy as np
import pandas as pd
import pytest
import xgboost as xgb

from app.core.contracts import FeatureFrame
from app.core.discovery import discover_lanes
from app.core.predictor import load_artifact
from app.core.training import BASE_PARAMS, train_and_save
from app.lanes.siem_edr.activity import ACTIVITY_COLUMNS, FAMILY_COLUMNS
from app.lanes.siem_edr.adaptation import (
    ADAPTATION_COLUMNS,
    ADAPTATION_ROUNDS,
    ANCHOR_CURVATURE,
    SIGNAL_ROUNDS,
    adapt,
    security_views,
)
from app.lanes.siem_edr.context import CONTEXT_COLUMNS
from app.lanes.siem_edr.features import CONTEXT_SCHEMA, FEATURE_COLUMNS, build_features
from app.lanes.siem_edr.operations import (
    OPERATION_COLUMNS,
    attach_operations,
    summarize_process,
)
from app.lanes.siem_edr.parser import parse, recording_hashes
from app.lanes.siem_edr.process_refinement import (
    CORROBORATED_SIGNALS,
    CORROBORATED_WEIGHT,
    PROCESS_SIGNALS,
    REPLAY_ROUNDS,
    evidence_weights,
    refine_recordings,
)
from app.lanes.siem_edr.refinement import (
    ACTIVITY_SCHEMA,
    NO_CONTEXT_CURVATURE,
    REBUILD_ROUNDS,
    _context_loss,
    _evidence_training,
    _family_matrix,
    _recording_weights,
    _training_rows,
    compare,
    distinct_attack_patterns,
    filter_supplement,
    read_replay,
    refine_activity,
    refine_context,
    refine_evidence,
)
from app.lanes.siem_edr.release import failures, verify_refinements


def test_process_evidence_is_scoped_redacted_and_independent_of_labels(tmp_path):
    path = tmp_path / "process.csv"
    data = pd.DataFrame(
        {
            "timestamp": "2026-01-01T01:02:00Z",
            "host_name": ["a", "b", "c", "d", "e"],
            "channel": ["Sysmon", "Security", "Security", "Security", "Sysmon"],
            "event_id": [1, 4688, 4624, 4720, 1],
            "CommandLine": [
                "cmdkey private-value",
                "New-LocalUser password private-value",
                "cmdkey",
                "",
                "AtomicT1003-password",
            ],
        }
    )
    data.to_csv(path, index=False)
    parsed = parse(path)
    assert "CommandLine" not in parsed
    assert "private-value" not in parsed.to_json()
    spec = discover_lanes()["siem_edr"]
    features = build_features(parsed, spec).X
    assert features.cmd_identity.tolist() == [1, 0, 0, 0, 0]
    assert features.cmd_autostart.tolist() == [0, 1, 0, 1, 0]
    pd.testing.assert_frame_equal(
        features, build_features(parsed.assign(label="Persistence"), spec).X
    )
    nested = tmp_path / "process.jsonl"
    nested.write_text(
        json.dumps({"winlog": {"event_data": {"CommandLine": "cmdkey"}}}),
        encoding="utf-8",
    )
    assert parse(nested, "jsonl").process_context.item() == "secret_store"
    assert not summarize_process("", " " * 8192 + "cmdkey")


def test_process_summaries_must_match_the_correct_recording_and_time():
    raw = pd.DataFrame(
        {
            "timestamp": ["one", "two", "three"],
            "recording": ["x", "x", "y"],
            "event_id": ["1", "5", "1"],
            "channel": "Sysmon",
        }
    )
    summary = raw.loc[[2, 0], ["recording", "timestamp"]].assign(
        process_context=["remote", "identity"]
    )
    assert attach_operations(raw, summary).process_context.tolist() == [
        "identity",
        "",
        "remote",
    ]
    for invalid in (
        summary.iloc[:1],
        summary.assign(recording="z"),
        pd.concat([summary, summary]),
        summary.assign(label="label"),
        summary.assign(process_context="arbitrary"),
    ):
        with pytest.raises(ValueError):
            attach_operations(raw, invalid)


def test_credential_strength_requires_distinct_launches_in_one_host_window():
    raw = pd.DataFrame(
        {
            "timestamp": [
                f"2026-02-01T00:{time}Z"
                for time in ["00:00", "00:00", "05:00", "00:00", "00:01", "00:00"]
            ],
            "host_name": ["a", "a", "a", "b", "b", "c"],
            "channel": "Sysmon",
            "event_id": 1,
            "process_context": ["identity|identity"]
            + ["identity"] * 4
            + ["secret_store"],
        }
    )
    spec = discover_lanes()["siem_edr"]
    frame = build_features(raw.iloc[::-1], spec)
    assert frame.X.cmd_identity.tolist() == [1, 1, 1, 1]
    assert frame.X.credential_evidence.tolist() == [0, 0, 2, 2]


def test_remote_parent_is_weak_without_a_matching_service_install():
    raw = pd.DataFrame(
        {
            "timestamp": "2026-02-01T01:00:00Z",
            "host_name": list("abbcddee"),
            "channel": [
                "Sysmon",
                "Sysmon",
                "System",
                "Security",
                "Security",
                "Security",
                "Security",
                "System",
            ],
            "event_id": [1, 1, 7045, 4624, 4624, 5379, 4624, 7045],
            "logon_type": [None, None, None, 3, 3, None, 10, None],
            "audit_context": ["parent_remote_client"] * 2 + [None] * 6,
        }
    )
    frame = build_features(raw, discover_lanes()["siem_edr"])
    assert frame.X.session_evidence.tolist() == [0, 2, 1, 0, 2]
    assert frame.X.credential_evidence.tolist() == [0, 0, 0, 1, 0]


def test_access_events_resolve_ambiguous_startup_commands():
    raw = pd.DataFrame(
        {
            "timestamp": "2026-02-01T01:00:00Z",
            "host_name": list("abcc"),
            "channel": ["Sysmon", "Sysmon", "Sysmon", "Security"],
            "event_id": [1, 1, 1, 4720],
            "process_context": [
                "autostart",
                "autostart|registry_write",
                "autostart|control",
                "",
            ],
        }
    )
    frame = build_features(raw, discover_lanes()["siem_edr"])
    assert frame.X.cmd_autostart.tolist() == [1, 1, 1]
    assert frame.X.access_modification.tolist() == [1, 0, 1]
    training = FeatureFrame(
        frame.X, frame.meta.assign(capture_sha256="a"), pd.Series(["Persistence"] * 3)
    )
    weights = evidence_weights(
        training, CORROBORATED_SIGNALS, factor=CORROBORATED_WEIGHT
    )
    assert weights.tolist() == [CORROBORATED_WEIGHT, 1, 1]


def test_only_unambiguous_support_changes_recording_weights():
    x = pd.DataFrame(0.0, index=range(4), columns=OPERATION_COLUMNS)
    x.loc[[0, 2], "cmd_identity"] = 1
    x.loc[[1, 2], "cmd_control"] = 1
    frame = FeatureFrame(
        x,
        pd.DataFrame({"capture_sha256": ["a"] * 4}),
        pd.Series(["Credential Access"] * 4),
    )
    assert evidence_weights(frame, PROCESS_SIGNALS).tolist() == [2, 0.5, 1, 1]


def test_recording_update_keeps_detector_and_excludes_duplicate_patterns(tmp_path):
    labels = pd.Series(["BENIGN", *PROCESS_SIGNALS] * 32)
    x = pd.DataFrame(0.0, index=labels.index, columns=FEATURE_COLUMNS)
    x["event_count"] = np.arange(len(x)) + 1
    x["logon_success"] = labels.eq("BENIGN").astype(float)
    x["process_start"] = np.arange(len(x)) % 5
    groups = pd.DataFrame({"capture_sha256": np.where(x.index < 80, "old", "new")})
    result = train_and_save(
        FeatureFrame(x.iloc[:80], groups.iloc[:80], labels.iloc[:80]),
        "siem_edr",
        models_dir=tmp_path,
        cv_folds=0,
        n_jobs=1,
    )
    parent = load_artifact(tmp_path / "siem_edr" / result["version"])
    rounds = parent.booster.num_boosted_rounds()
    parent.manifest.detection_rounds = rounds
    parent.train_stats["family_evidence_params"] = dict(BASE_PARAMS, num_class=5)
    x.loc[81] = x.loc[1]
    frame = FeatureFrame(x, groups, labels)
    with pytest.raises(ValueError, match="new attack patterns"):
        refine_recordings(parent, frame, {"missing"})
    updated = refine_recordings(parent, frame, {"new"})
    stats = updated.train_stats["recording_update"]
    assert stats["examples"] == 63
    assert stats["anchors"] == 64
    assert stats["patterns"]["repeated"] == 1
    assert parent.booster.num_boosted_rounds() == rounds
    assert updated.booster.num_boosted_rounds() == rounds + REPLAY_ROUNDS
    compare(parent, updated, frame)


def test_release_checks_each_family_even_when_overall_accuracy_is_high():
    scores = {
        "accuracy": 0.99,
        "attack_vs_benign": {"false_positive_rate": 0.001},
        "per_class": {
            "A": {"support": 10, "recall": 0.9, "precision": 0.89},
            "B": {"support": 0, "recall": 1.0, "precision": 1.0},
        },
    }
    problems = failures(scores, ["BENIGN", "A", "B"])
    assert len(problems) == 3
    assert any(item.startswith("A precision") for item in problems)
    assert failures(scores, ["A"]) == problems[:1]
    scores["per_class"]["A"]["precision"] = 0.9
    assert not failures(scores, ["A"])
    del scores["per_class"]["A"]["precision"]
    assert failures(scores, ["A"], require_precision=True)


def test_release_verifies_all_parent_and_current_refinements():
    notes = ["Replay SHA256: a", "Replay SHA256: b", "Supplement SHA256: c", "other"]
    verify_refinements(notes, {"a", "b", "c"})
    verify_refinements([], set())
    for invalid in [set(), {"b", "c"}, {"a", "b"}, {"a", "b", "d"}]:
        with pytest.raises(ValueError, match="refinement-data"):
            verify_refinements(notes, invalid)


def test_recording_hashes_preserve_secondary_recordings(tmp_path):
    capture = tmp_path / "combined.csv"
    pd.DataFrame({"recording": ["a" * 64, "B" * 64, "a" * 64]}).to_csv(
        capture, index=False
    )
    assert recording_hashes(tmp_path) == {"a" * 64, "b" * 64}
    pd.DataFrame({"recording": ["x" * 64]}).to_csv(capture, index=False)
    with pytest.raises(ValueError, match="digest"):
        recording_hashes(capture)


def test_activity_separates_windows_channels_and_out_of_order_events():
    raw = pd.DataFrame(
        {
            "timestamp": [
                "2026-02-01T00:00:05Z",
                "2026-02-01T00:00:00Z",
                "2026-02-01T00:00:00Z",
                "2026-02-01T00:05:00Z",
            ],
            "host_name": "example",
            "event_id": [13, 13, 12, 104],
            "channel": ["Sysmon", "System", "Sysmon", "System"],
        }
    )
    result = build_features(raw, discover_lanes()["siem_edr"])
    assert result.X.registry_value.tolist() == [1, 0]
    assert result.X.system_clear.tolist() == [0, 1]
    assert result.X.longest_gap_seconds.tolist() == [5, 0]
    assert result.X.peak_second_share.tolist() == pytest.approx([2 / 3, 1])


def test_context_is_coarse_and_equivalent_across_exports(tmp_path):
    details = {
        "Image": r"C:\Users\private\CMD.EXE",
        "ParentImage": "explorer.exe",
        "TargetObject": r"HKLM\CurrentControlSet\Services\private",
        "DestinationPort": 445,
        "Signed": False,
    }
    csv = tmp_path / "flat.csv"
    lines = tmp_path / "nested.jsonl"
    pd.DataFrame([details]).to_csv(csv, index=False)
    lines.write_text(json.dumps({"winlog": {"event_data": details}}), encoding="utf8")
    flat = parse(csv)
    nested = parse(lines, "jsonl")
    assert list(flat) == list(nested) == ["audit_context"]
    assert flat.audit_context.item() == nested.audit_context.item()
    assert set(flat.audit_context.item().split("|")) == {
        "image_interpreter",
        "parent_shell",
        "service_path",
        "remote_service_port",
        "unsigned_module",
    }


def test_missing_and_invalid_context_cannot_inflate_counts():
    spec = discover_lanes()["siem_edr"]
    raw = pd.DataFrame(
        {
            "timestamp": "2026-02-01",
            "host_name": "a",
            "event_id": 13,
            "audit_context": [
                None,
                "user_path",
                "user_path|user_path",
                "user_path|invalid",
                "|" * 10000,
            ],
        }
    )
    sparse = build_features(raw.drop(columns="audit_context"), spec).X
    rich = build_features(raw, spec).X
    assert not sparse[CONTEXT_COLUMNS].any().any()
    assert rich.user_path.item() == rich[CONTEXT_COLUMNS].sum().sum() == 1
    pd.testing.assert_frame_equal(sparse[ACTIVITY_SCHEMA], rich[ACTIVITY_SCHEMA])


def test_rendered_windows_message_is_reduced_to_categories(tmp_path):
    path = tmp_path / "rendered.csv"
    message = (
        "New Process Name:\tC:\\Windows\\cmd.exe\r\n"
        "Creator Process Name: C:\\Windows\\explorer.exe\n"
        "Destination Port: 445\n"
        "Process Command Line: private data\n"
        "Label: Defense Evasion"
    )
    pd.DataFrame({"Message": [message, None]}).to_csv(path, index=False)
    result = parse(path)
    assert list(result) == ["audit_context"]
    assert result.audit_context.tolist() == [
        "image_interpreter|parent_shell|remote_service_port",
        "",
    ]
    pd.DataFrame({"Message": [message], "DestinationPort": [389]}).to_csv(
        path, index=False
    )
    assert parse(path).audit_context.item().endswith("directory_port")
    pd.DataFrame({"Message": [message], "audit_context": ["user_path"]}).to_csv(
        path, index=False
    )
    assert parse(path).audit_context.item() == "user_path"


def test_family_features_stay_in_one_host_window_and_ignore_labels():
    spec = discover_lanes()["siem_edr"]
    raw = pd.DataFrame(
        {
            "timestamp": ["2026-02-01T00:00:00Z"] * 3 + ["2026-02-01T00:05:00Z"],
            "host_name": ["a", "a", "b", "a"],
            "event_id": [4624, 3, 3, 3],
            "channel": ["Security", "Sysmon", "Sysmon", "Sysmon"],
            "logon_type": [10, None, None, None],
            "audit_context": [None, "directory_port", None, None],
        }
    )
    X = build_features(raw, spec).X
    assert X.remote_session.tolist() == [1, 0, 0]
    assert X.directory_connection.tolist() == [1, 0, 0]
    assert X.session_per_login.tolist() == [0.5, 0, 0]
    assert np.isfinite(X[FAMILY_COLUMNS]).all().all()
    pd.testing.assert_frame_equal(
        X, build_features(raw.assign(label="Persistence"), spec).X
    )


def test_recording_and_class_totals_grow_with_square_root_of_support():
    labels = pd.Series(list("AAAAB"))
    captures = pd.Series(list("xxxyz"))
    weights = _recording_weights(labels, captures)
    totals = weights.groupby(captures).sum()
    assert totals.x == pytest.approx(np.sqrt(3) * totals.y)
    assert totals.x + totals.y == pytest.approx(2 * totals.z)
    assert weights.mean() == pytest.approx(1)
    with pytest.raises(ValueError, match="aligned recording"):
        _recording_weights(labels, captures.iloc[::-1])


def test_distinct_patterns_reject_every_conflicting_copy_at_model_precision():
    frame = FeatureFrame(
        pd.DataFrame({"feature": [1, 1 + 1e-10, 2, 2, 3, np.nan, np.nan]}),
        pd.DataFrame({"capture_sha256": list("abcdefg")}),
        pd.Series(list("ABCCDAA")),
    )
    selected, counts = distinct_attack_patterns(frame)
    assert counts == {"input": 7, "ambiguous": 2, "repeated": 2, "retained": 3}
    assert selected.y.tolist() == ["C", "D", "A"]
    assert selected.meta.capture_sha256.tolist() == ["c", "e", "f"]
    assert len(frame.X) == 7


def test_security_views_keep_only_eligible_training_windows(tmp_path):
    raw = pd.DataFrame(
        {
            "host_name": ["allowed", "allowed", "reserved", "reserved", "single"],
            "timestamp": "2026-03-01T12:00:00Z",
            "event_id": [4624, 1, 4624, 1, 4624],
            "channel": ["Security", "Sysmon", "Security", "Sysmon", "security"],
            "label": "Credential Access",
        }
    )
    path = tmp_path / "events.csv"
    raw.to_csv(path, index=False)
    allowed = build_features(
        raw[raw.host_name != "reserved"], discover_lanes()["siem_edr"]
    )
    allowed.meta["capture_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    views = security_views(tmp_path, allowed)
    assert views.meta.entity_value.tolist() == ["allowed"]
    assert views.X.logon_success.item() == 1
    assert views.X.process_create.item() == 0
    allowed.y[:] = "Persistence"
    with pytest.raises(ValueError, match="matching Security"):
        security_views(tmp_path, allowed)


def test_family_loss_ignores_benign_margin_and_anchors_sparse_windows():
    matrix = xgb.DMatrix(np.zeros((2, 1)), label=[1, 2], weight=[1, 1])
    margins = np.zeros((2, 5))
    margins[:, 0] = 1000
    gradient, curvature = _context_loss(
        margins, matrix, np.array([True, False]), benign=0
    )
    np.testing.assert_allclose(gradient[0], [0, -0.75, 0.25, 0.25, 0.25])
    np.testing.assert_allclose(curvature[0], [0, 0.375, 0.375, 0.375, 0.375])
    np.testing.assert_array_equal(gradient[1], 0)
    np.testing.assert_array_equal(curvature[1], NO_CONTEXT_CURVATURE)
    assert margins[0, 0] == 1000


def test_supplement_excludes_conflicts_duplicates_and_overlap():
    def windows(hosts, counts, labels):
        features = pd.DataFrame(0.0, index=range(len(hosts)), columns=FEATURE_COLUMNS)
        features["event_count"] = counts
        features["process_create"] = 1
        meta = pd.DataFrame(
            {
                "entity_value": list(hosts),
                "window_start": "2026-02-01",
                "capture_sha256": list(hosts),
            }
        )
        return FeatureFrame(features, meta, pd.Series(list(labels)))

    training = windows("a", [2], "A")
    dev = windows("b", [7], "B")
    extra = windows("cdefgh", [1, 2, 3, 3, 4, 4], "AAABBB")
    result = filter_supplement(extra, training, dev)
    assert result.X.event_count.tolist() == [4]
    extra.meta.loc[0, "capture_sha256"] = "b"
    with pytest.raises(ValueError, match="reserved recording"):
        filter_supplement(extra, training, dev)
    with pytest.raises(ValueError, match="reserved host"):
        filter_supplement(dev, training, dev)


def test_replay_rejects_ambiguous_windows_and_repeated_hosts(tmp_path):
    path = tmp_path / "windows.csv"
    raw = pd.DataFrame(
        {
            "timestamp": "2026-02-01",
            "host_name": ["a", "a"],
            "event_id": 13,
            "label": ["Persistence", "Credential Access"],
        }
    )
    raw.to_csv(path, index=False)
    with pytest.raises(ValueError, match="recording SHA"):
        read_replay(path)
    raw["recording"] = "a" * 64
    raw.to_csv(path, index=False)
    with pytest.raises(ValueError, match="ambiguous"):
        read_replay(path)
    raw["label"] = "Persistence"
    raw.to_csv(path, index=False)
    frame = read_replay(path)
    with pytest.raises(ValueError, match="overlaps"):
        _training_rows(frame, frame, frame)
    with pytest.raises(ValueError, match="repeats a recording"):
        _evidence_training(frame, frame, [path])


def test_family_extension_preserves_detector_and_original_columns(tmp_path):
    truth = pd.Series(["BENIGN", "A", "B", "C", "D"] * 20)
    original = ACTIVITY_SCHEMA[: -len(ACTIVITY_COLUMNS)]
    X = pd.DataFrame(0.0, index=truth.index, columns=FEATURE_COLUMNS)
    X["event_count"] = truth.ne("BENIGN").astype(float)
    X["shell_pipeline"] = pd.Categorical(truth).codes.astype(float)
    meta = pd.DataFrame({"capture_sha256": np.arange(len(X))})
    result = train_and_save(
        FeatureFrame(X[original], meta, truth),
        "siem_edr",
        models_dir=tmp_path,
        cv_folds=0,
        n_jobs=1,
    )
    base = load_artifact(tmp_path / "siem_edr" / result["version"])
    base.manifest.detection_rounds = base.booster.num_boosted_rounds()
    training = FeatureFrame(X, meta, truth)
    with pytest.raises(ValueError, match="labeled attacks"):
        _family_matrix(training, base.class_labels)
    activity = refine_activity(base, FeatureFrame(X[ACTIVITY_SCHEMA], meta, truth))
    attack = truth.ne("BENIGN")
    context = FeatureFrame(X.loc[attack].copy(), meta.loc[attack], truth.loc[attack])
    with pytest.raises(ValueError, match="No optional"):
        refine_context(activity, context)
    for name, label in zip(CONTEXT_COLUMNS[:4], "ABCD", strict=True):
        context.X[name] = context.y.eq(label).astype(float)
    revised = refine_context(activity, context)
    assert revised.train_stats["context_windows"] == 80
    continued = refine_context(revised, context, rounds=2)
    assert (
        continued.train_stats["context_rounds"]
        == revised.train_stats["context_rounds"] + 2
    )
    compare(revised, continued, training)
    with pytest.raises(ValueError, match="detector"):
        refine_context(revised, context, rounds=0)
    compare(base, revised, context)
    assert base.booster.feature_names == original
    assert revised.booster.num_features() == len(CONTEXT_SCHEMA)
    assert revised.train_stats["masked_training_views"] == 80
    assert not X.isna().any().any()
    scores = compare(base, revised, training)
    assert scores["candidate"]["attack_vs_benign"] == scores["base"]["attack_vs_benign"]
    with pytest.raises(ValueError, match="schema"):
        refine_activity(base, FeatureFrame(X[X.columns[::-1]], meta, truth))
    context.X[CONTEXT_COLUMNS] = 0.0
    with pytest.raises(ValueError, match="No optional"):
        refine_evidence(revised, context)
    for name, label in zip(FAMILY_COLUMNS[:4], "ABCD", strict=True):
        context.X[name] = context.y.eq(label).astype(float)
    updated = refine_evidence(revised, context)
    assert revised.booster.feature_names == CONTEXT_SCHEMA
    assert updated.booster.feature_names == FEATURE_COLUMNS
    splits = updated.booster[revised.booster.num_boosted_rounds() :].get_score()
    assert set(splits).intersection(FAMILY_COLUMNS)
    compare(revised, updated, training)
    compare(revised, updated, context)
    context.X["event_count"] = np.arange(len(context.X), dtype=float) + 1
    previous_rounds = updated.booster.num_boosted_rounds()
    rebuilt = refine_evidence(updated, context, rebuild=True)
    assert updated.booster.num_boosted_rounds() == previous_rounds
    expected = updated.manifest.detection_rounds + REBUILD_ROUNDS
    assert rebuilt.booster.num_boosted_rounds() == expected
    assert rebuilt.train_stats["family_evidence_rounds"] == REBUILD_ROUNDS
    assert rebuilt.train_stats["pattern_selection"]["retained"] == len(context.X)
    assert "activity_rounds" not in rebuilt.train_stats
    compare(updated, rebuilt, training)
    compare(updated, rebuilt, context)
    with pytest.raises(ValueError, match="overlap"):
        adapt(rebuilt, context, context, context)
    incoming = FeatureFrame(
        context.X.copy(), context.meta.assign(capture_sha256="new"), context.y.copy()
    )
    incoming.X["event_count"] += len(context.X)
    incoming.X[FAMILY_COLUMNS[:4]] = np.roll(incoming.X[FAMILY_COLUMNS[:4]], 1, axis=1)
    adapted = adapt(rebuilt, context, incoming, context)
    channel = adapted.train_stats["channel_adaptation"]
    assert channel["anchors"] == len(context.X)
    assert channel["replay_historical_errors"]
    assert channel["anchor_curvature"] == ANCHOR_CURVATURE
    splits = adapted.booster[expected + SIGNAL_ROUNDS :].get_score()
    assert splits and set(splits) <= set(ADAPTATION_COLUMNS)
    assert "event_count" not in ADAPTATION_COLUMNS
    assert (
        adapted.booster.num_boosted_rounds()
        == expected + SIGNAL_ROUNDS + ADAPTATION_ROUNDS
    )
    assert rebuilt.booster.num_boosted_rounds() == expected
    compare(rebuilt, adapted, training)
    compare(rebuilt, adapted, incoming)
