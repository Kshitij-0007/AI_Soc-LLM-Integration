import json

import numpy as np
import pandas as pd
import pytest

from app.core.discovery import discover_lanes
from app.core.validator import validate
from app.lanes.siem_edr.features import build_features
from app.lanes.siem_edr.parser import parse


def test_family_rounds_preserve_detector_after_reload(tmp_path):
    from app.core.contracts import FeatureFrame
    from app.core.model_manifest import write_manifest
    from app.core.predictor import load_artifact, score_matrix
    from app.core.training import train_and_save
    from app.lanes.siem_edr.train import rebalance_techniques, refine_families

    labels = pd.Series(["A", "BENIGN", "C"] * 50)
    X = pd.DataFrame({"activity": np.tile([0, 1, 2], 50)})
    meta = pd.DataFrame({"capture_sha256": np.arange(len(X))})
    frame = FeatureFrame(X, meta, labels)
    result = train_and_save(
        frame, "siem_edr", models_dir=tmp_path, cv_folds=0, n_jobs=1
    )
    folder = tmp_path / "siem_edr" / result["version"]
    base = load_artifact(folder)
    before, original = score_matrix(base, X)
    revised = FeatureFrame(X, meta, labels.replace({"A": "C", "C": "A"}))
    refined = refine_families(base, revised, 100)
    refined.booster.save_model(folder / "model.json")
    write_manifest(folder, refined.manifest)
    after, predictions = score_matrix(load_artifact(folder), X, chunk_rows=13)
    benign = base.class_labels.index("BENIGN")
    np.testing.assert_array_equal(original == benign, predictions == benign)
    np.testing.assert_allclose(before[:, benign], after[:, benign])
    np.testing.assert_allclose(after.sum(axis=1), 1, atol=1e-6)
    assert (predictions != original).any()
    with pytest.raises(ValueError, match="base detector"):
        refine_families(refined, revised, 1)
    attack = labels != "BENIGN"
    groups = meta.loc[attack].rename(columns={"capture_sha256": "technique"})
    replay = FeatureFrame(X.loc[attack], groups, labels.loc[attack])
    balanced = rebalance_techniques(refined, replay, 2)
    probabilities, decisions = score_matrix(balanced, X)
    np.testing.assert_array_equal(decisions == benign, original == benign)
    np.testing.assert_allclose(probabilities[:, benign], before[:, benign])
    with pytest.raises(ValueError, match="attack windows"):
        rebalance_techniques(refined, frame, 2)


def test_host_windows_channel_and_label_independence():
    spec = discover_lanes()["siem_edr"]
    df = pd.DataFrame(
        {
            "timestamp": [
                "2024-01-01T00:04:59Z",
                "2024-01-01T00:00:01Z",
                "2024-01-01T00:05:00Z",
                "2024-01-01T00:04:59Z",
            ],
            "host_name": ["A", "a", "a", "B"],
            "event_id": [1, 1, 1, 1],
            "channel": ["Sysmon", "System", "System", "Sysmon"],
            "label": ["BENIGN", "Persistence", "BENIGN", "BENIGN"],
        }
    )
    frame = build_features(df, spec)
    assert frame.meta.event_count.tolist() == [2, 1, 1]
    assert frame.X.process_create.tolist() == [1, 0, 1]
    assert pd.isna(frame.y[0])
    pd.testing.assert_frame_equal(
        frame.X, build_features(df.drop(columns="label"), spec).X
    )
    df.loc[0, "timestamp"] = "invalid"
    with pytest.raises(ValueError, match="Invalid timestamp"):
        build_features(df, spec)


def test_winlogbeat_and_csv_build_identical_features(tmp_path):
    spec = discover_lanes()["siem_edr"]
    source = tmp_path / "events.jsonl"
    source.write_text(
        json.dumps(
            {
                "@timestamp": "2024-01-01T00:00:00Z",
                "host": {"name": "one"},
                "event": {"code": "4625"},
                "winlog": {
                    "channel": "Security",
                    "event_id": 4625,
                    "computer_name": "one",
                },
            }
        )
    )
    data = validate(parse(source, "jsonl"), spec)
    assert data.rows_valid == 1
    frame = build_features(data.clean_df, spec)
    assert frame.X.logon_failure.item() == 1
    other = tmp_path / "events.csv"
    other.write_text(
        "TimeCreated,Computer,EventID,LogName\n2024-01-01,one,4625,Security\n"
    )
    pd.testing.assert_frame_equal(
        frame.X, build_features(validate(parse(other), spec).clean_df, spec).X
    )


def test_training_refuses_repeated_capture_and_ambiguous_truth(tmp_path):
    from app.lanes.siem_edr.train import read_captures

    spec = discover_lanes()["siem_edr"]
    path = tmp_path / "capture.csv"
    path.write_text("timestamp,host_name,event_id,label\n2024-01-01,one,4624,BENIGN\n")
    digests = set()
    read_captures(path, spec, digests)
    with pytest.raises(ValueError, match="Repeated capture"):
        read_captures(path, spec, digests)
    with path.open("a") as stream:
        stream.write("2024-01-01,one,4625,Credential Access\n")
    with pytest.raises(ValueError, match="one verified label"):
        read_captures(path, spec, set())


def test_release_checks_every_attack_family_and_benign_false_alarms():
    from app.lanes.siem_edr.release import failures

    scores = {
        "accuracy": 0.95,
        "attack_vs_benign": {"false_positive_rate": 0.005},
        "per_class": {"Persistence": {"support": 10, "recall": 0.9}},
    }
    assert not failures(scores, ["BENIGN", "Persistence"])
    scores["attack_vs_benign"]["false_positive_rate"] = 0.02
    assert len(failures(scores, ["BENIGN", "Persistence", "Defense Evasion"])) == 2


def test_siem_v2_details_need_matching_channel_and_observed_fields():
    frame = pd.DataFrame(
        {
            "timestamp": ["2026-01-01"] * 4,
            "event_id": [4624, 10, 10, 1],
            "host_name": ["a", "a", "a", "b"],
            "channel": ["Security", "Sysmon", "System", "Sysmon"],
            "logon_type": ["10", None, None, None],
            "target_image": [None, r"C:\Windows\System32\lsass.exe", "lsass.exe", None],
        }
    )
    result = build_features(frame, discover_lanes()["siem_edr"]).X
    assert result.remote_interactive_logon[0] == 1
    assert result.authority_process_access[0] == 1
    assert pd.isna(result.authority_process_access[1])
    assert result.process_access_share.tolist() == [1 / 3, 0]


def test_sharded_training_preserves_unsorted_windows_and_missing_values(tmp_path):
    from app.lanes.siem_edr.train import feature_batches

    path = tmp_path / "capture.csv"
    path.write_text(
        "timestamp,host_name,event_id,channel,label,logon_type\n"
        "2026-01-01T00:03:00Z,A,4624,Security,BENIGN,3\n"
        "2026-01-01T00:02:00Z,B,1,Sysmon,Persistence,\n"
        "2026-01-01T00:00:00Z,a,4625,Security,BENIGN,\n"
    )
    spec = discover_lanes()["siem_edr"]

    def collect(limit):
        pieces = []
        for batch in feature_batches(path, spec, shard_bytes=limit):
            pieces.append(
                pd.concat(
                    [
                        batch.meta,
                        batch.X.add_prefix("x_"),
                        batch.y.rename("target_label"),
                    ],
                    axis=1,
                )
            )
        return pd.concat(pieces).sort_values("entity_value").reset_index(drop=True)

    pd.testing.assert_frame_equal(collect(1), collect(1000000))


def test_training_discards_conflicting_truth_and_exact_window_repeats():
    from app.core.contracts import FeatureFrame
    from app.lanes.siem_edr.train import unique_training_windows

    frame = FeatureFrame(
        pd.DataFrame({"count": [3, 3, 5, 5, 7]}),
        pd.DataFrame(
            {"entity_value": ["a", "a", "b", "b", "c"], "window_start": [0] * 5}
        ),
        pd.Series(["Persistence", "Credential Access", "BENIGN", "BENIGN", "BENIGN"]),
    )
    assert unique_training_windows(
        frame, ["entity_value", "window_start"]
    ).tolist() == [False, False, True, False, True]


def test_detector_removes_duplicate_and_training_windows():
    from app.lanes.siem_edr.detect import clean, coarse, without_overlap
    from app.lanes.siem_edr.features import FEATURE_COLUMNS

    frame = pd.DataFrame(0.0, index=range(5), columns=FEATURE_COLUMNS)
    frame["event_count"] = [1, 1, 100, 103, 900]
    frame["entity_value"] = list("abcde")
    frame["window_start"] = "2026-01-01T00:00:00Z"
    frame["family"] = ["BENIGN", "BENIGN", "BENIGN", "Persistence", "Persistence"]
    rows = clean(frame)
    assert rows.entity_value.tolist() == ["a", "c", "d", "e"]
    assert rows.attack.tolist() == [0, 0, 1, 1]
    # Nearby volumes share a bucket; the order of magnitude is kept.
    counts = coarse(rows).event_count
    assert counts[1] == counts[2] < counts[3]
    unseen = rows.assign(entity_value=["x", "c", "y", "z"])
    unseen["event_count"] = [1, 7, 8, 9]
    assert without_overlap(unseen, rows).entity_value.tolist() == ["y", "z"]
