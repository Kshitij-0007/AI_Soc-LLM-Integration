from contextlib import nullcontext
from types import SimpleNamespace

import numpy as np
import pandas as pd
import pytest

from app.core.contracts import FeatureFrame
from app.core.training import classification_metrics
from app.lanes.netflow import relearning
from app.lanes.netflow.features import FEATURE_COLUMNS, V2_COLUMNS, V3_COLUMNS
from app.lanes.netflow.train import LabeledSet
from app.learning import netflow


def test_filtered_capture_metrics_match_confusion_matrix():
    truth = pd.Series([1, 0, 1], index=[3, 5, 8])
    prediction = pd.Series([1, 1, 0])
    result = classification_metrics(truth, prediction, ["BENIGN", "Bot"])
    assert result["confusion_matrix"] == [[0, 1], [1, 1]]
    assert result["attack_vs_benign"] == {
        "detection_rate": 0.5,
        "false_positive_rate": 1.0,
    }


def test_review_patterns_deduplicate_and_exclude_conflicting_labels():
    X = pd.DataFrame(np.zeros((4, len(FEATURE_COLUMNS))), columns=FEATURE_COLUMNS)
    X.loc[:1, FEATURE_COLUMNS[0]] = np.nan
    frame = FeatureFrame(X, pd.DataFrame(), pd.Series(["DoS", "DoS", "Bot", "BENIGN"]))
    entries = relearning.memory_rows(frame, "sample")
    assert len(entries) == 1
    assert entries[0]["features"][0] is None
    assert entries[0]["reviewed_label"] == "DoS"
    assert entries[0]["observations"] == 2


def test_gate_blocks_majority_only_prediction_despite_high_accuracy():
    scores = {
        "mixed": {
            "accuracy": 0.91,
            "rows": 1000,
            "detection_rate": 0.7,
            "false_positive_rate": 0.05,
            "macro_f1": 0.75,
        }
    }
    assert not relearning.passes_gate(scores, scores, 0.90)
    worse = {"mixed": {**scores["mixed"], "accuracy": 0.95, "detection_rate": 0}}
    assert relearning.passes_gate(scores, worse, 0.9) == ["mixed: detection_rate"]
    assert relearning.passes_gate(scores, scores, 0.92) == ["mixed: accuracy"]
    with pytest.raises(ValueError):
        relearning.passes_gate(scores, {}, 0.9)


@pytest.mark.parametrize(
    ("total", "correct", "expected"),
    [
        (20, 10, "waiting_for_reviews"),
        (100, 90, "above_trigger"),
        (100, 89, "rejected"),
    ],
)
def test_trigger_requires_a_measured_drop(monkeypatch, total, correct, expected):
    batch = SimpleNamespace(
        total=total, correct=correct, digest="a", decision=None, actual_attacks=None
    )
    session_factory = SimpleNamespace(begin=lambda: nullcontext(object()))
    monkeypatch.setattr(netflow, "SessionLocal", session_factory)
    monkeypatch.setattr(netflow.repo, "acquire_learning_lock", lambda s: True)
    monkeypatch.setattr(
        netflow,
        "get_active_model_per_lane",
        lambda s: {"netflow": SimpleNamespace(model_id=1, version="incumbent")},
    )
    monkeypatch.setattr(netflow.repo, "pending_batches", lambda *args: [batch])
    monkeypatch.setattr(netflow.settings, "NETFLOW_MIN_REVIEW_ROWS", 100)
    monkeypatch.setattr(netflow.settings, "NETFLOW_RETRAIN_ACCURACY", 0.9)

    def train(*args):
        assert expected == "rejected"
        return {"state": "rejected"}

    monkeypatch.setattr(netflow, "train_replacement", train)
    assert netflow.check_pending()["state"] == expected
    assert (batch.decision is None) == (total < 100)


def test_unlabeled_input_never_becomes_truth(tmp_path):
    path = tmp_path / "no-label.csv"
    path.write_text(
        "timestamp,src_ip,dst_ip,dst_port,flow_duration_ms\n"
        "2026-01-01,192.0.2.1,192.0.2.2,443,20\n"
    )
    with pytest.raises(ValueError, match="verified label"):
        relearning.reviewed_frame(path)


def test_review_partition_is_stable_across_batches():
    vector = [1.0] * len(FEATURE_COLUMNS)
    rows = [(vector, "DDoS", f"{i:08x}") for i in range(25)]
    replay, (_, reserved, _) = relearning.split_memory(rows)
    assert len(replay) == 20 and len(reserved) == 5
    assert {r[2] for r in replay} == {
        r[2] for r in relearning.split_memory(rows[::-1])[0]
    }


@pytest.mark.parametrize("columns", [V2_COLUMNS, V3_COLUMNS])
def test_historical_reviews_keep_missing_new_features(columns):
    _, (frame, truth, _) = relearning.split_memory(
        [([1.0] * len(columns), "Bot", "00000000")]
    )
    assert truth.tolist() == ["Bot"]
    assert frame.iloc[0, : len(columns)].eq(1).all()
    assert frame.iloc[0, len(columns) :].isna().all()


def test_replay_weights_follow_only_verified_training_mistakes(monkeypatch, tmp_path):
    monkeypatch.setattr(relearning.exporter_profiles, "training_paths", lambda root: [])

    def vector(value):
        return [float(value)] * len(FEATURE_COLUMNS)

    base = LabeledSet(
        pd.DataFrame(
            [vector(1), vector(2), vector(4), vector(1)], columns=FEATURE_COLUMNS
        ),
        pd.Series(["BENIGN", "Bot", "Bot", "BENIGN"]),
        pd.Series([pd.NaT] * 4),
        pd.Series(["baseline"] * 4),
    )
    memory = [
        (vector(2), "Bot", "a"),
        (vector(3), "BENIGN", "b"),
        (vector(4), "Bot", "c"),
    ]
    reserved = pd.DataFrame([vector(4)], columns=FEATURE_COLUMNS)
    monkeypatch.setattr(relearning, "load_labeled_features", lambda *a, **kw: base)
    monkeypatch.setattr(relearning, "infer", lambda m, x: np.array(["BENIGN"] * len(x)))
    published = pd.DataFrame(
        [vector(5), vector(6), vector(4), vector(5)], columns=FEATURE_COLUMNS
    )
    replay = relearning.prepare_replay(
        tmp_path,
        memory,
        {"held": (reserved,)},
        object(),
        {"published": (published, pd.Series(["Bot", "BENIGN", "Bot", "Bot"]), False)},
    )
    assert replay.reviewed_count == 2
    assert replay.original.sum() == 5
    repeated = replay.original & replay.X[FEATURE_COLUMNS[0]].eq(5).to_numpy()
    np.testing.assert_allclose(replay.weights[repeated], [np.sqrt(2)])
    assert set(replay.labels.loc[replay.reviewed_errors]) == {"Bot"}
    assert replay.paired_flow_only == 5
    np.testing.assert_array_equal(replay.reviewed_errors, replay.missed_attack)
    assert not replay.wrong_family.any()
    assert (replay.reviewed_errors & replay.original).sum() == 2
    assert set(replay.X.loc[replay.original, FEATURE_COLUMNS[0]]) == {1, 2, 3, 5, 6}


@pytest.mark.parametrize(
    "attacks,detected,false_alerts,reason",
    [(100, 10, 0, "attack_recall"), (100, 100, 50, "false_positive_rate")],
)
def test_high_accuracy_can_still_trigger_review(
    monkeypatch, attacks, detected, false_alerts, reason
):
    batch = SimpleNamespace(
        total=2000,
        correct=2000 - (attacks - detected) - false_alerts,
        actual_attacks=attacks,
        detected_attacks=detected,
        false_alerts=false_alerts,
        decision=None,
        digest="test",
    )
    monkeypatch.setattr(
        netflow, "SessionLocal", SimpleNamespace(begin=lambda: nullcontext(object()))
    )
    monkeypatch.setattr(netflow.repo, "acquire_learning_lock", lambda _: True)
    monkeypatch.setattr(
        netflow,
        "get_active_model_per_lane",
        lambda _: {"netflow": SimpleNamespace(model_id=1, version="a")},
    )
    monkeypatch.setattr(netflow.repo, "pending_batches", lambda *a: [batch])
    monkeypatch.setattr(netflow, "train_replacement", lambda *a: {"state": "rejected"})
    decision = netflow.check_pending()
    assert decision["review_accuracy"] > 0.9
    assert decision["trigger_reasons"] == [reason]
    assert decision["state"] == "rejected"


def test_registration_cannot_activate_recorded_failure():
    candidate = SimpleNamespace(
        metrics={"release_evaluation": {"passed": False, "failed_criteria": 3}}
    )
    with pytest.raises(ValueError, match="3 criteria"):
        netflow.check_manual_release(None, candidate, None)


@pytest.mark.parametrize("failures", [[], ["recall"]])
def test_manual_switch_rechecks_incumbent(monkeypatch, failures):
    monkeypatch.setattr(netflow.exporter_profiles, "external_captures", lambda role: {})
    candidate = SimpleNamespace(metrics={}, class_labels=["BENIGN", "Bot"])
    active = SimpleNamespace(model_path="active", class_labels=candidate.class_labels)
    monkeypatch.setattr(netflow, "release_captures", lambda: {"mixed": object()})
    monkeypatch.setattr(netflow, "review_partition", lambda _: ([], (pd.DataFrame(),)))
    monkeypatch.setattr(netflow, "load_model", lambda _: object())
    monkeypatch.setattr(netflow.learner, "compare", lambda model, tests: {"mixed": 1})
    monkeypatch.setattr(netflow, "release_failures", lambda old, new: failures)
    if failures:
        with pytest.raises(ValueError, match="recall"):
            netflow.check_manual_release(None, candidate, active)
    else:
        netflow.check_manual_release(None, candidate, active)
        assert candidate.metrics["capture_evaluations"] == {"mixed": 1}


@pytest.mark.parametrize("state", ["activated", "rejected", "superseded"])
def test_release_switch_and_temporary_artifacts(monkeypatch, tmp_path, state):
    monkeypatch.setattr(
        netflow.exporter_profiles, "development_captures", lambda root: {}
    )
    monkeypatch.setattr(netflow.exporter_profiles, "external_captures", lambda role: {})
    active = SimpleNamespace(model_id=1, model_path="old", class_labels=["BENIGN"])
    model = SimpleNamespace(
        class_labels=["BENIGN"],
        metrics={},
        feature_list=[],
        train_stats={},
        manifest=SimpleNamespace(data_source="fixture"),
    )
    learner = netflow.learner
    monkeypatch.setattr(netflow, "PROJECT_DIR", tmp_path)
    monkeypatch.setattr(netflow, "CTU_CAPTURE_DIR", tmp_path / "absent")
    monkeypatch.setattr(netflow.iot23, "verify_separation", lambda: None)
    monkeypatch.setattr(netflow.iot23, "load_captures", lambda role: {})
    monkeypatch.setattr(netflow, "cic_control_captures", lambda: {})
    monkeypatch.setattr(
        type(netflow.settings), "models_path", property(lambda s: tmp_path)
    )
    monkeypatch.setattr(learner, "file_digest", lambda p: netflow.FINAL_DIGEST)
    monkeypatch.setattr(learner, "benchmark_sets", lambda *a: {})
    monkeypatch.setattr(netflow.repo, "reviewed_patterns", lambda *a: [])
    monkeypatch.setattr(learner, "split_memory", lambda m: ([1], (pd.Series([1]),)))
    monkeypatch.setattr(netflow, "load_model", lambda path: model)
    monkeypatch.setattr(netflow, "load_artifact", lambda path: model)
    monkeypatch.setattr(learner, "compare", lambda *a: {})
    monkeypatch.setattr(
        learner, "passes_gate", lambda *a: ["floor"] if state == "rejected" else []
    )
    monkeypatch.setattr(
        netflow.repo, "lock_active", lambda s: 2 if state == "superseded" else 1
    )
    activations = []
    monkeypatch.setattr(netflow, "activate_model", lambda s, i: activations.append(i))
    monkeypatch.setattr(
        netflow, "create_model_version", lambda *a: SimpleNamespace(model_id=2)
    )
    target = tmp_path / "netflow_model"
    target.mkdir()

    def fit(root, memory, tests, scratch, version, incumbent, **kwargs):
        assert incumbent is model
        path = scratch / version
        path.mkdir()
        (path / "model.json").write_text("fixture")
        return path

    monkeypatch.setattr(learner, "fit", fit)
    result = netflow.train_replacement(object(), active)
    assert result["state"] == state
    assert activations == ([2] if state == "activated" else [])
    assert (target / result["candidate"] / "model.json").exists() == (
        state == "activated"
    )
    assert list(tmp_path.iterdir()) == [target]
