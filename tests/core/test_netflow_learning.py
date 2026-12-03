from contextlib import nullcontext
from types import SimpleNamespace

import numpy as np
import pandas as pd
import pytest

from app.core.contracts import FeatureFrame
from app.core.training import classification_metrics
from app.lanes.netflow import relearning
from app.lanes.netflow.features import FEATURE_COLUMNS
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
    batch = SimpleNamespace(total=total, correct=correct, digest="a", decision=None)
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


def test_replay_weights_follow_only_verified_training_mistakes(monkeypatch, tmp_path):
    def vector(value):
        return [float(value)] * len(FEATURE_COLUMNS)

    base = FeatureFrame(
        pd.DataFrame([vector(1), vector(2), vector(4)], columns=FEATURE_COLUMNS),
        pd.DataFrame(),
        pd.Series(["BENIGN", "Bot", "Bot"]),
    )
    memory = [
        (vector(2), "Bot", "a"),
        (vector(3), "BENIGN", "b"),
        (vector(4), "Bot", "c"),
    ]
    reserved = pd.DataFrame([vector(4)], columns=FEATURE_COLUMNS)
    monkeypatch.setattr(relearning, "load_labeled_features", lambda *a, **kw: base)
    monkeypatch.setattr(relearning, "infer", lambda m, x: np.array(["BENIGN"] * len(x)))
    replay = relearning.prepare_replay(
        tmp_path, memory, {"held": (reserved,)}, object()
    )
    assert replay.reviewed_count == 2
    assert replay.labels.loc[replay.reviewed_errors].tolist() == ["Bot", "Bot"]
    assert (replay.reviewed_errors & replay.original).sum() == 1
    assert set(replay.X.loc[replay.original, FEATURE_COLUMNS[0]]) == {1, 2, 3}


@pytest.mark.parametrize("state", ["activated", "rejected", "superseded"])
def test_release_switch_and_temporary_artifacts(monkeypatch, tmp_path, state):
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

    def fit(root, memory, tests, scratch, version, incumbent):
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
