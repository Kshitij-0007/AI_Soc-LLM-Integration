import hashlib
import json
from contextlib import nullcontext
from types import SimpleNamespace

import numpy as np
import pandas as pd
import pytest

from app.lanes.netflow import exporter_profiles as profiles
from app.lanes.netflow import relearning as learner
from app.lanes.netflow.features import FEATURE_COLUMNS
from app.learning import netflow


def test_pairs_preserve_per_flow_values_and_naturally_missing_inputs():
    X = pd.DataFrame(1.0, index=[0, 1, 2], columns=FEATURE_COLUMNS)
    X.loc[1, profiles.CONTEXT] = np.nan
    aug, weight, parent, original, paired = profiles.paired_training_views(X)
    np.testing.assert_array_equal(np.sort(parent[paired]), [0, 2])
    assert aug.iloc[paired][profiles.CONTEXT].isna().all().all()
    pd.testing.assert_frame_equal(
        aug.iloc[paired].drop(columns=profiles.CONTEXT).reset_index(drop=True),
        X.iloc[parent[paired]].drop(columns=profiles.CONTEXT).reset_index(drop=True),
    )
    assert weight[paired].tolist() == [1.0, 1.0]
    assert original.sum() == len(X)


def test_role_conflict_and_checksum_fail_closed(monkeypatch, tmp_path):
    path = tmp_path / "sources.json"
    path.write_text(
        '[{"group":"day","role":"training"},{"group":"day","role":"holdout"}]'
    )
    monkeypatch.setattr(profiles, "MANIFEST", path)
    with pytest.raises(ValueError, match="multiple roles"):
        profiles.sources()
    with pytest.raises(ValueError, match="checksum"):
        profiles.verified_path(path, "incorrect")


def test_training_reads_only_pinned_fit_files_and_reserves_entire_day(
    monkeypatch, tmp_path
):
    train = tmp_path / "train"
    train.mkdir()
    allowed = train / "allowed.csv"
    allowed.write_bytes(b"training capture")
    (train / "unlisted.csv").write_bytes(b"new unlabeled file")
    entry = {
        "role": "train",
        "file": allowed.name,
        "sha256": hashlib.sha256(allowed.read_bytes()).hexdigest(),
    }
    excluded = [
        {**entry, "file": profiles.TUESDAY},
        {**entry, "file": "renamed.csv", "sha256": profiles.TUESDAY_SHA},
        {**entry, "role": "final", "file": "final.csv"},
    ]
    (tmp_path / "sources.json").write_text(json.dumps([entry, *excluded]))
    monkeypatch.setattr(profiles, "sources", lambda: [])
    assert profiles.training_paths(tmp_path) == [allowed]


def test_binary_capture_with_known_family_requires_correct_name(monkeypatch):
    model = SimpleNamespace(class_labels=["BENIGN", "DoS", "Bot"])
    y = pd.Series(["BENIGN", "DoS", "DoS", "attack"])
    X = pd.DataFrame(index=y.index)
    monkeypatch.setattr(
        learner, "infer", lambda *_: np.array(["BENIGN", "Bot", "Bot", "Bot"])
    )
    result = learner.compare(model, {"capture": (X, y, True)})
    assert result["capture"]["detection_rate"] == 1
    assert result["capture"]["worst_named_family_recall"] == 0
    assert learner.passes_gate(result, result, 0.92, 0.9, 0.01, 0.9) == [
        "capture: correct attack family recall"
    ]


def test_reviewed_family_confusion_triggers_even_when_all_attacks_alert(monkeypatch):
    truth = ["DoS"] * 100 + ["BENIGN"] * 1900
    pred = ["Bot"] * 100 + ["BENIGN"] * 1900
    families = learner.family_outcomes(truth, pred, ["BENIGN", "Bot", "DoS"])
    batch = SimpleNamespace(
        total=2000,
        correct=1900,
        actual_attacks=100,
        detected_attacks=100,
        false_alerts=0,
        family_outcomes=families,
        digest="test",
    )
    monkeypatch.setattr(
        netflow, "SessionLocal", SimpleNamespace(begin=lambda: nullcontext(None))
    )
    monkeypatch.setattr(netflow.repo, "acquire_learning_lock", lambda _: True)
    monkeypatch.setattr(
        netflow,
        "get_active_model_per_lane",
        lambda _: {"netflow": SimpleNamespace(model_id=1, version="active")},
    )
    monkeypatch.setattr(netflow.repo, "pending_batches", lambda *args: [batch])
    monkeypatch.setattr(netflow, "train_replacement", lambda *_: {"state": "rejected"})
    result = netflow.check_pending()
    assert result["missed_attacks"] == 0 and result["wrong_attack_family"] == 100
    assert result["trigger_reasons"] == ["correct_family_recall:DoS"]
