import numpy as np
import pandas as pd
import pytest

from app.core.decision import decision_indices, select_threshold
from app.lanes.netflow import iot23
from app.lanes.netflow.features import compute_features
from app.lanes.netflow.iot23 import capture_frame
from app.lanes.netflow.relearning import passes_gate
from scripts import train_netflow_first_pass as release


def test_rejected_production_fit_keeps_metrics_without_another_model(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(release, "PROJECT_DIR", tmp_path)
    monkeypatch.setattr(
        type(release.settings), "models_path", property(lambda _: tmp_path / "models")
    )

    def failed_fit(version, device, scratch):
        path = scratch / version
        path.mkdir()
        (path / "metrics.json").write_text("{}")
        return path, {"failed_release_checks": ["attack recall"]}

    monkeypatch.setattr(release, "evaluate_fit", failed_fit)
    assert not release.run("new", "cpu", retain_rejected=False)
    assert (tmp_path / "outputs/evaluation/new/results.json").is_file()
    assert not (tmp_path / "models/netflow_model/new").exists()


def test_duplicate_capture_is_blocked_before_labels_are_read(tmp_path, monkeypatch):
    row = [1700000000, "1.2.3.4", 41000, "5.6.7.8", 443, "tcp"]
    for name in ("A", "B"):
        pd.DataFrame([row], columns=iot23.FLOW_KEY).to_csv(
            tmp_path / f"{name}.csv", index=False
        )
    monkeypatch.setattr(iot23, "DIRECTORY", tmp_path)
    monkeypatch.setattr(
        iot23,
        "eligible_sources",
        lambda: [{"file": n + ".csv", "capture": n} for n in ("A", "B")],
    )
    with pytest.raises(ValueError, match="repeats 1 flow"):
        iot23.verify_separation()


def test_attack_mass_and_family_choice_respect_benign_index():
    probs = np.array([[0.29, 0.46, 0.25], [0.10, 0.82, 0.08]])
    labels = ["Bot", "BENIGN", "DoS"]
    assert decision_indices(probs, labels, "BENIGN", None).tolist() == [1, 1]
    assert decision_indices(probs, labels, "BENIGN", 0.5).tolist() == [0, 1]


def test_threshold_respects_each_development_capture():
    captures = [
        (np.array([0.65, 0.85]), np.array([False, True])),
        (np.array([0.1, 0.8]), np.array([False, True])),
    ]
    assert 0.65 < select_threshold(captures, 0.01) <= 0.8


def test_threshold_separates_probabilities_inside_one_grid_step():
    scores = np.array([0.512, 0.514], dtype=np.float32)
    threshold = select_threshold([(scores, np.array([False, True]))], 0.0)
    np.testing.assert_array_equal(scores >= threshold, [False, True])


def test_small_development_negative_sample_contributes_to_pooled_budget():
    scarce = (np.array([0.95, 0.80]), np.array([False, True]))
    large = (np.r_[np.full(150, 0.1), 0.75], np.r_[np.zeros(150, bool), True])
    threshold = select_threshold([scarce, large], 0.01)
    assert 0.1 < threshold <= 0.75
    assert (np.r_[scarce[0][:1], large[0][:-1]] >= threshold).sum() == 1


def test_peer_counts_handle_retries_unknown_responses_and_minute_boundaries():
    frame = pd.DataFrame(
        {
            "timestamp": pd.to_datetime(
                ["2026-01-01 10:00:01"] * 4 + ["2026-01-01 10:01:01"]
            ),
            "src_ip": ["a"] * 5,
            "dst_ip": ["x", "x", "y", "z", "x"],
            "dst_port": [443, 443, 443, 53, 443],
            "total_bwd_packets": [0, 0, 2, np.nan, 1],
        }
    )
    features = compute_features(frame)
    np.testing.assert_allclose(
        features.src_port_log_unanswered_peers, [np.log(2)] * 3 + [np.nan, 0]
    )
    np.testing.assert_allclose(
        features.src_port_unanswered_peer_share, [0.5, 0.5, 0.5, np.nan, 0]
    )
    np.testing.assert_allclose(
        features.dst_port_log_inbound_flows, np.log1p([2, 2, 1, 1, 1])
    )


def test_context_fan_in_and_pair_gaps_stay_within_minute():
    df = pd.DataFrame(
        {
            "src_ip": ["a", "a", "b", "a"],
            "dst_ip": ["x"] * 4,
            "timestamp": pd.to_datetime(
                [
                    "2026-01-01 10:00:20",
                    "2026-01-01 10:00:01",
                    "2026-01-01 10:00:03",
                    "2026-01-01 10:01:00",
                ]
            ),
        }
    )
    x = compute_features(df)
    np.testing.assert_allclose(x.dst_log_unique_sources, np.log1p([2, 2, 2, 1]))
    np.testing.assert_allclose(
        x.pair_log_previous_gap_ms, [np.log1p(19000), np.nan, np.nan, np.nan]
    )


def test_publisher_labels_do_not_enter_features():
    df = pd.DataFrame(
        {
            "ts": [1700000000, 1700000001],
            "id.orig_h": ["a"] * 2,
            "id.resp_h": ["b"] * 2,
            "id.resp_p": [443] * 2,
            "duration": [1.0] * 2,
            "label": ["Malicious", "Benign"],
            "detailedlabel": ["Command-and-control", "-"],
        }
    )
    x, y, _ = capture_frame(df, "fixture")
    different, _, _ = capture_frame(
        df.assign(label="Benign", detailedlabel="-"), "fixture"
    )
    assert list(y) == ["Bot", "BENIGN"]
    pd.testing.assert_frame_equal(x, different)


def test_gate_rejects_missing_family_and_excess_false_alarms():
    metrics = {
        "mixed": {
            "rows": 300,
            "accuracy": 0.96,
            "macro_f1": 0.94,
            "detection_rate": 0.95,
            "false_positive_rate": 0.02,
            "worst_family_detection_rate": 0.0,
        }
    }
    assert set(passes_gate(metrics, metrics, 0.92, 0.9, 0.01)) == {
        "mixed: minimum per-family attack recall",
        "mixed: false alarm budget",
    }
