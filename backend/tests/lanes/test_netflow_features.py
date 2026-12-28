from __future__ import annotations

import numpy as np
import pandas as pd
import pytest

from app.core.validator import validate
from app.lanes.netflow.features import (
    FEATURE_COLUMNS,
    OPTIONAL_FEATURE_GROUPS,
    build_features,
    compute_features,
)
from app.lanes.netflow.train import (
    LabeledSet,
    _supplemental_flows,
    augment_missing_groups,
    canonical_label,
)


def test_supplement_deduplicates_at_model_precision_and_ignores_capture_names():
    rows = LabeledSet(
        X=pd.DataFrame({"duration": [1.0, 1.0 + 1e-9, 2.0, 2.0]}),
        y=pd.Series(["BENIGN", "BENIGN", "DoS", "DoS"]),
        timestamp=pd.Series(pd.date_range("2020-01-01", periods=4)),
        source_file=pd.Series(["primary", "extra", "extra", "extra"]),
    )
    primary = rows.subset(rows.source_file.eq("primary"))
    extra = rows.subset(rows.source_file.eq("extra"))
    selected = _supplemental_flows(primary, extra)
    assert selected.y.tolist() == ["DoS"]
    assert selected.X.duration.tolist() == [2.0]
    with pytest.raises(ValueError, match="no new labeled"):
        _supplemental_flows(rows, extra)


def test_exact_training_sample_keeps_rare_class_and_removes_duplicates():
    data = LabeledSet(
        X=pd.DataFrame({"duration": [1, 1, 2, 3, 4]}),
        y=pd.Series(["BENIGN", "BENIGN", "BENIGN", "BENIGN", "Bot"]),
        timestamp=pd.Series(pd.date_range("2020-01-01", periods=5)),
        source_file=pd.Series(["capture"] * 5),
    )
    sampled = data.sample_training_rows(3)
    assert sampled.y.value_counts().to_dict() == {"BENIGN": 2, "Bot": 1}
    assert sampled.X["duration"].is_unique
    pd.testing.assert_frame_equal(sampled.X, data.sample_training_rows(3).X)
    with pytest.raises(ValueError, match="distinct labeled examples"):
        data.sample_training_rows(5)


def _flows() -> pd.DataFrame:
    base = pd.Timestamp("2024-01-01 10:00:00")
    rows = []
    # One scanner touching 20 ports on one host with no responses.
    for port in range(20):
        rows.append(
            {
                "timestamp": base + pd.Timedelta(seconds=port),
                "src_ip": "10.0.0.9", "dst_ip": "10.0.0.1", "dst_port": 1000 + port,
                "protocol": "tcp", "flow_duration_ms": 1.0,
                "total_fwd_packets": 1, "total_bwd_packets": 0,
                "total_fwd_bytes": 44, "total_bwd_bytes": 0,
                "tcp_syn_count": 1, "tcp_ack_count": 0,
            }
        )
    rows.append(
        {
            "timestamp": base, "src_ip": "10.0.0.5", "dst_ip": "10.0.0.80",
            "dst_port": 443, "protocol": "tcp", "flow_duration_ms": 5000.0,
            "total_fwd_packets": 10, "total_bwd_packets": 12,
            "total_fwd_bytes": 1500, "total_bwd_bytes": 15000,
            "tcp_syn_count": 1, "tcp_ack_count": 1,
        }
    )
    return pd.DataFrame(rows)


def test_duration_augmentation_preserves_counts_and_keeps_pairs_together():
    flows = _flows()
    flows.loc[0, "flow_duration_ms"] = 0
    flows.loc[1, "flow_duration_ms"] = np.nan
    original = compute_features(flows)
    groups = np.arange(len(original))
    augmented, weights, folds, reference = augment_missing_groups(
        original, groups, vary_duration=True
    )
    pd.testing.assert_frame_equal(augmented.loc[reference], original, check_dtype=False)
    view = augmented.loc[~reference].reset_index(drop=True)
    assert view[OPTIONAL_FEATURE_GROUPS["context"]].isna().all().all()
    assert (weights[~reference] < weights[reference]).all()
    np.testing.assert_array_equal(folds[reference], folds[~reference])
    assert np.isnan(view.log_duration_ms.iloc[1])
    assert view.log_duration_ms.iloc[0] == 0
    assert not view.log_duration_ms.equals(original.log_duration_ms)
    seconds = np.expm1(view.log_duration_ms).clip(lower=1) / 1000
    for unit in ("packets", "bytes"):
        count = flows[f"total_fwd_{unit}"] + flows[f"total_bwd_{unit}"]
        rate = np.expm1(view[f"log_{unit}_per_second"])
        np.testing.assert_allclose(rate, count / seconds, rtol=1e-5)
    repeat = augment_missing_groups(original, groups, vary_duration=True)[0]
    pd.testing.assert_frame_equal(augmented, repeat)


def test_feature_order_is_fixed():
    features = compute_features(_flows())
    assert list(features.columns) == FEATURE_COLUMNS
    assert all(pd.api.types.is_float_dtype(features[c]) for c in features.columns)


def test_context_features_capture_scanning():
    features = compute_features(_flows())
    scanner, normal = features.iloc[0], features.iloc[-1]
    assert scanner["src_log_unique_dst_ports"] == pytest.approx(np.log1p(20))
    assert scanner["src_no_response_share"] == pytest.approx(1.0)
    assert normal["src_log_flows_per_window"] == pytest.approx(np.log1p(1))
    assert normal["no_response"] == 0


def test_missing_columns_stay_nan_not_zero():
    flows = _flows().drop(columns=["tcp_syn_count", "tcp_ack_count", "timestamp"])
    features = compute_features(flows)
    assert features["syn_seen"].isna().all()
    assert features["src_log_flows_per_window"].isna().all()
    assert features["log_duration_ms"].notna().all()


def test_build_features_meta_and_no_labels_on_upload(netflow_spec):
    validated = validate(_flows(), netflow_spec)
    ff = build_features(validated.clean_df, netflow_spec)
    assert ff.y is None
    assert len(ff.X) == len(ff.meta) == 21
    assert ff.meta.loc[0, "entity_value"] == "10.0.0.9"
    assert ff.meta.loc[0, "target_value"] == "10.0.0.1"


@pytest.mark.parametrize(
    ("native", "expected"),
    [
        ("BENIGN", "BENIGN"),
        ("Benign", "BENIGN"),
        ("DoS Hulk", "DoS"),
        ("DoS attacks-SlowHTTPTest", "DoS"),
        ("DDoS", "DDoS"),
        ("DDOS attack-HOIC", "DDoS"),
        ("FTP-Patator", "Brute Force"),
        ("SSH-Bruteforce", "Brute Force"),
        ("Brute Force -Web", "Web Attack"),
        ("Web Attack \x96 XSS", "Web Attack"),
        ("SQL Injection", "Web Attack"),
        ("PortScan", "PortScan"),
        ("scanning", "PortScan"),
        ("Reconnaissance", "PortScan"),
        ("Bot", "Bot"),
        ("Infiltration", None),
        ("Heartbleed", None),
        ("unknown", None),
    ],
)
def test_canonical_label(native, expected):
    assert canonical_label(native) == expected
