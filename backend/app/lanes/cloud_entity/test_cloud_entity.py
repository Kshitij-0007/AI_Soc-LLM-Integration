"""Cloud lane tests. All examples here are synthetic and for checks only."""

import io
import json
from pathlib import Path
from zipfile import ZipFile

import pandas as pd
import pytest

from app.core.discovery import (
    LANES_DIR,
    discover_lanes,
    load_build_features,
    load_parser,
)
from app.core.job_service import build_records, score_frame
from app.core.validator import validate
from app.lanes.cloud_entity.dataset import unseen_principals
from app.lanes.cloud_entity.features import (
    BULK_OBJECT_COUNT,
    COMPACT_COLUMNS,
    FEATURE_COLUMNS,
    FEATURE_SET_VERSION,
    HISTORY,
    LIFECYCLE_COLUMNS,
    MIN_CAPACITY_FAILURES,
    PAIRED_COLUMNS,
    RESOURCE_MODEL_COLUMNS,
    STANDARD_COLUMNS,
    _previous_totals,
)
from app.lanes.cloud_entity.paired import _splits, comparison_warnings, summarize
from app.lanes.cloud_entity.recordings import (
    BACKGROUND,
    additional_controls,
    background,
    open_archive,
    recordings,
    separate_runs,
    split_trials,
    training_windows,
)
from app.lanes.cloud_entity.release import check_split, evaluate, failures
from app.lanes.cloud_entity.train import (
    LANE,
    _inventory_views,
    attack_summary,
    labeled_capture,
    read_capture,
    train,
)

SPEC = discover_lanes()[LANE]
SAMPLE = LANES_DIR / LANE / "samples/valid_sample.csv"
parse = load_parser(LANE, SAMPLE.parents[1])
build = load_build_features(LANE)


def _features(raw):
    result = validate(raw, SPEC)
    assert result.status != "rejected"
    return build(result.clean_df, SPEC)


def test_security_checks_are_counted_without_overriding_changes():
    raw = pd.DataFrame(
        {
            "principal_name": ["a", "b", "b", "c", "c"],
            "action": [
                "GetAccountPasswordPolicy",
                "GetBucketEncryption",
                "CreateAccessKey",
                "GetBucketLogging",
                "PutObject",
            ],
            "timestamp": "2026-01-01T01:30:00Z",
        }
    )
    frame = _features(raw).X
    assert frame.privilege_inventory.tolist() == [1, 1, 1]
    assert frame.enumeration_path.tolist() == [1, 0, 0]
    assert frame.audit_path.iloc[0] == 1
    assert frame.isolated_probe.iloc[0] == 0
    pd.testing.assert_frame_equal(
        frame, _features(raw.iloc[::-1].assign(label="Impact")).X
    )


def test_mixed_workloads_retain_repeated_denials_and_explicit_grants():
    raw = pd.DataFrame(
        {
            "principal_name": ["a", "a", "b", "b", "b", "c", "c"],
            "action": [
                "ListUsers", "PutObject", "ListUsers", "ListRoles",
                "PutObject", "AttachUserPolicy", "PutObject",
            ],
            "error_code": [
                "AccessDenied", None, "AccessDenied", "AccessDenied", None, None, None,
            ],
            "timestamp": "2026-01-01T01:30:00Z",
        }
    )
    frame = _features(raw).X
    assert frame.enumeration_path.tolist() == [1, 1, 0]
    assert frame.focused_enumeration.tolist() == [0, 1, 0]
    assert frame.focused_access.tolist() == [0, 0, 1]
    assert frame.focused_audit.tolist() == [0, 1, 1]


def test_failed_provisioning_is_scoped_to_one_principal_and_quarter_hour():
    n = MIN_CAPACITY_FAILURES
    failed = pd.DataFrame(
        {
            "principal_name": "a",
            "action": "RunInstances",
            "timestamp": pd.date_range("2026-01-01", periods=n, freq="s", tz="UTC"),
            "error_code": "AccessDenied",
        }
    )
    rows = pd.concat(
        [
            failed,
            failed.iloc[:-1].assign(principal_name="b"),
            failed.iloc[-1:].assign(
                principal_name="b", timestamp="2026-01-01T00:15:00Z"
            ),
            failed.assign(principal_name="c", error_code=None),
            failed.assign(principal_name="d"),
            failed.assign(principal_name="d", error_code=None),
            failed.assign(principal_name="e", action="DescribeInstances"),
        ],
        ignore_index=True,
    )
    x = _features(rows.sample(frac=1, random_state=5)).X
    assert x.capacity_attempts.tolist() == [n, n - 1, 1, n, 2 * n, 0]
    assert x.capacity_failures.tolist() == [n, n - 1, 1, 0, n, 0]
    assert x.capacity_burst.tolist() == [1, 0, 0, 0, 0, 0]
    assert x.capacity_or_recovery_risk.iloc[0] == x.sensitive_activity_path.iloc[0] == 1
    assert x.isolated_probe.iloc[0] == 0
    assert x.recovery_risk.iloc[0] == 0


def test_object_read_path_requires_order_and_success():
    rows = pd.DataFrame(
        {
            "principal_name": "reader",
            "action": ["ListObjectsV2", "GetObject"],
            "timestamp": ["2026-01-01T00:00:00Z", "2026-01-01T00:01:00Z"],
        }
    )
    x = _features(rows.iloc[::-1]).X
    assert x.inventory_then_read.item() == x.outbound_or_download.item() == 1
    assert x.outbound_path.item() == x.isolated_probe.item() == 0
    for errors in [[None, "AccessDenied"], ["AccessDenied", None]]:
        assert (
            _features(rows.assign(error_code=errors)).X.inventory_then_read.item() == 0
        )
    for times in [rows.timestamp.tolist()[::-1], [rows.timestamp[0]] * 2]:
        assert _features(rows.assign(timestamp=times)).X.inventory_then_read.item() == 0
    writes = rows.iloc[[0] * 4].assign(action="PutObject")
    batch = _features(pd.concat([rows, writes], ignore_index=True)).X
    assert batch.inventory_then_read.item() == 1
    assert batch.outbound_or_download.item() == 0


def test_windows_and_labels_are_aligned():
    raw = parse(SAMPLE)
    raw.loc[1, "timestamp"] = "2026-01-01T05:31:02+05:30"
    actual = _features(raw)
    assert actual.y is None
    assert list(actual.X) == FEATURE_COLUMNS
    assert actual.meta.entity_value.tolist() == ["app", "app", "operator"]
    assert actual.meta.event_count.tolist() == [2, 1, 2]
    assert actual.meta.window_end.iloc[0] == actual.meta.window_start.iloc[1]
    assert actual.X.identity_change.tolist() == [0, 0, 2]
    assert actual.X.denied.tolist() == [0, 1, 0]
    labeled = raw.assign(
        label=["BENIGN", "Impact", "Persistence", "Persistence", "Discovery"],
        event_id=range(len(raw)),
        should_sample=True,
        attack_name="ignored",
    )
    compared = _features(labeled.iloc[::-1])
    assert compared.y.tolist() == ["Impact", "Discovery", "Persistence"]
    pd.testing.assert_frame_equal(actual.X, compared.X)
    pd.testing.assert_frame_equal(actual.meta, compared.meta)


@pytest.mark.parametrize("fmt", ["json", "jsonl"])
def test_cloudtrail_matches_flat_csv(tmp_path, fmt):
    records = [
        {
            "userIdentity": {"arn": "principal", "type": "IAMUser"},
            "eventTime": "2026-02-01T00:00:00Z",
            "eventName": "ListBuckets",
            "sourceIPAddress": "192.0.2.4",
            "requestParameters": {"irrelevant": True},
        }
    ]
    path = tmp_path / f"events.{fmt}"
    path.write_text(json.dumps({"Records": records} if fmt == "json" else records[0]))
    raw = parse(path, fmt)
    assert "requestParameters" not in raw
    other = pd.DataFrame(
        [
            {
                "Event time": records[0]["eventTime"],
                "Username": "principal",
                "Event name": "ListBuckets",
                "Source IP address": "192.0.2.4",
                "identity_type": "IAMUser",
            }
        ]
    )
    pd.testing.assert_frame_equal(_features(raw).X, _features(other).X)


def test_reject_incomplete_or_ambiguous_input():
    raw = parse(SAMPLE)
    assert validate(raw.drop(columns="action"), SPEC).missing_required == ["action"]
    assert validate(raw.assign(eventName="other"), SPEC).status == "rejected"
    for column in ["timestamp", "principal_name", "action"]:
        with pytest.raises(ValueError, match="Invalid timestamp"):
            _features(raw.assign(**{column: " "}))
    with pytest.raises(ValueError, match="Empty"):
        _features(raw.iloc[:0])


def test_reject_bad_training_splits(tmp_path):
    with pytest.raises(ValueError, match="label"):
        labeled_capture(SAMPLE)
    raw = parse(SAMPLE).assign(label="BENIGN", event_id=range(5))
    a, b = tmp_path / "a.csv", tmp_path / "b.csv"
    raw.to_csv(a, index=False)
    with pytest.raises(ValueError, match="share event IDs"):
        train(a, a, "test", tmp_path)
    raw.assign(event_id=range(5, 10)).to_csv(b, index=False)
    with pytest.raises(ValueError, match="share principal windows"):
        train(a, b, "test", tmp_path)
    raw.assign(event_id="same").to_csv(b, index=False)
    with pytest.raises(ValueError, match="Repeated event ID"):
        labeled_capture(b)


def test_event_history_uses_nested_identity_and_rejects_conflicts(tmp_path):
    path = tmp_path / "history.json"
    event = {
        "userIdentity": {"principalId": "session", "accountId": "account"},
        "eventTime": "2026-03-02T03:00:00Z",
        "eventName": "UpdateLoginProfile",
        "requestParameters": {"hidden": "discard"},
    }
    wrapper = {"CloudTrailEvent": json.dumps(event), "label": "Persistence"}
    path.write_text(json.dumps({"Events": [wrapper]}))
    raw = parse(path, "json")
    assert "requestParameters" not in raw and "CloudTrailEvent" not in raw
    assert raw.principal_name.item() == "account/session"
    assert _features(raw).X.access_changes.item() == 1
    wrapper["CloudTrailEvent"] = dict(event, label="BENIGN")
    path.write_text(json.dumps({"Events": [wrapper]}))
    with pytest.raises(ValueError, match="Conflicting"):
        parse(path, "json")


def test_bulk_features_exclude_failed_operations_and_duplicate_ids():
    raw = pd.DataFrame(
        {
            "principal_name": "app",
            "timestamp": "2026-01-01",
            "action": "GetObject",
            "event_id": range(BULK_OBJECT_COUNT),
        }
    )
    assert _features(raw).X.transfer_activity.item() == 1
    assert _features(raw.assign(action="PutObject")).X.disruptive_changes.item() == 1
    raw.loc[0, "error_code"] = "AccessDenied"
    assert _features(raw).X.bulk_reads.item() == 0
    raw.loc[0, "event_id"] = 1
    with pytest.raises(ValueError, match="Repeated event"):
        _features(raw)


def test_history_is_causal_and_isolated_by_file_and_principal():
    rows = pd.DataFrame(
        {
            "timestamp": pd.date_range(
                "2026-01-01", periods=4, freq="15min", tz="UTC"
            ).repeat(4),
            "principal_name": "alpha",
            "action": "ListObjects",
        }
    )
    later = pd.DataFrame(
        {
            "timestamp": ["2026-01-02T00:00:00Z", "2026-01-01T00:45:00Z"],
            "principal_name": ["alpha", "beta"],
            "action": ["ListRoles", "ListUsers"],
        }
    )
    merged = pd.concat([rows, later], ignore_index=True)
    frame = _features(merged.sample(frac=1, random_state=5))
    assert frame.X.prior_queries.tolist() == [0, 4, 8, 12, 0, 0]
    assert frame.X.inventory_sweep.tolist() == [0, 0, 0, 1, 0, 0]
    pd.testing.assert_frame_equal(frame.X.iloc[:3], _features(rows.iloc[:12]).X)
    isolated = _features(rows.iloc[-4:])
    assert isolated.X.prior_queries.item() == 0
    assert isolated.X.inventory_sweep.item() == 0


def test_history_boundaries_do_not_count_the_current_window():
    events = pd.DataFrame(
        {
            "timestamp": [
                "2026-01-01T00:00:01Z",
                "2026-01-01T00:14:59Z",
                "2026-01-01T06:00:00Z",
                "2026-01-01T06:15:00Z",
            ],
            "principal_name": "app",
            "action": ["GetObject", "PutObject", "ListRoles", "ListRoles"],
            "error_code": ["AccessDenied", None, None, None],
        }
    )
    features = _features(events).X
    assert features.prior_event_count.tolist() == [0, 2, 1]
    assert features.prior_object_reads.tolist() == [0, 1, 0]
    assert features.prior_object_changes.tolist() == [0, 1, 0]
    assert features.prior_denied.tolist() == [0, 1, 0]
    assert features.prior_queries.tolist() == [0, 0, 1]


def test_recurring_health_checks_are_not_inventory_sweeps():
    events = pd.DataFrame(
        {
            "timestamp": pd.date_range("2026-01-01", periods=120, freq="min"),
            "principal_name": "app",
            "action": "DescribeInstanceStatus",
        }
    )
    features = _features(events).X
    assert features.prior_event_count.max() == 105
    assert not features.inventory_sweep.any()


def test_history_matches_reference_for_many_principals_and_gaps():
    times = pd.date_range("2026-02-01", periods=100, freq="15min", tz="UTC")
    index = pd.MultiIndex.from_product(
        [[f"p{i:03d}" for i in range(140)], times],
        names=["principal_name", "window_start"],
    )
    counts = pd.DataFrame({"events": 3, "denied": 1}, index=index)
    counts = counts.sample(frac=0.2, random_state=10).sort_index()
    expected = (
        counts.reset_index()
        .set_index("window_start")
        .groupby("principal_name")
        .rolling(HISTORY, closed="left", min_periods=0)
        .sum()
    )
    pd.testing.assert_frame_equal(_previous_totals(counts), expected.astype("int64"))
    with pytest.raises(ValueError, match="sorted"):
        _previous_totals(counts.iloc[::-1])


def test_context_changes_and_nested_fields():
    raw = pd.DataFrame(
        {
            "timestamp": "2026-01-01",
            "principal_name": ["a", "b", "b", "c"],
            "action": ["CreateUser", "CreateUser", "DeleteUser", "DeleteVolume"],
        }
    )
    ff = _features(raw)
    assert ff.X.access_without_cleanup.tolist() == [1, 0, 0]
    assert ff.X.destructive_activity.tolist() == [0, 0, 1]
    assert set(COMPACT_COLUMNS) <= set(ff.X)
    assert set(STANDARD_COLUMNS) <= set(ff.X)
    with pytest.raises(ValueError, match="scalar"):
        _features(raw.assign(service=[{}, {}, {}, {}]))


def test_lifecycle_counts_require_exact_successful_operations():
    raw = pd.DataFrame(
        {
            "principal_name": "app",
            "timestamp": "2026-01-01",
            "action": [
                "CreateKeyPair",
                "DeleteBucketPolicy",
                "AddPermission20150331v2",
                "PutBucketVersioning",
                "PutBucketVersioning",
                "CreateKey",
                "DeleteVolume",
            ],
            "error_code": [None] * 5 + ["AccessDenied", "UnauthorizedOperation"],
        }
    )
    x = _features(raw).X
    assert x.function_grants.item() == 1
    assert x.versioning_change.item() == 2
    assert x[LIFECYCLE_COLUMNS].sum().sum() == 3
    assert set(PAIRED_COLUMNS) <= set(x)
    assert len(set(PAIRED_COLUMNS)) == len(PAIRED_COLUMNS)
    pd.testing.assert_frame_equal(x, _features(raw.assign(label="Impact")).X)


def test_resource_probes_and_changes_preserve_context():
    data = pd.DataFrame(
        {
            "timestamp": "2026-01-01",
            "principal_name": ["a", "b", "b", "c", "c", "d", "d", "e", "e"],
            "action": [
                "ListRoles",
                "ListRoles",
                "CreateAccessKey",
                "CreateQueue",
                "AddPermission20150331v2",
                "GetBucketVersioning",
                "PutBucketVersioning",
                "CreateUser",
                "DeleteUser",
            ],
        }
    )
    x = _features(data).X
    assert x.resource_probe.tolist() == [1, 0, 0, 0, 0]
    assert x.durable_access.tolist() == [0, 1, 0, 0, 0]
    assert x.outbound_path.tolist() == [0, 0, 1, 0, 0]
    assert x.recovery_risk.tolist() == [0, 0, 0, 1, 0]
    assert x.sensitive_operation_path.tolist() == [1, 1, 1, 1, 0]
    assert len(RESOURCE_MODEL_COLUMNS) == len(set(RESOURCE_MODEL_COLUMNS))
    pd.testing.assert_frame_equal(
        x[RESOURCE_MODEL_COLUMNS],
        _features(data.iloc[::-1].assign(label="BENIGN")).X[RESOURCE_MODEL_COLUMNS],
    )


def test_additional_controls_exclude_training_scenarios_and_time_overlap():
    buf = io.BytesIO()
    with ZipFile(buf, "w") as archive:
        for name, days in [
            ("create_account-1-n", [1]),
            ("other-1-y", [2]),
            ("other-clean-n", [3]),
            ("other-2-n", [4, 5]),
            ("other-3-n", [6]),
            ("other-4-n", [6, 7]),
        ]:
            events = [
                {
                    "eventTime": f"2026-01-0{day}T00:00:00Z",
                    "eventName": "GetItem",
                    "userIdentity": {"arn": "redacted"},
                }
                for day in days
            ]
            archive.writestr(
                f"aws_logs/default-logs/aws-{name}-logs.json", json.dumps(events)
            )
    with ZipFile(buf) as archive:
        rows = additional_controls(archive, {"2026-01-04T00:00:00Z"})
    assert rows.eventTime.tolist() == ["2026-01-06T00:00:00Z"]


def test_security_checks_do_not_treat_missing_optional_settings_as_denials():
    raw = pd.DataFrame(
        {
            "principal_name": ["a", "b", "c"] * 2,
            "timestamp": "2026-01-01",
            "action": "GetBucketEncryption",
            "error_code": ["AccessDenied", "ConfigurationNotFound", "NoSuchBucket"] * 2,
        }
    )
    assert _features(raw).X.security_sweep.tolist() == [1, 0, 1]


def test_background_excludes_injected_variants_and_overlaps(tmp_path):
    path = tmp_path / "sample.zip"
    with ZipFile(path, "w") as archive:
        for index, name in enumerate(BACKGROUND, start=1):
            event = {
                "eventTime": f"2026-01-0{index}T00:00:00Z",
                "eventName": "GetItem",
                "userIdentity": {"arn": "redacted"},
                "eventID": "redacted",
            }
            archive.writestr(name, json.dumps([event]))
        archive.writestr(
            "aws_logs/default-logs/aws-benign-training-with_attacks-logs.json", "[]"
        )
    with pytest.raises(ValueError, match="digest"):
        open_archive(path)
    with ZipFile(path) as archive:
        rows = background(archive, set())
        assert rows.principal_name.nunique() == 2 and "eventID" not in rows
        with pytest.raises(ValueError, match="overlapping"):
            background(archive, {rows.eventTime.iloc[0]})


def test_paired_recordings_do_not_share_history_and_exclude_unmatched():
    event = {
        "eventID": "redacted",
        "eventTime": "2026-01-01T00:00:00Z",
        "eventName": "CreateUser",
        "userIdentity": {"arn": "redacted"},
    }
    buf = io.BytesIO()
    with ZipFile(buf, "w") as archive:
        for name in ["0-y", "0-n", "1-y"]:
            archive.writestr(
                f"aws_logs/default-logs/aws-create_account-{name}-logs.json",
                json.dumps([event, event]),
            )
    with ZipFile(buf) as archive:
        raw, skipped = recordings(archive)
        assert len(separate_runs(archive, set())) == 2
        with pytest.raises(ValueError, match="No distinct"):
            separate_runs(archive, set(raw.eventTime))
    assert skipped == 1
    assert len(raw) == 4 and "eventID" not in raw
    assert raw.principal_name.nunique() == 2
    assert _features(raw).X.prior_event_count.tolist() == [0, 0]


def test_inventory_replay_isolates_first_events_and_refuses_reuse(tmp_path):
    base_path = tmp_path / "base.csv"
    replay = tmp_path / "replay.csv"
    parse(SAMPLE).assign(label="BENIGN").to_csv(base_path, index=False)
    base = read_capture(base_path)
    events = pd.DataFrame(
        {
            "timestamp": [
                "2026-01-01T00:00Z",
                "2026-01-01T00:02Z",
                "2026-01-01T00:15Z",
                "2026-01-01T00:30Z",
                "2026-01-01T00:31Z",
            ],
            "action": [
                "HeadBucket",
                "ListObjects",
                "ListRoles",
                "ListUsers",
                "PutObject",
            ],
            "event_id": [f"probe-{i}" for i in range(5)],
            "label": ["Discovery"] * 4 + ["BENIGN"],
            "principal_name": "new-inventory",
            "region": "eu-central-1",
        }
    )
    events.iloc[::-1].to_csv(replay, index=False)
    views, _ = _inventory_views(replay, base, base)
    assert views.X.event_count.tolist() == [2, 1, 1, 1]
    assert views.X.storage_inventory.tolist() == [1, 0, 1, 0]
    assert views.X.prior_event_count.tolist() == [0, 2, 0, 0]
    assert views.X.unique_region.tolist() == [1, 1, 0, 0]
    assert views.meta.entity_value.nunique() == 1
    with pytest.raises(ValueError, match="overlaps"):
        _inventory_views(replay, read_capture(replay), base)
    with pytest.raises(ValueError, match="additional labeled"):
        _inventory_views(replay, base, base, all_families=True)
    events.loc[3:, "label"] = "Impact"
    events.to_csv(replay, index=False)
    extended, _ = _inventory_views(replay, base, base, all_families=True)
    assert extended.y.tolist() == [
        "Discovery",
        "Discovery",
        "Impact",
        "Discovery",
        "Discovery",
    ]
    assert extended.X.event_count.tolist() == [2, 1, 2, 1, 1]
    assert extended.X.prior_event_count.tolist() == [0, 2, 3, 0, 0]

    # A skipped background window still contributes history at inference.
    events.loc[:1, "label"] = "BENIGN"
    events.to_csv(replay, index=False)
    filtered, _ = _inventory_views(replay, base, base, all_families=True)
    assert filtered.y.tolist() == ["Discovery", "Impact", "Discovery"]
    assert filtered.X.prior_event_count.tolist() == [2, 3, 0]


def test_trial_split_and_label_selection_isolate_reviewed_recordings():
    buf = io.BytesIO()
    with ZipFile(buf, "w") as archive:
        for trial in ["0", "1", "2", "clean"]:
            for variant in ("n", "y"):
                # A single repeated time must remove the entire training pair.
                day = {"0": 1, "1": 2, "2": 3, "clean": 4}[trial]
                if trial == "2" and variant == "n":
                    day = 1
                event = {
                    "eventTime": f"2026-01-0{day}T00:00:00Z",
                    "eventName": "CreateBucket",
                    "userIdentity": {"arn": "app"},
                }
                other = dict(
                    event, userIdentity={"arn": "background"}, eventName="GetItem"
                )
                events = [event, other]
                if variant == "y":
                    events.append(dict(event, eventName="CreateUser"))
                payload = (
                    "".join(map(json.dumps, events))
                    if trial == "clean"
                    else json.dumps(events)
                )
                archive.writestr(
                    f"aws_logs/default-logs/aws-create_account-{trial}-{variant}-logs.json",
                    payload,
                )
    with ZipFile(buf) as archive:
        raw, _ = recordings(archive)
        train_rows, review = split_trials(raw)
        assert set(train_rows.trial) == {"1"} and set(review.trial) == {"0"}
        splits, skipped = _splits(archive, raw, paired=True)
        assert skipped == 0
        assert len(splits["clean_default"]) == 5
        with pytest.raises(ValueError, match="overlapping"):
            _splits(
                archive,
                raw.replace("2026-01-02T00:00:00Z", "2026-01-04T00:00:00Z"),
                paired=True,
            )
    frame, groups = training_windows(raw, SPEC)
    assert groups.tolist() == ["create_account", "create_account"]
    assert sorted(frame.y) == ["BENIGN", "Persistence"]
    assert not frame.meta.entity_value.str.endswith("background").any()
    assert not {"pair", "trial", "scenario", "variant", "label"} & set(frame.X)
    with pytest.raises(ValueError, match="Insufficient"):
        training_windows(raw.replace("CreateUser", "CreateBucket"), SPEC)


def test_pair_scores_count_each_recording_once():
    windows = pd.DataFrame(
        {
            "pair": [1, 1, 1, 2, 2],
            "variant": ["y", "y", "n", "n", "y"],
            "prediction": ["Impact", "Persistence", "BENIGN", "Impact", "BENIGN"],
            "scenario": "create_account",
        }
    )
    assert summarize(windows) == {
        "pairs": 2,
        "attacks_flagged": 1,
        "controls_flagged": 1,
        "family_present": 1,
        "flagged_attack_only": 1,
        "balanced_accuracy": 0.5,
    }
    with pytest.raises(ValueError, match="Unmatched"):
        summarize(windows.iloc[:-1])
    assert "Fewer attack recordings flagged than baseline" in comparison_warnings(
        summarize(windows), {"pairs": 2, "attacks_flagged": 2, "balanced_accuracy": 0.5}
    )


def test_mixed_background_changes_only_training_weight(tmp_path):
    original = parse(SAMPLE)
    original.loc[1, "src_ip"] = "192.0.2.10"
    raw = original.assign(
        label=["BENIGN", "Impact", "Persistence", "Persistence", "BENIGN"]
    )
    path = tmp_path / "capture.csv"
    raw.iloc[::-1].to_csv(path, index=False)
    capture = read_capture(path)
    assert capture.weights.tolist() == [0.5, 1, 1]
    assert capture.mixed_family_windows == 0
    assert pd.isna(capture.frame.meta.ip.iloc[0])
    pd.testing.assert_frame_equal(_features(original).X, capture.frame.X)
    raw.loc[0, "label"] = "Discovery"
    raw.to_csv(path, index=False)
    mixed = read_capture(path)
    assert mixed.mixed_family_windows == 1
    pd.testing.assert_frame_equal(mixed.frame.X, capture.frame.X)


def test_attack_summary_keeps_missed_alerts_and_excludes_absent_families():
    metrics = {
        "confusion_matrix_class_order": [
            "Impact",
            "BENIGN",
            "Discovery",
            "Persistence",
        ],
        "confusion_matrix": [[0, 1, 0, 0], [0, 600, 0, 0], [0, 0, 3, 0], [0] * 4],
    }
    assert attack_summary(metrics) == {
        "windows": 4,
        "detected": 3,
        "correct_family": 3,
        "family_accuracy": 0.75,
        "families_present": 2,
        "macro_recall": 0.5,
    }
    metrics["confusion_matrix"] = [[0] * 4 for _ in range(4)]
    metrics["confusion_matrix"][1][1] = 600
    benign = attack_summary(metrics)
    assert benign["family_accuracy"] is None and benign["macro_recall"] is None


def test_challenge_excludes_aliases_and_checks_missing_ids(tmp_path):
    reference = pd.DataFrame({"principal_name": ["a"], "event_id": ["1"]})
    external = pd.DataFrame(
        {"principal_name": ["a", "b", "b", "c"], "event_id": ["2", "1", "3", "4"]}
    )
    assert unseen_principals(external, reference).principal_name.tolist() == ["c"]
    path = tmp_path / "labeled.csv"
    captures = []
    for i in range(3):
        parse(SAMPLE).assign(principal_name=str(i), label="BENIGN").to_csv(
            path, index=False
        )
        captures.append(read_capture(path))
    with pytest.raises(ValueError, match="require event IDs"):
        check_split(*captures)


def test_train_reload_and_build_records(tmp_path: Path):
    actions = {
        "BENIGN": "GetItem",
        "Persistence": "CreateAccessKey",
        "Impact": "DisableKey",
        "Discovery": "ListUsers",
        "Exfiltration": "ModifySnapshotAttribute",
    }
    rows = [
        (f"p-{i}-{j}", action, family)
        for i, (family, action) in enumerate(actions.items())
        for j in range(12)
    ]
    frame = pd.DataFrame(rows, columns=["principal_name", "action", "label"])
    a, b = tmp_path / "train.csv", tmp_path / "test.csv"
    frame.assign(timestamp="2026-01-01", event_id="a" + frame.principal_name).to_csv(
        a, index=False
    )
    frame.assign(timestamp="2026-01-02", event_id="b" + frame.principal_name).to_csv(
        b, index=False
    )
    metrics = train(a, b, "test", tmp_path)
    assert metrics["holdout"]["rows"] == len(frame)
    ff = _features(parse(b).drop(columns="label"))
    predictions, _ = score_frame(
        ff,
        LANE,
        tmp_path / LANE / "test",
        lane_feature_set=FEATURE_SET_VERSION,
    )
    assert predictions.unified_class.notna().all()
    assert set(predictions.class_probabilities.iloc[0]) == set(actions)
    events, records = build_records("job", "model", ff, predictions)
    assert len(events) == len(records) == len(frame)
    assert all(
        a["event_id"] == b["event_id"] for a, b in zip(events, records, strict=True)
    )
    external = tmp_path / "external.csv"
    challenge = frame.assign(
        timestamp="2026-01-03", event_id="c" + frame.principal_name
    )
    challenge.to_csv(external, index=False)
    with pytest.raises(ValueError, match="known principals"):
        evaluate(a, b, external, "test", models_dir=tmp_path)
    challenge.assign(principal_name="new-" + frame.principal_name).to_csv(
        external, index=False
    )
    audit = evaluate(a, b, external, "test", models_dir=tmp_path)
    with pytest.raises(ValueError, match="share event IDs"):
        evaluate(a, b, external, "test", models_dir=tmp_path, prior=[external])
    assert audit["candidate"]["external"]["rows"] == len(frame)
    history = audit["candidate"]["external"]["by_history"]
    assert set(history) == {"cold"}
    assert history["cold"]["rows"] == len(frame)
    assert audit["captures"]["external"]["events"] == len(frame)
    scores = audit["candidate"]["external"]
    scores["attack_vs_benign"]["false_positive_rate"] = None
    assert any("False-positive" in reason for reason in failures(scores))
    a.write_bytes(a.read_bytes() + b"\n")
    with pytest.raises(ValueError, match="Training data differs"):
        evaluate(a, b, external, "test", models_dir=tmp_path)
