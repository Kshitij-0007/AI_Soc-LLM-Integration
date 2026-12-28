"""Read the pinned AWS lab recordings and separate whole attack/control trials."""

import hashlib
import io
import json
import re
from pathlib import Path
from zipfile import ZipFile

import httpx
import pandas as pd

from app.core.contracts import FeatureFrame
from app.core.lane_spec import LaneSpec
from app.core.validator import validate
from app.lanes.cloud_entity.features import (
    KEYS,
    LIFECYCLE_COLUMNS,
    prepare_events,
    window_features,
)
from app.lanes.cloud_entity.parser import cloudtrail_row

SOURCE = "https://zenodo.org/records/19933893/files/aws_logs_redacted.zip?download=1"
SHA256 = "f75046f8660e648981040d5180950867a7e82cb8b799708ff572a927d2d35f5b"
# Table I, Dhooghe et al., DSN 2026. Only families shared with our taxonomy.
SCENARIOS = {
    "account_access_removal": "Impact",
    "data_destruction": "Impact",
    "data_encrypted_for_impact": "Impact",
    "data_manipulation": "Impact",
    "defacement": "Impact",
    "disk_wipe": "Impact",
    "endpoint_denial_of_service": "Impact",
    "inhibit_system_recovery": "Impact",
    "account_manipulation": "Persistence",
    "create_account": "Persistence",
    "event_triggered_execution": "Persistence",
    "implant_internal_image": "Persistence",
    "scheduled_task_job": "Persistence",
    "traffic_signaling": "Persistence",
    "automated_exfiltration": "Exfiltration",
    "scheduled_transfer": "Exfiltration",
}
DEVELOPMENT = {
    "account_manipulation",
    "event_triggered_execution",
    "implant_internal_image",
    "data_encrypted_for_impact",
    "account_access_removal",
    "disk_wipe",
    "defacement",
    "automated_exfiltration",
}
MEMBER = re.compile(
    r"aws_logs/(additional|default)-logs/aws-([a-z_]+)(-with-webapp)?-(\d+|clean)-([yn])-logs.json"
)
TRIAL_INTERVAL = 5
MIN_CASE_FRACTION = 0.5
METADATA = ["configuration", "scenario", "trial", "pair", "variant"]
BACKGROUND = (
    "aws_logs/default-logs/aws-benign-training-24_start-logs.json",
    "aws_logs/default-logs/aws-benign-training-24_start_1-logs.json",
)


def open_archive(path: Path | None) -> ZipFile:
    if path:
        content = path.read_bytes()
    else:
        response = httpx.get(SOURCE, timeout=90, follow_redirects=True)
        response.raise_for_status()
        content = response.content
    if hashlib.sha256(content).hexdigest() != SHA256:
        raise ValueError("Unexpected AWS archive digest")
    return ZipFile(io.BytesIO(content))


def _events(payload: bytes) -> list[dict]:
    # The clean exports include adjacent JSON objects as well as arrays.
    text = payload.decode("utf-8").strip()
    decoder = json.JSONDecoder()
    events = []
    offset = 0
    while offset < len(text):
        value, offset = decoder.raw_decode(text, offset)
        events.extend(value if isinstance(value, list) else [value])
        while offset < len(text) and text[offset].isspace():
            offset += 1
    return events


def _project(event: dict, capture: str) -> dict:
    row = cloudtrail_row(event)
    # IDs are redacted to a common placeholder. Isolate histories across
    # independent captures without creating fake event IDs.
    row.pop("eventID", None)
    if not row["principal_name"]:
        raise ValueError("Missing principal in AWS recording")
    row["principal_name"] = f"{capture}|{row['principal_name']}"
    return row


def background(archive: ZipFile, excluded_times: set[str]) -> pd.DataFrame:
    """Read the two background captures without including attack-injected variants."""
    rows = []
    seen = excluded_times.copy()
    for index, name in enumerate(BACKGROUND):
        events = _events(archive.read(name))
        times = {event["eventTime"] for event in events}
        if not times or times & seen:
            raise ValueError("Empty or overlapping AWS background recording")
        seen.update(times)
        rows.extend(_project(event, str(index)) for event in events)
    return pd.DataFrame(rows)


def additional_controls(archive: ZipFile, excluded_times: set[str]) -> pd.DataFrame:
    """Read default-logging controls from scenarios outside the training set."""
    seen = excluded_times.copy()
    rows = []
    for name in sorted(archive.namelist()):
        match = MEMBER.fullmatch(name)
        if not match:
            continue
        mode, scenario, _, trial, variant = match.groups()
        if (
            mode != "default"
            or scenario in SCENARIOS
            or trial == "clean"
            or variant != "n"
        ):
            continue
        events = _events(archive.read(name))
        times = {event["eventTime"] for event in events}
        # Exclude whole runs, including duplicates across webapp configurations.
        if not times or times & seen:
            continue
        seen.update(times)
        capture = str(len(rows))
        rows.extend(
            dict(_project(event, capture), capture=capture, scenario=scenario)
            for event in events
        )
    if not rows:
        raise ValueError("No disjoint out-of-scenario control recordings")
    return pd.DataFrame(rows)


def _trials(archive: ZipFile, clean: bool) -> dict:
    pairs = {}
    timestamps = {True: set(), False: set()}
    for member in sorted(archive.infolist(), key=lambda item: item.filename):
        match = MEMBER.fullmatch(member.filename)
        if not match or match[2] not in SCENARIOS or (match[4] == "clean") != clean:
            continue
        key = match.groups()[:4]
        runs = pairs.setdefault(key, {})
        if match[5] in runs:
            raise ValueError("Duplicate recording within a pair")
        events = _events(archive.read(member))
        timestamps[match[2] in DEVELOPMENT].update(e["eventTime"] for e in events)
        runs[match[5]] = events
    if timestamps[True] & timestamps[False]:
        raise ValueError("Repeated event times across scenario groups")
    return pairs


def recordings(archive: ZipFile, *, clean: bool = False) -> tuple[pd.DataFrame, int]:
    pairs = _trials(archive, clean)
    rows = []
    skipped = 0
    for pair, (key, runs) in enumerate(pairs.items()):
        if not runs.get("y") or not runs.get("n"):
            skipped += 1
            continue
        for variant, events in runs.items():
            for event in events:
                row = _project(event, f"{pair}|{variant}")
                rows.append(
                    dict(
                        row,
                        scenario=key[1],
                        configuration=key[0],
                        trial=key[3],
                        pair=pair,
                        variant=variant,
                    )
                )
    if not rows:
        raise ValueError("No complete CloudTrail pairs")
    return pd.DataFrame(rows), skipped


def separate_runs(archive: ZipFile, excluded_times: set[str]) -> pd.DataFrame:
    """Hold out whole runs discarded by matching, excluding any time overlap."""
    seen = excluded_times.copy()
    rows = []
    for clean in (False, True):
        for key, runs in _trials(archive, clean).items():
            if runs.get("y") and runs.get("n"):
                continue
            for variant, events in runs.items():
                times = {event["eventTime"] for event in events}
                if not times or times & seen:
                    continue
                seen.update(times)
                capture = str(len(rows))
                rows.extend(
                    dict(
                        _project(event, capture),
                        capture=capture,
                        scenario=key[1],
                        variant=variant,
                    )
                    for event in events
                )
    if not rows:
        raise ValueError("No distinct unpaired recordings")
    return pd.DataFrame(rows)


def split_trials(raw: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Keep matching trials across logging modes together and purge time overlaps."""
    reserved = raw.trial.astype(int).mod(TRIAL_INTERVAL).eq(0)
    test = raw.loc[reserved]
    overlap = raw.eventTime.isin(test.eventTime)
    excluded = raw.loc[~reserved & overlap, "pair"]
    train = raw.loc[~reserved & ~raw.pair.isin(excluded)]
    if train.empty or test.empty:
        raise ValueError("Need separate complete training and evaluation trials")
    return train, test


def prepare_recordings(raw: pd.DataFrame, spec: LaneSpec) -> pd.DataFrame:
    rows = raw.reset_index(drop=True)
    validated = validate(
        rows.drop(columns=[*METADATA, "capture"], errors="ignore"), spec
    )
    if validated.status == "rejected" or validated.rows_valid != len(rows):
        raise ValueError("Invalid paired CloudTrail records")
    events = prepare_events(validated.clean_df)
    # prepare_events sorts by timestamp but preserves the source row index.
    return events.join(rows[rows.columns.intersection([*METADATA, "capture"])])


def _distinctive_actions(events: pd.DataFrame) -> pd.Series:
    """Weak supervision from recurrent operations absent from matched controls."""
    grouping = ["scenario", "variant"]
    actions = events.drop_duplicates([*grouping, "pair", "action"])
    hits = actions.groupby([*grouping, "action"]).size()
    totals = events.groupby(grouping).pair.nunique()
    rates = (hits / totals).unstack("variant", fill_value=0)
    distinctive = rates.index[rates["n"].eq(0) & rates["y"].ge(MIN_CASE_FRACTION)]
    keys = pd.MultiIndex.from_frame(events[["scenario", "action"]])
    return pd.Series(keys.isin(distinctive), index=events.index)


def training_windows(
    raw: pd.DataFrame, spec: LaneSpec
) -> tuple[FeatureFrame, pd.Series]:
    """Select high-evidence windows, keeping lab metadata outside the model."""
    fit, _ = split_trials(raw)
    events = prepare_recordings(fit, spec)
    frame = window_features(events, spec)
    grouped = events.assign(distinctive=_distinctive_actions(events)).groupby(KEYS)
    groups = grouped.scenario.first().reset_index(drop=True)
    controls = grouped.variant.first().eq("n").reset_index(drop=True)
    evidence = grouped.distinctive.any().reset_index(drop=True)
    lifecycle = frame.X[LIFECYCLE_COLUMNS].gt(0).any(axis=1)
    # A recording includes unrelated principals. Do not label every window
    # in an attack recording as malicious or count routine polling repeatedly.
    selected = (~controls & evidence & lifecycle) | (
        controls & (lifecycle | frame.X.sensitive_activity.gt(0))
    )
    labels = groups.map(SCENARIOS).mask(controls, "BENIGN")
    if labels[selected].nunique() < 2:
        raise ValueError("Insufficient contrasting evidence from paired trials")
    return FeatureFrame(
        X=frame.X.loc[selected].reset_index(drop=True),
        meta=frame.meta.loc[selected].reset_index(drop=True),
        y=labels.loc[selected].reset_index(drop=True),
    ), groups.loc[selected].reset_index(drop=True)
