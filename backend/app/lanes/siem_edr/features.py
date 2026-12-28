"""Behavioral Windows event counts per host and five-minute UTC window."""

import pandas as pd

from app.core.contracts import FeatureFrame
from app.core.lane_spec import LaneSpec
from app.lanes.siem_edr.activity import (
    ACTIVITY_COLUMNS,
    FAMILY_COLUMNS,
    activity_features,
    family_features,
)
from app.lanes.siem_edr.context import CONTEXT_COLUMNS, context_counts
from app.lanes.siem_edr.operations import (
    CORROBORATION_COLUMNS,
    OPERATION_COLUMNS,
    operation_features,
)

CONTEXT_FEATURE_SET = "5"
FAMILY_FEATURE_SET = "6"
PROCESS_FEATURE_SET = "7"
FEATURE_SET_VERSION = "8"
COMPATIBLE_FEATURE_SETS = (
    "1",
    "2",
    "3",
    "4",
    CONTEXT_FEATURE_SET,
    FAMILY_FEATURE_SET,
    PROCESS_FEATURE_SET,
    FEATURE_SET_VERSION,
)
# Windows event IDs are scoped to a channel. Security IDs below are also
# accepted on normalized security exports that omit the channel.
SECURITY = {
    "logon_success": (4624,),
    "logon_failure": (4625, 4771),
    "credential_validation": (4776,),
    "explicit_credentials": (4648,),
    "privileged_logon": (4672,),
    "account_change": (4720, 4722, 4724, 4732),
    "task_change": (4698, 4702),
    "service_install": (4697,),
    "audit_change": (1102, 4719),
    "process_start": (4688,),
    "share_access": (5140, 5145),
    "object_access": (4656, 4663),
    "directory_service_access": (4662,),
    "directory_service_change": (5136, 5137, 5141),
    "kerberos_tickets": (4768, 4769, 4770),
    "session_reconnect": (4778, 4779),
}
SYSMON = {
    "process_create": (1,),
    "network_connect": (3,),
    "image_load": (7,),
    "process_access": (10,),
    "file_create": (11,),
    "registry_change": (12, 13, 14),
    "remote_thread": (8,),
    "pipe_activity": (17, 18),
    "dns_query": (22,),
    "wmi_subscription": (19, 20, 21),
    "process_tamper": (25,),
    "file_delete": (23, 26),
}
OTHER_CHANNELS = {
    "service_created": ("system", (7045,)),
    "script_block": ("microsoft-windows-powershell/operational", (4104,)),
    "wmi_activity": ("microsoft-windows-wmi-activity/operational", (5857, 5858, 5861)),
    "task_registered": ("microsoft-windows-taskscheduler/operational", (106, 140)),
}
DETAIL_FEATURES = [
    "network_logon",
    "remote_interactive_logon",
    "authority_process_access",
]
SHARE_FEATURES = [
    "logon_success",
    "network_connect",
    "registry_change",
    "process_access",
    "process_create",
    "file_create",
    "share_access",
]
PROCESS_RATES = (
    "share_access",
    "network_connect",
    "process_access",
    "file_create",
    "registry_change",
    "image_load",
    "dns_query",
)
LOGON_RATES = (
    "logon_failure",
    "privileged_logon",
    "explicit_credentials",
    "kerberos_tickets",
    "share_access",
    "network_logon",
)
CONTEXT_SCHEMA = [
    "event_count",
    "distinct_event_ids",
    "active_seconds",
    *SECURITY,
    *SYSMON,
    *OTHER_CHANNELS,
    *DETAIL_FEATURES,
    *(name + "_share" for name in SHARE_FEATURES),
    "event_switch_rate",
    "events_per_second",
    "event_diversity",
    "channel_count",
    "dominant_id_share",
    *(name + "_per_process" for name in PROCESS_RATES),
    *(name + "_per_logon" for name in LOGON_RATES),
    *ACTIVITY_COLUMNS,
    *CONTEXT_COLUMNS,
]
FAMILY_SCHEMA = [*CONTEXT_SCHEMA, *FAMILY_COLUMNS]
PROCESS_SCHEMA = [*FAMILY_SCHEMA, *OPERATION_COLUMNS]
FEATURE_COLUMNS = [*PROCESS_SCHEMA, *CORROBORATION_COLUMNS]


def _add_activity_rates(
    X: pd.DataFrame, events: pd.DataFrame, channel: pd.Series
) -> None:
    keys = [events.host, events.window]
    ordered = events.sort_values("timestamp", kind="stable")
    previous = ordered.groupby(["host", "window"]).id.shift()
    changes = ordered.id.ne(previous) & previous.notna()
    X["event_switch_rate"] = changes.groupby(keys).sum() / X.event_count
    X["events_per_second"] = X.event_count / (1 + X.active_seconds)
    X["event_diversity"] = X.distinct_event_ids / X.event_count
    X["channel_count"] = channel.groupby(keys).nunique()
    counts = events.groupby(["host", "window", "id"]).size()
    X["dominant_id_share"] = counts.groupby(level=[0, 1]).max() / X.event_count
    # Smooth denominators for windows with no recorded process or logon.
    processes = 1 + X.process_create + X.process_start
    for name in PROCESS_RATES:
        X[name + "_per_process"] = X[name] / processes
    for name in LOGON_RATES:
        X[name + "_per_logon"] = X[name] / (1 + X.logon_success)


def build_features(df: pd.DataFrame, spec: LaneSpec) -> FeatureFrame:
    if df.empty:
        raise ValueError("SIEM input contains no events")
    host = df["host_name"].astype("string").str.strip().str.casefold()
    time = pd.to_datetime(df["timestamp"], utc=True, format="mixed", errors="coerce")
    ids = pd.to_numeric(df["event_id"], errors="coerce")
    valid = (
        host.notna()
        & ~host.isin(["", "-", "unknown"])
        & time.notna()
        & ids.between(0, 65535)
        & ids.mod(1).eq(0)
    )
    if not valid.fillna(False).all():
        raise ValueError(
            f"Invalid timestamp, host or Windows event ID in "
            f"{int((~valid.fillna(False)).sum())} SIEM row(s)"
        )
    channel = df.get("channel", pd.Series("unknown", index=df.index))
    channel = channel.astype("string").str.strip().str.casefold().fillna("unknown")
    events = pd.DataFrame(
        {"host": host, "window": time.dt.floor("5min"), "timestamp": time, "id": ids}
    )
    for name, codes in SECURITY.items():
        events[name] = ids.isin(codes) & channel.isin(["security", "unknown", ""])
    for name, codes in SYSMON.items():
        events[name] = ids.isin(codes) & channel.isin(
            ["sysmon", "microsoft-windows-sysmon/operational"]
        )
    for name, (provider_channel, codes) in OTHER_CHANNELS.items():
        events[name] = ids.isin(codes) & channel.eq(provider_channel)
    groups = events.groupby(["host", "window"], sort=True)
    X = groups[[*SECURITY, *SYSMON, *OTHER_CHANNELS]].sum()
    X["event_count"] = groups.size()
    logon_type = pd.to_numeric(
        df.get("logon_type", pd.Series(index=df.index, dtype=float)), errors="coerce"
    )
    target = df.get("target_image", pd.Series(index=df.index, dtype="string"))
    target = target.astype("string").str.casefold().replace(["unknown", "-", ""], pd.NA)
    details = pd.DataFrame(
        {
            "network_logon": logon_type.eq(3).where(
                events.logon_success & logon_type.notna()
            ),
            "remote_interactive_logon": logon_type.eq(10).where(
                events.logon_success & logon_type.notna()
            ),
            "authority_process_access": target.str.replace("\\", "/", regex=False)
            .str.rsplit("/", n=1)
            .str[-1]
            .eq("lsass.exe")
            .where(events.process_access),
        },
        index=df.index,
    )
    X[DETAIL_FEATURES] = (
        details.astype(float).groupby([events.host, events.window]).sum(min_count=1)
    )
    for name in SHARE_FEATURES:
        X[name + "_share"] = X[name] / X.event_count
    X["distinct_event_ids"] = groups["id"].nunique()
    X["active_seconds"] = (
        groups.timestamp.max() - groups.timestamp.min()
    ).dt.total_seconds()
    _add_activity_rates(X, events, channel)
    X = X.join(activity_features(events, channel), validate="one_to_one")
    X = X.join(context_counts(events, df, X.index), validate="one_to_one")
    X = X.join(family_features(X), validate="one_to_one")
    X = X.join(operation_features(events, df, X), validate="one_to_one")
    meta = X.index.to_frame(index=False).rename(
        columns={"host": "entity_value", "window": "window_start"}
    )
    meta["window_end"] = meta.window_start + pd.Timedelta(minutes=5)
    meta["entity_type"] = "host"
    meta["event_count"] = X.event_count.to_numpy()
    meta["ip"] = None
    meta["target_value"] = None
    # An address shared by every identified event in a window can corroborate a host.
    if "src_ip" in df:
        address = df.src_ip.replace(["unknown", "-", ""], pd.NA)
        ips = address.groupby([host, events.window])
        meta["ip"] = ips.first().where(ips.nunique().eq(1)).to_numpy()
    labels = None
    if spec.label_column in df:
        raw = df[spec.label_column].astype("string").str.strip()
        raw = raw.mask(raw.isin(["unknown", ""]))
        grouped = raw.groupby([host, events.window])
        labels = (
            grouped.first()
            .where(grouped.nunique().eq(1) & grouped.count().eq(groups.size()))
            .reset_index(drop=True)
        )
    return FeatureFrame(
        X[FEATURE_COLUMNS].astype(float).reset_index(drop=True), meta, labels
    )
