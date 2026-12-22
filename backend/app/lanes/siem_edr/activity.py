"""Additional channel-scoped behavioral evidence for SIEM family scoring."""

import pandas as pd

SECURITY_EVENTS = {
    "audit_policy": (4719, 4902, 4904, 4905, 4906, 4907, 4912),
    "audit_clear": (1102,),
    "firewall_policy": (4946, 4947, 4948, 4950, 5447),
    "security_package": (4610, 4611, 4614, 4622),
    "account_credentials": (4723, 4724, 4738, 4740, 4767, 4781),
    "group_membership": (4728, 4732, 4756),
    "account_queries": (4798, 4799),
    "credential_read": (5379, 5382),
    "kerberos_auth": (4768, 4771),
    "kerberos_service": (4769, 4770),
    "session_end": (4634, 4647),
    "logged_groups": (4627,),
    "directory_handle": (4661,),
    "privileged_call": (4673,),
    "privileged_operation": (4674,),
    "permission_change": (4670, 4703),
    "handle_duplicate": (4690,),
    "handle_close": (4658,),
    "process_exit": (4689,),
    "share_change": (5142, 5143, 5144),
    "share_check": (5145,),
    "connection_allowed": (5156,),
    "port_bind": (5158,),
}
SYSMON_EVENTS = {
    "file_time_change": (2,),
    "process_terminate": (5,),
    "raw_read": (9,),
    "registry_object": (12,),
    "registry_value": (13,),
    "pipe_created": (17,),
    "pipe_connected": (18,),
}
CHANNEL_EVENTS = {
    "security": SECURITY_EVENTS,
    "sysmon": SYSMON_EVENTS,
    "system": {
        "system_clear": (104,),
        "service_config": (7040,),
        "service_state": (7036,),
    },
    "windows powershell": {"shell_pipeline": (800,), "shell_engine": (400, 403, 600)},
    "microsoft-windows-powershell/operational": {
        "shell_module": (4103,),
        "shell_invocation": (4105, 4106),
    },
    "application": {"sql_audit": (33205,), "sql_login_failure": (18456,)},
}
EVENT_NAMES = [name for groups in CHANNEL_EVENTS.values() for name in groups]
ACTIVITY_COLUMNS = [
    *EVENT_NAMES,
    "same_second_share",
    "longest_gap_seconds",
    "peak_second_share",
    "registry_value_fraction",
    "ticket_service_fraction",
    "network_per_handle",
    "shell_per_process",
]

# Every value is scoped to the same host and five-minute window. These
# are observed combinations, not predictions or mutually exclusive labels.
SIGNALS = {
    "remote_session": (
        "image_remote_client",
        "parent_remote_client",
        "remote_interactive_logon",
        "session_reconnect",
    ),
    "credential_access_events": (
        "authority_process_access",
        "credential_read",
        "identity_path",
        "logon_failure",
        "sql_login_failure",
        "raw_read",
    ),
    "account_activity": (
        "credential_validation",
        "kerberos_auth",
        "kerberos_service",
        "explicit_credentials",
    ),
    "task_service_change": (
        "task_change",
        "task_registered",
        "service_created",
        "service_install",
        "service_config",
        "image_task_tool",
        "parent_task_tool",
    ),
    "access_change": (
        "group_membership",
        "account_change",
        "account_credentials",
        "startup_path",
        "wmi_subscription",
    ),
    "audit_events": (
        "audit_change",
        "system_clear",
        "audit_clear",
        "audit_policy",
        "firewall_policy",
        "image_audit_tool",
        "parent_audit_tool",
        "security_path",
    ),
    "execution_change": (
        "remote_thread",
        "process_tamper",
        "file_time_change",
        "image_module_host",
        "unsigned_module",
    ),
}
FAMILY_COLUMNS = [
    "remote_session",
    "remote_activity",
    "directory_connection",
    "credential_access_events",
    "account_activity",
    "task_service_change",
    "access_change",
    "audit_events",
    "execution_change",
    "directory_share",
    "remote_share",
    "session_per_login",
    "credential_per_process",
]


def family_features(counts: pd.DataFrame) -> pd.DataFrame:
    """Pool related evidence across audit channels and normalize busy hosts."""

    def observed(*names: str) -> pd.Series:
        return counts[list(names)].gt(0).any(axis=1)

    signals = pd.DataFrame({k: observed(*names) for k, names in SIGNALS.items()})
    signals["remote_activity"] = (
        signals.remote_session
        | observed("remote_service_port", "share_access", "share_check")
        | (counts.network_logon.gt(0) & counts.explicit_credentials.gt(0))
    )
    signals["directory_connection"] = observed(
        "directory_port", "directory_service_access", "directory_handle"
    ) & observed("network_connect", "pipe_activity", "network_logon", "share_access")
    signals["directory_share"] = counts.directory_port / (1 + counts.network_connect)
    signals["remote_share"] = counts.remote_service_port / (1 + counts.network_connect)
    signals["session_per_login"] = (
        counts.network_logon.fillna(0) + counts.remote_interactive_logon.fillna(0)
    ) / (1 + counts.logon_success)
    signals["credential_per_process"] = counts.authority_process_access.fillna(0) / (
        1 + counts.process_access
    )
    return signals[FAMILY_COLUMNS].astype(float)


def activity_features(events: pd.DataFrame, channel: pd.Series) -> pd.DataFrame:
    """Aggregate channel and ID pairs without a dense event-by-feature matrix."""
    keys = ["host", "window"]
    channels = channel.replace(
        {
            "unknown": "security",
            "": "security",
            "microsoft-windows-sysmon/operational": "sysmon",
        }
    )
    codes = events.id.astype("int32")
    counts = events.groupby([*keys, channels.rename("channel"), codes]).size()
    totals = events.groupby(keys).size()
    result = pd.DataFrame(index=totals.index)
    for source, groups in CHANNEL_EVENTS.items():
        scoped = counts[counts.index.get_level_values("channel") == source]
        for name, ids in groups.items():
            matching = scoped[scoped.index.get_level_values("id").isin(ids)]
            result[name] = matching.groupby(level=[0, 1]).sum()
    result = result.fillna(0.0)
    seconds = events.timestamp.dt.floor("s")
    bursts = events.groupby([*keys, seconds]).size().groupby(level=[0, 1])
    result["same_second_share"] = 1 - bursts.size() / totals
    result["peak_second_share"] = bursts.max() / totals
    ordered = events.sort_values("timestamp", kind="stable")
    gaps = ordered.groupby(keys).timestamp.diff().dt.total_seconds()
    result["longest_gap_seconds"] = (
        gaps.groupby([ordered.host, ordered.window]).max().fillna(0.0)
    )
    result["registry_value_fraction"] = result.registry_value / (
        1 + result.registry_object + result.registry_value
    )
    result["ticket_service_fraction"] = result.kerberos_service / (
        1 + result.kerberos_auth + result.kerberos_service
    )
    result["network_per_handle"] = result.connection_allowed / (1 + result.handle_close)
    result["shell_per_process"] = (result.shell_module + result.shell_pipeline) / (
        1 + result.process_exit + result.process_terminate
    )
    return result[ACTIVITY_COLUMNS].astype(float)
