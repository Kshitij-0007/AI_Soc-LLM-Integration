"""Bounded, non-identifying process evidence for Windows host windows."""

import re

import pandas as pd

MAX_COMMAND_CHARS = 8192
# Discard exercise references before categorizing a command. Never use a
# literal command, file name, technique identifier or argument as a feature.
_EXERCISE = re.compile(r"atomic|t\d{4}|red.?team|invoke-test")
_PATTERNS = {
    "secret_store": (
        r"\b(?:cmdkey|vaultcmd|credentialmanager|credread|credwrite|vaultcli|keymgr|"
        r"savecred|lsass|samlib|ntds|comsvcs|minidump|procdump|dpapi|"
        r"cryptunprotectdata|sekurlsa|samdump)\b|/config/(?:sam|security)|"
        r"hklm[/:]+(?:sam|security)"
    ),
    "identity": (
        r"\b(?:klist|kerberos|kerberoast|krbtgt|asktgt|asktgs|gettgt|ticketcache|"
        r"tgt|tgs|passwords?|passwd|passwordvault|credentials?|tokens?|keychain|"
        r"privatekey|login data|logonpasswords|cookies)\b"
    ),
    "remote": (
        r"\b(?:psexec|winrs|wsmprovhost|winrm|mstsc|pssession|invoke-command|"
        r"winrshost|ssh|rdp|remotecomputer|remotesystem)\b|"
        r"//[^/\s]+/(?:admin\$|ipc\$|[a-z]\$)|\bnet1?(?:\.exe)?\s+use\b"
    ),
    "autostart": (
        r"\b(?:new-service|set-service|createservice|start-service|"
        r"sc(?:\.exe)?\s+(?:create|config|start)|schtasks|register-scheduledtask|"
        r"setscheduledtask|at\.exe|startupfolder|new-localuser|set-localuser|"
        r"add-localgroupmember|new-aduser|add-adgroupmember|"
        r"net(?:\.exe)?\s+(?:user|localgroup))\b|"
        r"currentcontrolset/services/|currentversion/run|winlogon/|/startup/"
    ),
    "control": (
        r"\b(?:wevtutil|auditpol|clear-eventlog|eventlog|remove-eventlog|logman|"
        r"set-mppreference|add-mppreference|windows defender|windefend|"
        r"tamperprotection|amsi|realtimemonitoring|firewall|defender|exclusionpath|"
        r"sdelete|remove-item|clear-content|cipher|del|erase|unlink|rmdir|"
        r"attrib|cacls|icacls|takeown|set-acl)\b"
    ),
    "module": (
        r"\b(?:encodedcommand|frombase64string|tobase64string|invoke-expression|iex|"
        r"decode|base64|unescape|rundll32|regsvr32|mshta|installutil|msbuild|cmstp|"
        r"regasm|regsvcs|certutil|bitsadmin|curl|wget|invoke-webrequest|"
        r"invoke-restmethod|webclient)\b|\s-enc\b"
    ),
    "registry_write": (
        r"\b(?:reg(?:\.exe)?\s+(?:add|delete|import)|new-itemproperty|"
        r"set-itemproperty|remove-itemproperty)\b"
    ),
}
_RULES = {name: re.compile(pattern) for name, pattern in _PATTERNS.items()}
_MAX_SUMMARY = len("|".join(_RULES))
OPERATION_COLUMNS = [
    "cmd_identity",
    "cmd_remote",
    "cmd_autostart",
    "cmd_control",
    "cmd_module",
    "cmd_registry_write",
]
CORROBORATION_COLUMNS = [
    "credential_evidence",
    "session_evidence",
    "access_modification",
]


def summarize_process(image: str, command: str) -> str:
    """Keep only allowlisted behavior flags from an observed process launch."""
    name = image[:MAX_COMMAND_CHARS].casefold().replace("\\", "/").rsplit("/", 1)[-1]
    words = command[:MAX_COMMAND_CHARS].casefold().replace("\\", "/").split()
    text = " ".join(w for w in (name, *words) if not _EXERCISE.search(w))
    return "|".join(key for key, pattern in _RULES.items() if pattern.search(text))


def attach_operations(raw: pd.DataFrame, summaries: pd.DataFrame) -> pd.DataFrame:
    """Join verified offline Sysmon summaries without relying on input row order."""
    keys = ["recording", "timestamp"]
    if set(summaries) != {*keys, "process_context"} or "process_context" in raw:
        raise ValueError("Unexpected or duplicate process summary fields")
    starts = raw.channel.str.casefold().isin(
        ["sysmon", "microsoft-windows-sysmon/operational"]
    ) & raw.event_id.eq("1")
    expected = pd.MultiIndex.from_frame(raw.loc[starts, keys])
    supplied = summaries.set_index(keys).process_context
    if (
        not expected.is_unique
        or not supplied.index.is_unique
        or not len(expected)
        or len(expected) != len(supplied)
        or not expected.isin(supplied.index).all()
    ):
        raise ValueError("Process summaries must match every process start exactly")
    values = supplied.reindex(expected).fillna("")
    if not values.str.split("|", regex=False).explode().isin([*_RULES, ""]).all():
        raise ValueError("Unknown process operation")
    joined = raw.assign(process_context="")
    joined.loc[starts, "process_context"] = values.to_numpy()
    return joined


def _launch_counts(
    events: pd.DataFrame, raw: pd.DataFrame, index: pd.Index
) -> pd.DataFrame:
    """Count an operation once per launch time, even on duplicated exports."""
    empty = pd.DataFrame(0, index=index, columns=list(_RULES))
    if "process_context" not in raw:
        return empty
    values = raw.process_context.astype("string").fillna("")
    eligible = (
        events.process_create | events.process_start
    ) & values.str.len().between(1, _MAX_SUMMARY)
    if not eligible.any():
        return empty
    observed = (
        events.loc[eligible, ["host", "window", "timestamp"]]
        .assign(operation=values[eligible].str.split("|", regex=False))
        .explode("operation")
    )
    seen = observed.loc[observed.operation.isin(_RULES)]
    if seen.empty:
        return empty
    return (
        seen.groupby(["host", "window", "operation"])
        .timestamp.nunique()
        .unstack(fill_value=0)
        .reindex(index=index, columns=list(_RULES), fill_value=0)
    )


def _corroboration(
    counts: pd.DataFrame, launches: pd.DataFrame, flags: pd.DataFrame
) -> pd.DataFrame:
    """Separate direct observations from weaker, commonly shared activity."""
    evidence = pd.DataFrame(index=counts.index)
    direct_identity = flags.identity & (flags.secret_store | launches.identity.gt(1))
    credential_event = counts.credential_read.gt(0) | counts.logon_failure.gt(0)
    evidence["credential_evidence"] = credential_event.astype(int).mask(
        direct_identity, 2
    )

    # A remote parent can be a routine management agent. Require a service
    # installation in the same window before using that parent as evidence.
    service_added = counts.service_created.gt(0) | counts.service_install.gt(0)
    direct_session = (
        flags.remote
        | counts.remote_interactive_logon.gt(0)
        | counts.session_reconnect.gt(0)
        | (counts.remote_session.gt(0) & service_added)
    )
    network_only = (
        counts.network_logon.gt(0)
        & counts.credential_access_events.eq(0)
        & counts.access_change.eq(0)
        & counts.audit_events.eq(0)
    )
    evidence["session_evidence"] = network_only.astype(int).mask(direct_session, 2)
    # Control and registry changes can mention startup settings incidentally.
    evidence["access_modification"] = counts.access_change.gt(0) | (
        flags.autostart & ~flags.control & ~flags.registry_write
    )
    return evidence[CORROBORATION_COLUMNS]


def operation_features(
    events: pd.DataFrame, raw: pd.DataFrame, counts: pd.DataFrame
) -> pd.DataFrame:
    """Keep the original operation flags for earlier SIEM artifacts."""
    launches = _launch_counts(events, raw, counts.index)
    flags = launches.gt(0)
    flags["autostart"] |= (
        counts[["account_change", "startup_path", "wmi_subscription"]].gt(0).any(axis=1)
    )
    # Account provisioning often mentions a password. Require stronger
    # evidence of store access when both activities appear together.
    flags["identity"] = flags.secret_store | (flags.identity & ~flags.autostart)
    original = flags.add_prefix("cmd_")[OPERATION_COLUMNS]
    evidence = _corroboration(counts, launches, flags)
    return pd.concat([original, evidence], axis=1).astype(float)
