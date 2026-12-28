"""Reduce optional Windows event details to coarse, non-identifying behaviors."""

from collections.abc import Mapping

import pandas as pd

from app.lanes.siem_edr.operations import summarize_process

IMAGE_GROUPS = {
    "interpreter": {
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "wscript.exe",
        "cscript.exe",
    },
    "host_process": {"svchost.exe", "services.exe", "lsass.exe", "winlogon.exe"},
    "remote_client": {
        "mstsc.exe",
        "winrs.exe",
        "ssh.exe",
        "winrshost.exe",
        "wsmprovhost.exe",
    },
    "account_tool": {
        "net.exe",
        "net1.exe",
        "netplwiz.exe",
        "cmdkey.exe",
        "vaultcmd.exe",
    },
    "task_tool": {"schtasks.exe", "taskeng.exe", "taskhostw.exe", "sc.exe"},
    "registry_tool": {"reg.exe", "regedit.exe"},
    "module_host": {"rundll32.exe", "regsvr32.exe", "mshta.exe", "dllhost.exe"},
    "audit_tool": {"wevtutil.exe", "auditpol.exe", "wevtsvc.dll"},
    "management": {"wmic.exe", "wmiprvse.exe", "mmc.exe"},
    "shell": {"explorer.exe", "conhost.exe"},
}
IMAGES = {exe: name for name, group in IMAGE_GROUPS.items() for exe in group}
PATH_GROUPS = {
    "startup_path": (
        "/currentversion/run",
        "/startup/",
        "/winlogon/",
        "/system32/tasks/",
    ),
    "service_path": ("/currentcontrolset/services/", "/controlset001/services/"),
    "security_path": ("/windows defender/", "/eventlog/", "/policies/", "/audit/"),
    "identity_path": ("/credentials/", "/vault/", "/config/sam", "/ntds.dit", "/lsa/"),
    "user_path": ("/users/", "/appdata/", "/temp/"),
    "system_path": ("/windows/system32/", "/windows/syswow64/"),
}
FIELDS = (
    "Image",
    "SourceImage",
    "NewProcessName",
    "ProcessName",
    "ParentImage",
    "ParentProcessName",
    "TargetObject",
    "TargetFilename",
    "ImageLoaded",
    "DestinationPort",
    "SignatureStatus",
    "Signed",
    "CommandLine",
    "ProcessCommandLine",
    "Message",
)
_MESSAGE_FIELDS = {
    "new process name": "NewProcessName",
    "process name": "ProcessName",
    "parent process name": "ParentProcessName",
    "creator process name": "ParentProcessName",
    "destination port": "DestinationPort",
    "process command line": "CommandLine",
    "command line": "CommandLine",
    **{key.casefold(): key for key in FIELDS if key != "Message"},
}
_MAX_MESSAGE_CHARS = 32_768
CONTEXT_COLUMNS = [
    *("image_" + name for name in IMAGE_GROUPS),
    *("parent_" + name for name in IMAGE_GROUPS),
    *PATH_GROUPS,
    "remote_service_port",
    "directory_port",
    "unsigned_module",
]
_ALLOWED = frozenset(CONTEXT_COLUMNS)
_MAX_LENGTH = len("|".join(CONTEXT_COLUMNS))


def _valid_tokens(value: str) -> list[str]:
    """Bound imported summaries to one count per known category per event."""
    parts = value.split("|", len(CONTEXT_COLUMNS))
    if len(set(parts)) != len(parts) or not _ALLOWED.issuperset(parts):
        return []
    return parts


def _text(data: Mapping, *keys: str) -> str:
    for key in keys:
        value = data.get(key)
        if isinstance(value, str) and value.strip() not in {"", "-", "unknown"}:
            return value.strip().casefold().replace("\\", "/")
        if isinstance(value, (bool, int)):
            return str(value).casefold()
        if isinstance(value, float) and value.is_integer():
            return str(int(value))
    return ""


def _message_fields(data: Mapping) -> Mapping:
    message = data.get("Message")
    if isinstance(message, str) and message:
        data = dict(data)
        for line in message[:_MAX_MESSAGE_CHARS].splitlines():
            field, separator, value = line.partition(":")
            key = _MESSAGE_FIELDS.get(field.strip().casefold())
            if separator and key and not _text(data, key):
                data[key] = value.strip()
    return data


def summarize(data: Mapping) -> str:
    """Persist only predefined categories. Never copy input strings into the summary."""
    return _summarize(_message_fields(data))


def _summarize(data: Mapping) -> str:
    result = []
    image = _text(data, "Image", "SourceImage", "NewProcessName", "ProcessName")
    parent = _text(data, "ParentImage", "ParentProcessName")
    for prefix, path in (("image_", image), ("parent_", parent)):
        group = IMAGES.get(path.rsplit("/", 1)[-1])
        if group:
            result.append(prefix + group)
    target = _text(data, "TargetObject", "TargetFilename", "ImageLoaded")
    if target:
        result.extend(
            name
            for name, parts in PATH_GROUPS.items()
            if any(part in target for part in parts)
        )
    port = _text(data, "DestinationPort")
    if port in {"22", "445", "3389", "5985", "5986"}:
        result.append("remote_service_port")
    if port in {"88", "389", "636", "3268", "3269"}:
        result.append("directory_port")
    if _text(data, "Signed") == "false" or _text(data, "SignatureStatus") == "unsigned":
        result.append("unsigned_module")
    return "|".join(result)


def normalize_context(raw: pd.DataFrame) -> pd.DataFrame:
    names = {str(c).strip().casefold(): c for c in raw.columns}
    columns = {}
    for key in FIELDS:
        for name in (key, f"winlog.event_data.{key}"):
            if name.casefold() in names:
                columns[key] = names[name.casefold()]
                break
    if not columns:
        return raw
    data = raw[list(columns.values())]
    result = raw.drop(columns=list(columns.values()))
    encoded, operations = [], []
    for values in data.itertuples(index=False, name=None):
        fields = _message_fields(dict(zip(columns, values, strict=True)))
        encoded.append(_summarize(fields))
        command = _text(fields, "CommandLine", "ProcessCommandLine")
        image = _text(fields, "Image", "NewProcessName", "ProcessName")
        operations.append(summarize_process(image, command) if command else "")
    if "audit_context" not in names or set(columns).difference(
        {"Message", "CommandLine", "ProcessCommandLine"}
    ):
        result["audit_context"] = encoded
    if any(operations):
        result["process_context"] = operations
    return result


def context_counts(
    events: pd.DataFrame, frame: pd.DataFrame, index: pd.Index
) -> pd.DataFrame:
    if "audit_context" not in frame:
        return pd.DataFrame(0.0, index=index, columns=CONTEXT_COLUMNS)
    tokens = frame.audit_context.astype("string").fillna("")
    mask = tokens.str.len().between(1, _MAX_LENGTH) & tokens.ne("unknown")
    if not mask.any():
        return pd.DataFrame(0.0, index=index, columns=CONTEXT_COLUMNS)
    values = (
        events.loc[mask, ["host", "window"]]
        .assign(token=tokens[mask].map(_valid_tokens))
        .explode("token")
    )
    counts = (
        values[values.token.isin(CONTEXT_COLUMNS)]
        .groupby(["host", "window", "token"])
        .size()
    )
    return (
        counts.unstack(fill_value=0)
        .reindex(index=index, columns=CONTEXT_COLUMNS, fill_value=0)
        .astype(float)
    )
