"""Load flat exports or project nested CloudTrail records onto safe audit fields."""

import json
from pathlib import Path

import pandas as pd

CHUNK_ROWS = 200_000
AUDIT_FIELDS = (
    "eventTime",
    "eventName",
    "eventSource",
    "awsRegion",
    "sourceIPAddress",
    "errorCode",
    "eventID",
    "label",
)


def cloudtrail_row(event: dict) -> dict:
    identity = event.get("userIdentity")
    if not isinstance(identity, dict):
        raise ValueError("Expected a CloudTrail userIdentity object")
    for key in ("arn", "principalId", "userName", "invokedBy", "accountId", "type"):
        if identity.get(key) is not None and not isinstance(identity[key], str):
            raise ValueError("CloudTrail identity fields must be strings")
    principal = (
        identity.get("arn")
        or identity.get("principalId")
        or identity.get("userName")
        or identity.get("invokedBy")
        or identity.get("accountId")
    )
    account = identity.get("accountId") or event.get("recipientAccountId")
    if account is not None and not isinstance(account, str):
        raise ValueError("CloudTrail account must be a string")
    if principal and account and not identity.get("arn"):
        principal = f"{account}/{principal}"
    row = {key: event[key] for key in AUDIT_FIELDS if key in event}
    row.update(principal_name=principal, identity_type=identity.get("type"))
    return row


def _unpack(record: dict) -> dict:
    """CloudTrail event history stores the original event as serialized JSON."""
    if "CloudTrailEvent" not in record:
        return record
    payload = record["CloudTrailEvent"]
    if isinstance(payload, str):
        payload = json.loads(payload)
    if not isinstance(payload, dict) or "userIdentity" not in payload:
        raise ValueError("Invalid CloudTrailEvent payload")
    if "label" in record:
        if "label" in payload and record["label"] != payload["label"]:
            raise ValueError("Conflicting labels on wrapped cloud event")
        payload = dict(payload, label=record["label"])
    return payload


def records_frame(records: list) -> pd.DataFrame:
    if not records or not all(isinstance(r, dict) for r in records):
        raise ValueError("Expected a non-empty list of cloud audit events")
    records = [_unpack(record) for record in records]
    nested = ["userIdentity" in r for r in records]
    if any(nested) and not all(nested):
        raise ValueError("Mixed flat and nested cloud records")
    frame = pd.DataFrame(map(cloudtrail_row, records) if all(nested) else records)
    frame.attrs["source_format"] = "AWS CloudTrail" if all(nested) else "cloud audit"
    return frame


def parse(path: Path, fmt: str = "csv") -> pd.DataFrame:
    if fmt == "csv":
        with pd.read_csv(path, dtype=str, chunksize=CHUNK_ROWS) as chunks:
            frame = pd.concat(chunks, ignore_index=True)
        frame.attrs["source_format"] = "cloud audit CSV"
        return frame
    if fmt not in {"json", "jsonl"}:
        raise ValueError(f"Unsupported cloud format: {fmt}")
    with path.open(encoding="utf-8-sig") as stream:
        if fmt == "jsonl":
            records = [json.loads(line) for line in stream if line.strip()]
        else:
            records = json.load(stream)
    if isinstance(records, dict):
        records = records.get("Records", records.get("Events", [records]))
    if not isinstance(records, list):
        raise ValueError("Expected CloudTrail Records or an array of events")
    return records_frame(records)
