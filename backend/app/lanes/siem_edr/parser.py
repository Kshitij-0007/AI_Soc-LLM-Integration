"""Read flat Windows event exports and Winlogbeat JSON Lines."""

import json
from pathlib import Path

import pandas as pd

from app.lanes.siem_edr.context import normalize_context


def parse(path: Path, fmt: str = "csv") -> pd.DataFrame:
    if fmt == "csv":
        frame = pd.read_csv(path, dtype=str)
    elif fmt == "jsonl":
        with path.open(encoding="utf-8-sig") as stream:
            frame = pd.json_normalize(
                json.loads(line) for line in stream if line.strip()
            )
        # ECS and Winlogbeat commonly carry the same value under both names.
        for preferred, fallback in (
            ("event.code", "winlog.event_id"),
            ("host.name", "winlog.computer_name"),
        ):
            if fallback in frame:
                values = frame.pop(fallback)
                frame[preferred] = frame.get(preferred, values).fillna(values)
    else:
        raise ValueError(f"Unsupported SIEM format: {fmt}")
    frame.columns = frame.columns.str.strip()
    frame = normalize_context(frame)
    frame.attrs["source_format"] = f"windows_events_{fmt}"
    return frame


def recording_hashes(path: Path) -> set[str]:
    """Retain every original digest even when several logs share one host window."""
    result = set()
    paths = path.glob("*.csv") if path.is_dir() else (path,)
    for capture in paths:
        if capture.suffix.lower() != ".csv":
            continue
        if "recording" not in pd.read_csv(capture, nrows=0).columns:
            continue
        with pd.read_csv(
            capture, usecols=["recording"], chunksize=100_000, dtype=str
        ) as rows:
            for chunk in rows:
                hashes = chunk.recording.str.lower()
                if not hashes.str.fullmatch("[0-9a-f]{64}", na=False).all():
                    raise ValueError("Invalid SIEM recording digest")
                result.update(hashes.unique())
    return result
