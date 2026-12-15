"""Read flat Windows event exports and Winlogbeat JSON Lines."""

import json
from pathlib import Path

import pandas as pd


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
    frame.attrs["source_format"] = f"windows_events_{fmt}"
    return frame
