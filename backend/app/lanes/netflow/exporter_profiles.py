"""Capture-separated data for timestamped and flow-only NetFlow exports."""

import hashlib
import json
from pathlib import Path

import numpy as np
import pandas as pd

from app.config import PROJECT_DIR
from app.core.validator import validate
from app.lanes.netflow import iot23
from app.lanes.netflow.features import OPTIONAL_FEATURE_GROUPS, build_features
from app.lanes.netflow.parser import parse
from app.lanes.netflow.train import (
    augment_missing_groups,
    load_file_features,
    load_spec,
)

DIRECTORY = PROJECT_DIR / "data/raw/netflow/real/exporter-captures"
MANIFEST = PROJECT_DIR / "configs/netflow_exporter_captures.json"
TUESDAY = "Tuesday-WorkingHours.pcap_ISCX.csv"
TUESDAY_SHA = "b4d188acc646b27c2e22d9c222166b0e8cdcc796d2a33e1b7cb1704439deff68"
CONTEXT = OPTIONAL_FEATURE_GROUPS["context"]


def paired_training_views(X):
    """Pair contextual inputs with intact flow-only inputs at original weight."""
    augmented, weights, parents, original = augment_missing_groups(X, np.arange(len(X)))
    positions = np.flatnonzero(X[CONTEXT].notna().any(axis=1))
    flow_only = X.iloc[positions].assign(**dict.fromkeys(CONTEXT, np.nan))
    existing = augmented.iloc[len(X) + positions]
    same = (
        (existing.to_numpy() == flow_only.to_numpy())
        | (existing.isna().to_numpy() & flow_only.isna().to_numpy())
    ).all(axis=1)
    # Reuse a random copy when it already contains exactly the desired view.
    reused = len(X) + positions[same]
    weights[reused] = 1.0
    appended = positions[~same]
    start = len(augmented)
    return (
        pd.concat([augmented, flow_only.iloc[~same]], ignore_index=True),
        np.r_[weights, np.ones(len(appended))],
        np.r_[parents, appended],
        np.r_[original, np.zeros(len(appended), dtype=bool)],
        np.r_[reused, np.arange(start, start + len(appended))],
    )


def sources():
    entries = json.loads(MANIFEST.read_text(encoding="utf-8"))
    groups = {}
    for entry in entries:
        if groups.setdefault(entry["group"], entry["role"]) != entry["role"]:
            raise ValueError(
                f"Capture group assigned to multiple roles: {entry['group']}"
            )
    return entries


def verified_path(path, digest):
    with path.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    if actual != digest:
        raise ValueError(f"Capture checksum mismatch: {path.name}")
    return path


def training_paths(root: Path) -> list[Path]:
    # Only pinned fit files are eligible. A renamed file in a training directory
    # must never put the reserved Tuesday capture back into the replay pool.
    baseline = json.loads((root / "sources.json").read_text(encoding="utf-8"))
    paths = [
        verified_path(root / role / entry["file"], entry["sha256"])
        for role in ("train", "train-2018", "iot-train")
        for entry in sorted(baseline, key=lambda e: e["file"])
        if entry["role"] == role
        and entry["file"] != TUESDAY
        and entry["sha256"] != TUESDAY_SHA
    ]
    return paths + [
        verified_path(DIRECTORY / e["file"], e["sha256"])
        for e in sources()
        if e["role"] == "training"
    ]


def external_captures(role):
    result = {}
    spec = load_spec()
    for entry in sources():
        if entry["role"] != role:
            continue
        path = verified_path(DIRECTORY / entry["file"], entry["sha256"])
        df = parse(path)
        # CIC 2018 includes repeated CSV headers amid real flows.
        repeated = df["label"].eq("Label") & df["flow_duration_ms"].isna()
        df = df.loc[~repeated].reset_index(drop=True)
        raw_truth = df.pop("label").str.strip()
        labels = raw_truth.map(
            {
                "Benign": "BENIGN",
                "Infilteration": "attack",
                "Infiltration": "attack",
                "Reconnaissance": "PortScan",
                "DDoS": "DDoS",
                "DoS": "DoS",
                "Theft": "attack",
            }
        )
        checked = validate(df, spec)
        if (
            len(df) + int(repeated.sum()) != entry["rows"]
            or labels.isna().any()
            or checked.rows_valid != len(df)
            or df.empty
        ):
            raise ValueError(
                f"Incomplete or unsupported evaluation capture: {path.name}"
            )
        result[entry["name"]] = build_features(checked.clean_df, spec).X, labels, True
    return result


def development_captures(root):
    captures = iot23.load_captures("development")
    for name, (matrix, truth, binary) in list(captures.items()):
        reverse = OPTIONAL_FEATURE_GROUPS["reverse"]
        if matrix[reverse].notna().any().any():
            captures[name + " one-way"] = (
                matrix.assign(**dict.fromkeys(reverse, np.nan)), truth, binary
            )
        if matrix[CONTEXT].notna().any().any():
            captures[name + " flow-only"] = (
                matrix.assign(**dict.fromkeys(CONTEXT, np.nan)),
                truth,
                binary,
            )
    tuesday = verified_path(root / "train" / TUESDAY, TUESDAY_SHA)
    data, _ = load_file_features(tuesday, load_spec())
    captures["CIC17 Tuesday flow-only"] = data.X, data.y, False
    captures.update(external_captures("development"))
    return captures
