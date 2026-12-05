"""Read the pinned IoT-23 training, development and evaluation captures."""

import hashlib
import json
from pathlib import Path

import pandas as pd

from app.core.validator import validate
from app.lanes.netflow.adapters import to_canonical
from app.lanes.netflow.features import build_features
from app.lanes.netflow.train import load_spec

ROOT = Path(__file__).resolve().parents[3]
DIRECTORY = ROOT / "data/raw/netflow/real/iot23-dec04"
MANIFEST = ROOT / "configs/netflow_iot23_sources.json"
# This unlabeled H7 sample reproduces the timestamped M7 malware flows.
EXCLUDED_DIGESTS = {"adc59ed6ae2edd93497a114e24c52bd26e317bdc32fd64cea6df3c6aebe6dbf4"}
FLOW_KEY = ["ts", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto"]
CAPTURE_UPDATES = ROOT / "configs/netflow_capture_updates.json"


def sources():
    return [
        *json.loads(MANIFEST.read_text(encoding="utf-8")),
        *json.loads(CAPTURE_UPDATES.read_text(encoding="utf-8"))["iot23"],
    ]


def eligible_sources():
    return [entry for entry in sources() if entry["sha256"] not in EXCLUDED_DIGESTS]


def verify_separation():
    """Check record identities before fitting. This reads no holdout labels."""
    seen = pd.Index([], dtype="uint64")
    for entry in eligible_sources():
        keys = pd.read_csv(DIRECTORY / entry["file"], usecols=FLOW_KEY)
        if keys[FLOW_KEY].isna().any().any():
            raise ValueError(f"Incomplete flow identity in {entry['capture']}")
        fingerprints = pd.Index(
            pd.util.hash_pandas_object(keys[FLOW_KEY], index=False)
        ).unique()
        overlap = seen.intersection(fingerprints)
        if len(overlap):
            raise ValueError(
                f"{entry['capture']} repeats {len(overlap)} flow identities "
                "from another capture"
            )
        seen = seen.union(fingerprints, sort=False)


def capture_frame(raw, capture, benign_device=False):
    if "label" in raw:
        binary = raw["label"].str.lower()
        if not binary.isin(["benign", "malicious"]).all():
            raise ValueError(f"Unknown publisher verdict in {capture}")
    elif benign_device:
        binary = pd.Series("benign", index=raw.index)
    else:
        raise ValueError(f"Missing publisher labels in {capture}")
    detail = raw.get(
        "detailed-label", raw.get("detailedlabel", pd.Series("", index=raw.index))
    )
    # Unmapped malicious behaviors count in binary evaluation only.
    labels = pd.Series("attack", index=raw.index)
    labels.loc[detail.str.contains("scan", case=False, na=False)] = "PortScan"
    labels.loc[detail.str.contains("C&C|Command-and-control", case=False, na=False)] = (
        "Bot"
    )
    labels.loc[detail.str.contains("DDoS", case=False, na=False)] = "DDoS"
    labels.loc[binary.eq("benign")] = "BENIGN"
    flow, fmt = to_canonical(
        raw.drop(columns=["label", "detailed-label", "detailedlabel"], errors="ignore")
    )
    spec = load_spec()
    checked = validate(flow, spec)
    if fmt != "zeek_conn" or checked.rows_valid != len(raw):
        raise ValueError(f"Incomplete Zeek capture {capture}")
    return build_features(checked.clean_df, spec).X, labels, True


def load_captures(role, *, names=None):
    data = {}
    for entry in eligible_sources():
        if entry["role"] != role or (
            names is not None and entry["capture"] not in names
        ):
            continue
        path = DIRECTORY / entry["file"]
        with path.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != entry["sha256"]:
                raise ValueError(f"Capture checksum mismatch: {path.name}")
        capture = entry["capture"]
        data[capture] = capture_frame(
            pd.read_csv(path),
            capture,
            role in {"regression", "final"} and capture.startswith("H"),
        )
    return data


def prior_mirai_regression(directory: Path):
    """Restore the previous blind M34 evaluation if the capture is installed."""
    if not directory.is_dir():
        return {}
    digests = {
        "input.csv": "f9e506e3a37167a3a7360f935098b2db48478cca1348b5a4afec22af70fe29d8",
        "predictions.csv": (
            "85a6229c62e4a90d1161036ad11919b5382c2d956f8da069a02d14596758c6e8"
        ),
    }
    for name, digest in digests.items():
        with (directory / name).open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise ValueError(f"M34 regression checksum mismatch: {name}")
    flow = pd.read_csv(directory / "input.csv")
    truth = pd.read_csv(
        directory / "predictions.csv", usecols=["uid", "label", "detailed-label"]
    )
    if not flow.uid.equals(truth.uid):
        raise ValueError("Misaligned M34 flow identifiers")
    return {
        "M34 prior Mirai": capture_frame(flow.join(truth.drop(columns="uid")), "M34")
    }
