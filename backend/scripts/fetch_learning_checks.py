"""Reproduce the reviewed and reserved public samples used by NetFlow learning."""

import argparse
import hashlib
import io
import json
import tempfile
import zipfile
from pathlib import Path
from urllib.request import urlopen

from fetch_netflow_benchmark import read_range

BASE = Path(__file__).resolve().parents[1] / "data/raw/netflow/real"
CIC = (
    "https://huggingface.co/datasets/baalajimaestro/CICDDoS2019/resolve/"
    "1b3677ee26ba69caa5a9c1ba91cc75cec7ad976e/"
)
UNSW_ROOT = (
    "https://huggingface.co/datasets/Mireu-Lab/UNSW-NB15/resolve/"
    "3eb02c4a0a29866b7abcb5ef77c45cf4fcc8f6b0/"
)
UNSW = UNSW_ROOT + "test.csv"


def sample(remote):
    return sample_url(CIC + remote)


def sample_url(url):
    header, size = read_range(url, 0, 4095)
    lines = [header.splitlines()[0]]
    for pct in (6, 22, 39, 58, 76, 93):
        offset = size * pct // 100
        data, _ = read_range(url, offset, min(offset + 524287, size - 1))
        lines.extend(data.splitlines()[1:-1])
    return b"\n".join(lines) + b"\n"


def ensure(path, digest, fetch):
    if path.exists():
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError(f"Existing file differs from the pinned capture: {path}")
        return
    data = fetch()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"Publisher checksum mismatch: {path.name}")
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        stream.write(data)
    Path(stream.name).replace(path)


def download_unsw():
    with urlopen(UNSW, timeout=90) as stream:
        return stream.read(32293019)


def download_unsw_training() -> bytes:
    with urlopen(UNSW_ROOT + "train.csv", timeout=90) as stream:
        return stream.read(15_380_801)


def bot_regression_sample(entry):
    # Store one row in fifty from the frozen public benchmark. The original
    # CSV digest is checked before the label-independent sample is drawn.
    with urlopen(entry["url"], timeout=90) as stream:
        data = stream.read(55_000_001)
    if len(data) > 55_000_000:
        raise ValueError("Unexpected NF-BoT download size")
    if zipfile.is_zipfile(io.BytesIO(data)):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            info = archive.getinfo("NF-BoT-IoT.csv")
            if info.file_size != 49_056_932:
                raise ValueError("Unexpected NF-BoT CSV size")
            data = archive.read(info)
    if hashlib.sha256(data).hexdigest() != entry["source_sha256"]:
        raise ValueError("Unexpected NF-BoT source digest")
    rows = data.splitlines()
    return b"\n".join([rows[0], *rows[1::50]]) + b"\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--replay-root", type=Path, default=BASE / "public-100k")
    parser.add_argument(
        "--unsw-training-only",
        action="store_true",
        help="Fetch just the separate UNSW training partition for sparse exports.",
    )
    args = parser.parse_args()
    if args.unsw_training_only:
        ensure(
            BASE / "unsw-transfer/train.csv",
            "734fe6642edf758f7c94d7d9149426b49d202fe8e7bf0bef47392489c3c0a559",
            download_unsw_training,
        )
        raise SystemExit
    exporter_manifest = BASE.parents[3] / "configs/netflow_exporter_captures.json"
    for entry in json.loads(exporter_manifest.read_text(encoding="utf-8")):
        ensure(
            BASE / "exporter-captures" / entry["file"],
            entry["sha256"],
            lambda e=entry: (
                bot_regression_sample(e)
                if "source_sha256" in e
                else sample_url(e["url"])
            ),
        )
    updates = BASE.parents[3] / "configs/netflow_capture_updates.json"
    for entry in json.loads(updates.read_text(encoding="utf-8"))["cic"]:
        ensure(
            BASE / "learning-2019/holdout" / entry["file"],
            entry["sha256"],
            lambda url=entry["url"]: sample_url(url),
        )
    ensure(
        args.replay_root / "independent/unsw-nb15.csv",
        "bec7dd5ec88dc2a0ccc7a07879d338395ed7421750f675fd0339e07dfe0648fa",
        download_unsw,
    )
    ensure(
        BASE / "learning-2019/holdout/LDAP.csv",
        "e6b6ab23f39f437d7fe0dbf8d7ac22a64e9cb680ffa886cc02c32cffb2a68b62",
        lambda: sample("03-11/LDAP.csv"),
    )
    ensure(
        BASE / "learning-2019/review/DrDoS_DNS.csv",
        "b4143fd2dd20765e212b9e36f22a5db70b56192b5861a40b6e30a968de1e2f02",
        lambda: sample("01-12/DrDoS_DNS.csv"),
    )
    ensure(
        BASE / "learning-2019/review/DrDoS_NTP.csv",
        "2212ab3de6872fd039c6b20663ec11979b797824e16be0cddfca0234e18d514a",
        lambda: sample("01-12/DrDoS_NTP.csv"),
    )
