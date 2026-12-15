"""Fetch additional Windows recordings, with roles fixed before scoring."""

import csv
import hashlib
import io
import json
import os
import shutil
import tarfile
import tempfile
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.error import URLError
from urllib.parse import quote
from urllib.request import urlopen
from xml.etree import ElementTree

from fetch_siem_events import FAMILIES, ROOT

REV = "d9d40ef123d2c87d5d3df28c96bcab4f0faccc87"
OUT = ROOT.parent / "siem_windows_v2"
FIELDS = [
    "timestamp",
    "host_name",
    "event_id",
    "channel",
    "label",
    "logon_type",
    "target_image",
]
BASELINES = [("win11-client-2023", "train"), ("win2022-0-20348-azure", "fresh")]


def fetch(url, path, limit):
    for attempt in range(3):
        try:
            with urlopen(url, timeout=60) as src, path.open("wb") as dst:
                while chunk := src.read(1024 * 1024):
                    if dst.tell() + len(chunk) > limit:
                        raise ValueError("Archive too large")
                    dst.write(chunk)
            return
        except (TimeoutError, URLError, ConnectionError):
            if attempt == 2:
                raise
            time.sleep(2**attempt)


def plan(tree, used):
    entries = []
    # Sort by content hash, then reserve at least one whole capture per family.
    for family in sorted(FAMILIES):
        prefix = "datasets/atomic/windows/" + family.lower().replace(" ", "_") + "/"
        chosen = []
        for item in sorted(tree, key=lambda r: r["sha"]):
            if (
                item["path"].startswith(prefix)
                and item["path"].endswith(".zip")
                and item["sha"] not in used
                and item["size"] < 12_000_000
            ):
                used.add(item["sha"])
                chosen.append(item)
        chosen = chosen[:34]
        if len(chosen) < 3:
            raise ValueError(f"Insufficient distinct captures for {family}")
        for i, item in enumerate(chosen):
            entries.append(
                {
                    "key": item["sha"],
                    "family": family,
                    "role": "fresh" if i % 5 == 0 else "train",
                    "url": f"https://raw.githubusercontent.com/OTRF/Security-Datasets/{REV}/{quote(item['path'])}",
                    "size": item["size"],
                }
            )
    for name, role in BASELINES:
        entries.append(
            {
                "key": name,
                "family": "BENIGN",
                "role": role,
                "url": f"https://github.com/NextronSystems/evtx-baseline/releases/download/v0.8.5/{name}.tgz?download=1",
            }
        )
    return entries


def attack_rows(archive, entry):
    content = archive.read_bytes()
    if (
        hashlib.sha1(
            b"blob " + str(len(content)).encode() + b"\x00" + content
        ).hexdigest()
        != entry["key"]
    ):
        raise ValueError("Git blob digest mismatch")
    with zipfile.ZipFile(archive) as z:
        for member in z.infolist():
            if member.is_dir() or "__MACOSX" in Path(member.filename).parts:
                continue
            if member.file_size > 800_000_000 or not member.filename.endswith(".json"):
                raise ValueError("Unexpected archive member")
            with z.open(member) as stream:
                encoding = json.detect_encoding(stream.peek(4)[:4])
                for line in io.TextIOWrapper(stream, encoding=encoding):
                    if not line.strip():
                        continue
                    event = json.loads(line)
                    # Some archives include network telemetry alongside host events.
                    host = event.get("Hostname") or event.get("Computer")
                    timestamp = event.get("@timestamp") or event.get("TimeCreated")
                    if host and event.get("EventID") is not None and timestamp:
                        yield (
                            timestamp,
                            host,
                            event["EventID"],
                            event.get("Channel"),
                            entry["family"],
                            event.get("LogonType"),
                            event.get("TargetImage"),
                        )


def benign_rows(archive, scratch):
    from evtx import PyEvtxParser

    with tarfile.open(archive, mode="r|gz") as tar:
        for member in tar:
            name = Path(member.name).name.lower()
            if (
                name
                not in {"security.evtx", "microsoft-windows-sysmon%4operational.evtx"}
                or not member.isfile()
            ):
                continue
            path = scratch / "channel.evtx"
            with path.open("wb") as dest:
                shutil.copyfileobj(tar.extractfile(member), dest)
            for record in PyEvtxParser(str(path)).records():
                event = ElementTree.fromstring(record["data"])
                system = event.find("{*}System")
                values = {
                    d.get("Name"): d.text
                    for d in event.findall("{*}EventData/{*}Data")
                    if d.get("Name") in {"LogonType", "TargetImage"}
                }
                yield (
                    system.find("{*}TimeCreated").get("SystemTime"),
                    system.findtext("{*}Computer"),
                    system.findtext("{*}EventID"),
                    system.findtext("{*}Channel"),
                    "BENIGN",
                    values.get("LogonType"),
                    values.get("TargetImage"),
                )


def prepare(entry):
    folder = OUT / entry["role"]
    path = folder / (entry["key"] + ".csv")
    if path.exists():
        return
    with tempfile.TemporaryDirectory(dir=folder) as scratch_dir:
        scratch = Path(scratch_dir)
        archive = scratch / "capture"
        fetch(entry["url"], archive, entry.get("size", 190_000_000))
        rows = (
            benign_rows(archive, scratch)
            if entry["family"] == "BENIGN"
            else attack_rows(archive, entry)
        )
        output = scratch / "events.csv"
        with output.open("w", newline="", encoding="utf-8") as stream:
            writer = csv.writer(stream)
            writer.writerow(FIELDS)
            count = 0
            for row in rows:
                writer.writerow(row)
                count += 1
        if not count:
            raise ValueError(f"Empty Windows capture: {entry['key']}")
        output.replace(path)
        print(entry["role"], entry["family"], count, flush=True)


def link_prior_captures():
    # Reuse the old development and previously scored field captures for
    # development. Hard links keep the normalized inputs in one copy.
    for source, role in (
        ("train", "train"),
        ("holdout", "development"),
        ("external", "development"),
    ):
        for capture in (ROOT / source).glob("*.csv"):
            dest = OUT / role / capture.name
            if not dest.exists():
                os.link(capture, dest)
            elif not dest.samefile(capture):
                raise ValueError(f"Conflicting capture: {dest.name}")


def main():
    for role in ("train", "development", "fresh"):
        (OUT / role).mkdir(parents=True, exist_ok=True)
    inventory = OUT / "sources.json"
    if not inventory.exists():
        with urlopen(
            f"https://api.github.com/repos/OTRF/Security-Datasets/git/trees/{REV}?recursive=1",
            timeout=60,
        ) as stream:
            tree = json.load(stream)["tree"]
        entries = plan(
            tree, set(json.loads((ROOT / "external-sources.json").read_text()))
        )
        inventory.write_text(json.dumps(entries, indent=2), encoding="utf-8")
    link_prior_captures()
    # The publisher also includes packet-only captures under network/. Keep
    # the original allocation and restrict both partitions to Windows host logs.
    entries = [
        e
        for e in json.loads(inventory.read_text())
        if e["family"] == "BENIGN" or "/host/" in e["url"]
    ]
    with ThreadPoolExecutor(max_workers=8) as pool:
        pending = {pool.submit(prepare, entry): entry for entry in entries}
        errors = []
        for completed in as_completed(pending):
            error = completed.exception()
            if error is not None:
                errors.append(f"{pending[completed]['key']}: {error}")
        if errors:
            raise RuntimeError("Captures still missing: " + ", ".join(errors))


if __name__ == "__main__":
    main()
