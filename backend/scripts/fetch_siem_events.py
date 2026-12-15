"""Prepare compact Windows event telemetry from pinned public lab captures (Windows)."""

import argparse
import base64
import csv
import hashlib
import io
import json
import subprocess
import tarfile
import tempfile
import zipfile
from pathlib import Path
from urllib.parse import quote
from urllib.request import urlopen
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[1] / "data/datasets/siem_windows_v1"
REPO = "sbousseaden/EVTX-ATTACK-SAMPLES"
REVISION = "4ceed2f4706daf601c212a8f91c113dd85349a2c"
FAMILIES = {"Credential Access", "Defense Evasion", "Lateral Movement", "Persistence"}
FIELDS = ["timestamp", "host_name", "event_id", "channel", "label"]


def download(url, limit):
    with urlopen(url, timeout=120) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Public capture exceeded the expected size")
    return data


def extract(data, scratch, label):
    path = scratch / "input.evtx"
    path.write_bytes(data)
    command = [
        "wevtutil",
        "qe",
        str(path),
        "/lf:true",
        "/f:xml",
        "/e:Events",
        "/uni:true",
    ]
    rows = []
    with subprocess.Popen(command, stdout=subprocess.PIPE) as process:
        try:
            parsed = ElementTree.iterparse(process.stdout, events=("start", "end"))
            _, root = next(parsed)
            for event, element in parsed:
                if event != "end" or element.tag.split("}")[-1] != "Event":
                    continue
                system = element.find("{*}System")
                rows.append(
                    (
                        system.find("{*}TimeCreated").get("SystemTime"),
                        system.findtext("{*}Computer"),
                        system.findtext("{*}EventID"),
                        system.findtext("{*}Channel"),
                        label,
                    )
                )
                element.clear()
                root.clear()
        finally:
            process.stdout.close()
        if process.wait():
            raise ValueError("Windows Event Log Reader failed")
    return rows


def save_capture(rows, role, key):
    if not rows:
        raise ValueError(f"No records for {key}")
    path = ROOT / role / (key + ".csv")
    path.parent.mkdir(exist_ok=True, parents=True)
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", newline="", dir=path.parent, delete=False
    ) as stream:
        writer = csv.writer(stream)
        writer.writerow(FIELDS)
        writer.writerows(rows)
    Path(stream.name).replace(path)
    return len(rows)


def baseline_rows(url, scratch):
    data = download(url, 80_000_000)
    rows = []
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for member in archive:
            basename = Path(member.name).name.lower()
            if (
                member.isfile()
                and basename.endswith(".evtx")
                and ("sysmon" in basename or basename == "security.evtx")
                and member.size < 600_000_000
            ):
                rows.extend(
                    extract(archive.extractfile(member).read(), scratch, "BENIGN")
                )
    return rows


def main():
    tree = json.loads(
        download(
            f"https://api.github.com/repos/{REPO}/git/trees/{REVISION}?recursive=1",
            4_000_000,
        )
    )["tree"]
    records = []
    with tempfile.TemporaryDirectory() as directory:
        scratch = Path(directory)
        seen = set()
        for entry in tree:
            path = entry["path"]
            family = path.split("/")[0]
            if (
                family not in FAMILIES
                or not path.lower().endswith(".evtx")
                or entry["size"] > 3_000_000
                or entry["sha"] in seen
            ):
                continue
            key = entry["sha"]
            seen.add(key)
            role = "holdout" if int(key[:8], 16) % 5 == 0 else "train"
            url = f"https://raw.githubusercontent.com/{REPO}/{REVISION}/{quote(path)}"
            data = download(url, 3_000_000)
            blob = b"blob " + str(len(data)).encode() + b"\x00" + data
            if hashlib.sha1(blob).hexdigest() != key:
                raise ValueError("Capture digest mismatch")
            rows = extract(data, scratch, family)
            if rows:
                records.append((url, role, save_capture(rows, role, key)))
        for name, role in [
            ("win2022-evtx", "train"),
            ("win10-client", "train"),
            ("win7-x86", "holdout"),
        ]:
            url = (
                "https://github.com/NextronSystems/evtx-baseline/releases/"
                f"download/v0.5/{name}.tgz"
            )
            rows = baseline_rows(url, scratch)
            records.append((url, role, save_capture(rows, role, name)))
    (ROOT / "sources.json").write_text(json.dumps(records, indent=2), encoding="utf-8")
    print(f"Prepared {len(records)} captures and {sum(i[2] for i in records)} events")


def external_captures():
    """Reproduce the separately collected evaluation recordings."""
    from evtx import PyEvtxParser

    revision = "d9d40ef123d2c87d5d3df28c96bcab4f0faccc87"
    api = "https://api.github.com/repos/OTRF/Security-Datasets/git/"
    tree = json.loads(download(api + "trees/" + revision + "?recursive=1", 8_000_000))[
        "tree"
    ]
    manifest = {}
    for family in sorted(FAMILIES):
        prefix = "datasets/atomic/windows/" + family.lower().replace(" ", "_") + "/"
        captures = [
            f
            for f in tree
            if f["path"].startswith(prefix)
            and f["path"].endswith(".zip")
            and f["size"] < 4_000_000
        ][:2]
        if len(captures) != 2:
            raise ValueError(f"Missing external recordings for {family}")
        for capture in captures:
            key = capture["sha"]
            blob = json.loads(download(api + "blobs/" + key, 8_000_000))
            data = base64.b64decode(blob["content"])
            if (
                hashlib.sha1(
                    b"blob " + str(len(data)).encode() + b"\0" + data
                ).hexdigest()
                != key
            ):
                raise ValueError("Unexpected evaluation archive digest")
            rows = []
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                for member in archive.infolist():
                    if (
                        not member.filename.endswith(".json")
                        or member.file_size > 150_000_000
                    ):
                        raise ValueError("Unexpected JSON archive member")
                    with archive.open(member) as stream:
                        for line in stream:
                            event = json.loads(line)
                            rows.append(
                                (
                                    event["@timestamp"],
                                    event["Hostname"],
                                    event["EventID"],
                                    event.get("Channel", "unknown"),
                                    family,
                                )
                            )
            count = save_capture(rows, "external", key)
            manifest[key] = {"commit": revision, "path": capture["path"], "rows": count}
    url = (
        "https://github.com/NextronSystems/evtx-baseline/releases/"
        "download/v0.8.5/win2022-ad.tgz"
    )
    data = download(url, 80_000_000)
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "Security.evtx"
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            member = archive.getmember("Win2022-AD/Security.evtx")
            if not member.isfile() or member.size != 4_263_936:
                raise ValueError("Unexpected domain-controller security log")
            path.write_bytes(archive.extractfile(member).read())
        rows = []
        for record in PyEvtxParser(str(path)).records():
            system = ElementTree.fromstring(record["data"]).find("{*}System")
            rows.append(
                (
                    system.find("{*}TimeCreated").get("SystemTime"),
                    system.findtext("{*}Computer"),
                    system.findtext("{*}EventID"),
                    system.findtext("{*}Channel"),
                    "BENIGN",
                )
            )
        count = save_capture(rows, "external", "win2022-ad-security")
    manifest["win2022-ad-security"] = {"url": url, "rows": count}
    (ROOT / "external-sources.json").write_text(
        json.dumps(manifest, indent=2), encoding="utf-8"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--external",
        action="store_true",
        help="Prepare the independent evaluation (requires evtx==0.17.0)",
    )
    if parser.parse_args().external:
        external_captures()
    else:
        main()
