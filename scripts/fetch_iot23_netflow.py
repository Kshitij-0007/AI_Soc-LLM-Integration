"""Recreate pinned NetFlow CSVs from the publisher's Zeek flow metadata."""

import csv
import hashlib
import sys
import tempfile
from itertools import chain
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.lanes.netflow.iot23 import DIRECTORY, eligible_sources


def span(client, url, start, end):
    response = client.get(
        url,
        params={"offset": start, "end": end},
        headers={"Range": f"bytes={start}-{end}"},
    )
    response.raise_for_status()
    if (
        response.status_code != 206
        or len(response.content) != end - start + 1
        or not response.headers.get("Content-Range", "").startswith(
            f"bytes {start}-{end}/"
        )
    ):
        raise ValueError("Incomplete publisher response")
    return response.content.decode().splitlines()


def write_csv(lines, stream, limit):
    writer = csv.writer(stream)
    fields = None
    count = 0
    for line in lines:
        if line.startswith("#fields"):
            if fields is None:
                fields = line.split()[1:]
                writer.writerow(fields)
        elif line and not line.startswith("#"):
            row = line.split()
            if fields is None or len(row) != len(fields):
                raise ValueError("Invalid Zeek row")
            writer.writerow(row)
            count += 1
            if count == limit:
                break
    if count != limit:
        raise ValueError("Wrong sample length")


def fetch(client, entry):
    dest = DIRECTORY / entry["file"]
    if dest.exists():
        if hashlib.sha256(dest.read_bytes()).hexdigest() != entry["sha256"]:
            raise ValueError(f"Existing file differs from manifest: {dest}")
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    url = entry["url"]
    with tempfile.NamedTemporaryFile(dir=dest.parent, delete=False) as tmp:
        path = Path(tmp.name)
    try:
        with path.open("w", newline="", encoding="utf-8") as stream:
            if "ranges" in entry:
                spans = entry["ranges"]
                if spans[0][0] == 0:
                    lines = span(client, url, *spans[0])
                else:
                    header = (
                        line
                        for line in span(client, url, 0, 4095)
                        if line.startswith("#fields")
                    )
                    chunks = (span(client, url, a, b)[1:-1] for a, b in spans)
                    lines = chain(header, chain.from_iterable(chunks))
                write_csv(lines, stream, entry["rows"])
            else:
                with client.stream("GET", url) as response:
                    response.raise_for_status()
                    write_csv(response.iter_lines(), stream, entry["rows"])
        if hashlib.sha256(path.read_bytes()).hexdigest() != entry["sha256"]:
            raise ValueError(f"Publisher sample differs from manifest: {dest.name}")
        path.replace(dest)
    finally:
        path.unlink(missing_ok=True)


if __name__ == "__main__":
    with httpx.Client(
        timeout=80, headers={"Accept-Encoding": "identity"}, follow_redirects=True
    ) as client:
        for entry in eligible_sources():
            fetch(client, entry)
    print("IoT-23 capture pack verified.")
