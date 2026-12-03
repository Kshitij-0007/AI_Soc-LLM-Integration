"""Import a trusted labeled capture, then check the retraining threshold."""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.db.repositories.learning import status  # noqa: E402
from app.db.session import SessionLocal  # noqa: E402
from app.learning.netflow import check_pending, ingest  # noqa: E402


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("capture", type=Path, nargs="?")
    cli.add_argument("--source", help="Analyst or publisher who verified the labels")
    cli.add_argument("--status", action="store_true", help="Read the latest decision")
    args = cli.parse_args()
    if args.status:
        with SessionLocal() as session:
            print(json.dumps(status(session), indent=2))
        return
    if args.capture:
        if not args.source:
            cli.error("--source is required for a reviewed capture")
        result = ingest(args.capture, args.source)
        print(json.dumps(result, indent=2))
        if result["state"] == "busy":
            raise SystemExit("Another review is in progress. Retry this capture.")
    print(json.dumps(check_pending(), indent=2))


if __name__ == "__main__":
    main()
