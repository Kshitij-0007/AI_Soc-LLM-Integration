"""Audit a frozen cloud model on new principals without changing the registry."""

import argparse
import json
import tempfile
from pathlib import Path

from app.config import PROJECT_DIR, settings
from app.core.model_manifest import model_version_dir
from app.core.predictor import load_model
from app.lanes.cloud_entity.features import REPLAY_FEATURE_SETS
from app.lanes.cloud_entity.train import (
    DEFAULT_VERSION,
    LANE,
    Capture,
    _digest,
    attack_summary,
    read_capture,
    report,
    score_capture,
)

MIN_ACCURACY = 0.92
MIN_FAMILY_RECALL = 0.90
MAX_FALSE_POSITIVE_RATE = 0.01


def check_split(
    training: Capture, benchmark: Capture, external: Capture, *prior: Capture
) -> None:
    training.check_disjoint(benchmark)
    for known in (training, benchmark, *prior):
        known.check_disjoint(external)
        if external.frame.meta.entity_value.isin(known.frame.meta.entity_value).any():
            raise ValueError("External capture repeats known principals")
    for capture in (training, benchmark, external, *prior):
        if len(capture.ids) != capture.frame.meta.event_count.sum():
            raise ValueError("Independent comparisons require event IDs for all rows")


def failures(metrics: dict) -> list[str]:
    issues = []
    if metrics["accuracy"] < MIN_ACCURACY:
        issues.append(f"Accuracy below {MIN_ACCURACY:.0%}")
    fpr = metrics["attack_vs_benign"]["false_positive_rate"]
    if fpr is None or fpr > MAX_FALSE_POSITIVE_RATE:
        issues.append(
            f"False-positive rate unmeasured or above {MAX_FALSE_POSITIVE_RATE:.0%}"
        )
    for name, row in metrics["per_class"].items():
        if name != "BENIGN" and (
            not row["support"] or row["recall"] < MIN_FAMILY_RECALL
        ):
            issues.append(f"{name} recall unmeasured or below {MIN_FAMILY_RECALL:.0%}")
    return issues


def _artifacts(folder: Path) -> dict[str, str]:
    return {p.name: _digest(p) for p in folder.glob("*.json")}


def audit_model(
    version: str,
    training: Capture,
    benchmark: Capture,
    external: Capture,
    models_dir: Path,
    prior: tuple[Capture, ...] = (),
) -> dict:
    folder = model_version_dir(models_dir, LANE, version)
    frozen = _artifacts(folder)
    model = load_model(folder)
    manifest = model.manifest
    if manifest.version != version or manifest.lane_id != LANE:
        raise ValueError("Cloud artifact identity mismatch")
    if not (manifest.data_source or "").endswith(f"sha256={training.digest}"):
        raise ValueError("Training data differs from the model manifest")
    replays = {n for n in manifest.notes if n.startswith("Inventory replay sha256=")}
    if (manifest.feature_set_version in REPLAY_FEATURE_SETS and not replays) or (
        replays - {f"Inventory replay sha256={capture.digest}" for capture in prior}
    ):
        raise ValueError("Supply the inventory training capture with --prior")
    if not any(
        note.startswith("Holdout ") and note.endswith(f"sha256={benchmark.digest}")
        for note in manifest.notes
    ):
        raise ValueError("Benchmark differs from the model manifest")
    previous = score_capture(benchmark.frame, version, models_dir, by_history=True)
    expected = {**model.metrics["holdout"], "by_history": previous["by_history"]}
    if dict(previous, rows_with_unseen_labels_skipped=0) != expected:
        raise ValueError("Saved benchmark cannot be reproduced")
    scores = score_capture(external.frame, version, models_dir, by_history=True)
    if frozen != _artifacts(folder):
        raise ValueError("Model changed during evaluation")
    return {
        "version": version,
        "artifact_sha256": frozen,
        "benchmark": previous,
        "external": scores,
        "attack_summary": {
            "benchmark": attack_summary(previous),
            "external": attack_summary(scores),
        },
        "failed_checks": {
            "benchmark": failures(previous),
            "external": failures(scores),
        },
    }


def evaluate(
    training: Path,
    benchmark: Path,
    external: Path,
    version: str,
    compare_version: str | None = None,
    *,
    models_dir: Path = settings.models_path,
    prior: list[Path] | None = None,
    replay: bool = False,
) -> dict:
    captures = [read_capture(p) for p in (training, benchmark, external)]
    reviewed = [read_capture(path) for path in (prior or [])]
    check_split(*captures, *reviewed)
    result = {
        "evaluation": "development replay" if replay else "separate capture",
        "excluded_capture_sha256": [source.digest for source in reviewed],
        "captures": {
            name: {
                "sha256": source.digest,
                "events": len(source.ids),
                "principals": int(source.frame.meta.entity_value.nunique()),
                "windows": len(source.frame.X),
                "single_action_windows": int(source.frame.X.unique_action.eq(1).sum()),
                "median_events_per_window": float(
                    source.frame.meta.event_count.median()
                ),
                "mixed_background_windows": int(source.weights.lt(1).sum()),
                "mixed_family_windows": source.mixed_family_windows,
            }
            for name, source in zip(
                ("training", "benchmark", "external"), captures, strict=True
            )
        },
        "candidate": audit_model(version, *captures, models_dir, tuple(reviewed)),
    }
    if compare_version:
        result["baseline"] = audit_model(
            compare_version, *captures, models_dir, tuple(reviewed)
        )
    return result


def save_report(result: dict, version: str, filename: str) -> Path:
    if filename not in {"replay.json", "external.json", "paired.json"}:
        raise ValueError("Unknown cloud evaluation report")
    out = model_version_dir(PROJECT_DIR / "outputs/evaluation", LANE, version)
    out.mkdir(parents=True, exist_ok=True)
    path = out / filename
    with tempfile.TemporaryDirectory(dir=out) as scratch:
        staged = Path(scratch) / path.name
        staged.write_text(
            json.dumps(result, indent=2, allow_nan=False), encoding="utf-8"
        )
        staged.replace(path)
    return path


def main() -> None:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--training", type=Path, required=True)
    cli.add_argument("--holdout", type=Path, required=True)
    cli.add_argument("--data", type=Path, required=True)
    cli.add_argument("--version", default=DEFAULT_VERSION)
    cli.add_argument("--compare-version")
    cli.add_argument(
        "--prior",
        type=Path,
        action="append",
        help="Exclude principals and event IDs in an earlier test. Repeatable.",
    )
    cli.add_argument(
        "--replay",
        action="store_true",
        help="Mark reviewed data as development evidence only",
    )
    cli.add_argument(
        "--check-release",
        action="store_true",
        help="Exit nonzero when either capture fails release criteria",
    )
    args = cli.parse_args()
    if args.replay and args.check_release:
        cli.error("Development replay cannot qualify a model for release")
    result = evaluate(
        args.training,
        args.holdout,
        args.data,
        args.version,
        args.compare_version,
        prior=args.prior,
        replay=args.replay,
    )
    path = save_report(
        result, args.version, "replay.json" if args.replay else "external.json"
    )
    print(result["evaluation"], result["captures"]["external"])
    for role in ("baseline", "candidate"):
        if role in result:
            print(f"Cloud Entity {role} {result[role]['version']}")
            report(result[role]["external"])
    problems = result["candidate"]["failed_checks"]
    for split, reasons in problems.items():
        for reason in reasons:
            print(f"{split} - {reason}")
    print(f"Saved {path}")
    if args.check_release and any(problems.values()):
        cli.exit(1, "Cloud release checks failed. Registry unchanged.\n")


if __name__ == "__main__":
    main()
