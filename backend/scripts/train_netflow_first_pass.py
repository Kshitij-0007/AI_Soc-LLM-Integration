"""Train and evaluate one versioned NetFlow release candidate."""

import argparse
import json
import sys
import tempfile
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.config import PROJECT_DIR, settings
from app.core.model_manifest import model_version_dir
from app.core.predictor import load_artifact, load_model
from app.db.repositories.learning import reviewed_patterns
from app.db.repositories.model_versions import get_active_model_per_lane
from app.db.session import SessionLocal
from app.lanes.netflow import exporter_profiles, iot23
from app.lanes.netflow import relearning as learner
from app.lanes.netflow.features import COMPATIBLE_FEATURE_SETS
from app.learning.netflow import release_captures, release_failures


def binary_report(truth, alert):
    actual = truth.ne("BENIGN").to_numpy()
    tp, fp = int(sum(alert & actual)), int(sum(alert & ~actual))
    fn, tn = int(sum(~alert & actual)), int(sum(~alert & ~actual))
    return {
        "rows": len(actual),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "accuracy": (tp + tn) / len(actual),
        "recall": tp / (tp + fn) if tp + fn else None,
        "precision": tp / (tp + fp) if tp + fp else None,
        "fpr": fp / (tn + fp) if tn + fp else None,
        "alerts_by_truth": pd.crosstab(truth.to_numpy(), alert).to_dict(orient="index"),
    }


def run(version, device, *, retain_rejected=True):
    target = model_version_dir(settings.models_path, "netflow", version)
    result = PROJECT_DIR / "outputs/evaluation" / version / "results.json"
    if target.exists() or result.parent.exists():
        raise FileExistsError(f"Choose a new candidate version: {target.name}")
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target.parent) as scratch:
        artifact, report = evaluate_fit(version, device, Path(scratch))
        failures = report["failed_release_checks"]
        metrics_path = artifact / "metrics.json"
        metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
        metrics["release_evaluation"] = {
            "passed": not failures,
            "failed_criteria": len(failures),
            "report": result.relative_to(PROJECT_DIR).as_posix(),
        }
        metrics_path.write_text(
            json.dumps(metrics, indent=2, allow_nan=False), encoding="utf-8"
        )
        result.parent.mkdir(parents=True, exist_ok=False)
        result.write_text(
            json.dumps(report, indent=2, allow_nan=False), encoding="utf-8"
        )
        if not failures or retain_rejected:
            artifact.rename(target)
    print(f"Saved {result}. Failed release checks: {len(failures)}", flush=True)
    return not failures


def evaluate_fit(version, device, destination):
    iot23.verify_separation()
    training = iot23.load_captures("train")
    development = exporter_profiles.development_captures(settings.NETFLOW_REPLAY_ROOT)
    tests = release_captures(include_iot=False)
    tests.update(iot23.load_captures("regression"))
    with SessionLocal() as session:
        active = get_active_model_per_lane(session).get("netflow")
        if active is None:
            raise ValueError(
                "Register an initial NetFlow baseline before evaluating a replacement."
            )
        incumbent = load_model(active.model_path)
        memory = reviewed_patterns(
            session, COMPATIBLE_FEATURE_SETS, settings.NETFLOW_MAX_REPLAY_PATTERNS
        )
    memory, reserved = learner.split_memory(memory)
    if not reserved[0].empty:
        tests["Reserved reviews"] = reserved
    replay = learner.prepare_replay(
        settings.NETFLOW_REPLAY_ROOT,
        memory,
        {**tests, **development},
        incumbent,
        training,
    )
    print(f"Fitting on {int(replay.original.sum()):,} original rows", flush=True)
    artifact = learner.fit(
        settings.NETFLOW_REPLAY_ROOT,
        memory,
        tests,
        destination,
        version,
        incumbent,
        extra_train=training,
        development=development,
        max_fpr=settings.NETFLOW_MAX_FALSE_POSITIVE_RATE,
        device=device,
        replay=replay,
    )
    candidate = load_artifact(artifact)
    # Freeze the booster and threshold before reading final labels.
    fresh = iot23.load_captures("final")
    fresh.update(exporter_profiles.external_captures("holdout"))
    seen = pd.concat(
        [
            learner.feature_hashes(replay.X),
            *[learner.feature_hashes(x) for x, _, _ in development.values()],
        ]
    )
    for name, (X, y, binary) in list(fresh.items()):
        novel = ~learner.feature_hashes(X).isin(seen)
        if novel.any():
            fresh[name + " unseen"] = X[novel], y[novel], binary
    tests.update(fresh)
    tests.update(exporter_profiles.external_captures("regression"))
    old, new = learner.compare(incumbent, tests), learner.compare(candidate, tests)
    failures = release_failures(old, new)
    details = {}
    for name, (X, y, _) in {**development, **tests}.items():
        predicted = learner.infer(candidate, X)
        alert = predicted != "BENIGN"
        details[name] = {
            "active": binary_report(y, learner.infer(incumbent, X) != "BENIGN"),
            "candidate": binary_report(y, alert),
            "families": pd.crosstab(y.to_numpy(), predicted).to_dict(orient="index"),
        }
    report = {
        "candidate": version,
        "model_sha256": learner.file_digest(artifact / "model.json"),
        "manifest_sha256": learner.file_digest(artifact / "manifest.json"),
        "sources_sha256": learner.file_digest(iot23.MANIFEST),
        "capture_digests": {
            entry["capture"]: entry["sha256"] for entry in iot23.eligible_sources()
        },
        "active": incumbent.manifest.version,
        "decision_threshold": candidate.manifest.attack_threshold,
        "training_original": int(replay.original.sum()),
        "training_augmented": int((~replay.original).sum()),
        "training_counts": replay.labels[replay.original].value_counts().to_dict(),
        "paired_flow_only": replay.paired_flow_only,
        "original_flow_only": int(
            replay.X.loc[replay.original, exporter_profiles.CONTEXT]
            .isna()
            .all(axis=1)
            .sum()
        ),
        "reviewed_missed_attacks": int((replay.missed_attack & replay.original).sum()),
        "reviewed_wrong_family": int((replay.wrong_family & replay.original).sum()),
        "exporter_captures": exporter_profiles.sources(),
        "development": list(development),
        "training_captures": list(training),
        "excluded_source_digests": sorted(iot23.EXCLUDED_DIGESTS),
        "fresh_holdouts": list(fresh),
        "captures": details,
        "incumbent_scores": old,
        "candidate_scores": new,
        "failed_release_checks": failures,
    }
    return artifact, report


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--version", required=True)
    cli.add_argument("--device", choices=["cpu", "cuda"], default="cpu")
    cli.add_argument(
        "--promote-if-qualified",
        action="store_true",
        help="Activate a passing version through the production registry.",
    )
    args = cli.parse_args()
    passed = run(
        args.version, args.device, retain_rejected=not args.promote_if_qualified
    )
    if args.promote_if_qualified:
        if not passed:
            raise SystemExit("Production release rejected. See the per-capture report.")
        from scripts.register_models import register

        register("netflow", args.version, activate=True, force=False)
