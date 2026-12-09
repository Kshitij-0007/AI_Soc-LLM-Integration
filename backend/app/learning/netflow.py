"""Trusted review ingestion and threshold-triggered NetFlow replacement."""

import json
import logging
import tempfile
from pathlib import Path
from uuid import uuid4

from app.config import PROJECT_DIR, settings
from app.core.predictor import check_feature_set, load_artifact, load_model
from app.db.models import NetflowReviewBatch
from app.db.repositories import learning as repo
from app.db.repositories.model_versions import (
    activate_model,
    create_model_version,
    get_active_model_per_lane,
)
from app.db.session import SessionLocal
from app.lanes.netflow import exporter_profiles, iot23
from app.lanes.netflow import relearning as learner
from app.lanes.netflow.features import COMPATIBLE_FEATURE_SETS, FEATURE_SET_VERSION

logger = logging.getLogger(__name__)
BENCHMARK_2019 = PROJECT_DIR / "data/raw/netflow/real/learning-2019"
FINAL_DIGEST = "e6b6ab23f39f437d7fe0dbf8d7ac22a64e9cb680ffa886cc02c32cffb2a68b62"
CTU_CAPTURE_DIR = PROJECT_DIR / "data/raw/netflow/real/ctu-dec03"
CTU_EVALUATION_DIGESTS = {
    "validation-50.csv": (
        "957fbc1a1816c7eb501681943b15e9e5bdfacb37b007cbfeaf0cfa311ccffd87"
    ),
    "final-51.csv": "9be457281c3983ab09aaec427b99b619f72608390d262f9f01e3f014222f1208",
    "final-54.csv": "e66eb6865c3a0f1528b03b195621230216c893b55616a3b4381a7ea3d00df826",
}
REVIEW_DIGESTS = {
    "b4143fd2dd20765e212b9e36f22a5db70b56192b5861a40b6e30a968de1e2f02",
    "2212ab3de6872fd039c6b20663ec11979b797824e16be0cddfca0234e18d514a",
}


def ingest(path: Path, source: str) -> dict:
    if path.stat().st_size > settings.MAX_UPLOAD_MB * 1024 * 1024:
        raise ValueError("Reviewed capture exceeds configured upload limit")
    digest = learner.file_digest(path)
    with SessionLocal.begin() as session:
        if not repo.acquire_learning_lock(session):
            return {"state": "busy"}
        existing = repo.find_batch(session, digest)
        if existing is not None:
            return existing.decision or {"state": "pending"}
        root = settings.NETFLOW_REPLAY_ROOT
        reserved = {
            e["sha256"] for e in json.loads((root / "sources.json").read_text())
        }
        reserved.update(
            [FINAL_DIGEST, learner.file_digest(root / "independent/unsw-nb15.csv")]
        )
        reserved.update(CTU_EVALUATION_DIGESTS.values())
        reserved.update(entry["sha256"] for entry in iot23.sources())
        reserved.update(entry["sha256"] for entry in cic_controls())
        for entry in exporter_profiles.sources():
            reserved.add(entry["sha256"])
            if "source_sha256" in entry:
                reserved.add(entry["source_sha256"])
        if digest in reserved:
            raise ValueError(
                "Replay and benchmark files cannot be imported as feedback"
            )
        frame = learner.reviewed_frame(path, ddos2019=digest in REVIEW_DIGESTS)
        if learner.file_digest(path) != digest:
            raise ValueError("Capture changed during review ingestion")
        active = get_active_model_per_lane(session).get("netflow")
        if active is None:
            raise ValueError("NetFlow has no active model")
        model = load_model(active.model_path)
        check_feature_set(model, COMPATIBLE_FEATURE_SETS)
        predictions = learner.infer(model, frame.X)
        attacks = frame.y.to_numpy() != model.manifest.benign_label
        alerts = predictions != model.manifest.benign_label
        batch = NetflowReviewBatch(
            digest=digest,
            source=source,
            model_id=active.model_id,
            feature_version=FEATURE_SET_VERSION,
            total=len(predictions),
            correct=int((predictions == frame.y.to_numpy()).sum()),
            actual_attacks=int(attacks.sum()),
            detected_attacks=int((attacks & alerts).sum()),
            false_alerts=int((~attacks & alerts).sum()),
            family_outcomes=learner.family_outcomes(
                frame.y, predictions, model.class_labels
            ),
        )
        repo.record_batch(session, batch, learner.memory_rows(frame, digest))
    return {"state": "pending", "digest": digest}


def check_pending() -> dict:
    with SessionLocal.begin() as session:
        if not repo.acquire_learning_lock(session):
            return {"state": "busy"}
        active = get_active_model_per_lane(session).get("netflow")
        if active is None:
            return {"state": "no_active_model"}
        pending = repo.pending_batches(
            session, active.model_id, COMPATIBLE_FEATURE_SETS
        )
        n = sum(b.total for b in pending)
        if n < settings.NETFLOW_MIN_REVIEW_ROWS:
            return {"state": "waiting_for_reviews", "rows": n}
        accuracy = sum(b.correct for b in pending) / n
        decision = {
            "rows": n,
            "review_accuracy": accuracy,
            "incumbent": active.version,
            "trigger": settings.NETFLOW_RETRAIN_ACCURACY,
        }
        counted = [batch for batch in pending if batch.actual_attacks is not None]
        attacks = sum(batch.actual_attacks for batch in counted)
        benign = sum(batch.total - batch.actual_attacks for batch in counted)
        recall = (
            sum(batch.detected_attacks for batch in counted) / attacks
            if attacks
            else None
        )
        fpr = sum(batch.false_alerts for batch in counted) / benign if benign else None
        reasons = []
        if accuracy < settings.NETFLOW_RETRAIN_ACCURACY:
            reasons.append("family_accuracy")
        if (
            attacks >= settings.NETFLOW_MIN_REVIEW_ROWS
            and recall < settings.NETFLOW_MIN_ATTACK_RECALL
        ):
            reasons.append("attack_recall")
        if (
            benign >= settings.NETFLOW_MIN_REVIEW_ROWS
            and fpr > settings.NETFLOW_MAX_FALSE_POSITIVE_RATE
        ):
            reasons.append("false_positive_rate")
        families = {}
        for batch in counted:
            for name, counts in (getattr(batch, "family_outcomes", None) or {}).items():
                total = families.setdefault(
                    name, {"actual": 0, "detected": 0, "correct": 0}
                )
                for key in total:
                    total[key] += counts[key]
        for name, counts in families.items():
            if (
                counts["actual"] >= settings.NETFLOW_MIN_REVIEW_ROWS
                and counts["correct"] / counts["actual"]
                < settings.NETFLOW_MIN_FAMILY_RECALL
            ):
                reasons.append(f"correct_family_recall:{name}")
        # Existing batches already store enough counts to distinguish overall
        # family confusion, even when their per-family breakdown is unavailable.
        missed_attacks = sum(b.actual_attacks - b.detected_attacks for b in counted)
        wrong_family = sum(
            b.total
            - b.correct
            - b.false_alerts
            - (b.actual_attacks - b.detected_attacks)
            for b in counted
        )
        decision.update(
            actual_attacks=attacks,
            actual_benign=benign,
            attack_recall=recall,
            false_positive_rate=fpr,
            trigger_reasons=reasons,
            missed_attacks=missed_attacks,
            wrong_attack_family=wrong_family,
            family_outcomes=families,
        )
        if reasons:
            decision.update(train_replacement(session, active))
        else:
            decision["state"] = "above_trigger"
        pending[0].decision = decision
        for batch in pending[1:]:
            batch.decision = {
                "state": decision["state"],
                "decision_batch": pending[0].digest,
            }
        return decision


def cic_controls():
    return json.loads(iot23.CAPTURE_UPDATES.read_text(encoding="utf-8"))["cic"]


def cic_control_captures():
    tests = {}
    for entry in cic_controls():
        path = BENCHMARK_2019 / "holdout" / entry["file"]
        if learner.file_digest(path) != entry["sha256"]:
            raise ValueError(f"Reserved capture checksum mismatch: {entry['name']}")
        frame = learner.reviewed_frame(path, published_labels=entry["labels"])
        tests[entry["name"]] = (frame.X, frame.y, False)
    return tests


def release_captures(include_iot=True):
    final = BENCHMARK_2019 / "holdout/LDAP.csv"
    if learner.file_digest(final) != FINAL_DIGEST:
        raise ValueError("Reserved CIC-DDoS2019 capture digest mismatch")
    root = settings.NETFLOW_REPLAY_ROOT
    tests = learner.benchmark_sets(root, final)
    tests.update(cic_control_captures())
    if CTU_CAPTURE_DIR.exists():
        for name, digest in CTU_EVALUATION_DIGESTS.items():
            path = CTU_CAPTURE_DIR / name
            if learner.file_digest(path) != digest:
                raise ValueError(f"CTU regression capture digest mismatch: {name}")
            capture = learner.reviewed_frame(path)
            tests[name] = (capture.X, capture.y, False)
    tests.update(
        iot23.prior_mirai_regression(
            PROJECT_DIR / "outputs/evaluation/iot23v2-capture34"
        )
    )
    if include_iot:
        iot23.verify_separation()
        tests.update(iot23.load_captures("final"))
        tests.update(iot23.load_captures("regression"))
    tests.update(iot23.load_captures("followup"))
    return tests


def release_failures(old, new):
    return learner.passes_gate(
        old,
        new,
        settings.NETFLOW_RELEASE_ACCURACY,
        settings.NETFLOW_MIN_ATTACK_RECALL,
        settings.NETFLOW_MAX_FALSE_POSITIVE_RATE,
        settings.NETFLOW_MIN_FAMILY_RECALL,
    )


def review_partition(session):
    memory = repo.reviewed_patterns(
        session, COMPATIBLE_FEATURE_SETS, settings.NETFLOW_MAX_REPLAY_PATTERNS
    )
    return learner.split_memory(memory)


def check_manual_release(session, candidate, incumbent_row):
    """Check a replacement against the active version and held-out captures."""
    verdict = candidate.metrics.get("release_evaluation")
    if verdict is not None and verdict.get("passed") is not True:
        raise ValueError(
            f"NetFlow release rejected: recorded evaluation failed "
            f"({verdict.get('failed_criteria', 'unknown')} criteria)."
        )
    if incumbent_row is None:
        # Preserve initial registration on a new installation.
        return
    if set(candidate.class_labels) != set(incumbent_row.class_labels):
        raise ValueError("NetFlow release rejected: changed native label set")
    tests = release_captures()
    tests.update(exporter_profiles.external_captures("holdout"))
    tests.update(exporter_profiles.external_captures("regression"))
    _, reserved = review_partition(session)
    if not reserved[0].empty:
        tests["Reserved reviewed patterns"] = reserved
    incumbent = load_model(incumbent_row.model_path)
    new = learner.compare(candidate, tests)
    failures = release_failures(learner.compare(incumbent, tests), new)
    if failures:
        raise ValueError("NetFlow release rejected: " + ", ".join(failures))
    candidate.metrics["capture_evaluations"] = new


def train_replacement(session, active):
    root = settings.NETFLOW_REPLAY_ROOT
    tests = release_captures()
    training_options = {
        "extra_train": iot23.load_captures("train"),
        "development": exporter_profiles.development_captures(root),
        "max_fpr": settings.NETFLOW_MAX_FALSE_POSITIVE_RATE,
    }
    memory, review_test = review_partition(session)
    if not memory or review_test[0].empty:
        return {"state": "insufficient_distinct_patterns"}
    tests["Reserved reviewed patterns"] = review_test
    incumbent = load_model(active.model_path)
    version = "review-" + uuid4().hex
    with tempfile.TemporaryDirectory(dir=settings.models_path) as scratch:
        try:
            artifact = learner.fit(
                root,
                memory,
                tests,
                Path(scratch),
                version,
                incumbent,
                **training_options,
            )
        except learner.NoEligiblePatternsError as exc:
            return {"state": "insufficient_distinct_patterns", "reason": str(exc)}
        model = load_artifact(artifact)
        if set(model.class_labels) != set(active.class_labels):
            return {"state": "rejected", "failures": ["Changed native label set"]}
        tests.update(exporter_profiles.external_captures("holdout"))
        tests.update(exporter_profiles.external_captures("regression"))
        old = learner.compare(incumbent, tests)
        new = learner.compare(model, tests)
        failures = release_failures(old, new)
        result = {
            "candidate": version,
            "target": settings.NETFLOW_RELEASE_ACCURACY,
            "incumbent_scores": old,
            "candidate_scores": new,
            "failures": failures,
        }
        if failures:
            return dict(state="rejected", **result)
        # Serialize the final switch against another activation of this lane.
        current = repo.lock_active(session)
        if current != active.model_id:
            return dict(state="superseded", **result)
        model.metrics["capture_evaluations"] = new
        (artifact / "metrics.json").write_text(json.dumps(model.metrics, indent=2))
        dest = settings.models_path / "netflow_model" / version
        row = create_model_version(
            session,
            "netflow",
            version,
            str(dest.relative_to(PROJECT_DIR)),
            model.class_labels,
            model.feature_list,
            model.train_stats,
            model.metrics,
            model.manifest.data_source,
        )
        activate_model(session, row.model_id)
        # Both registry writes have flushed. A failed rename rolls them back;
        # other workers can only see the new version after the transaction commits.
        artifact.rename(dest)
        return dict(state="activated", **result)


def monitor(stop):
    """Each process may poll; the database serializes learning work."""
    processed = {}
    while not stop.is_set():
        try:
            inbox = settings.NETFLOW_REVIEW_INBOX
            inbox.mkdir(parents=True, exist_ok=True)
            if inbox.resolve().is_relative_to(settings.uploads_path.resolve()):
                raise ValueError("Trusted feedback inbox must be separate from uploads")
            paths = sorted(inbox.glob("*.csv"))
            processed = {path: processed[path] for path in paths if path in processed}
            for path in paths:
                if stop.is_set():
                    return
                try:
                    stat = path.stat()
                    signature = (stat.st_ino, stat.st_mtime_ns, stat.st_size)
                    if processed.get(path) == signature:
                        continue
                    receipt = ingest(path, path.name)
                    if receipt["state"] != "busy":
                        processed[path] = signature
                    if "digest" in receipt:
                        check_pending()
                except (ValueError, OSError):
                    logger.exception("Invalid reviewed capture %s", path.name)
            check_pending()
        except Exception:
            logger.exception("NetFlow learning check failed; retrying next interval")
        stop.wait(settings.NETFLOW_REVIEW_INTERVAL_SECONDS)
