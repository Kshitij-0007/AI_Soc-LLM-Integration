"""Transactional storage for trusted NetFlow outcomes and decisions."""

from sqlalchemy import func, select, text
from sqlalchemy.dialects.postgresql import insert

from app.db.models import ModelVersions, NetflowPatternMemory, NetflowReviewBatch


def lock_active(session):
    return session.scalar(
        select(ModelVersions.model_id)
        .where(ModelVersions.lane_id == "netflow", ModelVersions.is_active.is_(True))
        .with_for_update()
    )


def acquire_learning_lock(session):
    return session.scalar(
        text("SELECT pg_try_advisory_xact_lock(hashtext('netflow_review_learning'))")
    )


def find_batch(session, digest):
    return session.get(NetflowReviewBatch, digest)


def status(session):
    latest = session.scalar(
        select(NetflowReviewBatch)
        .order_by(NetflowReviewBatch.reviewed_at.desc())
        .limit(1)
    )
    decision = latest.decision if latest else None
    if decision and "decision_batch" in decision:
        decision = find_batch(session, decision["decision_batch"]).decision
    return {
        "reviewed_patterns": session.scalar(
            select(func.count()).select_from(NetflowPatternMemory)
        ),
        "latest_source": latest.source if latest else None,
        "latest_decision": decision,
    }


def record_batch(session, batch, patterns):
    session.add(batch)
    session.flush()
    for start in range(0, len(patterns), 500):
        stmt = insert(NetflowPatternMemory).values(patterns[start : start + 500])
        session.execute(
            stmt.on_conflict_do_update(
                index_elements=["feature_version", "fingerprint"],
                set_={
                    "last_batch": stmt.excluded.last_batch,
                    "reviewed_label": stmt.excluded.reviewed_label,
                    "observations": NetflowPatternMemory.observations
                    + stmt.excluded.observations,
                },
            )
        )


def pending_batches(session, model_id, version):
    stmt = (
        select(NetflowReviewBatch)
        .where(
            NetflowReviewBatch.decision.is_(None),
            NetflowReviewBatch.model_id == model_id,
            NetflowReviewBatch.feature_version.in_(
                (version,) if isinstance(version, str) else version
            ),
        )
        .order_by(NetflowReviewBatch.reviewed_at, NetflowReviewBatch.digest)
    )
    return list(session.scalars(stmt))


def reviewed_patterns(session, version, limit):
    stmt = select(
        NetflowPatternMemory.features,
        NetflowPatternMemory.reviewed_label,
        NetflowPatternMemory.fingerprint,
    )
    return session.execute(
        stmt.join(
            NetflowReviewBatch,
            NetflowPatternMemory.last_batch == NetflowReviewBatch.digest,
        )
        .where(
            NetflowPatternMemory.feature_version.in_(
                (version,) if isinstance(version, str) else version
            )
        )
        .order_by(
            NetflowReviewBatch.reviewed_at.desc(), NetflowPatternMemory.fingerprint
        )
        .limit(limit)
    ).all()
