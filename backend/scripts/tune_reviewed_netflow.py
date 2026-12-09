"""Tune NetFlow replay on one capture and evaluate on a separate capture."""

import argparse
import json
import os
import sys
from dataclasses import replace
from pathlib import Path

import numpy as np
import pandas as pd
import xgboost as xgb

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.config import settings
from app.core.predictor import load_model
from app.core.training import BASE_PARAMS
from app.db.repositories import learning as repository
from app.db.repositories.model_versions import get_active_model_per_lane
from app.db.session import SessionLocal
from app.lanes.netflow import relearning as learner
from app.lanes.netflow.features import COMPATIBLE_FEATURE_SETS
from app.learning.netflow import BENCHMARK_2019, FINAL_DIGEST


def train_trials(replay, active, development, device):
    labels = pd.Categorical(replay.labels, categories=active.class_labels).codes
    if (labels < 0).any() or len(np.unique(labels)) != len(active.class_labels):
        raise ValueError("Replay must cover exactly the active model's classes")
    threads = os.cpu_count() or 1
    matrix = xgb.DMatrix(replay.X, label=labels, nthread=threads)
    base_weights = replay.weights / np.sqrt(np.bincount(labels)[labels])
    trials = []
    leader = None
    # The ranking is fixed before opening the final capture.
    for depth, multiplier in [(3, 1), (3, 2), (6, 2), (6, 4), (9, 4)]:
        weights = base_weights * np.where(replay.reviewed_errors, multiplier, 1)
        matrix.set_weight(weights / weights.mean())
        params = dict(
            BASE_PARAMS,
            device=device,
            max_depth=depth,
            nthread=threads,
            num_class=len(active.class_labels),
        )
        booster = xgb.train(params, matrix, num_boost_round=200)
        trained_on = json.loads(booster.save_config())["learner"]["generic_param"][
            "device"
        ]
        booster.set_param({"device": "cpu"})
        for rounds in (75, 150, 200):
            candidate = replace(
                active,
                booster=booster[:rounds],
                feature_list=list(replay.X),
                manifest=active.manifest.model_copy(
                    update={"attack_threshold": 0.5, "missing_values": "native"}
                ),
            )
            scores = learner.compare(candidate, {"development": development})[
                "development"
            ]
            trial = {
                "depth": depth,
                "mistake_multiplier": multiplier,
                "rounds": rounds,
                "device": trained_on,
                "scores": scores,
            }
            trials.append(trial)
            rank = (scores["macro_f1"], scores["accuracy"], -rounds, -depth)
            if leader is None or rank > leader[0]:
                leader = (rank, candidate, trial)
        print(
            f"Finished depth {depth}, mistake weight {multiplier} on {trained_on}",
            flush=True,
        )
    _, best, selected = leader
    return best, selected, trials


def run(args):
    root = settings.NETFLOW_REPLAY_ROOT
    benchmark = BENCHMARK_2019 / "holdout/LDAP.csv"
    if learner.file_digest(benchmark) != FINAL_DIGEST:
        raise ValueError("Independent regression capture checksum mismatch")
    tests = learner.benchmark_sets(root, benchmark)
    if args.regression:
        prior = learner.reviewed_frame(args.regression)
        tests["Prior final capture"] = (prior.X, prior.y, False)
    development_digest = learner.file_digest(args.development)
    final_digest = learner.file_digest(args.final)
    if development_digest == final_digest:
        raise ValueError("Development and final captures must differ")
    with SessionLocal() as session:
        if any(
            repository.find_batch(session, h)
            for h in (development_digest, final_digest)
        ):
            raise ValueError(
                "A reserved capture has already been submitted as feedback"
            )
        row = get_active_model_per_lane(session)["netflow"]
        active = load_model(row.model_path)
        memory = repository.reviewed_patterns(
            session, COMPATIBLE_FEATURE_SETS, settings.NETFLOW_MAX_REPLAY_PATTERNS
        )
        knowledge_status = repository.status(session)
    training_memory, tests["Reserved reviewed patterns"] = learner.split_memory(memory)
    development = learner.reviewed_frame(args.development)
    dev = (development.X, development.y, False)
    replay = learner.prepare_replay(
        root, training_memory, {**tests, "development": dev}, active
    )
    best, selected, trials = train_trials(replay, active, dev, args.device)

    final = learner.reviewed_frame(args.final)
    seen = pd.concat([learner.feature_hashes(replay.X), learner.feature_hashes(dev[0])])
    novel = ~learner.feature_hashes(final.X).isin(seen)
    if not novel.any():
        raise ValueError("Final capture contains no distinct unseen feature vectors")
    tests["Final capture (all)"] = (final.X, final.y, False)
    tests["Final capture (unseen vectors)"] = (
        final.X.loc[novel],
        final.y.loc[novel],
        False,
    )
    before, after = learner.compare(active, tests), learner.compare(best, tests)
    truth = final.y.loc[novel]
    predicted = learner.infer(best, final.X.loc[novel])
    confusion = pd.crosstab(truth.to_numpy(), predicted)
    report = {
        "active": active.manifest.version,
        "development_sha256": development_digest,
        "final_sha256": final_digest,
        "training_original_rows": int(replay.original.sum()),
        "training_augmented_rows": int((~replay.original).sum()),
        "reviewed_pattern_count": replay.reviewed_count,
        "reviewed_mistakes": int((replay.original & replay.reviewed_errors).sum()),
        "development_labels": development.y.value_counts().to_dict(),
        "final_labels": final.y.value_counts().to_dict(),
        "final_novel_labels": truth.value_counts().to_dict(),
        "final_novel_confusion_actual_by_predicted": confusion.to_dict(orient="index"),
        "final_overlapping_vectors_rows": int((~novel).sum()),
        "trials": trials,
        "selected": selected,
        "incumbent_metrics": before,
        "candidate_metrics": after,
        "target": settings.NETFLOW_RELEASE_ACCURACY,
        "knowledge_base": knowledge_status,
        "failed_release_checks": learner.passes_gate(
            before, after, settings.NETFLOW_RELEASE_ACCURACY
        ),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(report, indent=2, allow_nan=False), encoding="utf-8"
    )
    print(f"Wrote {args.output}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--development", type=Path, required=True)
    parser.add_argument("--final", type=Path, required=True)
    parser.add_argument("--regression", type=Path, help="Previously evaluated capture")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--device", choices=("cpu", "cuda"), default="cpu")
    run(parser.parse_args())
