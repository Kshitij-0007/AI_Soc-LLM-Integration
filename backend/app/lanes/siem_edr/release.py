"""Evaluate a frozen SIEM artifact on independent labeled captures before release."""

import argparse
import hashlib
import json
import tempfile
from pathlib import Path

import pandas as pd

from app.config import PROJECT_DIR, settings
from app.core.discovery import discover_lanes
from app.core.model_manifest import model_version_dir
from app.core.predictor import load_artifact, prepare_matrix, score_matrix
from app.core.training import classification_metrics
from app.lanes.siem_edr.parser import recording_hashes
from app.lanes.siem_edr.train import read_captures

FAMILY_TARGET = 0.90


def report_path(version):
    return PROJECT_DIR / "outputs/evaluation/siem_edr" / version / "release.json"


def artifact_digests(folder):
    return {
        p.name: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(folder.glob("*.json"))
    }


def failures(scores, classes, *, require_precision=False):
    """Allow legacy recall-only summaries for inspection, never for release."""
    problems = []
    if scores["accuracy"] < 0.92:
        problems.append("Five-class accuracy below 92%")
    binary = scores["attack_vs_benign"]
    if binary["false_positive_rate"] is None or binary["false_positive_rate"] > 0.01:
        problems.append("Benign false-positive rate unavailable or above 1%")
    for name in classes:
        if name == "BENIGN":
            continue
        row = scores["per_class"].get(name)
        metrics = (
            ("precision", "recall")
            if require_precision or (row and "precision" in row)
            else ("recall",)
        )
        for metric in metrics:
            value = row.get(metric) if row and row.get("support") else None
            if value is None or not FAMILY_TARGET <= value <= 1:
                problems.append(
                    f"{name} {metric} unavailable or below {FAMILY_TARGET:.0%}"
                )
    return problems


def refinement_hashes(notes: list[str]) -> set[str]:
    return {
        note.split(": ", 1)[1]
        for note in notes
        if note.startswith(("Replay SHA256: ", "Supplement SHA256: "))
    }


def verify_refinements(notes: list[str], digests: set[str]) -> None:
    if refinement_hashes(notes) != digests:
        raise ValueError(
            "Supply all original replay and supplement CSVs with --refinement-data"
        )


def evaluate(
    version,
    data,
    training,
    development,
    compare_version=None,
    prior=None,
    refinement_data=(),
):
    folder = model_version_dir(settings.models_path, "siem_edr", version)
    frozen = artifact_digests(folder)
    model = load_artifact(folder)
    if not refinement_data:
        verify_refinements(model.manifest.notes, set())
    spec = discover_lanes()["siem_edr"]
    digests = set()
    reserved = []
    seen_features = set()
    known_recordings = set()
    source_counts = {}
    keys = ["entity_value", "window_start"]

    def reserve(path: Path):
        known_recordings.update(recording_hashes(path))
        frame = read_captures(path, spec, digests)
        reserved.append(frame.meta[keys])
        seen_features.update(
            pd.util.hash_pandas_object(frame.X[model.feature_list], index=False)
        )
        return frame

    for path, role in [(training, "Training"), (development, "Evaluation")]:
        before = digests.copy()
        frame = reserve(path)
        digest = hashlib.sha256("".join(sorted(digests - before)).encode()).hexdigest()
        if f"{role} content SHA256: {digest}" not in model.manifest.notes:
            raise ValueError(f"{role} references differ from the artifact manifest")
        source_counts[role] = {
            "captures": len(digests - before),
            "events": int(frame.meta.event_count.sum()),
        }
    base_digests = digests.copy()
    for path in refinement_data:
        reserve(path)
    refinement_digests = digests - base_digests
    verify_refinements(model.manifest.notes, refinement_digests)
    for path in [prior] if isinstance(prior, Path) else prior or []:
        reserve(path)
    recordings = recording_hashes(data)
    if recordings & known_recordings:
        raise ValueError("External SIEM data repeats a reserved recording")
    baseline = pd.MultiIndex.from_frame(pd.concat(reserved))
    reference_digests = digests.copy()
    external = read_captures(data, spec, digests)
    keep = ~pd.MultiIndex.from_frame(external.meta[keys]).isin(baseline)
    labels = model.class_labels
    truth = pd.Categorical(external.y[keep], categories=labels).codes
    if len(truth) == 0 or (truth < 0).any():
        raise ValueError("No eligible windows or unsupported external label")
    _, decisions = score_matrix(model, prepare_matrix(model, external.X.loc[keep]))
    scores = classification_metrics(truth, decisions, labels)
    attack = truth != labels.index("BENIGN")

    def family_hits(predicted):
        return {
            "correct": int((predicted[attack] == truth[attack]).sum()),
            "attack_windows": int(attack.sum()),
        }

    novel = (
        ~pd.util.hash_pandas_object(
            external.X.loc[keep, model.feature_list], index=False
        )
        .isin(seen_features)
        .to_numpy()
    )
    report = {
        "version": version,
        "artifact_sha256": frozen,
        "metrics": scores,
        "correct_family_on_attacks": family_hits(decisions),
        "source_counts": source_counts,
        "external_recordings_with_digest": len(recordings),
        "refinement_sha256": sorted(refinement_digests),
        "novel_feature_windows": classification_metrics(
            truth[novel], decisions[novel], labels
        )
        if novel.any()
        else None,
        "scored_event_count": int(external.meta.loc[keep, "event_count"].sum()),
        "excluded_overlapping_windows": int(sum(~keep)),
        "external_event_count": int(external.meta.event_count.sum()),
        "data_source": str(data.name),
        "external_capture_sha256": sorted(digests - reference_digests),
        "failed_checks": failures(scores, labels, require_precision=True),
    }
    if compare_version:
        comparator = load_artifact(
            model_version_dir(settings.models_path, "siem_edr", compare_version)
        )
        if comparator.class_labels != labels:
            raise ValueError("Comparator and candidate class order differ")
        _, previous = score_matrix(
            comparator, prepare_matrix(comparator, external.X.loc[keep])
        )
        report["comparator"] = {
            "version": compare_version,
            "artifact_sha256": artifact_digests(comparator.model_dir),
            "metrics": classification_metrics(truth, previous, labels),
            "correct_family_on_attacks": family_hits(previous),
        }
    report["external_windows_by_capture"] = (
        external.meta.loc[keep, "capture_sha256"].value_counts().to_dict()
    )
    if artifact_digests(folder) != frozen:
        raise ValueError("Artifact changed during scoring")
    path = report_path(version)
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w", dir=path.parent, delete=False, encoding="utf-8"
    ) as output:
        json.dump(report, output, indent=2, allow_nan=False)
    Path(output.name).replace(path)
    return report


def check_release(model):
    path = report_path(model.manifest.version)
    if not path.is_file():
        raise ValueError("SIEM release requires a separate labeled capture evaluation")
    report = json.loads(path.read_text(encoding="utf-8"))
    if report["artifact_sha256"] != artifact_digests(model.model_dir):
        raise ValueError("SIEM release evaluation belongs to a different artifact")
    verify_refinements(model.manifest.notes, set(report.get("refinement_sha256", [])))
    problems = failures(report["metrics"], model.class_labels, require_precision=True)
    problems += failures(
        model.metrics["holdout"], model.class_labels, require_precision=True
    )
    if problems:
        raise ValueError("SIEM release rejected: " + ", ".join(dict.fromkeys(problems)))


def print_experiment(folder, inventory):
    stats = json.loads((folder / "train_stats.json").read_text())
    validation = json.loads((folder / "metrics.json").read_text())["holdout"]
    print("WINDOWS SIEM / EDR  -  FIVE-CLASS EXPERIMENT")
    print("Base corpus: " + " | ".join(inventory["sources"]))
    print(f"Base dates (UTC): {inventory['start']} to {inventory['end']}")
    print(f"Base: {inventory['events']:,} events in {inventory['files']} recordings")
    if stats.get("family_rounds"):
        print(f"Attack-only refinement: {stats['family_windows']} windows incl. Splunk")
    if stats.get("activity_rounds"):
        print(
            f"Activity refinement: {stats['activity_windows']} attack windows, "
            f"{stats['masked_training_views']} masked training views"
        )
    if stats.get("context_rounds"):
        print(
            f"Optional Windows context: {stats['context_windows']} windows, "
            f"{stats['context_rounds']} rounds"
        )
    print(
        f"Scored test: {inventory['test_events']:,} events in "
        f"{inventory['test_files']} recordings"
    )
    print(
        f"Train / validation / test windows: {stats['rows']} / "
        f"{validation['rows']} / {inventory['test_windows']}"
    )
    rounds = stats["num_boost_round"]
    print(f"Features: {stats['features']}    Boosting rounds: {rounds}")


def print_report(report):
    scores = report["metrics"]
    rows = scores["per_class"]
    total = scores["rows"]
    benign = rows["BENIGN"]["support"]
    attacks = total - benign
    matrix = scores["confusion_matrix"]
    index = scores["confusion_matrix_class_order"].index("BENIGN")
    correct_benign = matrix[index][index]
    missed = sum(row[index] for row in matrix) - correct_benign
    detected = attacks - missed
    correct_family = sum(row[i] for i, row in enumerate(matrix)) - correct_benign
    print(f"SIEM / EDR   |   XGBoost {report['version']}   |   Windows event logs")
    if "evaluation" in report:
        print(report["evaluation"])
    print(f"Test windows: {total} (5 minutes per host)")
    if benign:
        print(f"Attack vs benign accuracy: {(correct_benign + detected) / total:.2%}")
        print(f"Five-class accuracy:       {scores['accuracy']:.2%}")
    else:
        print("Attack-only evaluation. Benign performance unavailable.")
    if attacks:
        print(f"Correct family on attacks: {correct_family / attacks:.2%}")
    print(
        f"Attacks detected: {detected}/{attacks}    "
        f"Correct family: {correct_family}/{attacks}"
    )
    if benign:
        print(f"False alarms: {benign - correct_benign}/{benign} benign windows")
    print(
        f"\n{'Class':20} {'Precision':>10} {'Recall':>9} "
        f"{'F1-score':>10} {'Support':>9}"
    )

    def line(name, values, support):
        cells = [f"{v:.3f}" if support else "--" for v in values]
        print(f"{name:20} {cells[0]:>10} {cells[1]:>9} {cells[2]:>10} {support:9}")

    fields = ("precision", "recall", "f1")
    present = [row for row in rows.values() if row["support"]]
    weighted = [sum(r[k] * r["support"] for r in present) / total for k in fields]
    for name, row in rows.items():
        line(name, [row[k] for k in fields], row["support"])
    print()
    print(f"{'Accuracy':20} {'':>10} {'':>9} {scores['accuracy']:10.3f} {total:9}")
    line(
        "Macro avg", [sum(r[k] for r in present) / len(present) for k in fields], total
    )
    line("Weighted avg", weighted, total)


    print_confusion_matrix(scores)


def print_confusion_matrix(scores):
    order = scores["confusion_matrix_class_order"]
    short = {
        "BENIGN": "Benign",
        "Credential Access": "CredAcc",
        "Defense Evasion": "DefEva",
        "Lateral Movement": "LatMov",
        "Persistence": "Persist",
    }
    heads = [short.get(name, name[:8]) for name in order]
    print("\nConfusion matrix (rows = actual, columns = predicted)")
    print(f"{'':20}" + "".join(f"{h:>9}" for h in heads) + f"{'Total':>9}")
    for name, row in zip(order, scores["confusion_matrix"], strict=True):
        print(f"{name:20}" + "".join(f"{v:9d}" for v in row) + f"{sum(row):9d}")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--version", required=True)
    cli.add_argument("--compare-version")
    cli.add_argument(
        "--refinement-data",
        type=Path,
        nargs="+",
        default=[],
        help="All replay and supplement CSVs used by this model and its parents",
    )
    cli.add_argument(
        "--prior",
        type=Path,
        action="append",
        help="Exclude a previous field test. Repeat for multiple paths.",
    )
    scenarios = {
        "external": "Splunk held-out scenarios",
        "splunk": "Splunk reviewed scenarios",
        "evtx": "EVTX reviewed scenarios",
    }
    cli.add_argument(
        "--show", choices=["release", "independent", "benchmark", "field", *scenarios]
    )
    for name in ("data", "training", "development"):
        cli.add_argument("--" + name, type=Path)
    args = cli.parse_args()
    if args.show:
        folder = model_version_dir(settings.models_path, "siem_edr", args.version)
        name = "benchmark" if args.show in {"field", *scenarios} else args.show
        path = report_path(args.version).with_name(name + ".json")
        report = json.loads(path.read_text(encoding="utf-8"))
        if report["artifact_sha256"] != artifact_digests(folder):
            cli.error("The saved evaluation does not match the model")
        if args.show in scenarios:
            result = report.get("reserved", {}).get(args.show)
            if not result:
                cli.error("No matching scenario evaluation for this version")
            report["metrics"] = result["candidate"]
            report["evaluation"] = (
                f"{scenarios[args.show]} | {result['recordings']} recordings | "
                f"{result['events']:,} events | scenario-level labels"
            )
            print(
                f"Correct family on attacks for {report['baseline_version']}: "
                f"{result['base']['accuracy']:.2%}"
            )
            for reason in result.get("compatibility", {}).get("reasons", []):
                print(f"Warning: {reason}")
        if args.show == "field":
            if "field_review" not in report:
                cli.error("No held-out field evaluation for this version")
            review = report["field_review"]
            split = "replay" if "replay" in review else "unseen"
            report["metrics"] = review[split]["candidate"]
            description = (
                "lab replay" if split == "replay" else "held-out lab scenarios"
            )
            report["evaluation"] = (
                f"{review['source']} | {description} | {review['test_events']:,} events"
            )
        inventory_version = report.get("inventory_version", args.version)
        model_version_dir(settings.models_path, "siem_edr", inventory_version)
        inventory_path = report_path(inventory_version).with_name("log-inventory.json")
        if args.show == "benchmark" and inventory_path.is_file():
            inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
            if inventory["summary"]["test_windows"] != report["metrics"]["rows"]:
                cli.error("The log inventory does not match the benchmark")
            print_experiment(folder, inventory["summary"])
        print_report(report)
        raise SystemExit
    if not all((args.data, args.training, args.development)):
        cli.error("Evaluation requires --data, --training and --development")
    result = evaluate(
        args.version,
        args.data,
        args.training,
        args.development,
        args.compare_version,
        args.prior,
        args.refinement_data,
    )
    print_report(result)
    print(
        f"Saved {report_path(args.version)}; failed external checks: "
        f"{len(result['failed_checks'])}"
    )
