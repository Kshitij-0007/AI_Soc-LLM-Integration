"""Compare frozen cloud models on paired AWS lab recordings from Zenodo."""

import argparse
from pathlib import Path
from zipfile import ZipFile

import pandas as pd

from app.config import settings
from app.core.contracts import FeatureFrame
from app.core.discovery import discover_lanes
from app.core.job_service import score_frame
from app.core.model_manifest import load_manifest, model_version_dir
from app.core.validator import validate
from app.lanes.cloud_entity.features import (
    COMPATIBLE_FEATURE_SETS,
    KEYS,
    PAIRED_FEATURE_SETS,
    build_features,
    window_features,
)
from app.lanes.cloud_entity.recordings import (
    DEVELOPMENT,
    SCENARIOS,
    SHA256,
    SOURCE,
    additional_controls,
    background,
    open_archive,
    prepare_recordings,
    recordings,
    separate_runs,
    split_trials,
)
from app.lanes.cloud_entity.release import (
    MAX_FALSE_POSITIVE_RATE,
    MIN_FAMILY_RECALL,
    save_report,
)
from app.lanes.cloud_entity.train import DEFAULT_VERSION, LANE, _digest


def summarize(windows: pd.DataFrame) -> dict:
    """Count a run once, even if several windows raised an alert."""
    cases = windows.loc[windows.variant.eq("y")]
    controls = windows.loc[windows.variant.eq("n")]
    detected = cases.prediction.ne("BENIGN").groupby(cases.pair).any()
    alerted = controls.prediction.ne("BENIGN").groupby(controls.pair).any()
    correct = (
        cases.prediction.eq(cases.scenario.map(SCENARIOS)).groupby(cases.pair).any()
    )
    if detected.empty or not detected.index.equals(alerted.index):
        raise ValueError("Unmatched attack and control recordings")
    return {
        "pairs": len(detected),
        "attacks_flagged": int(detected.sum()),
        "controls_flagged": int(alerted.sum()),
        "family_present": int(correct.sum()),
        "flagged_attack_only": int((detected & ~alerted).sum()),
        "balanced_accuracy": float((detected.mean() + (~alerted).mean()) / 2),
    }


def comparison_warnings(scores: dict, baseline: dict | None = None) -> list[str]:
    """Flag detection losses even when a change reduces false alarms."""
    warnings = []
    if scores["controls_flagged"] / scores["pairs"] > MAX_FALSE_POSITIVE_RATE:
        warnings.append("Too many control recordings flagged")
    if scores["attacks_flagged"] / scores["pairs"] < MIN_FAMILY_RECALL:
        warnings.append("Low attack recording recall")
    if baseline:
        if scores["pairs"] != baseline["pairs"]:
            raise ValueError("Paired comparison requires the same recordings")
        if scores["attacks_flagged"] < baseline["attacks_flagged"]:
            warnings.append("Fewer attack recordings flagged than baseline")
        if scores["family_present"] < baseline.get("family_present", 0):
            warnings.append("Fewer recordings with the expected family than baseline")
        if scores["balanced_accuracy"] < baseline["balanced_accuracy"]:
            warnings.append("Lower balanced accuracy than baseline")
    return warnings


def _predict(frame: FeatureFrame, version: str) -> tuple[pd.Series, str]:
    folder = model_version_dir(settings.models_path, LANE, version)
    digest = _digest(folder / "model.json")
    predictions, _ = score_frame(
        frame, LANE, folder, shap_top_k=0, lane_feature_set=COMPATIBLE_FEATURE_SETS
    )
    if _digest(folder / "model.json") != digest:
        raise ValueError("Model changed during paired evaluation")
    return predictions.predicted_class.reset_index(drop=True), digest


def compare_background(raw: pd.DataFrame, versions: list[str]) -> dict:
    spec = discover_lanes()[LANE]
    validated = validate(raw, spec)
    if validated.status == "rejected" or validated.rows_valid != len(raw):
        raise ValueError("Invalid AWS background records")
    frame = build_features(validated.clean_df, spec)
    results = {}
    for version in versions:
        predicted, digest = _predict(frame, version)
        alerts = predicted.ne("BENIGN")
        results[version] = {
            "model_sha256": digest,
            "events": len(raw),
            "windows": len(predicted),
            "flagged": int(alerts.sum()),
            "alert_rate": float(alerts.mean()),
            "predictions": predicted.value_counts().to_dict(),
        }
        print("Background", version, f"{alerts.sum()}/{len(alerts)} windows flagged")
    return results


def compare_unpaired(raw: pd.DataFrame, versions: list[str]) -> dict:
    """Report case and control counts separately when one side is missing."""
    spec = discover_lanes()[LANE]
    events = prepare_recordings(raw, spec)
    frame = window_features(events, spec)
    windows = (
        events.groupby(KEYS)[["capture", "variant", "scenario"]]
        .first()
        .reset_index(drop=True)
    )
    expected = windows.scenario.map(SCENARIOS)
    cases = windows.variant.eq("y").groupby(windows.capture).first()
    results = {}
    for version in versions:
        predicted, digest = _predict(frame, version)
        alerted = predicted.ne("BENIGN").groupby(windows.capture).any()
        matched = predicted.eq(expected).groupby(windows.capture).any()
        results[version] = {
            "model_sha256": digest,
            "events": len(raw),
            "attacks": int(cases.sum()),
            "attacks_flagged": int(alerted[cases].sum()),
            "family_present": int(matched[cases].sum()),
            "controls": int((~cases).sum()),
            "controls_flagged": int(alerted[~cases].sum()),
        }
    return results


def compare_controls(raw: pd.DataFrame, versions: list[str]) -> dict:
    """Keep recording-level false alarms separate from per-window rates."""
    spec = discover_lanes()[LANE]
    events = prepare_recordings(raw, spec)
    frame = window_features(events, spec)
    captures = events.groupby(KEYS).capture.first().reset_index(drop=True)
    results = {}
    for version in versions:
        predicted, digest = _predict(frame, version)
        flagged = predicted.ne("BENIGN")
        alerts = flagged.groupby(captures).any()
        results[version] = {
            "model_sha256": digest,
            "events": len(events),
            "scenarios": int(events.scenario.nunique()),
            "windows": len(flagged),
            "windows_flagged": int(flagged.sum()),
            "recordings": len(alerts),
            "recordings_flagged": int(alerts.sum()),
        }
    return results


def compare(raw: pd.DataFrame, versions: list[str]) -> dict:
    spec = discover_lanes()[LANE]
    events = prepare_recordings(raw, spec)
    frame = window_features(events, spec)
    windows = (
        events.groupby(KEYS)[["pair", "variant", "scenario"]]
        .first()
        .reset_index(drop=True)
    )
    results = {}
    for version in versions:
        windows["prediction"], digest = _predict(frame, version)
        totals = summarize(windows)
        baseline = results[versions[0]]["total"] if results else None
        results[version] = {
            "model_sha256": digest,
            "total": totals,
            "warnings": comparison_warnings(totals, baseline),
            "by_scenario": {k: summarize(v) for k, v in windows.groupby("scenario")},
        }
    return results


def _splits(
    archive: ZipFile, numbered: pd.DataFrame, paired: bool
) -> tuple[dict[str, pd.DataFrame], int]:
    if not paired:
        development = numbered.scenario.isin(DEVELOPMENT)
        return {
            "development": numbered.loc[development],
            "reserved": numbered.loc[~development],
        }, 0

    _, trials = split_trials(numbered)
    clean, excluded = recordings(archive, clean=True)
    if clean.eventTime.isin(numbered.eventTime).any():
        raise ValueError("Found overlapping clean recordings")
    # The two logging configurations can observe the same underlying trial.
    # Report them separately, never as independent repetitions.
    return {
        "reviewed_trials": trials,
        **{f"clean_{k}": group for k, group in clean.groupby("configuration")},
    }, excluded


def main() -> None:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument(
        "--archive", type=Path, help="Optional local copy of the pinned ZIP"
    )
    cli.add_argument("--version", default=DEFAULT_VERSION)
    cli.add_argument("--compare-version")
    args = cli.parse_args()
    versions = [v for v in (args.compare_version, args.version) if v]
    paired = False
    for version in versions:
        manifest = load_manifest(model_version_dir(settings.models_path, LANE, version))
        archives = [
            note
            for note in manifest.notes
            if note.startswith("Supplementary AWS lab recordings")
        ]
        if archives or manifest.feature_set_version in PAIRED_FEATURE_SETS:
            if archives != [f"Supplementary AWS lab recordings sha256={SHA256}"]:
                raise ValueError("Paired training archive differs from evaluation")
            paired = True
    with open_archive(args.archive) as archive:
        records, excluded = recordings(archive)
        splits, clean_excluded = _splits(archive, records, paired)
        if paired:
            times = set(records.eventTime)
            for subset in splits.values():
                times.update(subset.eventTime)
            background_rows = background(archive, times)
            times.update(background_rows.eventTime)
            separate = separate_runs(archive, times)
            controls = additional_controls(archive, times | set(separate.eventTime))
    report = {
        "source": SOURCE,
        "sha256": SHA256,
        "incomplete_pairs": excluded,
        "unit": "One y attack recording and one n control per pair",
        "method": (
            "Any non-benign window flags its recording. "
            "Family present means at least one matching window."
        ),
        "limitation": "Redaction prevents checking principal overlap across scenarios.",
    }
    if paired:
        report["incomplete_clean_pairs"] = clean_excluded
        report["background"] = compare_background(background_rows, versions)
        report["unpaired"] = compare_unpaired(separate, versions)
        report["other_scenario_controls"] = compare_controls(controls, versions)
        print("Other scenario controls", report["other_scenario_controls"])
        report["limitation"] += (
            " Same scenarios as training. Reviewed trials informed feature selection. "
            "Logging configurations may share activity. Do not pool their counts."
            " Background recordings have no verified per-window labels."
        )
    for name, subset in splits.items():
        results = compare(subset, versions)
        report[name] = results
        for version, result in results.items():
            print(name, version, result["total"])
            for warning in result["warnings"]:
                print("Warning:", warning)
    print("Saved", save_report(report, args.version, "paired.json"))


if __name__ == "__main__":
    main()
