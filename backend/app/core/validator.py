from __future__ import annotations

from typing import Any

import pandas as pd

from app.core.contracts import ValidationResult
from app.core.lane_spec import LaneSpec


def validate(df: pd.DataFrame, spec: LaneSpec) -> ValidationResult:
    """Validate a DataFrame against a LaneSpec.

    Steps:
    1. Normalize column names (strip whitespace, apply aliases)
    2. Check required columns
    3. Coerce optional columns with defaults
    4. Handle unknown columns
    5. Return ValidationResult with clean DataFrame and report
    """
    report: dict[str, Any] = {
        "status": "ok",
        "rows_total": len(df),
        "rows_valid": 0,
        "rows_rejected": 0,
        "missing_required": [],
        "renamed": {},
        "coerced": {},
        "unknown_columns": [],
    }

    column_names = {
        name.strip().casefold(): column.name
        for column in spec.columns.required + spec.columns.optional
        for name in (column.name, *column.aliases)
    }
    normalized = {
        name: column_names.get(str(name).strip().casefold(), str(name).strip())
        for name in df.columns
    }
    df = df.rename(columns=normalized)
    report["renamed"] = {k: v for k, v in normalized.items() if k != v}
    missing_required = [col.name for col in spec.columns.required if col.name not in df]
    ambiguous = sorted(
        set(df.columns[df.columns.duplicated()]) & set(column_names.values())
    )
    if ambiguous:
        report["ambiguous_columns"] = ambiguous

    report["missing_required"] = missing_required

    if missing_required or ambiguous:
        report["status"] = "rejected"
        report["rows_valid"] = 0
        report["rows_rejected"] = report["rows_total"]
        return ValidationResult(
            status="rejected",
            clean_df=df.iloc[:0],
            rows_total=report["rows_total"],
            rows_valid=report["rows_valid"],
            rows_rejected=report["rows_rejected"],
            validation_report=report,
            missing_required=report["missing_required"],
            renamed=report["renamed"],
            coerced=report["coerced"],
            unknown_columns=report["unknown_columns"],
        )

    # Step 4: Handle optional columns - fill defaults, warn (the label column
    # is training-only, so its absence is expected on uploads).
    missing_optional: list[str] = []
    for opt in spec.columns.optional:
        if opt.name not in df:
            if opt.name != spec.label_column:
                missing_optional.append(opt.name)
            # Column missing - fill with default
            default_val = opt.default
            if default_val is None:
                default_val = "unknown"
            df[opt.name] = default_val
            report["coerced"][opt.name] = {
                "default_used": True,
                "default_value": default_val,
            }
    report["missing_optional"] = missing_optional
    if missing_optional:
        report["status"] = "warning"

    # Step 5: Handle unknown columns
    known_columns: set[str] = set()
    for rc in spec.columns.required:
        known_columns.add(rc.name.strip().lower())
    for oc in spec.columns.optional:
        known_columns.add(oc.name.strip().lower())

    unknown: list[str] = []
    for col in df.columns:
        if col.strip().lower() not in known_columns:
            unknown.append(col.strip())
    report["unknown_columns"] = unknown

    if unknown and spec.behavior.on_unknown_columns == "ignore":
        # Keep unknown columns only if STORE_RAW=true, otherwise drop
        if not getattr(spec, "store_raw", False):
            df = df.drop(columns=unknown)
            report["unknown_columns"] = []

    # Step 6: Build clean DataFrame
    report["rows_valid"] = len(df)
    report["rows_rejected"] = report["rows_total"] - len(df)

    # For now, the clean_df is the validated DataFrame
    # In full implementation, would also remove coerced columns etc.

    return ValidationResult(
        status=report["status"],
        clean_df=df,
        rows_total=report["rows_total"],
        rows_valid=report["rows_valid"],
        rows_rejected=report["rows_rejected"],
        validation_report=report,
        missing_required=report["missing_required"],
        renamed=report["renamed"],
        coerced=report["coerced"],
        unknown_columns=report["unknown_columns"],
    )
