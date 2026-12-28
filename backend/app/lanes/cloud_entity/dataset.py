"""Prepare labeled public AWS recordings separately from the upload parser."""

import argparse
import hashlib
import io
import json
from pathlib import Path
from zipfile import ZipFile

import httpx
import pandas as pd

from app.core.discovery import discover_lanes
from app.core.validator import validate
from app.lanes.cloud_entity.features import KEYS, prepare_events
from app.lanes.cloud_entity.parser import records_frame

DATA = Path(__file__).resolve().parents[3] / "data/datasets/cloud_entity"
ARIEL = (
    "https://raw.githubusercontent.com/ArielCyber/cloud_log_sampling/"
    "18d3f248f4def592f4e86152c3fcb54506fbcbf6/"
)
STRATUS = (
    "https://raw.githubusercontent.com/DataDog/stratus-red-team/"
    "6732800025ed6a0c91447b2ed6ddbf1ecf1b29dd/docs/detonation-logs/"
)
SPLUNK = (
    "https://media.githubusercontent.com/media/splunk/attack_data/"
    "b9dd4333b240f17a61eebbb5dc0c1ff3c66f2237/datasets/attack_techniques/"
)
ARCHIVES = {
    "TrainOn/base_a.zip": (
        "01cf810464b0818d4fb2c42b468eeac26192c8a339e73200cbc27d7346f52f64"
    ),
    "TrainOn/train_labeled_a.zip": (
        "09694486a5336f6771b8062e9fe269779bb91ec100214ba5f40b31f5c49b8183"
    ),
    "TestOn/labeled_cloudtrail_a.zip": (
        "d5dce3dbdb61ffb935e16cb4728aaca933daa42201a672dfad7387fd168f6eb0"
    ),
}
SCENARIOS = {
    "MassGetMultipleBuckets": "Exfiltration",
    "MassGetSingleBucket": "Exfiltration",
    "MassPutMultipleBuckets": "Impact",
    "MassPutSingleBucket": "Impact",
    "MassDeleteMultipleBuckets": "Impact",
    "MassDeleteSingleBucket": "Impact",
    "AnonymousS3Calls": "Discovery",
    "AnonymousS3PentestWeirdAPIs": "Discovery",
    "FullPersistenceCreationChain": "Persistence",
    "RootFederationTokenGeneration": "Persistence",
}
RECORDINGS = {
    "Discovery": ["ec2-download-user-data"],
    "Exfiltration": [
        "ec2-share-ami",
        "ec2-share-ebs-snapshot",
        "ec2-share-ebs-volume",
        "rds-share-snapshot",
    ],
    "Persistence": [
        "iam-backdoor-role",
        "iam-backdoor-user",
        "iam-create-admin-user",
        "iam-create-backdoor-role",
        "iam-create-user-login-profile",
        "lambda-backdoor-function",
        "lambda-layer-extension",
        "lambda-overwrite-code",
        "rolesanywhere-create-trust-anchor",
        "sts-federation-token",
    ],
}
# Select the annotated operation from mixed Splunk files with background activity.
SAMPLES = {
    "Impact": [
        ("T1485/aws_delete_knowledge_base/cloudtrail", ()),
        (
            "T1486/aws_kms_key/aws_cloudtrail_events",
            ("DisableKey", "ScheduleKeyDeletion"),
        ),
        ("T1486/s3_file_encryption/aws_cloudtrail_events", ()),
        ("T1490/aws_bucket_version/cloudtrail", ()),
    ],
    "Discovery": [
        ("T1087.004/aws_iam_discovery_sequence/aws_iam_discovery_sequence", ()),
        (
            "T1580/aws_iam_accessdenied_discovery_events/aws_iam_accessdenied_discovery_events",
            (),
        ),
    ],
    "Exfiltration": [
        ("T1530/aws_exfil_high_no_getobject/cloudtrail", ()),
        ("T1537/aws_ami_shared_public/aws_cloudtrail_events", ()),
        (
            "T1537/aws_snapshot_exfil/aws_cloudtrail_events",
            ("ModifySnapshotAttribute",),
        ),
    ],
    "Persistence": [
        ("T1078/aws_createaccesskey/aws_cloudtrail_events", ("CreateAccessKey",)),
        ("T1078/aws_createloginprofile/aws_cloudtrail_events", ("CreateLoginProfile",)),
        (
            "T1098.003/aws_iam_role_created_with_external_trust/"
            "aws_iam_role_created_with_external_trust",
            (),
        ),
    ],
}

# Historical scenario replay. Used for development after the 1.1.0 evaluation.
# In the mixed decommissioning capture only the destructive operation is labeled.
CHALLENGE = {
    "Discovery": [
        (
            "T1580/aws_iam_excessive_list_command_usage/aws_iam_excessive_list_command_usage",
            (),
        ),
        ("T1580/aws_bedrock_list_foundation_model_failures/cloudtrail", ()),
    ],
    "Persistence": [
        ("T1078/aws_updateloginprofile/aws_cloudtrail_events", ()),
        ("T1078/aws_create_policy_version/aws_cloudtrail_events", ()),
        ("T1078/aws_setdefaultpolicyversion/aws_cloudtrail_events", ()),
        ("T1204/aws_updatelambdafunctioncode/aws_cloudtrail_events", ()),
    ],
    "Impact": [("T1485/decommissioned_buckets/cloudtrail", ("DeleteBucket",))],
    "Exfiltration": [
        ("T1119/aws_exfil_datasync/cloudtrail", ()),
        (
            "T1530/aws_cloudwatch_logs_high_volume_retrieval/aws_cloudwatch_logs_high_volume_retrieval",
            (),
        ),
    ],
}

# Operations from separate lab scenarios. These are coarse scenario labels.
FOLLOWUP = {
    "Discovery": [
        ("T1201/aws_password_policy/cloudtrail", ("GetAccountPasswordPolicy",)),
        (
            "T1580/aws_iam_assume_role_policy_brute_force/"
            "aws_iam_assume_role_policy_brute_force",
            (),
        ),
    ],
    "Persistence": [
        ("T1556.006/aws_new_mfa_method_registered_for_user/cloudtrail", ()),
        (
            "T1578.005/aws_ec2_startup_script_modification/"
            "aws_ec2_startup_script_modification",
            ("ModifyInstanceAttribute",),
        ),
    ],
}


def _read(client: httpx.Client, url: str, name: str) -> bytes:
    local = DATA / name
    if local.is_file():
        return local.read_bytes()
    response = client.get(url)
    response.raise_for_status()
    return response.content


def _ariel(client: httpx.Client, path: str) -> pd.DataFrame:
    raw = _read(client, ARIEL + path, Path(path).name)
    if hashlib.sha256(raw).hexdigest() != ARCHIVES[path]:
        raise ValueError(f"Unexpected content for {path}")
    with ZipFile(io.BytesIO(raw)) as archive:
        with archive.open(archive.namelist()[0]) as stream:
            records = json.load(stream)["Records"]
    frame = records_frame(records)
    frame["label"] = [
        SCENARIOS[e["attack_name"]] if e["should_sample"] else "BENIGN" for e in records
    ]
    return frame


def _supplement(client: httpx.Client):
    for family, names in RECORDINGS.items():
        for name in names:
            filename = f"aws.{family.lower()}.{name}.json"
            records = json.loads(_read(client, STRATUS + filename, filename))
            yield records_frame(records).assign(label=family)
    yield from _splunk(client, SAMPLES)


def _splunk(client: httpx.Client, sources: dict):
    for family, samples in sources.items():
        for path, actions in samples:
            filename = path.split("/")[1] + ".json"
            raw = _read(client, SPLUNK + path + ".json", filename)
            try:
                records = json.loads(raw)
            except json.JSONDecodeError:
                records = [
                    json.loads(line) for line in raw.splitlines() if line.strip()
                ]
            if isinstance(records, dict):
                records = [records]
            if actions:
                records = [e for e in records if e["eventName"] in actions]
            yield records_frame(records).assign(label=family)


def _prepare(frames: list[pd.DataFrame]) -> pd.DataFrame:
    merged = pd.concat(frames, ignore_index=True)
    result = validate(merged, discover_lanes()["cloud_entity"])
    if result.status == "rejected":
        raise ValueError("Invalid public cloud recording")
    data = prepare_events(result.clean_df)
    if data.event_id.isna().any():
        raise ValueError("Missing event ID in public source")
    if data.groupby("event_id").label.nunique().gt(1).any():
        raise ValueError("Conflicting labels for a repeated event")
    return data.drop_duplicates("event_id")


def unseen_principals(data: pd.DataFrame, reference: pd.DataFrame) -> pd.DataFrame:
    """Reject entire identities if any event was reused under another alias."""
    duplicate = data.event_id.isin(reference.event_id)
    blocked = set(reference.principal_name) | set(data.loc[duplicate, "principal_name"])
    return data.loc[~data.principal_name.isin(blocked)]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    split = parser.add_mutually_exclusive_group()
    split.add_argument(
        "--challenge",
        action="store_true",
        help="Prepare only the separate attack-only scenario test",
    )
    split.add_argument(
        "--followup",
        action="store_true",
        help="Reserve new principals outside training, holdout and challenge",
    )
    args = parser.parse_args()
    DATA.mkdir(parents=True, exist_ok=True)
    with httpx.Client(timeout=60, follow_redirects=True) as client:
        if args.challenge or args.followup:
            name, scenarios = (
                ("followup", FOLLOWUP) if args.followup else ("challenge", CHALLENGE)
            )
            prior_files = ["train.csv", "holdout.csv"]
            if args.followup:
                prior_files.append("challenge.csv")
            reference = pd.concat(
                pd.read_csv(
                    DATA / prior, dtype=str, usecols=["event_id", "principal_name"]
                )
                for prior in prior_files
            )
            data = _prepare(list(_splunk(client, scenarios)))
            data = unseen_principals(data, reference)
            if set(data.label) != set(scenarios):
                raise ValueError("Missing scenario families after overlap checks")
            data.drop(columns="window_start").to_csv(DATA / f"{name}.csv", index=False)
            print(f"{name}: {len(data):,} unique events")
            return
        base, mixed, test = [_ariel(client, name) for name in ARCHIVES]
        train = _prepare([base, mixed, *_supplement(client)])
        holdout = _prepare([test])
    overlap = pd.MultiIndex.from_frame(train[KEYS]).isin(
        pd.MultiIndex.from_frame(holdout[KEYS])
    )
    print(f"Excluded {overlap.sum()} training events in overlapping windows")
    train = train.loc[~overlap]
    if train.event_id.isin(holdout.event_id).any():
        raise ValueError("Repeated event IDs across captures")
    for split, data in (("train", train), ("holdout", holdout)):
        data.drop(columns="window_start").to_csv(DATA / f"{split}.csv", index=False)
        print(f"{split}: {len(data):,} unique events")


if __name__ == "__main__":
    main()
