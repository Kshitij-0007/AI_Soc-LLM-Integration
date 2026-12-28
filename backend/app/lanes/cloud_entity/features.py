"""One behavioral observation per principal per fixed UTC quarter hour."""

import numpy as np
import pandas as pd

from app.core.contracts import FeatureFrame
from app.core.lane_spec import LaneSpec

FEATURE_SET_VERSION = "cloud-3"
COMPACT_FEATURE_SET = "cloud-4"
PAIRED_FEATURE_SET = "cloud-5"
INVENTORY_FEATURE_SET = "cloud-6"
PATH_FEATURE_SET = "cloud-7"
RESOURCE_FEATURE_SET = "cloud-8"
PRESSURE_FEATURE_SET = "cloud-9"
AUDIT_FEATURE_SET = "cloud-10"
FOCUSED_FEATURE_SET = "cloud-11"
COMPATIBLE_FEATURE_SETS = (
    "cloud-1",
    "cloud-2",
    FEATURE_SET_VERSION,
    COMPACT_FEATURE_SET,
    PAIRED_FEATURE_SET,
    INVENTORY_FEATURE_SET,
    PATH_FEATURE_SET,
    RESOURCE_FEATURE_SET,
    PRESSURE_FEATURE_SET,
    AUDIT_FEATURE_SET,
    FOCUSED_FEATURE_SET,
)
REPLAY_FEATURE_SETS = (
    INVENTORY_FEATURE_SET,
    PATH_FEATURE_SET,
    RESOURCE_FEATURE_SET,
    PRESSURE_FEATURE_SET,
    AUDIT_FEATURE_SET,
    FOCUSED_FEATURE_SET,
)
PAIRED_FEATURE_SETS = (PAIRED_FEATURE_SET, *REPLAY_FEATURE_SETS)
WINDOW = "15min"
HISTORY = "6h"
MIN_INVENTORY_WINDOWS = 3
MIN_INVENTORY_QUERIES = 12
# A sustained four operations/minute over a quarter hour exceeds both
# read and write volumes of the benign training windows.
BULK_OBJECT_COUNT = 60
# Sustained capacity requests can be rejected by the provider. Count attempts
# independently of successful provisioning and ordinary control-plane reads.
MIN_CAPACITY_FAILURES = 60
MIN_CAPACITY_FAILURE_SHARE = 0.75
CAPACITY_ACTIONS = {
    "runinstances",
    "requestspotinstances",
    "requestspotfleet",
    "createfleet",
    "createvolume",
    "createdbinstance",
    "createcluster",
    "createnodegroup",
    "createendpoint",
}
# A write-heavy batch can contain incidental reads during a mutation.
WRITE_DOMINANCE = 0.75
INVENTORY_DOMINANCE = 0.8
KEYS = ["principal_name", "window_start"]

# Prefix matching also covers versioned Lambda API names.
ACTIONS = {
    "enumeration": ("list", "describe", "getcalleridentity", "headbucket"),
    "object_read": ("getobject", "selectobjectcontent"),
    "object_change": ("putobject", "copyobject", "deleteobject", "completemultipart"),
    "recovery_change": (
        "putbucketversioning",
        "disablekey",
        "schedulekeydeletion",
        "deleteknowledgebase",
        "deletebucket",
        "deletesnapshot",
    ),
    "object_copy": ("copyobject",),
    "resource_share": (
        "modifyimageattribute",
        "modifysnapshotattribute",
        "modifydbsnapshotattribute",
        "associateresourceshare",
    ),
    "identity_change": (
        "createaccesskey",
        "createloginprofile",
        "updateloginprofile",
        "createuser",
        "createrole",
        "attachuserpolicy",
        "attachrolepolicy",
        "putuserpolicy",
        "putrolepolicy",
        "updateassumerolepolicy",
        "createtrustanchor",
        "createprofile",
        "getfederationtoken",
    ),
    "function_change": ("updatefunction", "addpermission"),
    "session": ("assumerole", "consolelogin", "getsessiontoken"),
}
COUNTS = (*ACTIONS, "errors", "denied", "service_identity", "iam_user")
DISTINCT = ("action", "service", "region", "src_ip")
LEGACY_COLUMNS = [
    "event_count",
    "span_seconds",
    "peak_per_minute",
    "data_transfer",
    "storage_changes",
    *(f"unique_{col}" for col in DISTINCT),
    *COUNTS,
    *(f"{col}_ratio" for col in COUNTS),
]
BEHAVIOR_COLUMNS = [
    "access_changes",
    "transfer_activity",
    "bulk_reads",
    "bulk_mutations",
    "disruptive_changes",
    "enumeration_denials",
    "enumeration_breadth",
    "peak_per_second",
    "operation_diversity",
    "mutation_share",
]
HISTORY_COLUMNS = [
    "resource_queries",
    "prior_queries",
    "inventory_sweep",
    "sensitive_activity",
    "prior_event_count",
    "prior_denied",
    "prior_object_reads",
    "prior_object_changes",
]
CONTEXT_COLUMNS = [
    "access_without_cleanup",
    "destructive_activity",
    "focused_inventory",
    "sensitive_operation",
]
STANDARD_COLUMNS = [*LEGACY_COLUMNS, *BEHAVIOR_COLUMNS, *HISTORY_COLUMNS]
# Keep legacy columns available for existing artifacts. Only these inputs
# are fitted by the compact model, in the order stored in the manifest.
ACTIVITY_COLUMNS = [
    "unique_action",
    "peak_per_minute",
    "enumeration_breadth",
    "enumeration_ratio",
    "resource_queries",
    "prior_queries",
    "prior_event_count",
    "prior_object_changes",
    "prior_object_reads",
    "prior_denied",
    "unique_region",
    "unique_src_ip",
    "operation_diversity",
    "errors_ratio",
    "denied",
    "errors",
    "iam_user",
    "service_identity",
    "unique_service",
    "span_seconds",
    "session",
    "event_count",
    "mutation_share",
]
COMPACT_COLUMNS = [
    *ACTIVITY_COLUMNS,
    "access_without_cleanup",
    "destructive_activity",
    "transfer_activity",
    "focused_inventory",
    "sensitive_operation",
]

CONTEXT_ACTIONS = {
    "account_update": (
        "createvirtualmfadevice",
        "enablemfadevice",
        "createaccesskey",
        "createloginprofile",
        "updateloginprofile",
        "createuser",
        "updateassumerolepolicy",
        "addusertogroup",
        "createpolicyversion",
        "setdefaultpolicyversion",
        "updateaccountpasswordpolicy",
        "getfederationtoken",
        "modifyinstanceattribute",
        "updatefunction",
        "createfunction",
        "putbucketnotification",
        "addpermission",
    ),
    "cleanup": (
        "deleteuser",
        "deletefunction",
        "deleterole",
        "detachrolepolicy",
        "detachuserpolicy",
        "deregisterimage",
    ),
    "destructive": (
        "disablekey",
        "schedulekeydeletion",
        "deleteknowledgebase",
        "deletevolume",
        "detachvolume",
        "deleteobjects",
        "deletesnapshot",
        "putbucketversioning",
        "copyobject",
    ),
    "policy_read": (
        "getaccountpasswordpolicy",
        "getaccountauthorizationdetails",
        "getpolic",
        "listaccesskeys",
        "listroles",
        "listusers",
        "listgroups",
        "listpolic",
        "listmfadevices",
        "getloginprofile",
    ),
}

# Exact matches keep operations such as DeleteBucketPolicy and CreateKeyPair
# separate from resource deletion and encryption-key changes.
LIFECYCLE_ACTIONS = {
    "bucket_setup": ("createbucket",),
    "bucket_removal": ("deletebucket",),
    "user_setup": ("createuser",),
    "user_removal": ("deleteuser",),
    "account_grants": ("attachuserpolicy", "putuserpolicy", "addusertogroup"),
    "key_change": (
        "createkey",
        "schedulekeydeletion",
        "putbucketencryption",
        "disablekey",
    ),
    "function_setup": ("createfunction", "deletefunction"),
    "function_grants": ("addpermission",),
    "schedule_change": ("putrule", "puttargets", "createschedule"),
    "image_change": ("createimage", "registerimage", "deregisterimage"),
    "volume_change": ("deletevolume", "detachvolume"),
    "versioning_check": ("getbucketversioning",),
    "versioning_change": ("putbucketversioning",),
    "notification_change": (
        "putbucketnotification",
        "putbucketnotificationconfiguration",
    ),
    "queue_setup": ("createqueue", "deletequeue"),
}
LIFECYCLE_COLUMNS = list(LIFECYCLE_ACTIONS)
ACTION_CATEGORY = {
    name: category for category, names in LIFECYCLE_ACTIONS.items() for name in names
}
SECURITY_READS = {
    "getbucketpolicy",
    "getbucketpolicystatus",
    "getbucketacl",
    "getbucketcors",
    "getbucketlogging",
    "getbucketencryption",
    "getbucketversioning",
    "getpublicaccessblock",
    "getaccountpasswordpolicy",
    "getaccountauthorizationdetails",
    "getpolicy",
    "getpolicyversion",
    "getrolepolicy",
    "listaccesskeys",
    "getloginprofile",
}
CHANGE_COLUMNS = [
    "identity_ops",
    "storage_disruption",
    "security_sweep",
    "sensitive_change",
]
PAIRED_COLUMNS = [
    *ACTIVITY_COLUMNS,
    "identity_ops",
    "storage_disruption",
    "transfer_activity",
    "security_sweep",
    "sensitive_change",
    *LIFECYCLE_COLUMNS,
]
INVENTORY_COLUMNS = ["storage_inventory", "read_only_inventory"]
PATH_COLUMNS = [
    "recovery_risk",
    "outbound_path",
    "durable_access",
    "inventory_probe",
    "sensitive_path",
]
RESOURCE_COLUMNS = ["resource_probe", "sensitive_operation_path"]
VOLUME_COLUMNS = [
    "capacity_attempts",
    "capacity_failures",
    "capacity_burst",
    "capacity_or_recovery_risk",
    "inventory_then_read",
    "outbound_or_download",
    "isolated_probe",
    "sensitive_activity_path",
]
AUDIT_COLUMNS = ["privilege_inventory", "enumeration_path", "audit_path"]
FOCUSED_COLUMNS = ["focused_access", "focused_enumeration", "focused_audit"]
RESOURCE_MODEL_COLUMNS = [
    *ACTIVITY_COLUMNS,
    "capacity_or_recovery_risk",
    "outbound_or_download",
    *FOCUSED_COLUMNS,
    *LIFECYCLE_COLUMNS,
    *INVENTORY_COLUMNS,
    "transfer_activity",
    "disruptive_changes",
    "security_sweep",
    "access_changes",
    "resource_share",
    "object_read",
    "object_change",
    "capacity_attempts",
    "inventory_then_read",
    "privilege_inventory",
]
STORAGE_QUERIES = {
    "listobjects",
    "listobjectsv2",
    "listobjectversions",
    "listbuckets",
    "headbucket",
    "getbucketlocation",
    "getbucketpolicy",
    "getbucketacl",
}
FEATURE_COLUMNS = [
    *STANDARD_COLUMNS,
    *CONTEXT_COLUMNS,
    *LIFECYCLE_COLUMNS,
    *CHANGE_COLUMNS,
    *INVENTORY_COLUMNS,
    *PATH_COLUMNS,
    *RESOURCE_COLUMNS,
    *VOLUME_COLUMNS,
    *AUDIT_COLUMNS,
    *FOCUSED_COLUMNS,
]

# Resource inventories are distinct from routine health/status polling.
RESOURCE_QUERIES = {
    "listusers",
    "listroles",
    "listaccesskeys",
    "listgroups",
    "listobjects",
    "listobjectsv2",
    "listobjectversions",
    "listbuckets",
    "listsecrets",
    "listkeys",
    "listaccounts",
    "getaccountauthorizationdetails",
    "describeinstanceattribute",
    "describesnapshots",
    "describeinstances",
    "getaccountpasswordpolicy",
}


def _text(values: pd.Series) -> pd.Series:
    clean = values.astype("string").str.strip()
    return clean.mask(clean.str.lower().isin(["", "unknown", "null", "none", "-"]))


def prepare_events(df: pd.DataFrame) -> pd.DataFrame:
    if df.empty:
        raise ValueError("Empty cloud audit capture")
    # Only untyped JSON columns can still contain nested objects. Avoid a
    # Python callback on every field of a typed CSV.
    if any(
        values.map(lambda v: isinstance(v, (dict, list))).any()
        for _, values in df.items()
        if pd.api.types.is_object_dtype(values.dtype)
    ):
        raise ValueError("Cloud audit fields must contain scalar values")
    data = df.reset_index(drop=True).copy()
    for name in (
        "principal_name",
        *DISTINCT,
        "error_code",
        "identity_type",
        "event_id",
    ):
        data[name] = _text(data[name])
    data["timestamp"] = pd.to_datetime(
        data.timestamp, format="mixed", utc=True, errors="coerce"
    )
    invalid = data[["principal_name", "action", "timestamp"]].isna().any(axis=1)
    if invalid.any():
        raise ValueError(
            f"Invalid timestamp, principal or action in {invalid.sum()} rows"
        )
    data["window_start"] = data.timestamp.dt.floor(WINDOW)
    data["action"] = data.action.str.casefold()
    return data.sort_values("timestamp", kind="stable")


def _lifecycle_counts(data: pd.DataFrame, windows: pd.Index) -> pd.DataFrame:
    # Normalize version suffixes once per distinct API name. Avoid allocating
    # one full event-length boolean column for every lifecycle operation.
    actions = pd.Index(data.action.unique())
    names = actions.str.replace(r"\d{8}(?:v\d+)?$", "", regex=True)
    categories = data.action.map(
        dict(zip(actions, names.map(ACTION_CATEGORY), strict=True))
    )
    valid = categories.notna() & data.error_code.isna()
    if not valid.any():
        return pd.DataFrame(0, index=windows, columns=LIFECYCLE_COLUMNS)
    counts = data.loc[valid, KEYS].groupby([*KEYS, categories[valid]]).size()
    return (
        counts.unstack(fill_value=0)
        .reindex(index=windows, columns=LIFECYCLE_COLUMNS, fill_value=0)
        .rename_axis(columns=None)
    )


def _behavior(
    data: pd.DataFrame, features: pd.DataFrame, flags: dict[str, pd.Series]
) -> pd.DataFrame:
    """Group related API operations, separating failed attempts from changes."""
    action = data.action
    success = data.error_code.isna()
    enumerating = flags["enumeration"]
    changes = (
        action.isin(
            {
                "createpolicyversion",
                "setdefaultpolicyversion",
                "addusertogroup",
                "updatesamlprovider",
                "createopenidconnectprovider",
                "enablemfadevice",
            }
        )
        | flags["identity_change"]
        | flags["function_change"]
    )
    share = (
        flags["resource_share"]
        | action.eq("putbucketreplication")
        | (action.eq("createtask") & data.service.eq("datasync.amazonaws.com"))
    )
    reads = action.isin(
        {"getobject", "selectobjectcontent", "getlogevents", "filterlogevents"}
    )
    mutations = action.isin(
        {
            "putobject",
            "copyobject",
            "deleteobject",
            "deleteobjects",
            "completemultipartupload",
        }
    )
    disruption = action.isin(ACTIONS["recovery_change"] + ("copyobject",))
    capacity = action.isin(CAPACITY_ACTIONS)
    # Strict ordering avoids inferring a sequence for simultaneous requests.
    listed = action.isin({"listobjects", "listobjectsv2", "listobjectversions"})
    downloaded = action.isin({"getobject", "selectobjectcontent"})
    groups = data.assign(
        privilege_inventory=action.isin(SECURITY_READS | RESOURCE_QUERIES),
        capacity=capacity,
        failed_capacity=capacity & ~success,
        listed_at=data.timestamp.where(success & listed),
        downloaded_at=data.timestamp.where(success & downloaded),
        access=success & changes,
        share=success & share,
        reads=success & reads,
        mutations=success & mutations,
        disruption=success & disruption,
        inventory=action.where(enumerating),
        refused=enumerating & flags["denied"],
        failed_checks=action.isin(SECURITY_READS)
        & (flags["denied"] | data.error_code.str.startswith("NoSuch", na=False)),
        **{
            key: action.str.startswith(prefixes)
            for key, prefixes in CONTEXT_ACTIONS.items()
        },
    ).groupby(KEYS)
    totals = groups[
        [
            "access",
            "share",
            "reads",
            "mutations",
            "disruption",
            "refused",
            "failed_checks",
            "capacity",
            "failed_capacity",
            "privilege_inventory",
            *CONTEXT_ACTIONS,
        ]
    ].sum()
    result = _lifecycle_counts(data, features.index)
    result["privilege_inventory"] = totals.privilege_inventory
    result["capacity_attempts"] = totals.capacity
    result["capacity_failures"] = totals.failed_capacity
    result["capacity_burst"] = totals.failed_capacity.ge(MIN_CAPACITY_FAILURES) & (
        totals.failed_capacity >= MIN_CAPACITY_FAILURE_SHARE * totals.capacity
    )
    result["inventory_then_read"] = groups.listed_at.min().lt(
        groups.downloaded_at.max()
    )
    result["access_changes"] = totals.access
    result["bulk_reads"] = totals.reads.ge(BULK_OBJECT_COUNT)
    result["bulk_mutations"] = totals.mutations.ge(BULK_OBJECT_COUNT)
    result["mutation_share"] = totals.mutations / (
        totals.mutations + totals.reads
    ).clip(lower=1)
    result["transfer_activity"] = totals.share.gt(0) | (
        result.bulk_reads & result.mutation_share.lt(WRITE_DOMINANCE)
    )
    result["disruptive_changes"] = totals.disruption.gt(0) | (
        result.bulk_mutations & ~result.transfer_activity
    )
    result["enumeration_denials"] = totals.refused
    result["enumeration_breadth"] = groups.inventory.nunique()
    result["peak_per_second"] = (
        data.groupby([*KEYS, data.timestamp.dt.floor("s")])
        .size()
        .groupby(level=[0, 1])
        .max()
    )
    result["operation_diversity"] = features.unique_action / features.event_count
    # Include attempts as evidence, while keeping the separate error counts.
    result["access_without_cleanup"] = (
        totals.account_update.gt(0) | totals.access.gt(0)
    ) & totals.cleanup.eq(0)
    result["destructive_activity"] = totals.destructive.gt(0) | (
        result.bulk_mutations & result.mutation_share.ge(WRITE_DOMINANCE)
    )
    result["policy_read"] = totals.policy_read.gt(0)
    result["failed_checks"] = totals.failed_checks
    return result


def _change_context(current: pd.DataFrame) -> pd.DataFrame:
    """Combine related signals without assigning a class or overriding the booster."""
    context = pd.DataFrame(index=current.index)
    context["identity_ops"] = (
        current.access_without_cleanup
        | current.function_grants.gt(0)
        | current.schedule_change.gt(0)
        | current.image_change.gt(0)
    )
    context["storage_disruption"] = (
        current.destructive_activity
        | current.volume_change.gt(0)
        | current.key_change.gt(0)
    )
    context["security_sweep"] = current.focused_inventory | current.failed_checks.ge(2)
    context["sensitive_change"] = context.any(axis=1) | current.transfer_activity
    return context


def _operation_paths(current: pd.DataFrame) -> pd.DataFrame:
    """Pool related behavior across services without using recording identifiers."""
    paths = pd.DataFrame(index=current.index)
    # Resource teardown is common in provisioning. Keep the evidence of
    # damage outside those flows separate from routine lifecycle counts.
    provisioning = (
        current.bucket_setup.gt(0)
        | current.image_change.gt(0)
        | current.function_setup.gt(0)
    )
    paths["recovery_risk"] = (
        current.key_change.gt(0)
        | current.volume_change.gt(0)
        | (current.versioning_check.gt(0) & current.versioning_change.gt(0))
        | (current.destructive_activity & ~provisioning)
        | (current.bulk_mutations & current.mutation_share.ge(WRITE_DOMINANCE))
    )
    paths["outbound_path"] = (
        current.transfer_activity
        | current.resource_share.gt(0)
        | (current.queue_setup.gt(0) & current.function_grants.gt(0))
    )
    paths["durable_access"] = (
        (current.access_without_cleanup & current.function_setup.eq(0))
        | current.function_grants.gt(0)
        | current.schedule_change.gt(0)
        | current.image_change.gt(0)
    ) & current.queue_setup.eq(0)
    paths["inventory_probe"] = current.focused_inventory | (
        current.denied.ge(2) & (current.resource_queries.gt(0) | current.session.gt(0))
    )
    paths["sensitive_path"] = paths.any(axis=1)
    # Separate enumeration from surrounding write activity. A denied query
    # in a grant or transfer sequence should not eclipse that stronger signal.
    changes = paths.recovery_risk | paths.outbound_path | paths.durable_access
    inventory = (
        current.read_only_inventory
        | current.storage_inventory
        | paths.inventory_probe
        | (current.denied.gt(0) & current.enumeration.gt(0))
    )
    paths["resource_probe"] = inventory & ~changes
    paths["sensitive_operation_path"] = changes | paths.resource_probe
    paths["capacity_or_recovery_risk"] = current.capacity_burst | paths.recovery_risk
    # Keep the original paths intact for artifacts through cloud-8.
    download = (
        current.inventory_then_read
        & current.mutation_share.lt(WRITE_DOMINANCE)
        & current.errors.eq(0)
    )
    paths["outbound_or_download"] = download | paths.outbound_path
    paths["isolated_probe"] = paths.resource_probe & ~current.capacity_burst & ~download
    paths["sensitive_activity_path"] = (
        paths.sensitive_operation_path | current.capacity_burst | download
    )
    # Pure permission and configuration checks may use Get APIs that
    # are absent from List/Describe inventory. Never mask stronger activity.
    checks_only = (
        current.privilege_inventory.eq(current.event_count)
        & current.object_change.eq(0)
        & ~paths.durable_access
        & ~paths.capacity_or_recovery_risk
        & ~paths.outbound_or_download
    )
    paths["enumeration_path"] = paths.isolated_probe | checks_only
    paths["audit_path"] = paths.sensitive_activity_path | checks_only
    # Keep the original signals for older artifacts. In a mixed workload,
    # require stronger evidence than one permission check or account update.
    no_objects = current.object_read.eq(0) & current.object_change.eq(0)
    paths["focused_access"] = paths.durable_access & (
        current.function_grants.gt(0)
        | current.schedule_change.gt(0)
        | current.image_change.gt(0)
        | current.user_setup.gt(0)
        | current.account_grants.gt(0)
        | current.access_changes.ge(2)
        | (no_objects & current.access_changes.gt(0))
    )
    paths["focused_enumeration"] = paths.enumeration_path & (
        (no_objects & current.mutation_share.eq(0))
        | current.denied.ge(2)
        | current.enumeration_ratio.ge(INVENTORY_DOMINANCE)
    )
    paths["focused_audit"] = (
        paths.focused_access
        | paths.focused_enumeration
        | paths.outbound_or_download
        | paths.capacity_or_recovery_risk
    )
    return paths


def _previous_totals(counts: pd.DataFrame) -> pd.DataFrame:
    """Sum [window_start - HISTORY, window_start) for sorted principal windows."""
    # Prefix differences avoid creating a separate rolling object per principal.
    # Searching both fields together also bounds every interval to one identity.
    index = counts.index
    if not index.is_monotonic_increasing or not index.is_unique:
        raise ValueError("History needs sorted, unique principal windows")
    times = index.get_level_values("window_start").to_numpy(dtype="datetime64[s]")
    keys = np.rec.fromarrays([index.codes[0], times], names=["principal", "start"])
    lower = keys.copy()
    lower.start -= pd.Timedelta(HISTORY).to_timedelta64().astype("timedelta64[s]")
    first = keys.searchsorted(lower)
    prefix = np.zeros((len(counts) + 1, len(counts.columns)), dtype=np.int64)
    np.cumsum(counts.to_numpy(dtype=np.int64), axis=0, out=prefix[1:])
    return pd.DataFrame(
        prefix[:-1] - prefix[first], index=index, columns=counts.columns
    )


def _history(
    data: pd.DataFrame, features: pd.DataFrame, *, isolated: bool
) -> pd.DataFrame:
    """Use only earlier completed windows for this principal in this file."""
    queries = (
        data.action.isin(RESOURCE_QUERIES).groupby([data[name] for name in KEYS]).sum()
    )
    counts = pd.DataFrame(
        {
            "prior_queries": queries,
            "query_windows": queries.gt(0),
            "prior_event_count": features.event_count,
            "prior_denied": features.denied,
            "prior_object_reads": features.object_read,
            "prior_object_changes": features.object_change,
        }
    )
    prior = counts.astype("int64") * 0 if isolated else _previous_totals(counts)
    recurring = (
        queries.eq(features.event_count)
        & prior.query_windows.ge(MIN_INVENTORY_WINDOWS)
        & prior.prior_queries.ge(MIN_INVENTORY_QUERIES)
    )
    broad = (
        queries.ge(2)
        & features.enumeration_breadth.ge(2)
        & features.enumeration_ratio.eq(1)
    )
    refused = features.denied.ge(2) & (
        features.enumeration.gt(0) | features.session.gt(0)
    )
    prior["resource_queries"] = queries
    storage = data.action.isin(STORAGE_QUERIES).groupby([data[k] for k in KEYS]).all()
    prior["storage_inventory"] = storage
    prior["read_only_inventory"] = features.enumeration.eq(features.event_count) & (
        queries.gt(0) | storage
    )
    prior["inventory_sweep"] = recurring | broad | refused
    prior["sensitive_activity"] = (
        prior.inventory_sweep
        | features.disruptive_changes.gt(0)
        | features.transfer_activity.gt(0)
        | features.access_changes.gt(0)
    )
    prior["focused_inventory"] = prior.inventory_sweep & (
        queries.eq(features.event_count)
        | (features.policy_read & queries.ge(2))
        | (features.denied_ratio.gt(0.5) & features.denied.ge(2))
    )
    prior["sensitive_operation"] = (
        prior.focused_inventory
        | features.destructive_activity
        | features.transfer_activity
        | features.access_without_cleanup
    )
    return prior.drop(columns="query_windows")


def _measure(data: pd.DataFrame, *, isolated: bool) -> pd.DataFrame:
    flags = {key: data.action.str.startswith(names) for key, names in ACTIONS.items()}
    flags.update(
        errors=data.error_code.notna(),
        denied=data.error_code.str.contains(
            "denied|unauthorized", case=False, na=False
        ),
        service_identity=data.identity_type.isin(["AWSService", "AssumedRole"]),
        iam_user=data.identity_type.eq("IAMUser").fillna(False),
    )
    groups = data.assign(**flags).groupby(KEYS)
    count = groups.size()
    features = groups[list(COUNTS)].sum()
    features["event_count"] = count
    features["span_seconds"] = (
        groups.timestamp.max() - groups.timestamp.min()
    ).dt.total_seconds()
    features["peak_per_minute"] = (
        data.groupby([*KEYS, data.timestamp.dt.floor("min")])
        .size()
        .groupby(level=[0, 1])
        .max()
    )
    features = features.join(groups[list(DISTINCT)].nunique().add_prefix("unique_"))
    features["data_transfer"] = features.resource_share + features.object_read.where(
        features.object_read >= BULK_OBJECT_COUNT, 0
    )
    features["storage_changes"] = (
        features.recovery_change
        + features.object_copy
        + features.object_change.where(features.object_change >= BULK_OBJECT_COUNT, 0)
    )
    ratios = features[list(COUNTS)].div(count, axis=0).add_suffix("_ratio")
    current = features.join(ratios).join(_behavior(data, features, flags))
    current = current.join(_history(data, current, isolated=isolated))
    current = current.join(_change_context(current))
    return current.join(_operation_paths(current))[FEATURE_COLUMNS].astype("float32")


def _labels(data: pd.DataFrame, column: str) -> pd.Series | None:
    if column not in data:
        return None
    labels = _text(data[column])
    if labels.isna().all():
        return None
    # Benign background cannot outvote an attack. Break equal counts by name.
    counts = (
        data.assign(truth=labels)
        .groupby([*KEYS, "truth"])
        .size()
        .rename("n")
        .reset_index()
    )
    counts.loc[counts.truth.eq("BENIGN"), "n"] = 0
    truth = (
        counts.sort_values(["n", "truth"], ascending=[False, True])
        .drop_duplicates(KEYS)
        .set_index(KEYS)
        .truth
    )
    complete = labels.notna().groupby([data[k] for k in KEYS]).all()
    return truth.reindex(complete.index).where(complete).reset_index(drop=True)


def build_features(df: pd.DataFrame, spec: LaneSpec) -> FeatureFrame:
    data = prepare_events(df)
    if data.event_id.dropna().duplicated().any():
        raise ValueError("Repeated event ID in cloud capture")
    return window_features(data, spec)


def window_features(
    data: pd.DataFrame, spec: LaneSpec, *, isolated: bool = False
) -> FeatureFrame:
    """Aggregate normalized events in the same order for training and scoring."""
    features = _measure(data, isolated=isolated)
    groups = data.groupby(KEYS)
    meta = (
        groups[["src_ip", "service"]]
        .first()
        .rename(columns={"src_ip": "ip", "service": "target_value"})
    )
    meta["event_count"] = groups.size()
    # Ambiguous IPs must not corroborate an unrelated event in another lane.
    meta["ip"] = meta.ip.where(features.unique_src_ip.eq(1))
    meta = meta.reset_index().rename(columns={"principal_name": "entity_value"})
    meta["entity_type"] = spec.entity["type"]
    meta["window_end"] = meta.window_start + pd.Timedelta(WINDOW)
    return FeatureFrame(
        X=features.reset_index(drop=True), meta=meta, y=_labels(data, spec.label_column)
    )
