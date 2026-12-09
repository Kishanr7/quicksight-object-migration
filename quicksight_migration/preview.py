"""Read-only target inventory preview for a reviewed migration plan."""

from botocore.exceptions import ClientError

from .aws import connect, quicksight_reader
from .model import Environment, MigrationError, identifier


DESCRIBE = {
    "analysis": ("describe_analysis", "AnalysisId"),
    "dashboard": ("describe_dashboard", "DashboardId"),
    "dataset": ("describe_data_set", "DataSetId"),
    "datasource": ("describe_data_source", "DataSourceId"),
    "folder": ("describe_folder", "FolderId"),
    "refreshschedule": ("describe_refresh_schedule", "ScheduleId"),
    "theme": ("describe_theme", "ThemeId"),
    "topic": ("describe_topic", "TopicId"),
    "vpcconnection": ("describe_vpc_connection", "VPCConnectionId"),
}


def target_assets(plan):
    inventory = plan.get("planned_assets")
    if not isinstance(inventory, list) or not inventory:
        raise MigrationError("diff needs an asset inventory; regenerate the plan")
    overrides = plan["override_parameters"]
    prefix = overrides.get("ResourceIdOverrideConfiguration", {}).get("PrefixForAllResources", "")
    sources = {item["DataSourceId"]: item["DataSourceParameters"]["S3Parameters"]
               for item in overrides["DataSources"]}
    assets = []
    unknown = []
    bundled = set(inventory)
    for name in inventory:
        kind, _, filename = name.partition("/")
        operation = DESCRIBE.get(kind.lower())
        if not operation or not filename.endswith(".json"):
            unknown.append(f"UNKNOWN {name}: unknown asset type or format")
            continue
        method, field = operation
        asset_id = identifier(prefix + filename[:-5], "target asset ID")
        label = f"{kind}/{asset_id}"
        params = {field: asset_id}
        if field == "ScheduleId":
            parent = plan.get("refresh_schedule_datasets", {}).get(name)
            if not parent:
                recorded = name in plan.get("refresh_schedule_datasets", {})
                reason = "names no dataset" if recorded else "has no parent dataset recorded in this plan"
                unknown.append(f"UNKNOWN {name}: refresh schedule {name} {reason}")
                continue
            if f"dataset/{parent}.json" not in bundled:
                unknown.append(f"UNKNOWN {name}: refresh schedule {name} belongs to dataset {parent}, "
                               "which is not in this plan")
                continue
            params["DataSetId"] = identifier(prefix + parent, "target dataset ID")
            label = f"{kind}/{params['DataSetId']}/{asset_id}"
        planned = sources[asset_id] if field == "DataSourceId" else None
        assets.append((label, method, params, planned))
    return assets, unknown


def manifest(params):
    location = params.get("ManifestFileLocation")
    return f"s3://{location['Bucket']}/{location['Key']}" if location else "(none)"


def preview_target(plan, *, require_complete=False):
    target = Environment.parse(plan["target"], "target")
    assets, unknown = target_assets(plan)
    if require_complete and unknown:
        raise MigrationError("; ".join(unknown))
    client = quicksight_reader(connect(target))
    lines = []
    created = 0
    for label, method, params, planned in assets:
        try:
            response = getattr(client, method)(AwsAccountId=target.account_id, **params)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            created += 1
            lines.append(f"CREATE  {label}")
            continue
        lines.append(f"REPLACE {label}")
        if planned is not None:
            source_type = response["DataSource"]["Type"]
            mismatch = " (type mismatch)" if source_type != "S3" else ""
            lines.append(f"  type: {source_type} -> S3{mismatch}")
            current = response["DataSource"].get("DataSourceParameters", {}).get("S3Parameters", {})
            lines.append(f"  manifest: {manifest(current)} -> {manifest(planned)}")
            lines.append(f"  role: {current.get('RoleArn', '(none)')} -> {planned.get('RoleArn', '(unspecified)')}")
    lines.extend(unknown)
    lines.append(f"Target preview for {target.account_id}/{target.region}: "
                 f"{created} create, {len(assets) - created} replace, {len(unknown)} unknown")
    return "\n".join(lines), len(unknown)
