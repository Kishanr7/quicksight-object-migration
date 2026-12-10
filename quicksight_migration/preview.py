"""Read-only target inventory preview for a reviewed migration plan."""

from botocore.exceptions import ClientError

from .sql import connection_comparisons, require_sql_readback
from .jobs import connect, quicksight_reader
from .model import Environment, MigrationError, SOURCE_PARAMETERS, sql_queries, identifier, planned_source_type, query_comparisons, source_destination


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
    sources = {item["DataSourceId"]: item["DataSourceParameters"]
               for item in overrides.get("DataSources", [])}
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
            if f"dataset/{parent}.json" not in bundled and "restore" not in plan:
                unknown.append(f"UNKNOWN {name}: refresh schedule {name} belongs to dataset {parent}, "
                               "which is not in this plan")
                continue
            params["DataSetId"] = identifier(prefix + parent, "target dataset ID")
            label = f"{kind}/{params['DataSetId']}/{asset_id}"
        planned = sources[asset_id] if field == "DataSourceId" else None
        assets.append((label, method, params, planned))
    return assets, unknown


def describe_target(client, target, method, params):
    try:
        return getattr(client, method)(AwsAccountId=target.account_id, **params)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return None


def preview_target(plan, *, require_complete=False):
    target = Environment.parse(plan["target"], "target")
    assets, unknown = target_assets(plan)
    if require_complete and unknown:
        raise MigrationError("; ".join(unknown))
    client = quicksight_reader(connect(target))
    require_sql_readback(client, plan)
    lines = []
    created = 0
    for label, method, params, planned in assets:
        response = describe_target(client, target, method, params)
        if response is None:
            created += 1
            lines.append(f"CREATE  {label}")
            continue
        lines.append(f"REPLACE {label}")
        tables = plan.get("sql_tables", plan.get("athena_tables", {})).get(params.get("DataSetId"))
        if method == "describe_data_set" and tables:
            archived = {q["data_source"] for q in tables.values()}
            known = {entry["DataSourceId"] for entry in plan["override_parameters"].get("DataSources", [])}
            relational = set(plan.get("sql_types", {})) | (archived - known)
            current = sql_queries(response["DataSet"], target, archived, dataset_id=params["DataSetId"],
                                  live=True, planned_ids=tables, relational_sources=relational,
                                  include_external="sql_tables" in plan)
            for _, comparison in query_comparisons(current, tables):
                lines.append(f"  query (current -> planned): {comparison}")
        if planned is not None:
            source_type = response["DataSource"]["Type"]
            source_id = params["DataSourceId"]
            if source_id in plan.get("sql_types", {}):
                override = next(item for item in plan["override_parameters"]["DataSources"]
                                if item["DataSourceId"] == source_id)
                for field, current, expected in connection_comparisons(plan["sql_types"][source_id], override, response["DataSource"]):
                    lines.append(f"  {field}: {current} -> {expected}")
                continue
            kind = planned_source_type(planned)
            mismatch = " (type mismatch)" if source_type != kind else ""
            lines.append(f"  type: {source_type} -> {kind}{mismatch}")
            current = response["DataSource"].get("DataSourceParameters", {}).get(SOURCE_PARAMETERS.get(source_type), {})
            destination = planned[SOURCE_PARAMETERS[kind]]
            field = "work group" if kind == "ATHENA" else "manifest"
            current_value = source_destination(source_type, current) if source_type in SOURCE_PARAMETERS else None
            if mismatch:
                field = "destination"
            lines.append(f"  {field}: {current_value or '(none)'} -> "
                         f"{source_destination(kind, destination)}")
            lines.append(f"  role: {current.get('RoleArn', '(none)')} -> {destination.get('RoleArn', '(unspecified)')}")
    lines.extend(unknown)
    lines.append(f"Target preview for {target.account_id}/{target.region}: "
                 f"{created} create, {len(assets) - created} replace, {len(unknown)} unknown")
    return "\n".join(lines), len(unknown)
