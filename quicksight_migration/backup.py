"""Snapshot replaced target assets and plan a same-target restore."""
import json
import os
import secrets
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from zipfile import BadZipFile

from .sql import SQL_ENGINES, archived_sql_override, connection_comparisons
from .jobs import export_assets, live_permissions, private_opener
from .model import (
    BODY_LIMIT, PERMISSION_ASSETS, Environment, ExtraRestoreGrants, MigrationError, SOURCE_PARAMETERS, approval_mode, sql_queries,
    bundle_digest, dataset_links, inspect_bundle_inventory, object_fields, plan_digest,
    read_json, resource_id, source_destination, planned_source_type, text,
)
from .preflight import load_bundle, manifest_location, promotion_roots, references
from .preview import describe_target, target_assets


def asset_arn(response, label, target):
    kind, name = label.split("/", 1)
    arn = response.get("Arn")
    if arn is None:
        arn = next((item["Arn"] for item in response.values()
                    if isinstance(item, dict) and "Arn" in item), None)
    path = f"{kind}/{name}"
    if kind.lower() == "refreshschedule":
        parent, schedule = name.split("/")
        path = f"dataset/{parent}/refresh-schedule/{schedule}"
    parts = arn.split(":", 5) if isinstance(arn, str) else []
    if (len(parts) != 6 or parts[:2] != ["arn", target.partition] or parts[2:5] != ["quicksight", target.region, target.account_id]
            or parts[5].split("/", 1)[0].lower() != path.split("/", 1)[0].lower()
            or parts[5].partition("/")[2] != path.partition("/")[2]):
        raise MigrationError(f"{label}: target returned an unexpected asset ARN")
    return arn


def backup_target(directory, plan, target, client, reader, timeout, interval):
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    archive = directory / (plan["plan_id"] + ".backup.qs")
    sidecar = archive.with_suffix(".json")
    previous = None
    if os.path.lexists(archive) or os.path.lexists(sidecar):
        try:
            if not archive.is_file() or not sidecar.is_file():
                raise ValueError("incomplete backup")
            previous = read_json(sidecar)
            if (previous["plan_id"] != plan["plan_id"] or previous["target"] != plan["target"]
                    or previous.get("staging_bucket") != plan.get("staging_bucket")):
                raise ValueError("different plan or target")
            if (not isinstance(previous["exported_assets"], dict)
                    or not isinstance(previous["left_in_place"], list)
                    or not all(isinstance(label, str) for label in previous["left_in_place"])):
                raise ValueError("invalid backup inventory")
            reviewed = restore_payload(archive, previous, target, plan)
            taken = datetime.fromtimestamp(previous["exported_at"], timezone.utc).isoformat()
        except (OSError, ValueError, KeyError, TypeError, OverflowError, BadZipFile) as exc:
            raise MigrationError(f"backup {archive} exists but does not match this plan; "
                                 "move it aside or use another --backup directory") from exc
    assets, unknown = target_assets(plan)
    if unknown:
        raise MigrationError("; ".join(unknown))
    found, created, versions = {}, [], {}
    analyses = {}
    sql_connections = {}
    for label, method, params, _ in assets:
        response = describe_target(reader, target, method, params)
        if response is None:
            created.append(label)
            continue
        found[label] = asset_arn(response, label, target)
        if method == "describe_data_source" and response["DataSource"].get("Type") in SQL_ENGINES:
            data = response["DataSource"]
            sql_connections[label] = {
                "secret_arn": data.get("SecretArn"),
                "vpc_connection_arn": data.get("VpcConnectionProperties", {}).get("VpcConnectionArn"),
            }
        if method == "describe_analysis":
            analyses[label] = response["Analysis"]
        if method == "describe_dashboard":
            versions[label] = response["Dashboard"]["Version"]["VersionNumber"]
    if previous is not None:
        if (found != previous["exported_assets"] or sorted(created) != sorted(previous["left_in_place"])
                or versions != previous["dashboard_versions"]
                or ("sql_connections" in previous and sql_connections != previous["sql_connections"])):
            raise MigrationError("target changed since the backup; use another --backup directory")
        check_snapshot(reader, target, analyses, previous, reviewed)
        print(f"Reusing backup {archive} sha256 {previous['bundle_sha256']} (taken {taken})", flush=True)
        return
    if not found:
        print("No existing target assets to back up", flush=True)
        return
    if len(found) > 100:
        raise MigrationError("backup exceeds the AWS limit of 100 assets per export")
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        candidate = Path(tmp) / archive.name
        export_assets(client, reader, target, list(found.values()), candidate, timeout, interval, backup=True)
        digest = bundle_digest(candidate)
        metadata = {"plan_id": plan["plan_id"], "target": plan["target"], "bundle_sha256": digest,
                    "exported_assets": found, "exported_at": int(time.time()), "dashboard_versions": versions,
                    "left_in_place": created, "sql_connections": sql_connections}
        if "staging_bucket" in plan:
            metadata["staging_bucket"] = plan["staging_bucket"]
        # Check that this artifact can produce a restore plan before starting the forward import.
        reviewed = restore_payload(candidate, metadata, target, {"target": plan["target"]})
        for label, version in versions.items():
            dashboard_id = label.split("/", 1)[1]
            latest = reader.describe_dashboard(AwsAccountId=target.account_id, DashboardId=dashboard_id)
            if asset_arn(latest, label, target) != found[label] or latest["Dashboard"]["Version"]["VersionNumber"] != version:
                raise MigrationError(f"{label}: published version changed during backup; retry with a fresh backup")
        if analyses:
            metadata["analysis_updated_at"] = {}
            for label, asset in list(analyses.items()):
                stamp = asset.get("LastUpdatedTime")
                if stamp is None:
                    raise MigrationError(f"{label}: cannot establish last update time for backup")
                metadata["analysis_updated_at"][label] = stamp.isoformat()
                analyses[label] = reader.describe_analysis(AwsAccountId=target.account_id,
                                                           AnalysisId=label.split("/", 1)[1])["Analysis"]
        check_snapshot(reader, target, analyses, metadata, reviewed)
        manifest = Path(tmp) / sidecar.name
        with open(manifest, "x", encoding="utf-8", opener=private_opener) as stream:
            json.dump(metadata, stream, indent=2, sort_keys=True)
        os.link(candidate, archive)
        os.link(manifest, sidecar)
    print(f"Backup {archive} sha256 {digest}", flush=True)


def check_snapshot(reader, target, analyses, metadata, reviewed):
    for label, asset in analyses.items():
        asset_id = label.split("/", 1)[1]
        stamp = asset.get("LastUpdatedTime")
        datasets = {resource_id(arn, "dataset", target) for arn in asset["DataSetArns"]}
        if (asset_arn({"Analysis": asset}, label, target) != metadata["exported_assets"][label]
                or stamp is None or stamp.isoformat() != metadata.get("analysis_updated_at", {}).get(label)
                or sorted(datasets) != reviewed["restore"]["analysis_datasets"][asset_id]):
            raise MigrationError(f"{label}: target analysis differs from its backup; use another --backup directory")
        check_analysis_dependencies(asset_id, asset, reviewed["restore"])
    roots = set(analyses) | set(metadata["dashboard_versions"])
    grants = reviewed["restore"]["permissions"]
    verify_restore_grants(reader, target, {label: grants[label] for label in roots}, False)


def check_analysis_dependencies(asset_id, analysis, restore):
    theme = restore.get("analysis_themes", {}).get(asset_id)
    topics = restore.get("analysis_topics", {}).get(asset_id, [])
    if analysis.get("ThemeArn") != theme or set(analysis.get("TopicArns", [])) != set(topics):
        raise MigrationError(f"analysis {asset_id}: theme or topics differ from backup")


def backed_up_binding(source_id, source, target=None, recorded=None):
    kind = source.get("type")
    try:
        if kind in SQL_ENGINES:
            return archived_sql_override(source_id, source, target, recorded)
        if kind not in SOURCE_PARAMETERS:
            raise ValueError(f"unsupported type {kind!r}")
        field = SOURCE_PARAMETERS[kind]
        native = field[0].lower() + field[1:]
        outer = object_fields(source.get("dataSourceParameters"), source_id, [native])
        key = "workGroup" if kind == "ATHENA" else "manifestFileLocation"
        values = object_fields(outer[native], native, [key], ["roleArn"])
        if kind == "ATHENA":
            connection = {"WorkGroup": text(values[key], "workGroup")}
        else:
            manifest_location(source, None)
            loc = values[key]
            connection = {"ManifestFileLocation": {"Bucket": loc["bucket"], "Key": loc["key"]}}
        if "roleArn" in values:
            connection["RoleArn"] = text(values["roleArn"], "roleArn")
        entry = {"DataSourceId": source_id, "DataSourceParameters": {field: connection}}
        if source.get("credentials"):
            creds = object_fields(source["credentials"], "credentials", ["secretArn"])
            if kind != "S3":
                raise ValueError("secret ARN bindings are supported only for S3")
            entry["Credentials"] = {"SecretArn": text(creds["secretArn"], "secretArn")}
    except ValueError as exc:
        raise MigrationError(f"cannot restore binding for data source {source_id}: {exc}") from exc
    return entry


def restore_payload(bundle, metadata, target, config):
    if Environment.parse(metadata["target"], "backup target").key() != target.key():
        raise MigrationError("backup target differs from configured target")
    if bundle_digest(bundle) != metadata["bundle_sha256"]:
        raise MigrationError("backup sha256 differs from the recorded export")
    assets = load_bundle(bundle, require_dashboard=False)
    parents = {}
    grants = {}
    inventory = inspect_bundle_inventory(bundle, assets["dataset"], schedule_parents=parents, restore_permissions=grants)
    sql_types = {k: v["type"] for k, v in assets["datasource"].items() if v.get("type") in SQL_ENGINES}
    connections = {}
    if "sql_connections" in metadata:
        connections = object_fields(metadata["sql_connections"], "sql_connections", [f"datasource/{k}" for k in sql_types])
        for label, values in connections.items():
            object_fields(values, label, ["secret_arn", "vpc_connection_arn"])
            for field, value in values.items():
                if value is not None:
                    text(value, f"{label} {field}")
    bindings = [backed_up_binding(key, source, target, connections.get(f"datasource/{key}"))
                for key, source in sorted(assets["datasource"].items())]
    restore = {"forward_plan_id": metadata["plan_id"], "left_in_place": metadata["left_in_place"],
               "exported_assets": metadata["exported_assets"], "dashboard_versions": metadata["dashboard_versions"],
               "dashboard_datasets": {}, "dataset_links": {}}
    if connections:
        # Sign and apply rederive the restore overrides from the bundle and these reviewed observations.
        restore["sql_connections"] = connections
    for kind, key, asset in promotion_roots(assets):
        restore.setdefault(kind + "_datasets", {})[key] = sorted({
            resource_id(arn, "dataset", target) for arn in references(asset, "dataSetArn")
        })
    for key, analysis in assets["analysis"].items():
        if analysis.get("themeArn"):
            if not isinstance(analysis["themeArn"], str):
                raise MigrationError(f"analysis {key}: invalid themeArn in backup")
            restore.setdefault("analysis_themes", {})[key] = analysis["themeArn"]
        topics = analysis.get("topicArns", [])
        if not isinstance(topics, list) or not all(isinstance(topic, str) for topic in topics):
            raise MigrationError(f"analysis {key}: invalid topicArns in backup")
        topic_arns = set(topics) | set(references(analysis, "topicArn"))
        if topic_arns:
            for arn in topic_arns:
                resource_id(arn, "topic", target)
            restore.setdefault("analysis_topics", {})[key] = sorted(topic_arns)
    tables = {}
    athena = {key for key, source in assets["datasource"].items() if source.get("type") == "ATHENA"}
    for key, dataset in assets["dataset"].items():
        restore["dataset_links"][key] = [sorted(group) for group in dataset_links(dataset, target)]
        queries = sql_queries(dataset, target, athena | sql_types.keys(), dataset_id=key, relational_sources=sql_types, include_external=True)
        if queries:
            tables[key] = queries
    payload = {"schema_version": 1, "created_at": int(time.time()), "nonce": secrets.token_hex(16),
               "approval": approval_mode(config), "source": config["target"], "target": config["target"],
               "bundle_sha256": metadata["bundle_sha256"], "planned_assets": inventory,
               "override_parameters": {"DataSources": bindings} if bindings else {},
               "expected_bindings": {}, "restore": restore}
    if assets["analysis"]:
        payload["analysis_ids"] = sorted(assets["analysis"])
    if sql_types or any(q["data_source"] not in athena for refs in tables.values() for q in refs.values()):
        payload["sql_tables"] = tables
    if sql_types:
        payload["sql_types"] = sql_types
    if athena and tables:
        legacy = {k: {table: q for table, q in refs.items() if q["data_source"] in athena} for k, refs in tables.items()}
        legacy = {k: refs for k, refs in legacy.items() if refs}
        if legacy:
            payload["athena_tables"] = legacy
    if parents:
        payload["refresh_schedule_datasets"] = parents
    if bundle.stat().st_size > BODY_LIMIT:
        if not metadata.get("staging_bucket"):
            raise MigrationError("large backup requires a target staging_bucket in the forward plan")
        payload["staging_bucket"] = metadata["staging_bucket"]
    entries, unknown = target_assets(payload)
    if unknown or {label for label, *_ in entries} != set(metadata["exported_assets"]):
        raise MigrationError("backup inventory differs from exported assets")
    restore["permissions"] = {}
    for label, *_ in entries:
        kind, _, resource = label.partition("/")
        asset_id = resource.rsplit("/", 1)[-1]
        scopes = grants[f"{kind}/{asset_id}.json"]
        if (scopes["permissions"] and kind.lower() not in PERMISSION_READERS
                or scopes["link_sharing"] and kind.lower() != "dashboard"):
            raise MigrationError(f"{label}: cannot verify embedded permissions")
        restore["permissions"][label] = scopes
    for label, arn in metadata["exported_assets"].items():
        asset_arn({"Arn": arn}, label, target)
    return payload


def restore_plan(bundle, config_path):
    if not bundle.name.endswith(".backup.qs"):
        raise MigrationError("expected a .backup.qs file with a matching .backup.json")
    metadata = read_json(bundle.with_suffix(".json"))
    if bundle.name != metadata["plan_id"] + ".backup.qs":
        raise MigrationError("backup filename differs from recorded plan ID")
    config = read_json(config_path)
    Environment.parse(config["source"], "source")
    target = Environment.parse(config["target"], "target")
    payload = restore_payload(bundle, metadata, target, config)
    return {**payload, "plan_id": plan_digest(payload)}


def validate_restore(bundle, plan):
    target = Environment.parse(plan["target"], "target")
    restore = plan["restore"]
    metadata = {**restore, "plan_id": restore["forward_plan_id"], "target": plan["target"],
                "bundle_sha256": plan["bundle_sha256"], "staging_bucket": plan.get("staging_bucket")}
    derived = restore_payload(bundle, metadata, target, plan)
    for key in (set(derived) | set(plan)) - {"created_at", "nonce", "plan_id"}:
        if derived.get(key) != plan.get(key):
            raise MigrationError(f"restore plan {key} differs from backup")


PERMISSION_READERS = {kind: (stem, operation) for kind, stem, operation in PERMISSION_ASSETS.values()}
PERMISSION_READERS.update({
    "folder": ("Folder", "describe_folder_permissions"),
    "topic": ("Topic", "describe_topic_permissions"),
})


def verify_restore_grants(client, target, permissions, allow_extra):
    missing = []
    extra = []
    for label, scopes in sorted(permissions.items()):
        kind, _, asset_id = label.partition("/")
        kind = kind.lower()
        if kind not in PERMISSION_READERS:
            continue
        stem, operation = PERMISSION_READERS[kind]
        actual = live_permissions(client, target, kind, stem, operation, asset_id)
        for scope, api_scope in (("permissions", "Permissions"), ("link_sharing", "LinkSharingConfiguration")):
            expected = {(grant["principal"], action) for grant in scopes[scope] for action in grant["actions"]}
            for principal, action in sorted(expected - actual[api_scope]):
                missing.append(f"{label} {scope}: missing restored grant {principal} {action}")
            for principal, action in sorted(actual[api_scope] - expected):
                message = f"{label} {scope}: extra grant not in backup: {principal} {action}"
                if allow_extra:
                    print(f"WARNING: {message}", file=sys.stderr)
                else:
                    extra.append(message)
    if missing or extra:
        error = MigrationError if missing else ExtraRestoreGrants
        raise error("permission verification failed: " + "; ".join(missing + extra))


def verify_restore(client, target, plan, refresh_inputs, *, allow_extra_grants=False):
    entries, unknown = target_assets(plan)
    if unknown:
        raise MigrationError("; ".join(unknown))
    restore = plan["restore"]
    if set(restore.get("permissions", {})) != {label for label, *_ in entries}:
        raise MigrationError("regenerate the restore plan to review its grants")
    overrides = {item["DataSourceId"]: item for item in plan["override_parameters"].get("DataSources", [])}
    for label, method, params, binding in entries:
        response = describe_target(client, target, method, params)
        if response is None or asset_arn(response, label, target) != restore["exported_assets"][label]:
            raise MigrationError(f"restore verification failed for {label}")
        if method == "describe_data_source":
            source = response["DataSource"]
            source_id = params["DataSourceId"]
            override = overrides[source_id]
            if source_id in plan.get("sql_types", {}):
                comparisons = connection_comparisons(plan["sql_types"][source_id], override, source)
                if (source.get("Status") not in {"CREATION_SUCCESSFUL", "UPDATE_SUCCESSFUL"}
                        or any(actual != wanted for _, actual, wanted in comparisons)):
                    raise MigrationError(f"{label}: restored SQL binding differs from backup")
                continue
            secret = override.get("Credentials", {}).get("SecretArn")
            if secret and source.get("SecretArn") != secret:
                raise MigrationError(f"{label}: restored secret ARN differs from backup")
            kind = planned_source_type(binding)
            field = SOURCE_PARAMETERS[kind]
            planned = binding[field]
            current = source.get("DataSourceParameters", {}).get(field, {})
            if (source.get("Status") not in {"CREATION_SUCCESSFUL", "UPDATE_SUCCESSFUL"}
                    or kind != source.get("Type") or source_destination(kind, current) != source_destination(kind, planned)
                    or "RoleArn" in planned and current.get("RoleArn") != planned["RoleArn"]):
                raise MigrationError(f"{label}: restored data source binding differs from backup")
        elif method in ("describe_dashboard", "describe_analysis"):
            kind = label.split("/", 1)[0]
            version = response["Analysis"] if kind == "analysis" else response["Dashboard"]["Version"]
            if kind == "analysis":
                check_analysis_dependencies(params["AnalysisId"], version, restore)
            datasets = sorted({resource_id(arn, "dataset", target) for arn in version["DataSetArns"]})
            if (datasets != restore[kind + "_datasets"][params[kind.title() + "Id"]] or version.get("Errors")
                    or version.get("Status") not in {"CREATION_SUCCESSFUL", "UPDATE_SUCCESSFUL"}):
                raise MigrationError(f"{label}: restored {kind} is unhealthy or its datasets differ")
        elif method == "describe_data_set":
            data = response["DataSet"]
            key = params["DataSetId"]
            parents, sources = dataset_links(data, target, live=True)
            if [sorted(parents), sorted(sources)] != restore["dataset_links"][key]:
                raise MigrationError(f"{label}: restored dataset dependencies differ")
            tables = plan.get("sql_tables", plan.get("athena_tables", {})).get(key, {})
            known = {entry["DataSourceId"] for entry in plan["override_parameters"].get("DataSources", [])}
            archived = {q["data_source"] for q in tables.values()}
            relational = set(plan.get("sql_types", {})) | (archived - known)
            if tables and sql_queries(data, target, archived, dataset_id=key, live=True, planned_ids=tables,
                                      relational_sources=relational, include_external=True) != tables:
                raise MigrationError(f"{label}: restored SQL queries differ")
            if refresh_inputs is not None:
                refresh_inputs[key] = (data.get("ImportMode"), parents)
    verify_restore_grants(client, target, restore["permissions"], allow_extra_grants)
    return len(entries)
