"""Configuration, export topology and immutable migration plans."""

import hashlib
import json
import re
import secrets
import time
from dataclasses import dataclass
from functools import lru_cache

from botocore.loaders import Loader
from botocore.regions import EndpointResolver

from .sql import SQL_ENGINES, SQL_PARAMETERS, sql_override
from .preflight import check_bundle, load_bundle, open_bundle, promotion_roots, references, unique_fields


BODY_LIMIT = 20 * 1024 * 1024
STAGED_LIMIT = 1024 * 1024 * 1024
ANALYSIS_RESOURCE_ACTIONS = {"quicksight:" + action for action in (
    "DescribeAnalysis", "QueryAnalysis", "UpdateAnalysis", "DeleteAnalysis", "RestoreAnalysis",
    "DescribeAnalysisPermissions", "UpdateAnalysisPermissions",
)}
PERMISSION_ASSETS = {
    "Analyses": ("analysis", "Analysis", "describe_analysis_permissions"),
    "Dashboards": ("dashboard", "Dashboard", "describe_dashboard_permissions"),
    "DataSets": ("dataset", "DataSet", "describe_data_set_permissions"),
    "DataSources": ("datasource", "DataSource", "describe_data_source_permissions"),
    "Themes": ("theme", "Theme", "describe_theme_permissions"),
}


class MigrationError(ValueError):
    """A migration cannot safely progress."""


class ExtraRestoreGrants(MigrationError):
    """Every verification failure was an extra grant on a restored asset."""


def read_json(path):
    with path.open(encoding="utf-8-sig") as stream:
        return json.load(stream, object_pairs_hook=unique_fields)


def object_fields(value, label, required, optional=()):
    if not isinstance(value, dict):
        raise MigrationError(f"{label} must be a JSON object")
    missing = set(required) - value.keys()
    extra = value.keys() - set(required) - set(optional)
    if missing or extra:
        raise MigrationError(f"{label}: missing fields {sorted(missing)}, unknown fields {sorted(extra)}")
    return value


def text(value, label):
    if not isinstance(value, str) or not value or value != value.strip():
        raise MigrationError(f"{label} must be a nonempty string without surrounding spaces")
    return value


def identifier(value, label):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,512}", value):
        raise MigrationError(f"{label} must be a QuickSight resource ID")
    return value


@lru_cache(maxsize=64)
def region_partition(region):
    # Use the installed SDK metadata without loading profiles or credentials during offline planning.
    return EndpointResolver(Loader().load_data("endpoints")).get_partition_for_region(region)


@dataclass(frozen=True)
class Environment:
    account_id: str
    region: str
    profile: str | None = None
    identity_region: str | None = None

    @classmethod
    def parse(cls, value, label):
        fields = object_fields(value, label, ("account_id", "region"), ("profile", "identity_region"))
        account_id = text(fields["account_id"], f"{label}.account_id")
        if not re.fullmatch(r"[0-9]{12}", account_id):
            raise MigrationError(f"{label}.account_id must contain 12 digits")
        region = text(fields["region"], f"{label}.region")
        if not re.fullmatch(r"[a-z0-9-]+", region):
            raise MigrationError(f"{label}.region must be an AWS region name")
        profile = text(fields["profile"], f"{label}.profile") if "profile" in fields else None
        identity_region = None
        if "identity_region" in fields:
            identity_region = text(fields["identity_region"], f"{label}.identity_region")
            if not re.fullmatch(r"[a-z0-9-]+", identity_region):
                raise MigrationError(f"{label}.identity_region must be an AWS region name")
        return cls(account_id, region, profile, identity_region)

    def key(self):
        return self.account_id, self.region

    @property
    def partition(self):
        return region_partition(self.region)

    @property
    def principal_region(self):
        """QuickSight users and groups live in the account's identity region."""
        return self.identity_region or self.region


def manifest_parts(location):
    location = text(location, "manifest")
    bucket, _, key = location.removeprefix("s3://").partition("/")
    if not location.startswith("s3://") or not bucket or not key:
        raise MigrationError("manifest must be an exact s3://bucket/key")
    # Characters allowed in any S3 bucket name, including legacy us-east-1 buckets.
    if not re.fullmatch(r"[A-Za-z0-9._-]{3,255}", bucket):
        raise MigrationError(f"manifest bucket is not a valid S3 bucket name: {bucket!r}")
    return bucket, key


SOURCE_PARAMETERS = {"S3": "S3Parameters", "ATHENA": "AthenaParameters"}


def planned_source_type(parameters):
    for kind, key in SOURCE_PARAMETERS.items():
        if set(parameters) == {key}:
            return kind
    raise MigrationError(f"data source parameters {sorted(parameters)} are not supported yet")


def source_destination(kind, params):
    if kind == "ATHENA":
        return params.get("WorkGroup")
    location = params.get("ManifestFileLocation") or {}
    if location.get("Bucket") and location.get("Key"):
        return f"s3://{location['Bucket']}/{location['Key']}"
    return None


def approval_mode(settings):
    mode = settings.get("approval", "signed")
    if mode not in ("signed", "none"):
        raise MigrationError('approval must be "signed" or "none"')
    return mode


ATHENA_SETTINGS = ("athena_databases", "athena_custom_sql", "athena_shared_databases")
DEFAULT_CATALOG = "AwsDataCatalog"


def allowed_athena_databases(config):
    values = config.get("athena_databases")
    if not isinstance(values, list) or not values:
        raise MigrationError("Athena bindings require a nonempty athena_databases list")
    allowed = set()
    for value in values:
        parts = text(value, "athena_databases entry").split(".")
        if len(parts) == 1:
            parts.insert(0, DEFAULT_CATALOG)
        if len(parts) != 2 or any(not part or part != part.strip() for part in parts):
            raise MigrationError("athena_databases entries must be database or catalog.database")
        allowed.add(tuple(part.casefold() for part in parts))
    if "athena_custom_sql" in config and config["athena_custom_sql"] != "reviewed":
        raise MigrationError('athena_custom_sql must be "reviewed"')
    if "athena_shared_databases" in config and type(config["athena_shared_databases"]) is not bool:
        raise MigrationError("athena_shared_databases must be a boolean")
    return allowed


def config_from(path):
    raw = read_json(path)
    athena_settings = {key for key in raw if key.startswith("athena_")} if isinstance(raw, dict) else set()
    config = object_fields(
        raw, "configuration", ("source", "target", "bindings"),
        ("dashboard_ids", "analysis_ids", "prefix", "override_permissions", "staging_bucket", "approval", "sql_custom_sql", *athena_settings),
    )
    approval_mode(config)
    source = Environment.parse(config["source"], "source")
    target = Environment.parse(config["target"], "target")
    prefix = config.get("prefix", "")
    if prefix:
        identifier(prefix, "prefix")
    elif prefix != "":
        raise MigrationError("prefix must be a string")
    if source.key() == target.key() and not prefix:
        raise MigrationError("same-account, same-region migrations require a target prefix")

    for kind in ("dashboard", "analysis"):
        field = kind + "_ids"
        ids = config.get(field, [])
        if not isinstance(ids, list):
            raise MigrationError(f"{field} must be a list")
        validated = [identifier(item, kind + " ID") for item in ids]
        if len(validated) != len(set(validated)):
            raise MigrationError(f"{field} contains duplicates")
    count = len(config.get("dashboard_ids", [])) + len(config.get("analysis_ids", []))
    if not 1 <= count <= 100:
        raise MigrationError("dashboard_ids and analysis_ids must contain 1 to 100 IDs in total")
    bindings = config["bindings"]
    if not isinstance(bindings, dict) or not bindings:
        raise MigrationError("bindings must map source data source IDs to target connection settings")
    for source_id, binding in bindings.items():
        identifier(source_id, "data source ID")
        label = f"binding {source_id}"
        if not isinstance(binding, dict):
            raise MigrationError(f"{label} must be a JSON object")
        kind = binding.get("type", "s3")
        if kind == "s3":
            fields = object_fields(binding, label, ("manifest",), ("type", "role_arn", "secret_arn"))
            manifest_parts(fields["manifest"])
        elif kind == "athena":
            fields = object_fields(binding, label, ("work_group",), ("type", "role_arn"))
            if not re.fullmatch(r"[a-zA-Z0-9._-]{1,128}", text(fields["work_group"], "work_group")):
                raise MigrationError(f"{label}: invalid Athena work_group name")
        elif kind in SQL_PARAMETERS:
            try:
                sql_override(source_id, binding, target)
            except ValueError as exc:
                raise MigrationError(f"{label}: {exc}") from exc
            continue
        else:
            raise MigrationError(f"{label}: type {kind!r} is not supported yet")
        for field, service in (("role_arn", "iam"), ("secret_arn", "secretsmanager")):
            if field in fields:
                role = text(fields[field], field).split(":", 5)
                if len(role) != 6 or role[:3] != ["arn", target.partition, service] or role[4] != target.account_id:
                    raise MigrationError(f"{field} for {source_id} must belong to the target account")
                if field == "role_arn" and (role[3] or not re.fullmatch(r"role/(?:[^/]+/)*[A-Za-z0-9_+=,.@-]+", role[5])):
                    raise MigrationError(f"{field} for {source_id} must be an IAM role ARN")
                if field == "secret_arn" and (not role[3] or not re.fullmatch(r"secret:[A-Za-z0-9/_+=.@-]+", role[5])):
                    raise MigrationError(f"{field} for {source_id} must be a Secrets Manager secret ARN")
    if "sql_custom_sql" in config and (config["sql_custom_sql"] != "reviewed" or
            not any(b.get("type") in SQL_PARAMETERS for b in bindings.values())):
        raise MigrationError('sql_custom_sql requires a SQL binding and the value "reviewed"')
    if any(binding.get("type") == "athena" for binding in bindings.values()):
        unknown = athena_settings.difference(ATHENA_SETTINGS)
        if unknown:
            raise MigrationError(f"configuration: unknown fields {sorted(unknown)}")
        allowed_athena_databases(config)
    elif athena_settings:
        raise MigrationError("athena_* settings require at least one Athena binding")
    if "override_permissions" in config and not isinstance(config["override_permissions"], dict):
        raise MigrationError("override_permissions must use AWS OverridePermissions JSON")
    if "staging_bucket" in config:
        bucket = text(config["staging_bucket"], "staging_bucket")
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", bucket):
            raise MigrationError("staging_bucket must be an S3 bucket name")
    return config


def resource_id(arn, kind, environment):
    if not isinstance(arn, str):
        raise MigrationError(f"expected a QuickSight {kind} ARN")
    parts = arn.split(":", 5)
    if len(parts) != 6 or parts[:2] != ["arn", environment.partition] or parts[2:5] != [
        "quicksight", environment.region, environment.account_id
    ]:
        raise MigrationError(f"{kind} ARN does not belong to {environment.account_id}/{environment.region}")
    resource_kind, _, name = parts[5].partition("/")
    if resource_kind != kind:
        raise MigrationError(f"expected a QuickSight {kind} ARN")
    return identifier(name, f"{kind} ID")


def dataset_links(dataset, environment, *, live=False):
    dataset_key, source_key = ("DataSetArn", "DataSourceArn") if live else ("dataSetArn", "dataSourceArn")
    parents = set(references(dataset, dataset_key))
    rls_key = "RowLevelPermissionDataSet" if live else "rowLevelPermissionDataSet"
    rls = dataset.get(rls_key)
    if rls:
        parents.add(rls.get("Arn" if live else "arn"))
    return (
        {resource_id(arn, "dataset", environment) for arn in parents},
        {resource_id(arn, "datasource", environment) for arn in references(dataset, source_key)},
    )


def sql_queries(dataset, environment, sources, *, dataset_id, live=False, prefix="", planned_ids=(),
                relational_sources=(), include_external=False):
    """Index query definitions by physical table ID so swaps and duplicates remain visible."""
    def field(name):
        return name[0].upper() + name[1:] if live else name

    queries = {}
    physical_map = dataset.get(field("physicalTableMap"), {})
    if not isinstance(physical_map, dict):
        raise MigrationError(f"dataset {dataset_id}: physical table map must be an object")
    for table_id, physical in sorted(physical_map.items()):
        context = f"dataset {dataset_id}, physical table {table_id}"
        if not isinstance(physical, dict) or sum(value is not None for value in physical.values()) != 1:
            raise MigrationError(f"{context}: expected exactly one physical table definition")
        for shape, table in physical.items():
            if table is None:
                continue
            if not isinstance(table, dict):
                raise MigrationError(f"{context}: {shape} must be an object")
            if shape not in (field("relationalTable"), field("customSql")):
                for arn in references(table, field("dataSourceArn")):
                    linked_source = resource_id(arn, "datasource", environment)
                    if linked_source in sources:
                        engine = "SQL" if linked_source in relational_sources else "Athena"
                        raise MigrationError(f"dataset {dataset_id}, physical table {table_id}: unsupported {engine} query shape {shape}")
                continue
            source = resource_id(table.get(field("dataSourceArn")), "datasource", environment)
            if not include_external and source not in sources and table_id not in planned_ids:
                continue
            relational = source in relational_sources or (include_external and source not in sources)
            engine = "SQL" if relational else "Athena"
            query = {"data_source": prefix + source}
            if shape == field("customSql"):
                sql = table.get(field("sqlQuery"))
                if not isinstance(sql, str) or not sql.strip():
                    raise MigrationError(f"{context}: {engine} custom SQL (sqlQuery) is missing or invalid")
                query["custom_sql_sha256"] = hashlib.sha256(sql.encode("utf-8")).hexdigest()
            else:
                for key, attribute, label in (("catalog", "catalog", "Athena catalog"),
                                              ("database", "schema", "Athena database (schema)"),
                                              ("table", "name", "Athena table name")):
                    value = table.get(field(attribute), DEFAULT_CATALOG if key == "catalog" and not relational else None)
                    if value is None and relational and key in {"catalog", "database"}:
                        continue
                    if value is None:
                        raise MigrationError(f"{context}: {label.replace('Athena', engine)} is missing")
                    query[key] = text(value, f"{context}: {label}")
            queries[table_id] = query
    return queries


def query_label(query, *, short=False):
    if query is None:
        return "(none)"
    if "custom_sql_sha256" in query:
        digest = query["custom_sql_sha256"]
        return "custom SQL " + (digest[:12] if short else digest)
    return ".".join(query[key] for key in ("catalog", "database", "table") if key in query)


def query_comparisons(actual, planned):
    def describe(query):
        return f"{query_label(query)} [{query['data_source']}]" if query else "(none)"

    for table_id in sorted(actual.keys() | planned.keys()):
        current, expected = actual.get(table_id), planned.get(table_id)
        yield current == expected, f"{table_id}: {describe(current)} -> {describe(expected)}"


def walk_paths(dataset_ids, links):
    """Return dataset paths ending in every reachable data source."""
    paths = set()

    def visit(dataset_id, ancestors):
        if dataset_id in ancestors:
            raise MigrationError(f"cyclic dataset reference at {dataset_id}")
        path = (*ancestors, dataset_id)
        parents, sources = links(dataset_id)
        if not parents and not sources:
            raise MigrationError(f"dataset path {' -> '.join(path)} has no data source")
        paths.update((*path, source_id) for source_id in sources)
        for parent_id in sorted(parents):
            visit(parent_id, path)

    for dataset_id in sorted(set(dataset_ids)):
        visit(dataset_id, ())
    return sorted(paths)


def bundle_digest(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def plan_digest(payload):
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    return hashlib.sha256(encoded).hexdigest()


def sorted_grants(grants, name):
    if not isinstance(grants, list):
        raise MigrationError(f"{name}: permissions must be a list")
    result = []
    for grant in grants:
        object_fields(grant, f"{name} grant", ["principal", "actions"])
        actions = grant["actions"]
        if not isinstance(actions, list) or not actions:
            raise MigrationError(f"{name}: grant actions must be a nonempty list")
        result.append({"principal": text(grant["principal"], "principal"),
                       "actions": sorted(text(action, "action") for action in actions)})
    return sorted(result, key=lambda grant: (grant["principal"], grant["actions"]))


def inspect_bundle_inventory(bundle, selected_datasets, *, local_prefix="", schedule_parents=None, restore_permissions=None):
    """Reject unreviewed datasets and embedded permissions in any bundle asset."""
    inventory = []
    dataset_entries = set()
    with open_bundle(bundle) as archive:
        for member in archive.infolist():
            if member.is_dir():
                continue
            name = member.filename
            if not name.endswith(".json") or any(ord(char) < 32 for char in name):
                raise MigrationError("bundle contains a file outside the QuickSight JSON inventory")
            if name.count("/") > 1:
                raise MigrationError(
                    f"bundle contains a nested file {name}; expected QuickSight JSON files named <type>/<id>.json"
                )
            kind = name.partition("/")[0]
            if kind.lower() in {"analysis", "dashboard", "dataset", "datasource"} and kind != kind.lower():
                raise MigrationError(f"{name}: expected {kind.lower()}/<id>.json")
            if name.startswith("dataset/"):
                dataset_entries.add(name.removeprefix("dataset/").removesuffix(".json"))
            with archive.open(member) as stream:
                asset = json.load(stream, object_pairs_hook=unique_fields)
            if not isinstance(asset, dict):
                raise MigrationError(f"{name} must contain a JSON object")
            sharing = asset.get("linkSharingConfiguration", {})
            if not isinstance(sharing, dict):
                raise MigrationError(f"{name} has invalid linkSharingConfiguration")
            if restore_permissions is not None:
                restore_permissions[name] = {
                    "permissions": sorted_grants(asset.get("permissions", []), name),
                    "link_sharing": sorted_grants(sharing.get("permissions", []), name),
                }
            elif asset.get("permissions") or sharing.get("permissions"):
                raise MigrationError(f"{name} includes source permissions; re-export without permissions")
            if schedule_parents is not None and name.partition("/")[0].lower() == "refreshschedule":
                parent = asset.get("dataSetId")
                if not parent and isinstance(asset.get("dataSetArn"), str):
                    parent = asset["dataSetArn"].split(":dataset/")[-1]
                schedule_parents[name] = parent if isinstance(parent, str) and parent else None
            inventory.append(name)
    if len(inventory) != len(set(inventory)):
        raise MigrationError("bundle contains duplicate resource files")
    if local_prefix:
        names = set(inventory)
        for name in inventory:
            kind, separator, filename = name.partition("/")
            if separator and f"{kind}/{local_prefix}{filename}" in names:
                raise MigrationError(f"target ID for {name} collides with a source asset")
    unrelated = dataset_entries - set(selected_datasets)
    if unrelated:
        raise MigrationError("bundle contains unrelated datasets: " + ", ".join(sorted(unrelated)))
    return sorted(inventory)


def permission_grants(value, target, *, kind=None):
    entry = object_fields(value, "permissions", ("Principals", "Actions"))
    principals, actions = entry["Principals"], entry["Actions"]
    if not isinstance(principals, list) or not 1 <= len(principals) <= 64:
        raise MigrationError("Permissions.Principals must contain 1 to 64 target QuickSight ARNs")
    if not isinstance(actions, list) or not 1 <= len(actions) <= 20 or not all(
        isinstance(action, str) and re.fullmatch(r"quicksight:[A-Za-z][A-Za-z0-9]*", action)
        for action in actions
    ):
        raise MigrationError("Permissions.Actions must contain 1 to 20 explicit QuickSight actions")
    if kind == "analysis" and set(actions) - ANALYSIS_RESOURCE_ACTIONS:
        raise MigrationError("analysis permission rule contains actions that cannot be granted on an analysis")
    for principal in principals:
        parts = principal.split(":", 5) if isinstance(principal, str) else []
        if (len(parts) != 6 or parts[:2] != ["arn", target.partition]
                or parts[2:5] != ["quicksight", target.principal_region, target.account_id]
                or not re.fullmatch(r"(?:user|group)/[^/]+/.+|namespace/[^/]+", parts[5])
                or "*" in principal):
            raise MigrationError(
                f"permission principals must be QuickSight ARNs in {target.account_id}/{target.principal_region}"
                + ("" if target.identity_region else "; set target.identity_region if users live in another region")
            )
    return {(principal, action) for principal in principals for action in actions}


def check_permission_rule_count(group, entries):
    if group == "Analyses":
        if not isinstance(entries, list) or len(entries) != 1:
            raise MigrationError("override_permissions.Analyses must contain exactly one rule")
    elif not isinstance(entries, list) or not 1 <= len(entries) <= 2:
        raise MigrationError(f"override_permissions.{group} must contain 1 or 2 rules")


def permission_rules(plan, target):
    """Resolve reviewed permissions to the exact imported resources they affect."""
    overrides = plan.get("override_permissions")
    if overrides is None:
        return {}
    object_fields(overrides, "override_permissions", (), PERMISSION_ASSETS)
    if not overrides:
        raise MigrationError("override_permissions is empty; omit it to preserve existing grants")
    if "planned_assets" not in plan:
        raise MigrationError("generate a new plan to check permission overrides against its bundle inventory")
    prefix = plan["override_parameters"].get("ResourceIdOverrideConfiguration", {}).get("PrefixForAllResources", "")
    rules = {}
    for group, entries in overrides.items():
        kind, stem, _ = PERMISSION_ASSETS[group]
        id_field = f"{stem}Ids"
        valid_ids = {
            prefix + name.removeprefix(f"{kind}/").removesuffix(".json")
            for name in plan["planned_assets"] if name.startswith(f"{kind}/")
        }
        check_permission_rule_count(group, entries)
        for entry in entries:
            optional = ("Permissions", "LinkSharingConfiguration") if group == "Dashboards" else ("Permissions",)
            object_fields(entry, f"override_permissions.{group} rule", (id_field,), optional)
            ids = entry[id_field]
            if not isinstance(ids, list) or not 1 <= len(ids) <= 50 or any(not isinstance(item, str) for item in ids):
                raise MigrationError(f"{id_field} must contain 1 to 50 target IDs")
            selected = valid_ids if ids == ["*"] else set(ids)
            if not selected or not selected <= valid_ids:
                raise MigrationError(f"{id_field} must target bundled assets using destination IDs, including any prefix")
            expected = {}
            if "Permissions" in entry:
                expected["Permissions"] = permission_grants(entry["Permissions"], target, kind=kind)
            if "LinkSharingConfiguration" in entry:
                link = object_fields(entry["LinkSharingConfiguration"], "LinkSharingConfiguration", (), ("Permissions",))
                expected["LinkSharingConfiguration"] = (
                    permission_grants(link["Permissions"], target) if "Permissions" in link else set()
                )
            if not expected:
                raise MigrationError(f"{group} rule must specify permissions")
            for asset_id in selected:
                scopes = rules.setdefault((group, asset_id), {})
                if scopes.keys() & expected.keys():
                    raise MigrationError(f"overlapping permission rules for {kind} {asset_id}")
                scopes.update(expected)
    return rules


def build_plan(bundle, config):
    source = Environment.parse(config["source"], "source")
    target = Environment.parse(config["target"], "target")
    prefix = config.get("prefix", "")
    size = bundle.stat().st_size
    if not size or size > STAGED_LIMIT:
        raise MigrationError("bundle size falls outside the AWS import limits")
    if size > BODY_LIMIT and "staging_bucket" not in config:
        raise MigrationError("bundles over 20 MiB require a target-account staging_bucket")
    digest = bundle_digest(bundle)
    assets = load_bundle(bundle)
    if set(assets["dashboard"]) != set(config.get("dashboard_ids", [])):
        raise MigrationError("bundle dashboards must exactly match dashboard_ids")
    if set(assets["analysis"]) != set(config.get("analysis_ids", [])):
        raise MigrationError("bundle analyses must exactly match analysis_ids")
    if set(assets["datasource"]) != set(config["bindings"]):
        raise MigrationError("bindings must exactly match the bundle's data source IDs")
    for kind in ("dashboard", "analysis", "dataset", "datasource"):
        for asset_id in assets[kind]:
            identifier(prefix + asset_id, f"target {kind} ID")
    overrides = {}
    api_entries = []
    sql_types = {}
    for source_id, binding in sorted(config["bindings"].items()):
        kind = assets["datasource"][source_id].get("type")
        if binding.get("type") in SQL_PARAMETERS:
            if kind not in SQL_ENGINES:
                raise MigrationError(f"binding {source_id} must match bundle data source type {kind}")
            try:
                entry = sql_override(prefix + source_id, binding, target, kind)
            except ValueError as exc:
                raise MigrationError(str(exc)) from exc
            if assets["datasource"][source_id].get("vpcConnectionProperties") and "VpcConnectionProperties" not in entry:
                raise MigrationError(f"binding {source_id} requires an explicit target VPC connection")
            sql_types[prefix + source_id] = kind
            api_entries.append(entry)
            overrides[source_id] = entry["DataSourceParameters"]
            continue
        if kind in SQL_ENGINES:
            raise MigrationError(f"binding {source_id} must match bundle data source type {kind}")
        if kind not in SOURCE_PARAMETERS:
            raise MigrationError(f"data source {source_id}: type {kind!r} is not supported yet")
        if binding.get("type", "s3") != kind.lower():
            raise MigrationError(f"binding {source_id} must match bundle data source type {kind}")
        if kind == "ATHENA":
            connection = {"WorkGroup": binding["work_group"]}
        else:
            bucket, key = manifest_parts(binding["manifest"])
            connection = {"ManifestFileLocation": {"Bucket": bucket, "Key": key}}
        if "role_arn" in binding:
            connection["RoleArn"] = binding["role_arn"]
        params = {SOURCE_PARAMETERS[kind]: connection}
        entry = {"DataSourceId": prefix + source_id, "DataSourceParameters": params}
        if "secret_arn" in binding:
            entry["Credentials"] = {"SecretArn": binding["secret_arn"]}
        api_entries.append(entry)
        overrides[source_id] = params
    if len(api_entries) > 50:
        raise MigrationError("AWS allows up to 50 data source overrides per import")
    _, findings = check_bundle(
        assets, overrides, {b["manifest"] for b in config["bindings"].values() if "manifest" in b},
        {b["work_group"] for b in config["bindings"].values() if "work_group" in b},
    )
    if findings:
        raise MigrationError("preflight failed: " + "; ".join(findings))

    seen_datasets = set()

    def links(dataset_id):
        dataset = assets["dataset"].get(dataset_id)
        if dataset is None:
            raise MigrationError(f"dataset {dataset_id} is missing from the bundle")
        seen_datasets.add(dataset_id)
        return dataset_links(dataset, source)

    expected = {}
    seen_sources = set()
    for kind, asset_id, root in promotion_roots(assets):
        paths = walk_paths(
            [resource_id(arn, "dataset", source) for arn in references(root, "dataSetArn")], links
        )
        if not paths:
            raise MigrationError(f"{kind} {asset_id} has no data source binding to verify")
        seen_sources.update(path[-1] for path in paths)
        bindings = []
        for path in paths:
            binding = config["bindings"][path[-1]]
            expected_binding = {"path": [prefix + node_id for node_id in path]}
            if prefix + path[-1] in sql_types:
                expected_binding["type"] = sql_types[prefix + path[-1]].lower()
            elif binding.get("type") == "athena":
                expected_binding.update(type="athena", work_group=binding["work_group"])
            else:
                expected_binding["manifest"] = binding["manifest"]
            bindings.append(expected_binding)
        expected[("analysis/" if kind == "analysis" else "") + prefix + asset_id] = bindings
    if seen_sources != set(config["bindings"]):
        roots = "dashboard and analysis" if assets["analysis"] else "dashboard"
        raise MigrationError(f"bundle contains data sources outside the selected {roots} paths")
    athena_sources = {key for key, binding in config["bindings"].items() if binding.get("type") == "athena"}
    athena_tables = {}
    sql_tables = {}
    relational = {key for key, b in config["bindings"].items() if b.get("type") in SQL_PARAMETERS}
    if athena_sources or relational:
        allowed = allowed_athena_databases(config) if athena_sources else set()
        for dataset_id in sorted(seen_datasets):
            dataset = assets["dataset"][dataset_id]
            queries = sql_queries(dataset, source, athena_sources | relational, dataset_id=dataset_id,
                                  prefix=prefix, relational_sources=relational)
            if queries and relational:
                sql_tables[prefix + dataset_id] = queries
            _, linked = dataset_links(dataset, source)
            if {q["data_source"] for q in queries.values()} != {prefix + key for key in linked & (athena_sources | relational)}:
                engine = "SQL" if linked & relational else "Athena"
                raise MigrationError(f"dataset {dataset_id}: unrecognized {engine} physical table format")
            for query in queries.values():
                if query["data_source"] in sql_types:
                    if "custom_sql_sha256" in query and config.get("sql_custom_sql") != "reviewed":
                        raise MigrationError(f'dataset {dataset_id} requires sql_custom_sql: "reviewed"')
                    continue
                if "custom_sql_sha256" in query:
                    if config.get("athena_custom_sql") != "reviewed":
                        raise MigrationError(f'dataset {dataset_id} requires athena_custom_sql: "reviewed"')
                    if source.key() == target.key() and not config.get("athena_shared_databases"):
                        raise MigrationError(f"dataset {dataset_id}: custom SQL in the same account and region "
                                             "queries the source databases; set athena_shared_databases: true")
                    continue
                database = (query["catalog"], query["database"])
                if tuple(part.casefold() for part in database) not in allowed:
                    raise MigrationError(f"dataset {dataset_id}: database {'.'.join(database)} is not allowed")
                if source.key() == target.key() and not config.get("athena_shared_databases"):
                    raise MigrationError(f"dataset {dataset_id}: sharing source database {'.'.join(database)} "
                                         "requires athena_shared_databases: true")
            legacy = {k: q for k, q in queries.items() if q["data_source"] not in sql_types}
            if legacy:
                athena_tables[prefix + dataset_id] = legacy
    schedule_parents = {}
    inventory = inspect_bundle_inventory(
        bundle, seen_datasets, local_prefix=prefix if source.key() == target.key() else "",
        schedule_parents=schedule_parents,
    )
    params = {"DataSources": api_entries}
    if prefix:
        params["ResourceIdOverrideConfiguration"] = {"PrefixForAllResources": prefix}
    if bundle_digest(bundle) != digest:
        raise MigrationError("bundle changed while planning")
    payload = {
        "schema_version": 1,
        "approval": approval_mode(config),
        "created_at": int(time.time()),
        "nonce": secrets.token_hex(16),
        "source": config["source"],
        "target": config["target"],
        "bundle_sha256": digest,
        "override_parameters": params,
        "expected_bindings": expected,
        "planned_assets": inventory,
    }
    if assets["analysis"]:
        payload["analysis_ids"] = sorted(prefix + key for key in assets["analysis"])
    if sql_types:
        if any(path.split("/")[0].lower() == "vpcconnection" for path in inventory):
            raise MigrationError("SQL promotions require existing target VPC connections; remove bundled VPC assets")
        payload.update(sql_types=sql_types, sql_tables=sql_tables)
        if "sql_custom_sql" in config:
            payload["sql_custom_sql"] = config["sql_custom_sql"]
    if athena_sources:
        payload["athena_tables"] = athena_tables
        payload.update({key: config[key] for key in ATHENA_SETTINGS if key in config})
    if schedule_parents:
        payload["refresh_schedule_datasets"] = schedule_parents
    for key in ("override_permissions", "staging_bucket"):
        if key in config:
            payload[key] = config[key]
    permission_rules(payload, target)
    return {**payload, "plan_id": plan_digest(payload)}


def check_analysis_inventory(plan, inventory):
    prefix = plan["override_parameters"].get("ResourceIdOverrideConfiguration", {}).get("PrefixForAllResources", "")
    ids = sorted(prefix + path[len("analysis/"):-5] for path in inventory if path.startswith("analysis/") and path.endswith(".json"))
    if "restore" in plan:
        reviewed = sorted(plan["restore"].get("analysis_datasets", {}))
    else:
        reviewed = []
        for key, bindings in plan["expected_bindings"].items():
            if key.startswith("analysis/"):
                if not bindings:
                    raise MigrationError(f"{key} has no reviewed dataset paths; regenerate the plan")
                reviewed.append(key.removeprefix("analysis/"))
        reviewed.sort()
    if ids != plan.get("analysis_ids", []) or ids != reviewed:
        raise MigrationError("analysis inventory differs from the reviewed analyses; regenerate the plan")


def load_plan(path):
    plan = read_json(path)
    if not isinstance(plan, dict):
        raise MigrationError("plan must be a JSON object")
    payload = {key: value for key, value in plan.items() if key != "plan_id"}
    if payload.get("schema_version") != 1 or plan.get("plan_id") != plan_digest(payload):
        raise MigrationError("plan is unsupported or changed after creation; generate it again")
    required = {"schema_version", "created_at", "source", "target", "bundle_sha256",
                "override_parameters", "expected_bindings"}
    optional = {"override_permissions", "staging_bucket", "nonce", "planned_assets", "approval", "refresh_schedule_datasets",
                "athena_tables", "sql_tables", "sql_types", "sql_custom_sql", "restore", "analysis_ids", *ATHENA_SETTINGS}
    extra = payload.keys() - required - optional
    if extra:
        raise MigrationError(f"plan contains unknown fields {sorted(extra)} from a different version; "
                             "regenerate the plan with the version used for apply")
    object_fields(payload, "plan", required, optional)
    approval_mode(plan)
    check_analysis_inventory(plan, plan.get("planned_assets", []))
    if "sql_tables" in plan:
        athena_ids = {entry["DataSourceId"] for entry in plan["override_parameters"].get("DataSources", [])
                      if "AthenaParameters" in entry["DataSourceParameters"]}
        legacy = {}
        for dataset, tables in plan["sql_tables"].items():
            subset = {key: query for key, query in tables.items() if query["data_source"] in athena_ids}
            if subset:
                legacy[dataset] = subset
        if legacy != plan.get("athena_tables", {}):
            raise MigrationError("inconsistent Athena and SQL query records; regenerate the plan")
    for bindings in plan["expected_bindings"].values():
        for binding in bindings:
            if binding.get("type", "").upper() in SQL_ENGINES:
                dataset, source = binding["path"][-2:]
                queries = [q for q in plan.get("sql_tables", {}).get(dataset, {}).values() if q["data_source"] == source]
                if not queries or plan.get("sql_types", {}).get(source) != binding["type"].upper():
                    raise MigrationError("regenerate the SQL plan to review its connection and queries")
                if any("custom_sql_sha256" in q for q in queries) and plan.get("sql_custom_sql") != "reviewed":
                    raise MigrationError('SQL custom queries require sql_custom_sql: "reviewed"')
            if binding.get("type") == "athena":
                dataset, source = binding["path"][-2:]
                queries = plan.get("athena_tables", {}).get(dataset, {})
                if not any(q["data_source"] == source for q in queries.values()) or not plan.get("athena_databases"):
                    raise MigrationError("regenerate the Athena plan with athena_databases to review its queries")
    return plan
