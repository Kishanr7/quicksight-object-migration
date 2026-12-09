"""Execute QuickSight asset bundle jobs and verify published bindings."""

import base64
import hashlib
import os
import re
import ssl
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from .sql import connection_comparisons, require_sql_readback
from .refresh import refresh_datasets
from .preflight import load_bundle, promotion_roots, references

from .approval import (
    MAX_APPROVAL_AGE, approval_claims, check_approval_window, key_region, sign_approval,
    validate_approval, verify_signature,
)
from .model import (
    BODY_LIMIT, STAGED_LIMIT, PERMISSION_ASSETS, Environment, ExtraRestoreGrants, MigrationError, approval_mode, bundle_digest, dataset_links,
    check_analysis_inventory, inspect_bundle_inventory, permission_rules, plan_digest, resource_id, walk_paths,
    SOURCE_PARAMETERS, sql_queries, planned_source_type, query_comparisons, source_destination,
)


ACTIVE = {"QUEUED_FOR_IMMEDIATE_EXECUTION", "IN_PROGRESS", "FAILED_ROLLBACK_IN_PROGRESS"}
MAX_PLAN_AGE = 13 * 24 * 60 * 60


def connect(environment):
    session = boto3.Session(profile_name=environment.profile, region_name=environment.region)
    sts = https_client(session, "sts")
    if sts.get_caller_identity()["Account"] != environment.account_id:
        raise MigrationError(f"AWS credentials do not belong to account {environment.account_id}")
    return session


def https_client(session, service, **kwargs):
    client = session.client(service, **kwargs)
    if urllib.parse.urlsplit(client.meta.endpoint_url).scheme != "https":
        raise MigrationError(f"{service} must use an HTTPS endpoint")
    return client


def quicksight(session):
    # Reconcile writes with Describe rather than blindly retrying Start.
    return https_client(session, "quicksight", config=Config(retries={"total_max_attempts": 1}))


def quicksight_reader(session):
    # Describe calls are read-only, so retry throttling and transient faults.
    return https_client(session, "quicksight", config=Config(retries={"mode": "standard", "total_max_attempts": 8}))


def job_errors(response, limit=5):
    """Summarise a failed job's errors, including the text AWS returned."""
    entries = [entry for entry in response.get("Errors") or [] if isinstance(entry, dict)]
    details = []
    for entry in entries[:limit]:
        detail = str(entry.get("Type") or "unspecified")
        if entry.get("Arn"):
            detail += f" on {entry['Arn']}"
        if entry.get("Message"):
            detail += f": {str(entry['Message'])[:300]}"
        details.append(detail)
    if len(entries) > limit:
        details.append(f"{len(entries) - limit} more")
    return details


def wait_for_job(describe, job_id, timeout, interval):
    deadline = time.monotonic() + timeout
    while True:
        try:
            response = describe()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in {
                "ResourceNotFoundException", "ThrottlingException", "TooManyRequestsException",
                "InternalFailureException",
            }:
                raise
        else:
            status = response.get("JobStatus")
            if status == "SUCCESSFUL":
                return response
            if status not in ACTIVE:
                details = job_errors(response)
                detail = f" ({'; '.join(details)})" if details else ""
                raise MigrationError(f"job {job_id} ended with {status}{detail}")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise MigrationError(f"timed out waiting for job {job_id}")
        time.sleep(min(interval, remaining))


class HTTPSOnlyRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme != "https":
            raise MigrationError("bundle download refused a redirect to a non-HTTPS endpoint")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def open_bundle_url(url):
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), HTTPSOnlyRedirect())
    return opener.open(url, timeout=60)


def private_opener(path, flags):
    return os.open(path, flags, 0o600)


def download_bundle(url, output, *, backup=False):
    if not isinstance(url, str) or urllib.parse.urlsplit(url).scheme != "https":
        raise MigrationError("AWS did not return an HTTPS bundle download URL")
    if output.exists():
        raise MigrationError(f"output already exists: {output}")
    with tempfile.TemporaryDirectory(dir=output.parent) as directory:
        candidate = Path(directory) / "export.qs"
        try:
            with open_bundle_url(url) as response, open(candidate, "xb", opener=private_opener) as stream:
                total = 0
                for chunk in iter(lambda: response.read(1024 * 1024), b""):
                    total += len(chunk)
                    if total > STAGED_LIMIT:
                        raise MigrationError("export exceeds the 1 GiB import limit")
                    stream.write(chunk)
        except (urllib.error.URLError, TimeoutError) as exc:
            raise MigrationError("bundle download failed; resume the export to refresh the URL") from exc
        load_bundle(candidate, require_dashboard=not backup)
        os.link(candidate, output)


def export_bundle(config, output, timeout, interval, job_id=None):
    if output.exists():
        raise MigrationError(f"output already exists: {output}")
    # Check the destination before starting a job that is only useful if it can be saved.
    if not output.parent.is_dir():
        raise MigrationError(f"output directory does not exist: {output.parent}")
    source = Environment.parse(config["source"], "source")
    session = connect(source)
    client = quicksight(session)
    reader = quicksight_reader(session)
    partition = session.get_partition_for_region(source.region)
    arns = [
        f"arn:{partition}:quicksight:{source.region}:{source.account_id}:{kind}/{asset_id}"
        for kind in ("dashboard", "analysis") for asset_id in config.get(kind + "_ids", [])
    ]
    export_assets(client, reader, source, arns, output, timeout, interval, job_id=job_id)


def export_assets(client, reader, source, arns, output, timeout, interval, *, job_id=None, backup=False):
    if job_id is None:
        job_id = "qsm-export-" + uuid.uuid4().hex
        print(f"Export job {job_id}", flush=True)
        client.start_asset_bundle_export_job(
            AwsAccountId=source.account_id,
            AssetBundleExportJobId=job_id,
            ResourceArns=arns,
            IncludeAllDependencies=not backup,
            IncludePermissions=backup,
            ExportFormat="QUICKSIGHT_JSON",
        )
    result = wait_for_job(
        lambda: reader.describe_asset_bundle_export_job(
            AwsAccountId=source.account_id, AssetBundleExportJobId=job_id
        ),
        job_id, timeout, interval,
    )
    if (set(result.get("ResourceArns", ())) != set(arns)
            or result.get("IncludeAllDependencies") != (not backup)
            or result.get("IncludePermissions", False) != backup
            or result.get("ExportFormat") != "QUICKSIGHT_JSON"):
        raise MigrationError(f"export job {job_id} does not match the requested asset export")
    download_bundle(result.get("DownloadUrl"), output, backup=backup)


def import_source(bundle, plan, session, target):
    size = bundle.stat().st_size
    if not size or size > STAGED_LIMIT:
        raise MigrationError("bundle size falls outside the AWS import limits")
    if size <= BODY_LIMIT:
        body = bundle.read_bytes()
        if len(body) > BODY_LIMIT or hashlib.sha256(body).hexdigest() != plan["bundle_sha256"]:
            raise MigrationError("bundle changed after planning")
        return {"Body": body}
    bucket = plan.get("staging_bucket")
    if not bucket:
        raise MigrationError("bundles over 20 MiB require a target-account staging_bucket")
    key = f"qs-migrate/{plan['bundle_sha256']}.qs"
    checksum = base64.b64encode(bytes.fromhex(plan["bundle_sha256"])).decode("ascii")
    s3 = https_client(session, "s3")
    request = {"Bucket": bucket, "Key": key, "ExpectedBucketOwner": target.account_id}
    try:
        with bundle.open("rb") as stream:
            s3.put_object(
                **request, Body=stream, ContentLength=size, IfNoneMatch="*",
                ChecksumSHA256=checksum, ContentType="application/zip",
            )
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in {"PreconditionFailed", "412"}:
            raise
        head = s3.head_object(**request, ChecksumMode="ENABLED")
        if head.get("ChecksumSHA256") != checksum or head.get("ContentLength") != size:
            raise MigrationError("existing staged bundle does not match the plan") from exc
    return {"S3Uri": f"s3://{bucket}/{key}"}


def check_plan_window(plan, now):
    age = now - plan["created_at"]
    if not -60 <= age < MAX_PLAN_AGE:
        raise MigrationError("plan timestamp is outside the safe import window; generate a fresh plan")


def check_plan_bundle(bundle, plan, now):
    check_plan_window(plan, now)
    if bundle_digest(bundle) != plan["bundle_sha256"]:
        raise MigrationError("bundle changed after planning")
    if "restore" in plan:
        from .backup import validate_restore
        validate_restore(bundle, plan)
        return
    prefix = plan["override_parameters"].get("ResourceIdOverrideConfiguration", {}).get(
        "PrefixForAllResources", ""
    )
    same_environment = Environment.parse(plan["source"], "source").key() == Environment.parse(
        plan["target"], "target"
    ).key()
    inventory = inspect_bundle_inventory(bundle, {
        dataset_id.removeprefix(prefix)
        for bindings in plan["expected_bindings"].values()
        for binding in bindings
        for dataset_id in binding["path"][:-1]
    }, local_prefix=prefix if same_environment else "")
    check_analysis_inventory(plan, inventory)
    if "planned_assets" in plan and sorted(plan["planned_assets"]) != inventory:
        raise MigrationError("reviewed asset inventory differs from the bundle; regenerate the plan")

    assets = load_bundle(bundle)
    source = Environment.parse(plan["source"], "source")
    reviewed = plan["expected_bindings"]
    found = set()
    links = {}

    def archived_links(dataset_id):
        if dataset_id not in links:
            links[dataset_id] = dataset_links(assets["dataset"][dataset_id], source)
        return links[dataset_id]

    for kind, asset_id, asset in promotion_roots(assets):
        key = ("analysis/" if kind == "analysis" else "") + prefix + asset_id
        found.add(key)
        roots = [resource_id(arn, "dataset", source) for arn in references(asset, "dataSetArn")]
        paths = walk_paths(roots, archived_links)
        archived = {tuple(prefix + node for node in path) for path in paths}
        bindings = reviewed.get(key, [])
        if not bindings or len(bindings) != len(archived) or archived != {tuple(b["path"]) for b in bindings}:
            raise MigrationError(f"{kind} {asset_id}: reviewed dataset paths differ from the bundle")
    if found != reviewed.keys():
        raise MigrationError("reviewed dashboard or analysis is missing from the bundle")


def sign_plan(bundle, plan, key_arn, profile, validity):
    region = key_region(key_arn)
    if type(validity) is not int or not 1 <= validity <= MAX_APPROVAL_AGE:
        raise MigrationError("approval validity must be between 1 and 86400 seconds")
    now = int(time.time())
    check_plan_bundle(bundle, plan, now)
    permission_rules(plan, Environment.parse(plan["target"], "target"))
    expires = min(now + validity, plan["created_at"] + MAX_PLAN_AGE)
    claims = approval_claims(plan, key_arn, now, expires)
    session = boto3.Session(profile_name=profile, region_name=region)
    return sign_approval(https_client(session, "kms"), claims)


def check_unsigned_runner(account_id):
    require_signed = os.environ.get("QS_MIGRATE_REQUIRE_SIGNED", "0")
    if require_signed == "1":
        raise MigrationError("QS_MIGRATE_REQUIRE_SIGNED=1 forbids --unsigned-plan-id")
    if require_signed != "0":
        raise MigrationError("QS_MIGRATE_REQUIRE_SIGNED must be 0 or 1")
    value = os.environ.get("QS_MIGRATE_UNSIGNED_ACCOUNTS")
    if value is None:
        return
    accounts = [account.strip() for account in value.split(",")]
    if any(not re.fullmatch(r"[0-9]{12}", account) for account in accounts):
        raise MigrationError("QS_MIGRATE_UNSIGNED_ACCOUNTS must list comma-separated 12-digit account IDs")
    if account_id not in accounts:
        raise MigrationError(f"target account {account_id} is outside QS_MIGRATE_UNSIGNED_ACCOUNTS")


def check_grant_option(plan, allow_extra_grants):
    if allow_extra_grants and "restore" not in plan:
        raise MigrationError("--allow-extra-grants applies only to restore plans")


def apply_plan(bundle, plan, timeout, interval, *, approval=None, trusted_key=None, unsigned_plan_id=None,
               backup=None, allow_extra_grants=False, plan_path="<plan>"):
    check_grant_option(plan, allow_extra_grants)
    policy = os.environ.get("QS_MIGRATE_REQUIRE_BACKUP", "0")
    if policy not in {"0", "1"}:
        raise MigrationError("QS_MIGRATE_REQUIRE_BACKUP must be 0 or 1")
    if policy == "1" and backup is None:
        raise MigrationError("QS_MIGRATE_REQUIRE_BACKUP=1 requires --backup DIR")
    check_plan_bundle(bundle, plan, int(time.time()))
    mode = approval_mode(plan)
    claims = None
    if unsigned_plan_id is None:
        if approval is None or trusted_key is None:
            raise MigrationError("signed apply requires --approval and --trusted-key-arn")
        claims, signature = validate_approval(approval, plan, trusted_key)
    else:
        if mode != "none" or approval is not None or trusted_key is not None:
            raise MigrationError('--unsigned-plan-id requires approval "none" and no signing arguments')
        payload = {k: v for k, v in plan.items() if k != "plan_id"}
        if unsigned_plan_id != plan["plan_id"] or unsigned_plan_id != plan_digest(payload):
            raise MigrationError("unsigned plan ID differs from the reviewed plan")
    target = Environment.parse(plan["target"], "target")
    permissions = permission_rules(plan, target)
    if claims is None:
        check_unsigned_runner(target.account_id)
        print(f"WARNING: applying plan {unsigned_plan_id} without signed approval", file=sys.stderr, flush=True)
    session = connect(target)
    if claims is not None:
        kms = https_client(session, "kms", region_name=key_region(trusted_key))
        verify_signature(kms, claims, signature)
    client = quicksight(session)
    reader = quicksight_reader(session)
    require_sql_readback(reader, plan)
    job_id = "qsm-" + plan["plan_id"]
    request = {"AwsAccountId": target.account_id, "AssetBundleImportJobId": job_id}
    print(f"Import job {job_id} in {target.account_id}/{target.region}", flush=True)
    try:
        reader.describe_asset_bundle_import_job(**request)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        if backup is not None:
            from .backup import backup_target
            if claims is not None:
                check_approval_window(claims)
            backup_target(backup, plan, target, client, reader, timeout, interval)
        try:
            overrides = {"OverridePermissions": plan["override_permissions"]} if "override_permissions" in plan else {}
            if claims is not None:
                check_approval_window(claims)
            check_plan_window(plan, int(time.time()))
            source = import_source(bundle, plan, session, target)
            if claims is not None:
                check_approval_window(claims)
            check_plan_window(plan, int(time.time()))
            client.start_asset_bundle_import_job(
                **request, AssetBundleImportSource=source,
                OverrideParameters=plan["override_parameters"], FailureAction="ROLLBACK", **overrides,
            )
        except ClientError as start_error:
            if start_error.response["Error"]["Code"] not in {"ResourceExistsException", "ConflictException"}:
                raise
    wait_for_job(lambda: reader.describe_asset_bundle_import_job(**request), job_id, timeout, interval)
    try:
        return verify_deployment(reader, target, plan, permissions, allow_extra_grants=allow_extra_grants)
    except (ValueError, ClientError, BotoCoreError, KeyError, TypeError, OSError) as exc:
        if "restore" not in plan:
            raise
        hint = f'qs-migrate verify --plan "{plan_path}"'
        if isinstance(exc, ExtraRestoreGrants):
            hint += " --allow-extra-grants"
        raise MigrationError(f"restore import completed, but verification failed: {exc}; "
                             f"inspect the target, then rerun {hint}") from exc


def verify_bindings(client, target, expected, *, roles=None, secrets=None, athena_tables=None, sql_overrides=None, refresh_inputs=None):
    account = {"AwsAccountId": target.account_id}
    datasets = {}
    sources = {}
    failures = []
    checked = 0

    def links(dataset_id):
        if dataset_id not in datasets:
            data = client.describe_data_set(**account, DataSetId=dataset_id)["DataSet"]
            if resource_id(data["Arn"], "dataset", target) != dataset_id:
                raise MigrationError(f"AWS returned an unexpected dataset for {dataset_id}")
            if athena_tables and dataset_id in athena_tables:
                planned = athena_tables[dataset_id]
                current = sql_queries(data, target, {q["data_source"] for q in planned.values()},
                                      dataset_id=dataset_id, live=True, planned_ids=planned,
                                      relational_sources=sql_overrides or {}, include_external=bool(sql_overrides))
                for matches, difference in query_comparisons(current, planned):
                    if not matches:
                        engine = "SQL" if sql_overrides else "Athena"
                        failures.append(f"dataset {dataset_id} {engine} query differs (current -> planned): {difference}")
            datasets[dataset_id] = dataset_links(data, target, live=True)
            if refresh_inputs is not None:
                parents, _ = datasets[dataset_id]
                refresh_inputs[dataset_id] = (data.get("ImportMode"), parents)
        return datasets[dataset_id]

    for key, bindings in sorted(expected.items()):
        if key.startswith("analysis/"):
            kind, asset_id = key.split("/", 1)
            asset = client.describe_analysis(**account, AnalysisId=asset_id)["Analysis"]
            version = asset
        else:
            kind, asset_id = "dashboard", key
            asset = client.describe_dashboard(**account, DashboardId=asset_id)["Dashboard"]
            version = asset["Version"]
        if resource_id(asset["Arn"], kind, target) != asset_id:
            raise MigrationError(f"AWS returned an unexpected {kind} for {asset_id}")
        if version.get("Errors") or version.get("Status") not in {"CREATION_SUCCESSFUL", "UPDATE_SUCCESSFUL"}:
            reason = "analysis is not healthy" if kind == "analysis" else "published version is not healthy"
            failures.append(f"{kind} {asset_id}: {reason}")
            continue
        actual_paths = set(walk_paths(
            [resource_id(arn, "dataset", target) for arn in version["DataSetArns"]], links
        ))
        expected_paths = {tuple(binding["path"]): binding for binding in bindings}
        for path in sorted(actual_paths - expected_paths.keys()):
            failures.append(f"{kind} {asset_id}: unexpected binding {' -> '.join(path)}")
        for path, binding in sorted(expected_paths.items()):
            label = f"{kind} {asset_id} -> {' -> '.join(path)}"
            if path not in actual_paths:
                failures.append(f"{label}: planned binding is missing")
                continue
            source_id = path[-1]
            if source_id not in sources:
                data = client.describe_data_source(**account, DataSourceId=source_id)["DataSource"]
                if resource_id(data["Arn"], "datasource", target) != source_id:
                    raise MigrationError(f"AWS returned an unexpected data source for {source_id}")
                if data.get("Status") not in {"CREATION_SUCCESSFUL", "UPDATE_SUCCESSFUL"}:
                    raise MigrationError(f"data source {source_id} is not healthy")
                sources[source_id] = data
            data = sources[source_id]
            engine = binding.get("type", "s3").upper()
            if data.get("Type") != engine:
                failures.append(f"{label}: expected type {engine}, found {data.get('Type')}")
                continue
            if sql_overrides and source_id in sql_overrides:
                for field, actual, wanted in connection_comparisons(engine, sql_overrides[source_id], data):
                    if actual != wanted:
                        failures.append(f"{label}: {field} expected {wanted}, found {actual}")
                checked += 1
                continue
            params = data.get("DataSourceParameters", {}).get(SOURCE_PARAMETERS[engine], {})
            if roles and source_id in roles and params.get("RoleArn") != roles[source_id]:
                raise MigrationError(f"{label}: {engine} access role differs from the plan")
            if secrets and source_id in secrets and data.get("SecretArn") != secrets[source_id]:
                failures.append(f"{label}: secret ARN differs from the plan")
            actual = source_destination(engine, params)
            destination = binding["work_group"] if engine == "ATHENA" else binding["manifest"]
            if actual != destination:
                failures.append(f"{label}: expected {destination}, found {actual or '(none)'}")
            else:
                checked += 1
    if failures or not checked:
        raise MigrationError("verification failed: " + "; ".join(failures or ["no checked bindings"]))
    return checked


def live_permissions(client, target, kind, stem, operation, asset_id):
    request = {"AwsAccountId": target.account_id, f"{stem}Id": asset_id}
    grants = {"Permissions": set(), "LinkSharingConfiguration": set()}
    while True:
        response = getattr(client, operation)(**request)
        arn_key = "Arn" if kind == "folder" else f"{stem}Arn"
        if resource_id(response[arn_key], kind, target) != asset_id:
            raise MigrationError(f"AWS returned unexpected permissions for {kind} {asset_id}")
        for scope, actual in grants.items():
            parent = response.get(scope, {}) if scope == "LinkSharingConfiguration" else response
            actual.update((grant["Principal"], action)
                          for grant in parent.get("Permissions", []) for action in grant["Actions"])
        if not response.get("NextToken"):
            return grants
        request["NextToken"] = response["NextToken"]


def verify_permissions(client, target, rules):
    failures = []
    for (group, asset_id), scopes in sorted(rules.items()):
        kind, stem, operation = PERMISSION_ASSETS[group]
        grants = live_permissions(client, target, kind, stem, operation, asset_id)
        for scope, expected in sorted(scopes.items()):
            actual = grants[scope]
            if actual != expected:
                missing, extra = len(expected - actual), len(actual - expected)
                failures.append(f"{kind} {asset_id} {scope}: {missing} missing, {extra} unexpected grants")
    if failures:
        raise MigrationError("permission verification failed: " + "; ".join(failures))


def verify_plan(plan, *, refresh=False, timeout=900, interval=5, attempt=1, on_verified=None, allow_extra_grants=False):
    check_grant_option(plan, allow_extra_grants)
    target = Environment.parse(plan["target"], "target")
    permissions = permission_rules(plan, target)
    session = connect(target)
    reader = quicksight_reader(session)
    require_sql_readback(reader, plan)
    refresh_inputs = {} if refresh else None
    checked = verify_deployment(reader, target, plan, permissions, refresh_inputs=refresh_inputs,
                                allow_extra_grants=allow_extra_grants)
    if on_verified is not None:
        on_verified(plan, checked)
    if refresh:
        refresh_datasets(reader, quicksight(session), target.account_id, plan["plan_id"], refresh_inputs,
                         timeout, interval, attempt)
    return checked


def verify_deployment(client, target, plan, permissions, *, refresh_inputs=None, allow_extra_grants=False):
    if "restore" in plan:
        from .backup import verify_restore
        return verify_restore(client, target, plan, refresh_inputs, allow_extra_grants=allow_extra_grants)
    roles = {}
    secrets = {}
    sql_overrides = {}
    for override in plan["override_parameters"]["DataSources"]:
        if override["DataSourceId"] in plan.get("sql_types", {}):
            sql_overrides[override["DataSourceId"]] = override
            continue
        if "Credentials" in override:
            secrets[override["DataSourceId"]] = override["Credentials"]["SecretArn"]
        parameters = override["DataSourceParameters"]
        connection = parameters[SOURCE_PARAMETERS[planned_source_type(parameters)]]
        if "RoleArn" in connection:
            roles[override["DataSourceId"]] = connection["RoleArn"]
    checked = verify_bindings(client, target, plan["expected_bindings"], roles=roles, secrets=secrets,
                              athena_tables=plan.get("sql_tables", plan.get("athena_tables")),
                              sql_overrides=sql_overrides, refresh_inputs=refresh_inputs)
    verify_permissions(client, target, permissions)
    return checked
