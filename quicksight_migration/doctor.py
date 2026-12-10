"""Read-only migration permission diagnostics. Keep action-to-resource mappings here."""
import hashlib
import json
import os
from collections import defaultdict

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from .approval import ALGORITHM, key_region
from .aws import check_unsigned_runner, https_client
from .jobs import import_job_id
from .model import BODY_LIMIT, STAGED_LIMIT, bundle_digest, Environment, MigrationError, PERMISSION_ASSETS, approval_mode, check_permission_rule_count, permission_grants, permission_rules

STEPS = ("export", "plan", "sign", "apply", "verify", "refresh", "backup", "restore")
LIMITS = ("OK means likely allowed. This check cannot establish effective access under SCPs, "
          "QuickSight asset resource policies, or session policies. IAM simulation can reflect "
          "some SCP decisions; it does not independently verify these policies.")
# This is the only dynamic dispatch of live diagnostics. Simulation uses a separate,
# fixed IAM method. In particular, none of the simulated action names are dispatched.
LIVE_READS = {
    "sts": {"get_caller_identity"}, "iam": {"get_role"},
    "quicksight": {"describe_account_settings", "describe_namespace", "list_data_sources",
                   "describe_user", "describe_group", "describe_data_set"},
    "s3": {"head_bucket", "get_bucket_encryption"},
    "kms": {"describe_key", "get_public_key"},
    "secretsmanager": {"describe_secret"},
}
# Asset bundle import may create, replace or roll back each of these asset types.
ASSETS = {"dashboard": "Dashboard", "analysis": "Analysis", "datasource": "DataSource",
          "dataset": "DataSet", "folder": "Folder", "refreshschedule": "RefreshSchedule",
          "theme": "Theme", "topic": "Topic", "vpcconnection": "VPCConnection"}
GRANTS = {"dashboard", "analysis", "datasource", "dataset", "folder", "theme", "topic"}
JOB_ACTIONS = {"export": ("StartAssetBundleExportJob", "DescribeAssetBundleExportJob"),
               "import": ("StartAssetBundleImportJob", "DescribeAssetBundleImportJob")}
PROBE_ACTIONS = {"DescribeAccountSettings", "DescribeNamespace", "ListDataSources", "DescribeUser", "DescribeGroup"}
DATASET_READS = ("DescribeDataSetRefreshProperties", "ListRefreshSchedules")
BUNDLE_UPDATES = {"dashboard": ("UpdateDashboardLinks", "UpdateDashboardPublishedVersion"),
                  "dataset": ("PutDataSetRefreshProperties", "DeleteDataSetRefreshProperties")}
QS_ACTIONS = PROBE_ACTIONS | set(DATASET_READS) | {action for actions in BUNDLE_UPDATES.values() for action in actions} | {"CreateIngestion", "DescribeIngestion", "ListIngestions", "PassDataSet", "PassDataSource", "PassTopic"}
QS_ACTIONS.update(a for actions in JOB_ACTIONS.values() for a in actions)
QS_ACTIONS.update(verb + name for name in ASSETS.values() for verb in ("Describe", "Create", "Update", "Delete"))
QS_ACTIONS.update(verb + ASSETS[kind] + "Permissions" for kind in GRANTS for verb in ("Describe", "Update"))


def inventory(config, plan, source):
    prefix = config.get("prefix", "")
    unknown = []
    if plan:
        prefix = plan["override_parameters"].get("ResourceIdOverrideConfiguration", {}).get("PrefixForAllResources", "")
    prefix = "" if source else prefix
    assets = defaultdict(set)
    if plan and plan.get("planned_assets"):
        for entry in plan["planned_assets"]:
            kind, sep, filename = entry.partition("/")
            kind = kind.lower()
            if not sep or kind not in ASSETS or not filename.endswith(".json"):
                unknown.append(entry)
                continue
            asset_id = prefix + filename[:-5]
            if kind == "refreshschedule":
                parent = plan.get("refresh_schedule_datasets", {}).get(entry)
                if not parent or ("restore" not in plan and f"dataset/{parent}.json" not in plan["planned_assets"]):
                    unknown.append(entry)
                    continue
                asset_id = f"{prefix}{parent}/refresh-schedule/{asset_id}"
            assets[kind].add(asset_id)
    elif plan:
        for dashboard, bindings in plan["expected_bindings"].items():
            if dashboard.startswith("analysis/"):
                assets["analysis"].add(dashboard.removeprefix("analysis/"))
            else:
                assets["dashboard"].add(dashboard)
            for binding in bindings:
                assets["dataset"].update(binding["path"][:-1])
                assets["datasource"].add(binding["path"][-1])
        if source:
            original_prefix = plan["override_parameters"].get("ResourceIdOverrideConfiguration", {}).get("PrefixForAllResources", "")
            for kind, ids in assets.items():
                assets[kind] = {asset.removeprefix(original_prefix) for asset in ids}
        unknown.append("legacy plan has no complete asset inventory")
    else:
        for kind in ("dashboard", "analysis"):
            assets[kind].update(prefix + key for key in config.get(kind + "_ids", []))
        assets["datasource"].update(prefix + key for key in config["bindings"])
        assets["dataset"].add(prefix + "*")
        unknown.append("dependency inventory unavailable; supply --plan")
    return assets, unknown


def uses_signature(settings, env, key):
    if key or approval_mode(settings) == "signed":
        return True
    try:
        check_unsigned_runner(env.account_id)
    except MigrationError:
        return True
    return False


def requirements(step, config, plan, env, partition, key, *, import_attempt=1, inline_bundle=False):
    """Return action/resource pairs, principal lookups and unresolved inventory entries."""
    source = step == "export"
    assets, unknown = inventory(config, plan, source)
    base = f"arn:{partition}:quicksight:{env.region}:{env.account_id}:"
    resources = {kind: {base + {"refreshschedule": "dataset", "vpcconnection": "vpcConnection"}.get(kind, kind)
                        + "/" + value for value in ids} for kind, ids in assets.items()}
    pairs, principals = set(), set()
    deploy = step in ("apply", "restore")
    verify = deploy or step in ("verify", "refresh")
    settings = plan if plan else config

    future_restore = step == "restore" and "restore" not in settings
    if future_restore:
        unknown.append("replacement assets and backup bindings are provisional; supply a restore plan")

    def qs(action, resource):
        pairs.add(("quicksight:" + action, resource))

    if source or step == "backup" or deploy:
        job = "import" if deploy else "export"
        identifier = "qsm-*" if deploy else "qsm-export-*"
        if deploy and plan and not future_restore:
            identifier = import_job_id(plan["plan_id"], import_attempt)
        for action in JOB_ACTIONS[job]:
            qs(action, base + f"asset-bundle-{job}-job/{identifier}")

    for kind, arns in resources.items():
        name = ASSETS[kind]
        for arn in arns:
            if step in ("export", "backup", "plan") or deploy or (verify and (
                    kind in ("dashboard", "analysis", "datasource", "dataset") or settings.get("restore"))):
                qs("Describe" + name, arn)
            if kind == "dataset" and (source or step == "backup" or deploy):
                qs("DescribeDataSetRefreshProperties", arn)
                qs("ListRefreshSchedules", "*")
            if deploy:
                for action in BUNDLE_UPDATES.get(kind, ()):
                    qs(action, arn)
                create_resources = {arn}
                if kind in ("datasource", "vpcconnection"):
                    create_resources = {"*"}
                elif kind in ("dataset", "topic"):
                    if kind == "dataset" and settings.get("restore"):
                        linked = settings["restore"].get("dataset_links", {}).get(arn.rsplit("/", 1)[1], [[], []])[1]
                        create_resources = {base + "datasource/" + source_id for source_id in linked}
                    else:
                        create_resources = resources.get("datasource" if kind == "dataset" else "dataset", {"*"})
                for resource in create_resources:
                    qs("Create" + name, resource)
                qs("Update" + name, arn)
                qs("Delete" + name, arn)
                if kind == "topic" and assets.get("analysis"):
                    qs("PassTopic", arn)
                if kind in ("dataset", "datasource"):
                    qs("Pass" + name, arn)
                if kind in ("dataset", "topic"):
                    for resource in create_resources:
                        qs("Update" + name, resource)
            if step == "refresh" and kind == "dataset":
                qs("ListIngestions", "*")
                own = "qsm-*"
                if plan:
                    dataset_id = arn.rsplit("/", 1)[1]
                    own = "qsm-" + hashlib.sha256(f"{plan['plan_id']}/{dataset_id}/1".encode()).hexdigest()
                qs("CreateIngestion", arn + "/ingestion/" + own)
                qs("DescribeIngestion", arn + "/ingestion/" + own)
                qs("DescribeIngestion", arn + "/ingestion/*")  # May wait for a competing job.
            if kind in GRANTS and (step == "backup" or (verify and (settings.get("restore") or step == "restore"))):
                qs("Describe" + name + "Permissions", arn)
                if deploy:
                    qs("Update" + name + "Permissions", arn)

    if deploy and settings.get("restore"):
        restored = settings["restore"]
        for parents, sources in restored.get("dataset_links", {}).values():
            for source_id in sources:
                for action in ("PassDataSource", "CreateDataSet", "UpdateDataSet"):
                    qs(action, base + "datasource/" + source_id)
            for parent in parents:
                qs("PassDataSet", base + "dataset/" + parent)
        for theme in restored.get("analysis_themes", {}).values():
            qs("DescribeTheme", theme)
        for topics in restored.get("analysis_topics", {}).values():
            for topic in topics:
                qs("PassTopic", topic)
        for field in ("dashboard_datasets", "analysis_datasets"):
            for datasets in restored.get(field, {}).values():
                for dataset in datasets:
                    qs("PassDataSet", base + "dataset/" + dataset)

    if verify:
        if plan and "override_permissions" in plan:
            permission_rules(plan, env)
        for group, entries in settings.get("override_permissions", {}).items():
            if group not in PERMISSION_ASSETS:
                raise MigrationError(f"invalid override_permissions group: {group}")
            check_permission_rule_count(group, entries)
            kind, stem, _ = PERMISSION_ASSETS[group]
            id_field = stem + "Ids"
            for rule in entries:
                ids = rule.get(id_field) if isinstance(rule, dict) else None
                if not isinstance(ids, list) or not ids or not all(isinstance(i, str) for i in ids):
                    raise MigrationError(f"override_permissions.{group} requires {id_field} with target IDs")
                if ids == ["*"]:
                    arns = resources.get(kind, set() if plan else {base + kind + "/" + config.get("prefix", "") + "*"})
                else:
                    arns = {base + kind + "/" + i for i in ids}
                for arn in arns:
                    qs("Describe" + stem + "Permissions", arn)
                    if deploy:
                        qs("Update" + stem + "Permissions", arn)
                for scope in (rule, rule.get("LinkSharingConfiguration", {})):
                    if not isinstance(scope, dict):
                        raise MigrationError(f"invalid permission rule for {group}")
                    if "Permissions" in scope:
                        principals.update(p for p, _ in permission_grants(scope["Permissions"], env, kind=kind))
        for scopes in settings.get("restore", {}).get("permissions", {}).values():
            for grants in scopes.values():
                principals.update(g["principal"] for g in grants)

    if deploy:
        if plan:
            bindings = []
            for entry in plan["override_parameters"].get("DataSources", []):
                params_by_type = entry.get("DataSourceParameters", {})
                if len(params_by_type) != 1:
                    raise MigrationError("invalid data source parameters in plan; regenerate the plan")
                params = next(iter(params_by_type.values()))
                bindings.append((entry.get("Credentials", {}).get("SecretArn"), params.get("RoleArn"),
                                 entry.get("VpcConnectionProperties", {}).get("VpcConnectionArn")))
        else:
            bindings = [(b.get("secret_arn"), b.get("role_arn"), b.get("vpc_connection_arn")) for b in config["bindings"].values()]
        for secret, role, vpc in bindings:
            if secret:
                pairs.update((action, secret) for action in ("secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"))
            if role:
                pairs.add(("iam:PassRole", role))
            if vpc:
                qs("DescribeVPCConnection", vpc)
        if assets.get("vpcconnection"):
            # The plan inventories bundled VPC connections but does not record their execution roles.
            pairs.add(("iam:PassRole", None))
        if settings.get("staging_bucket") and (not inline_bundle or future_restore):
            obj = f"arn:{partition}:s3:::{settings['staging_bucket']}/qs-migrate/{plan['bundle_sha256'] if plan and not future_restore else '*'}.qs"
            pairs.update((action, obj) for action in ("s3:PutObject", "s3:GetObject"))

    if step == "sign" or (deploy and uses_signature(settings, env, key)):
        pairs.add(("kms:Sign" if step == "sign" else "kms:Verify", key))
    return pairs, principals, unknown if step != "sign" else []


def error_result(exc):
    code = exc.response["Error"]["Code"] if isinstance(exc, ClientError) else type(exc).__name__
    denied = code in {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "Forbidden", "403"}
    return ("DENIED" if denied else "UNKNOWN", code)


def managed_alias(identifier):
    return identifier.rsplit(":", 1)[-1].startswith("alias/aws/")


class Runner:
    def __init__(self, env):
        self.env = env
        self.session = boto3.Session(profile_name=env.profile, region_name=env.region)
        self.partition = self.session.get_partition_for_region(env.region)
        self.clients = {}
        self.probes = {}
        self.decisions = {}
        self.simulation_error = None

    def client(self, service, region=None):
        key = (service, region)
        if key not in self.clients:
            self.clients[key] = https_client(self.session, service, region_name=region or self.env.region)
        return self.clients[key]

    def probe(self, service, method, params, region=None):
        if method not in LIVE_READS.get(service, ()):
            raise MigrationError(f"doctor blocked unsupported live operation {service}.{method}")
        if service == "kms" and method == "describe_key" and managed_alias(params.get("KeyId", "")):
            raise MigrationError("doctor blocked KMS lookup of a predefined AWS alias")
        key = (service, method, region, tuple(sorted(params.items())))
        if key not in self.probes:
            try:
                response = getattr(self.client(service, region), method)(**params)
                self.probes[key] = ("OK", "live read", response)
            except (ClientError, BotoCoreError, ValueError) as exc:
                self.probes[key] = (*error_result(exc), {})
        return self.probes[key]

    def policy_source(self, principal):
        parts = principal.split(":", 5)
        if len(parts) != 6:
            return None
        if parts[2] == "iam" and parts[5].startswith(("user/", "role/")):
            return principal
        if parts[2] == "sts" and parts[5].startswith("assumed-role/"):
            role = parts[5].split("/")[1]
            # STS drops IAM role paths (notably IAM Identity Center roles).
            _, _, response = self.probe("iam", "get_role", {"RoleName": role})
            return response.get("Role", {}).get("Arn") or f"arn:{parts[1]}:iam::{parts[4]}:role/{role}"
        return None

    def simulate(self, principal, pairs):
        groups = defaultdict(list)
        for action, resource in sorted(pairs):
            if (action.lower(), resource) not in self.decisions:
                groups[(resource, action == "iam:PassRole")].append(action)
        for (resource, pass_role), actions in groups.items():
            if not principal or self.simulation_error:
                continue
            request = dict(PolicySourceArn=principal, ActionNames=actions, ResourceArns=[resource])
            if pass_role:
                request["ContextEntries"] = [{"ContextKeyName": "iam:PassedToService", "ContextKeyType": "string",
                                              "ContextKeyValues": ["quicksight.amazonaws.com"]}]
            requested = {a.lower() for a in actions}
            try:
                while True:
                    page = self.client("iam").simulate_principal_policy(**request)
                    for row in page["EvaluationResults"]:
                        if row.get("EvalResourceName") != resource or row["EvalActionName"].lower() not in requested:
                            continue
                        decision = row["EvalDecision"]
                        missing = row.get("MissingContextValues") or any(
                            r.get("MissingContextValues") for r in row.get("ResourceSpecificResults", []))
                        status = {"allowed": "OK", "explicitDeny": "DENIED", "implicitDeny": "DENIED"}.get(decision, "UNKNOWN")
                        if decision == "implicitDeny" and resource != "*" and "*" in resource:
                            status, decision = "UNKNOWN", "implicitDeny on a pattern; exact resource may be allowed"
                        if missing and decision != "explicitDeny":
                            status, decision = "UNKNOWN", "missing policy context"
                        if (status == "OK" and resource.startswith("arn:") and resource.split(":", 5)[4]
                                not in ("", self.env.account_id)):
                            status, decision = "UNKNOWN", "cross-account access requires a resource policy"
                        self.decisions[(row["EvalActionName"].lower(), resource)] = (status, decision)
                    if not page.get("IsTruncated"):
                        break
                    request["Marker"] = page["Marker"]
            except (ClientError, BotoCoreError, ValueError) as exc:
                reason = error_result(exc)[1]
                if reason in {"AccessDenied", "AccessDeniedException", "NoSuchEntity"}:
                    self.simulation_error = "simulation unavailable: " + reason
                else:
                    for action in actions:
                        self.decisions[(action.lower(), resource)] = ("UNKNOWN", "simulation unavailable: " + reason)


def check_refresh_modes(pairs, env, probe, record):
    ingestion_arns = {r.split("/ingestion/", 1)[0] for action, r in pairs
                      if action == "quicksight:CreateIngestion"}
    direct = set()
    for dataset in sorted(ingestion_arns):
        status, response = probe("quicksight:DescribeDataSet", dataset, "quicksight", "describe_data_set",
                                 {"AwsAccountId": env.account_id, "DataSetId": dataset.rsplit("/", 1)[1]})
        mode = response.get("DataSet", {}).get("ImportMode")
        if mode == "DIRECT_QUERY":
            direct.add(dataset)
        elif mode != "SPICE":
            record("quicksight:CreateIngestion", dataset, "UNKNOWN", "target SPICE mode is unresolved")
        if status == "OK":
            pairs.discard(("quicksight:DescribeDataSet", dataset))
    pairs.difference_update({(a, r) for a, r in pairs
                             if a in ("quicksight:CreateIngestion", "quicksight:DescribeIngestion")
                             and r.split("/ingestion/", 1)[0] in direct})
    if direct == ingestion_arns:
        pairs.discard(("quicksight:ListIngestions", "*"))



def check_encryption(pairs, bucket, env, partition, probe, record):
    def encryption_key(identifier, resource, actions, region):
        if identifier and ":key/" in identifier and identifier.startswith("arn:"):
            key_arn = identifier
        elif identifier and not managed_alias(identifier):
            key_status, metadata = probe("kms:DescribeKey", identifier, "kms", "describe_key",
                                         {"KeyId": identifier}, region)
            key_arn = metadata.get("KeyMetadata", {}).get("Arn") if key_status == "OK" else None
        else:
            key_arn = None
        for action in actions:
            if key_arn:
                pairs.add((action, key_arn))
            else:
                record(action, resource, "UNKNOWN", "encryption key ARN unresolved")

    for secret in sorted(r for a, r in pairs if a == "secretsmanager:DescribeSecret"):
        status, response = probe("secretsmanager:DescribeSecret", secret, "secretsmanager", "describe_secret",
                                 {"SecretId": secret}, secret.split(":")[3])
        pairs.discard(("secretsmanager:DescribeSecret", secret))
        if status != "OK" or response.get("KmsKeyId"):
            encryption_key(response.get("KmsKeyId"), secret, ("kms:Decrypt",), secret.split(":")[3])
    if bucket:
        probe("s3:ListBucket", f"arn:{partition}:s3:::{bucket}", "s3", "head_bucket",
              {"Bucket": bucket, "ExpectedBucketOwner": env.account_id})
        bucket_arn = f"arn:{partition}:s3:::{bucket}"
        status, encryption = probe("s3:GetEncryptionConfiguration", bucket_arn, "s3", "get_bucket_encryption",
                                   {"Bucket": bucket, "ExpectedBucketOwner": env.account_id})
        rules = encryption.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
        defaults = [r.get("ApplyServerSideEncryptionByDefault", {}) for r in rules] or [{}]
        for default in defaults:
            if status == "OK" and default.get("SSEAlgorithm") == "AES256":
                continue
            kms_id = default.get("KMSMasterKeyID")
            if default.get("SSEAlgorithm") in ("aws:kms", "aws:kms:dsse") and not kms_id:
                kms_id = "alias/aws/s3"
            encryption_key(kms_id, bucket_arn, ("kms:GenerateDataKey", "kms:Decrypt"), env.region)


def diagnose(config, plan=None, steps=None, key=None, *, import_attempt=1, bundle=None):
    inline_bundle = False
    if bundle is not None:
        if not plan:
            raise MigrationError("doctor --bundle requires --plan")
        size = bundle.stat().st_size
        if not 0 < size <= STAGED_LIMIT:
            raise MigrationError("bundle size falls outside the AWS import limits")
        if bundle_digest(bundle) != plan["bundle_sha256"]:
            raise MigrationError("bundle changed after planning")
        inline_bundle = size <= BODY_LIMIT
        if not inline_bundle and not plan.get("staging_bucket"):
            raise MigrationError("bundles over 20 MiB require a target-account staging_bucket")
    if import_attempt != 1:
        if not plan:
            raise MigrationError("doctor --import-attempt requires --plan to identify the retry job")
        import_job_id(plan["plan_id"], import_attempt)
    if key:
        key_region(key)
    environments = {name: Environment.parse(config[name], name) for name in ("source", "target")}
    settings = plan or config
    if not steps:
        steps = [s for s in STEPS if not (s == "sign" and not uses_signature(settings, environments["target"], key))]
        if plan and "restore" in plan:
            steps.remove("export")
        if plan and not any(name.startswith("dataset/") for name in plan.get("planned_assets", ["dataset/*"])):
            steps.remove("refresh")
    if plan:
        for step in steps:
            name = "source" if step == "export" else "target"
            configured = environments[name]
            planned = Environment.parse(plan[name], "plan " + name)
            if configured.key() != planned.key():
                raise MigrationError(f"doctor config and plan have different {name} environments")
            if step not in ("export", "sign") and (
                    configured.profile != planned.profile or configured.principal_region != planned.principal_region):
                raise MigrationError("doctor target profile or identity region differs from the plan; use its target configuration")
    backup_policy = os.environ.get("QS_MIGRATE_REQUIRE_BACKUP", "0")
    if any(step in ("apply", "restore") for step in steps) and backup_policy not in ("0", "1"):
        raise MigrationError("QS_MIGRATE_REQUIRE_BACKUP must be 0 or 1")
    checks, summary, runners = [], {}, {}
    for step in dict.fromkeys(steps):
        def record(action, resource, status, detail):
            checks.append(dict(step=step, status=status, action=action, resource=resource, detail=detail))

        env = environments["source" if step == "export" else "target"]
        try:
            if env not in runners:
                runners[env] = Runner(env)
            runner = runners[env]
            result, detail, identity = runner.probe("sts", "get_caller_identity", {})
        except (BotoCoreError, ValueError) as exc:
            record("sts:GetCallerIdentity", "*", "UNKNOWN", error_result(exc)[1])
            continue
        principal = identity.get("Arn", "*")
        if result == "OK" and identity.get("Account") != env.account_id:
            result = "DENIED"
        if identity:
            detail = f"account {identity['Account']}, expected {env.account_id}"
        record("sts:GetCallerIdentity", principal, result, detail)
        if result != "OK":
            continue

        def probe(action, resource, service, method, params, region=None):
            status, detail, response = runner.probe(service, method, params, region)
            record(action, resource, status, "diagnostic read: " + detail)
            return status, response

        pairs, principals, unknown = requirements(step, config, plan, env, runner.partition, key,
                                                 import_attempt=import_attempt, inline_bundle=inline_bundle)
        if step in ("apply", "restore") and backup_policy == "1":
            backup_pairs, _, _ = requirements("backup", config, plan, env, runner.partition, key)
            pairs.update(backup_pairs)
        for entry in unknown:
            record("inventory", entry, "UNKNOWN", "resource coverage is incomplete")
        if step != "sign":
            account = {"AwsAccountId": env.account_id}
            probe("quicksight:DescribeAccountSettings", "*", "quicksight", "describe_account_settings", account)
            probe("quicksight:ListDataSources", "*", "quicksight", "list_data_sources", {**account, "MaxResults": 1})
            ns_base = f"arn:{runner.partition}:quicksight:{env.principal_region}:{env.account_id}:namespace/"
            # A restore may also carry account-level permissions with no namespace.
            addresses = {}
            for principal_arn in principals:
                parts = principal_arn.split(":", 5)
                if len(parts) == 6 and parts[2] == "quicksight":
                    if parts[1] != runner.partition or parts[3:5] != [env.principal_region, env.account_id]:
                        record("principal lookup", principal_arn, "UNKNOWN", "outside the target identity region or account")
                        continue
                    segments = parts[5].split("/", 2)
                    if len(segments) >= 2 and segments[0] in {"user", "group", "namespace"}:
                        addresses[principal_arn] = segments
            namespaces = {segments[1] for segments in addresses.values()}
            for namespace in sorted(namespaces or {"default"}):
                probe("quicksight:DescribeNamespace", ns_base + namespace, "quicksight", "describe_namespace",
                      {**account, "Namespace": namespace}, env.principal_region)
            for arn, segments in sorted(addresses.items()):
                kind, ns, *name = segments
                if kind in ("user", "group"):
                    probe("quicksight:Describe" + kind.title(), arn, "quicksight", "describe_" + kind,
                          {**account, "Namespace": ns, kind.title() + "Name": "/".join(name)}, env.principal_region)
        if step == "refresh" and plan:
            check_refresh_modes(pairs, env, probe, record)
        if step in ("apply", "restore"):
            staging_bucket = settings["staging_bucket"] if any(a == "s3:PutObject" for a, _ in pairs) else None
            check_encryption(pairs, staging_bucket, env, runner.partition, probe, record)
        if any(action in {"kms:Sign", "kms:Verify"} for action, _ in pairs):
            for action, method in (("kms:GetPublicKey", "get_public_key"), ("kms:DescribeKey", "describe_key")):
                if key:
                    status, response = probe(action, key, "kms", method, {"KeyId": key}, key_region(key))
                    if method == "describe_key" and status == "OK":
                        metadata = response.get("KeyMetadata", {})
                        state, usage = metadata.get("KeyState"), metadata.get("KeyUsage")
                        algorithms = metadata.get("SigningAlgorithms")
                        if ((state and state != "Enabled") or (usage and usage != "SIGN_VERIFY")
                                or (algorithms is not None and ALGORITHM not in algorithms)):
                            record("kms:DescribeKey", key, "DENIED",
                                   f"requires enabled SIGN_VERIFY with {ALGORITHM}; AWS returned {state}, {usage}, {algorithms}")
                        elif not (state and usage and algorithms):
                            record("kms:DescribeKey", key, "UNKNOWN", "key metadata is incomplete")
                else:
                    record(action, "(signing key)", "UNKNOWN", "supply --key-arn")
        resolved = {(a, r) for a, r in pairs if r}
        policy = runner.policy_source(principal) if resolved else None
        runner.simulate(policy, resolved)
        for action, resource in sorted(pairs, key=lambda pair: (pair[0], pair[1] or "")):
            if not resource and action == "iam:PassRole":
                record(action, "(VPC connection role)", "UNKNOWN", "execution role ARN is absent from the plan")
                continue
            if not resource:
                record(action, "(signing key)", "UNKNOWN", "supply --key-arn")
                continue
            status, detail = runner.decisions.get((action.lower(), resource), (
                "UNKNOWN", runner.simulation_error or ("unsupported principal for simulation" if not policy else "no simulation result")))
            record(action, resource, status, detail)
    for step in dict.fromkeys(steps):
        statuses = {row["status"] for row in checks if row["step"] == step}
        summary[step] = "DENIED" if "DENIED" in statuses else "UNKNOWN" if "UNKNOWN" in statuses else "OK"
    exit_code = 1 if "DENIED" in summary.values() else 2 if "UNKNOWN" in summary.values() else 0
    return {"checks": checks, "summary": summary, "notice": LIMITS, "exit_code": exit_code}


def print_report(report, as_json):
    if as_json:
        print(json.dumps(report, sort_keys=True))
    else:
        print(report["notice"])
        for row in report["checks"]:
            print("{status} {action} {resource} [{step}] {detail}".format(**row))
        for step, status in report["summary"].items():
            print(f"{step}: {status}")
