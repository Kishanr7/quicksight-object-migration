"""Read-only migration permission diagnostics. Keep action-to-resource mappings here."""
import hashlib
import json
from collections import defaultdict

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from .approval import key_region
from .aws import https_client
from .model import Environment, MigrationError, PERMISSION_ASSETS, approval_mode, permission_grants

STEPS = ("export", "plan", "sign", "apply", "verify", "refresh", "backup", "restore")
LIMITS = ("OK means likely allowed. This check cannot establish effective access under SCPs, "
          "QuickSight asset resource policies, or session policies. IAM simulation can reflect "
          "some SCP decisions; it does not independently verify these policies.")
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
QS_ACTIONS = PROBE_ACTIONS | set(DATASET_READS) | {action for actions in BUNDLE_UPDATES.values() for action in actions} | {"CreateIngestion", "DescribeIngestion", "ListIngestions", "PassDataSet", "PassDataSource"}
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
                if not parent:
                    unknown.append(entry)
                    continue
                asset_id = f"{prefix}{parent}/refresh-schedule/{asset_id}"
            assets[kind].add(asset_id)
    elif plan:
        for dashboard, bindings in plan["expected_bindings"].items():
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
        assets["dashboard"].update(prefix + key for key in config["dashboard_ids"])
        assets["datasource"].update(prefix + key for key in config["bindings"])
        assets["dataset"].add(prefix + "*")
    return assets, unknown


def requirements(step, config, plan, env, partition, key):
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

    def qs(action, resource):
        pairs.add(("quicksight:" + action, resource))

    if source or step == "backup" or deploy:
        job = "import" if deploy else "export"
        identifier = "qsm-" + (plan["plan_id"] if plan else "*") if deploy else "qsm-export-*"
        for action in JOB_ACTIONS[job]:
            qs(action, base + f"asset-bundle-{job}-job/{identifier}")

    for kind, arns in resources.items():
        name = ASSETS[kind]
        for arn in arns:
            if step in ("export", "backup", "plan") or deploy or (verify and (
                    kind in ("dashboard", "datasource", "dataset") or settings.get("restore"))):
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
        for datasets in restored.get("dashboard_datasets", {}).values():
            for dataset in datasets:
                qs("PassDataSet", base + "dataset/" + dataset)

    if verify:
        for group, entries in settings.get("override_permissions", {}).items():
            if group not in PERMISSION_ASSETS or not isinstance(entries, list):
                raise MigrationError(f"invalid override_permissions group: {group}")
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
                        principals.update(p for p, _ in permission_grants(scope["Permissions"], env))
        for scopes in settings.get("restore", {}).get("permissions", {}).values():
            for grants in scopes.values():
                principals.update(g["principal"] for g in grants)

    if deploy:
        if plan:
            bindings = []
            for entry in plan["override_parameters"].get("DataSources", []):
                params = next(iter(entry["DataSourceParameters"].values()))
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
        if settings.get("staging_bucket"):
            obj = f"arn:{partition}:s3:::{settings['staging_bucket']}/qs-migrate/{plan['bundle_sha256'] if plan else '*'}.qs"
            pairs.update((action, obj) for action in ("s3:PutObject", "s3:GetObject", "s3:DeleteObject"))

    if step == "sign" or (deploy and approval_mode(settings) == "signed"):
        pairs.add(("kms:Sign" if step == "sign" else "kms:Verify", key))
    return pairs, principals, unknown if step != "sign" else []


def error_result(exc):
    code = exc.response["Error"]["Code"] if isinstance(exc, ClientError) else type(exc).__name__
    denied = code in {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "Forbidden", "403", "UnrecognizedClientException"}
    return ("DENIED" if denied else "UNKNOWN", code)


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
            try:
                while True:
                    page = self.client("iam").simulate_principal_policy(**request)
                    for row in page["EvaluationResults"]:
                        decision = row["EvalDecision"]
                        missing = row.get("MissingContextValues") or any(
                            r.get("MissingContextValues") for r in row.get("ResourceSpecificResults", []))
                        status = {"allowed": "OK", "explicitDeny": "DENIED", "implicitDeny": "DENIED"}.get(decision, "UNKNOWN")
                        if missing and decision != "explicitDeny":
                            status, decision = "UNKNOWN", "missing policy context"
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


def diagnose(config, plan=None, steps=None, key=None):
    if key:
        key_region(key)
    environments = {name: Environment.parse(config[name], name) for name in ("source", "target")}
    if plan:
        for name, env in environments.items():
            if (Environment.parse(plan[name], name).key() != env.key()
                    and (name == "target" or "restore" not in plan or (steps and "export" in steps))):
                raise MigrationError(f"doctor config and plan have different {name} environments")
    settings = plan or config
    if not steps:
        steps = [s for s in STEPS if not (s == "sign" and approval_mode(settings) == "none")]
        if plan and "restore" in plan:
            steps.remove("export")
        if plan and not any(name.startswith("dataset/") for name in plan.get("planned_assets", ["dataset/*"])):
            steps.remove("refresh")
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
            status, detail, _ = runner.probe(service, method, params, region)
            record(action, resource, status, detail)

        pairs, principals, unknown = requirements(step, config, plan, env, runner.partition, key)
        for entry in unknown:
            record("inventory", entry, "UNKNOWN", "unknown asset or unrecorded parent")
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
        if step in ("apply", "restore") and settings.get("staging_bucket"):
            bucket = settings["staging_bucket"]
            probe("s3:ListBucket", f"arn:{runner.partition}:s3:::{bucket}", "s3", "head_bucket",
                  {"Bucket": bucket, "ExpectedBucketOwner": env.account_id})
        if any(action.startswith("kms:") for action, _ in pairs):
            for action, method in (("kms:GetPublicKey", "get_public_key"), ("kms:DescribeKey", "describe_key")):
                if key:
                    probe(action, key, "kms", method, {"KeyId": key}, key_region(key))
                else:
                    record(action, "(signing key)", "UNKNOWN", "supply --key-arn")
        resolved = {(a, r) for a, r in pairs if r}
        policy = runner.policy_source(principal) if resolved else None
        runner.simulate(policy, resolved)
        for action, resource in sorted(pairs):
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
