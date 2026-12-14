import ast
from fnmatch import fnmatchcase
import json
import os
import re
from pathlib import Path
import unittest
from unittest.mock import patch

from botocore.stub import Stubber

from quicksight_migration import doctor
from quicksight_migration.model import Environment
from test_migration import REGION, TARGET, TRUSTED_KEY, arn, aws_client


ENV = Environment(TARGET, REGION)
USER = f"arn:aws:iam::{TARGET}:user/runner"
CONFIG = {"source": {"account_id": TARGET, "region": REGION}, "target": {"account_id": TARGET, "region": REGION},
          "bindings": {"sales": {}}, "dashboard_ids": ["board"]}


class DoctorTests(unittest.TestCase):
    def test_quicksight_operations_in_code_have_doctor_actions(self):
        api = aws_client("quicksight").meta.method_to_api_mapping
        observed = set()
        for path in Path(doctor.__file__).parent.glob("*.py"):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8-sig"))):
                name = node.attr if isinstance(node, ast.Attribute) else node.value if isinstance(node, ast.Constant) else None
                if isinstance(name, str) and name in api:
                    observed.add(api[name])
        self.assertIn("DescribeRefreshSchedule", observed)
        self.assertIn("StartAssetBundleImportJob", observed)
        plan = {"plan_id": "id", "override_parameters": {}, "expected_bindings": {},
                "planned_assets": [kind + "/a.json" for kind in doctor.ASSETS],
                "refresh_schedule_datasets": {"refreshschedule/a.json": "a"}}
        actions = set(doctor.PROBE_ACTIONS)
        for step in doctor.STEPS:
            pairs, _, _ = doctor.requirements(step, CONFIG, plan, ENV, "aws", TRUSTED_KEY)
            actions.update(a.split(":")[1] for a, _ in pairs if a.startswith("quicksight:"))
        self.assertEqual(observed - actions, set())
        self.assertEqual(actions, doctor.QS_ACTIONS)

    def test_live_validation_policies_cover_doctor_reads_and_migration_actions(self):
        guide = Path(__file__).resolve().parents[1] / "docs" / "live-validation.md"
        blocks = re.findall(r"```json\s+(.*?)```", guide.read_text(encoding="utf-8"), re.S)
        source, target = blocks
        plan = dict(CONFIG, plan_id="reviewed", override_parameters={}, planned_assets=[
            "dashboard/board.json", "dataset/data.json", "datasource/sales.json"])
        with patch.object(doctor, "Runner") as factory, patch.dict(os.environ, {"QS_MIGRATE_REQUIRE_BACKUP": "0"}):
            runner = factory.return_value
            runner.partition = "aws"
            runner.probe.return_value = ("OK", "offline", {"Account": TARGET, "Arn": USER})
            runner.decisions = {}
            reports = [
                (source, "SOURCE", doctor.diagnose(CONFIG, steps=["export"])),
                (target, "TARGET", doctor.diagnose(CONFIG, plan, steps=["apply", "verify"], key=TRUSTED_KEY)),
            ]

        def values(value):
            return [value] if isinstance(value, str) else value

        for block, side, report in reports:
            policy = block.replace(side + "_REGION", REGION).replace(side + "_ACCOUNT", TARGET)
            statements = json.loads(policy.replace("APPROVAL_KEY_ARN", TRUSTED_KEY))["Statement"]
            pairs = {(action, resource) for stmt in statements if stmt["Effect"] == "Allow"
                     for action in values(stmt["Action"]) for resource in values(stmt["Resource"])}
            for row in report["checks"]:
                if row["action"] in ("sts:GetCallerIdentity", "inventory"):
                    continue
                resources = {pattern for action, pattern in pairs if action == row["action"]}
                with self.subTest(side=side, action=row["action"]):
                    self.assertTrue(any(fnmatchcase(row["resource"], pattern) for pattern in resources))
                    if row["resource"] != "*":
                        self.assertNotIn("*", resources)

    def test_import_retry_checks_exact_job_arn_and_staging_needs_no_delete(self):
        plan = {"plan_id": "reviewed", "planned_assets": ["dashboard/board.json"], "override_parameters": {},
                "staging_bucket": "stage", "bundle_sha256": "digest"}
        for step, payload in (("apply", plan), ("restore", {**plan, "restore": {"permissions": {}}})):
            with self.subTest(step=step):
                pairs, _, _ = doctor.requirements(step, CONFIG, payload, ENV, "aws", TRUSTED_KEY, import_attempt=2)
                self.assertEqual({(a, r) for a, r in pairs if "ImportJob" in a}, {
                    ("quicksight:" + action, arn("asset-bundle-import-job", "qsm-reviewed-2", TARGET))
                    for action in ("StartAssetBundleImportJob", "DescribeAssetBundleImportJob")
                })
                self.assertEqual({a for a, _ in pairs if a.startswith("s3:")}, {"s3:GetObject", "s3:PutObject"})

    def test_analysis_permissions_by_step(self):
        config = {**CONFIG, "prefix": "prod-", "analysis_ids": ["authors"], "override_permissions": {
            "Analyses": [{"AnalysisIds": ["*"], "Permissions": {"Actions": ["quicksight:DescribeAnalysis"],
                         "Principals": [arn("group", "default/authors", TARGET)]}}]}}
        for step, actions in (("export", ["DescribeAnalysis"]), ("verify", ["DescribeAnalysis", "DescribeAnalysisPermissions"]),
                              ("apply", ["CreateAnalysis", "UpdateAnalysis", "DeleteAnalysis", "UpdateAnalysisPermissions"])):
            pairs, _, _ = doctor.requirements(step, config, None, ENV, "aws", None)
            target_id = "authors" if step == "export" else "prod-authors"
            for action in actions:
                self.assertIn(("quicksight:" + action, arn("analysis", target_id, TARGET)), pairs)

        config["override_permissions"]["Analyses"] *= 2
        with self.assertRaisesRegex(doctor.MigrationError, "exactly one rule"):
            doctor.requirements("verify", config, None, ENV, "aws", None)

    def test_partial_analysis_restore_checks_external_dependencies(self):
        topic = arn("topic", "external", TARGET)
        theme = arn("theme", "brand", TARGET)
        plan = {"plan_id": "restored", "planned_assets": ["analysis/authors.json"], "override_parameters": {},
                "restore": {"analysis_topics": {"authors": [topic]}, "analysis_themes": {"authors": theme},
                            "analysis_datasets": {"authors": ["shared"]}}}
        pairs, _, _ = doctor.requirements("apply", CONFIG, plan, ENV, "aws", TRUSTED_KEY)
        self.assertIn(("quicksight:PassTopic", topic), pairs)
        self.assertIn(("quicksight:DescribeTheme", theme), pairs)
        self.assertIn(("quicksight:PassDataSet", arn("dataset", "shared", TARGET)), pairs)

    def test_exact_resources_and_role_context(self):
        plan = {"plan_id": "reviewed", "bundle_sha256": "digest", "staging_bucket": "stage",
                "planned_assets": ["dashboard/board.json", "dataset/data.json", "datasource/sales.json",
                                   "refreshSchedule/daily.json"], "refresh_schedule_datasets": {"refreshSchedule/daily.json": "data"},
                "override_parameters": {"ResourceIdOverrideConfiguration": {"PrefixForAllResources": "p-"},
                                        "DataSources": [{"DataSourceId": "p-sales", "DataSourceParameters": {
                                            "S3Parameters": {"RoleArn": "arn:aws:iam::444455556666:role/read"}}}]},
                "override_permissions": {"Dashboards": [{"DashboardIds": ["*"], "Permissions": {
                    "Principals": [arn("group", "staff/readers", TARGET)], "Actions": ["quicksight:DescribeDashboard"]}}]}}
        pairs, principals, unknown = doctor.requirements("apply", CONFIG, plan, ENV, "aws", TRUSTED_KEY)
        self.assertFalse(unknown)
        for action, resource in (("s3:PutObject", "arn:aws:s3:::stage/qs-migrate/digest.qs"),
                                 ("kms:Verify", TRUSTED_KEY), ("quicksight:CreateDataSet", arn("datasource", "p-sales", TARGET)),
                                 ("quicksight:DescribeDashboardPermissions", arn("dashboard", "p-board", TARGET)),
                                 ("quicksight:UpdateRefreshSchedule", arn("dataset", "p-data/refresh-schedule/p-daily", TARGET)),
                                 ("quicksight:StartAssetBundleImportJob", arn("asset-bundle-import-job", "qsm-reviewed", TARGET))):
            self.assertIn((action, resource), pairs)
        self.assertEqual(principals, {arn("group", "staff/readers", TARGET)})
        backup = doctor.requirements("backup", CONFIG, plan, ENV, "aws", None)[0]
        self.assertIn(("quicksight:DescribeDataSetPermissions", arn("dataset", "p-data", TARGET)), backup)
        export = doctor.requirements("export", CONFIG, plan, ENV, "aws", None)[0]
        self.assertIn(("quicksight:DescribeDashboard", arn("dashboard", "board", TARGET)), export)

    def test_planless_permission_rule_requires_target_ids(self):
        config = {**CONFIG, "override_permissions": {"Dashboards": [{}]}}
        with self.assertRaisesRegex(doctor.MigrationError, "requires DashboardIds"):
            doctor.requirements("verify", config, None, ENV, "aws", None)

    def test_simulation_decisions_and_missing_context(self):
        runner = doctor.Runner(ENV)
        iam = aws_client("iam")
        actions = ["kms:DescribeKey", "kms:GetPublicKey", "kms:Sign", "kms:Verify"]
        expected = {"PolicySourceArn": USER, "ActionNames": actions, "ResourceArns": [TRUSTED_KEY]}
        rows = [{"EvalActionName": action, "EvalResourceName": TRUSTED_KEY, "EvalDecision": decision}
                for action, decision in zip(actions, ("allowed", "explicitDeny", "implicitDeny", "implicitDeny"))]
        rows[-1]["MissingContextValues"] = ["aws:PrincipalTag/team"]
        with patch.object(runner, "client", return_value=iam), Stubber(iam) as stub:
            stub.add_response("simulate_principal_policy", {"EvaluationResults": rows[:2], "IsTruncated": True,
                              "Marker": "next"}, expected)
            stub.add_response("simulate_principal_policy", {"EvaluationResults": rows[2:]}, dict(expected, Marker="next"))
            runner.simulate(USER, {(a, TRUSTED_KEY) for a in actions})
            stub.assert_no_pending_responses()
        self.assertEqual([runner.decisions[(a.lower(), TRUSTED_KEY)][0] for a in actions], ["OK", "DENIED", "DENIED", "UNKNOWN"])

    def test_simulation_cannot_confirm_cross_account_or_an_unreturned_resource(self):
        runner = doctor.Runner(ENV)
        iam = aws_client("iam")
        external = TRUSTED_KEY.replace(TARGET, "111122223333")
        with patch.object(runner, "client", return_value=iam), Stubber(iam) as stub:
            expected = {"PolicySourceArn": USER, "ActionNames": ["kms:Sign", "kms:Verify"], "ResourceArns": [external]}
            stub.add_response("simulate_principal_policy", {"EvaluationResults": [
                {"EvalActionName": "kms:Sign", "EvalResourceName": external, "EvalDecision": "allowed"},
                {"EvalActionName": "kms:Verify", "EvalResourceName": TRUSTED_KEY, "EvalDecision": "allowed"},
            ]}, expected)
            runner.simulate(USER, {("kms:Verify", external), ("kms:Sign", external)})
        self.assertEqual(runner.decisions[("kms:sign", external)][0], "UNKNOWN")
        self.assertNotIn(("kms:verify", external), runner.decisions)

    def test_unavailable_simulation_keeps_full_action_list_and_unknown_exit(self):
        runner = doctor.Runner(ENV)
        iam = aws_client("iam")
        sts = aws_client("sts")
        kms = aws_client("kms")
        runner.clients = {("iam", None): iam, ("sts", None): sts, ("kms", REGION): kms}
        with Stubber(iam) as i, Stubber(sts) as s, Stubber(kms) as k, patch.object(doctor, "Runner", return_value=runner):
            s.add_response("get_caller_identity", {"Account": TARGET, "Arn": USER, "UserId": "runner"}, {})
            k.add_response("get_public_key", {}, {"KeyId": TRUSTED_KEY})
            k.add_response("describe_key", {"KeyMetadata": {"KeyId": TRUSTED_KEY}}, {"KeyId": TRUSTED_KEY})
            i.add_client_error("simulate_principal_policy", "AccessDenied")
            report = doctor.diagnose(CONFIG, steps=["sign"], key=TRUSTED_KEY)
            self.assertEqual(report["exit_code"], 2)
            self.assertEqual(report["summary"], {"sign": "UNKNOWN"})
            self.assertEqual({r["action"] for r in report["checks"]}, {
                "sts:GetCallerIdentity", "kms:Sign", "kms:GetPublicKey", "kms:DescribeKey"})
            self.assertIn("simulation unavailable", report["checks"][-1]["detail"])
            for stub in (i, s, k):
                stub.assert_no_pending_responses()

    def test_read_probes_use_identity_region_bucket_owner_and_key_region(self):
        target = dict(CONFIG["target"], identity_region="us-west-2")
        namespace = "staff"
        group = f"arn:aws:quicksight:us-west-2:{TARGET}:group/{namespace}/analytics"
        config = dict(CONFIG, target=target, staging_bucket="reporting-stage", override_permissions={
            "Dashboards": [{"DashboardIds": ["board"], "Permissions": {"Principals": [group], "Actions": ["quicksight:DescribeDashboard"]}}]})
        key = TRUSTED_KEY.replace(REGION, "eu-west-1")
        runner = doctor.Runner(Environment.parse(target, "target"))
        def probe(service, method, params, region=None):
            if method == "get_caller_identity":
                return "OK", "live read", {"Account": TARGET, "Arn": USER}
            return "OK", "live read", {}
        with patch.object(doctor, "Runner", return_value=runner), patch.object(runner, "simulate"), patch.object(
                runner, "probe", side_effect=probe) as reads:
            report = doctor.diagnose(config, steps=["apply"], key=key)
        reads.assert_any_call("quicksight", "describe_group",
                              {"AwsAccountId": TARGET, "Namespace": namespace, "GroupName": "analytics"}, "us-west-2")
        reads.assert_any_call("s3", "head_bucket", {"Bucket": "reporting-stage", "ExpectedBucketOwner": TARGET}, None)
        reads.assert_any_call("kms", "get_public_key", {"KeyId": key}, "eu-west-1")
        self.assertTrue(any(row["resource"] == group for row in report["checks"]))

    def test_live_probe_rejects_mutations_and_secret_reads_before_client_creation(self):
        runner = doctor.Runner(ENV)
        with patch.object(runner, "client") as client:
            for service, method in (("quicksight", "create_ingestion"), ("s3", "put_object"),
                                    ("iam", "create_role"), ("kms", "sign"),
                                    ("secretsmanager", "get_secret_value"), ("s3", "delete_bucket")):
                with self.subTest(method=method), self.assertRaisesRegex(doctor.MigrationError, "blocked"):
                    runner.probe(service, method, {})
            for alias in ("alias/aws/s3", f"arn:aws:kms:{REGION}:{TARGET}:alias/aws/secretsmanager"):
                with self.assertRaisesRegex(doctor.MigrationError, "predefined AWS alias"):
                    runner.probe("kms", "describe_key", {"KeyId": alias})
            client.assert_not_called()

    def test_wrong_plan_profile_is_rejected_before_credential_lookup(self):
        plan = dict(CONFIG, target={**CONFIG["target"], "profile": "another-runner"})
        with patch.object(doctor, "Runner") as runner, self.assertRaisesRegex(doctor.MigrationError, "target profile"):
            doctor.diagnose(CONFIG, plan, steps=["verify"])
        runner.assert_not_called()

    def test_restore_uses_its_own_job_and_staging_digest(self):
        plan = dict(CONFIG, approval="none", planned_assets=["dashboard/board.json"],
                    plan_id="forward", bundle_sha256="forwardhash", staging_bucket="bucket", override_parameters={})
        pairs, _, unknown = doctor.requirements("restore", CONFIG, plan, ENV, "aws", None)
        self.assertTrue(unknown)
        self.assertFalse(any("forward" in r for _, r in pairs))
        restored = dict(plan, restore={"forward_plan_id": "forward"}, plan_id="restore", bundle_sha256="restorehash")
        pairs, _, unknown = doctor.requirements("restore", CONFIG, restored, ENV, "aws", None)
        self.assertFalse(unknown)
        self.assertIn(("s3:GetObject", "arn:aws:s3:::bucket/qs-migrate/restorehash.qs"), pairs)
        self.assertIn(("quicksight:StartAssetBundleImportJob", arn("asset-bundle-import-job", "qsm-restore", TARGET)), pairs)

    def test_runner_policies_and_metadata_change_required_permissions(self):
        secret = f"arn:aws:secretsmanager:{REGION}:{TARGET}:secret:sales"
        key = TRUSTED_KEY
        plan = dict(CONFIG, approval="none", planned_assets=["dataset/sales.json"], plan_id="id",
                    bundle_sha256="hash", staging_bucket="bucket", override_parameters={"DataSources": [
                        {"DataSourceId": "db", "DataSourceParameters": {"MySqlParameters": {}},
                         "Credentials": {"SecretArn": secret}}]})
        runner = doctor.Runner(ENV)
        def read(service, method, params, region=None):
            responses = {"get_caller_identity": {"Account": TARGET, "Arn": USER},
                         "describe_data_set": {"DataSet": {"ImportMode": "DIRECT_QUERY"}},
                         "get_bucket_encryption": {"ServerSideEncryptionConfiguration": {"Rules": [
                             {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": key}}]}},
                         "describe_secret": {"KmsKeyId": "alias/db"},
                         "describe_key": {"KeyMetadata": {"Arn": key, "KeyState": "Disabled"}}}
            return "OK", "live read", responses.get(method, {})
        with patch.dict(os.environ, {"QS_MIGRATE_REQUIRE_SIGNED": "1", "QS_MIGRATE_REQUIRE_BACKUP": "1"}), patch.object(
                doctor, "Runner", return_value=runner), patch.object(runner, "simulate"), patch.object(runner, "probe", side_effect=read):
            report = doctor.diagnose(CONFIG, plan, steps=["apply", "refresh"])
            signed = doctor.diagnose(CONFIG, plan, steps=["sign"], key=key)
        self.assertTrue(any(r["status"] == "DENIED" and "Disabled" in r["detail"] for r in signed["checks"]))
        apply = {(r["action"], r["resource"]) for r in report["checks"] if r["step"] == "apply"}
        self.assertIn(("kms:Verify", "(signing key)"), apply)
        self.assertIn(("kms:GenerateDataKey", key), apply)
        self.assertIn(("kms:Decrypt", key), apply)
        self.assertIn(("kms:DescribeKey", "alias/db"), apply)
        self.assertIn(("quicksight:StartAssetBundleExportJob", arn("asset-bundle-export-job", "qsm-export-*", TARGET)), apply)
        refresh = {r["action"] for r in report["checks"] if r["step"] == "refresh"}
        self.assertIn("quicksight:DescribeDataSet", refresh)
        self.assertFalse(any("Ingestion" in a for a in refresh))

    def test_assumed_role_with_path(self):
        runner = doctor.Runner(ENV)
        iam = aws_client("iam")
        role = f"arn:aws:iam::{TARGET}:role/path/Runner"
        with patch.object(runner, "client", return_value=iam), Stubber(iam) as stub:
            stub.add_response("get_role", {"Role": {"Arn": role, "Path": "/path/", "RoleName": "Runner",
                              "RoleId": "A" * 16, "CreateDate": "2026-01-01T00:00:00Z"}}, {"RoleName": "Runner"})
            self.assertEqual(runner.policy_source(f"arn:aws:sts::{TARGET}:assumed-role/Runner/session"), role)
