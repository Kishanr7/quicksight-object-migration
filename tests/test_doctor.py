import ast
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

    def test_assumed_role_with_path(self):
        runner = doctor.Runner(ENV)
        iam = aws_client("iam")
        role = f"arn:aws:iam::{TARGET}:role/path/Runner"
        with patch.object(runner, "client", return_value=iam), Stubber(iam) as stub:
            stub.add_response("get_role", {"Role": {"Arn": role, "Path": "/path/", "RoleName": "Runner",
                              "RoleId": "A" * 16, "CreateDate": "2026-01-01T00:00:00Z"}}, {"RoleName": "Runner"})
            self.assertEqual(runner.policy_source(f"arn:aws:sts::{TARGET}:assumed-role/Runner/session"), role)
