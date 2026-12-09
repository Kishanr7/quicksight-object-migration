import base64
import contextlib
import hashlib
import io
import json
import tempfile
import time
import tracemalloc
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import Mock, patch
from zipfile import ZIP_DEFLATED, ZipFile

import boto3
from botocore.exceptions import CredentialRetrievalError, SSOTokenLoadError
from botocore.stub import ANY, Stubber

from quicksight_migration.approval import approval_claims
from quicksight_migration.aws import apply_plan, check_plan_bundle, connect, import_source, verify_bindings, verify_permissions, wait_for_job
from quicksight_migration.cli import main
from quicksight_migration.preflight import MAX_MEMBER_BYTES
from quicksight_migration.model import (
    Environment, MigrationError, build_plan, config_from, load_plan, permission_rules, plan_digest,
)


SOURCE = "111122223333"
TARGET = "444455556666"
REGION = "us-east-1"
DEV = "dev-reporting"
PROD = "prod-reporting"
KEY = "manifests/sales.json"
TRUSTED_KEY = f"arn:aws:kms:{REGION}:{TARGET}:key/12345678-1234-1234-1234-123456789012"


def approval_fixture(plan):
    now = int(time.time())
    return {
        "approval": approval_claims(plan, TRUSTED_KEY, now, now + 3600),
        "signature": base64.b64encode(b"s" * 3309).decode("ascii"),
    }


def arn(kind, asset, account=SOURCE):
    return f"arn:aws:quicksight:{REGION}:{account}:{kind}/{asset}"


def aws_client(service):
    return boto3.client(
        service, aws_access_key_id="dummy", aws_secret_access_key="dummy", region_name=REGION
    )


def fixture_assets(account=SOURCE):
    return {
        "dashboard/operations": {
            "dashboardId": "operations",
            "definition": {"dataSetIdentifierDeclarations": [{"dataSetArn": arn("dataset", "sales", account)}]},
        },
        "dataset/sales": {
            "dataSetId": "sales",
            "logicalTableMap": {"joined": {"source": {"dataSetArn": arn("dataset", "base", account)}}},
        },
        "dataset/base": {
            "dataSetId": "base",
            "physicalTableMap": {"csv": {"s3Source": {"dataSourceArn": arn("datasource", "sales", account)}}},
        },
        "datasource/sales": {
            "dataSourceId": "sales",
            "type": "S3",
            "dataSourceParameters": {
                "s3Parameters": {"manifestFileLocation": {"bucket": DEV, "key": KEY}}
            },
        },
    }


class BackupBindingTests(unittest.TestCase):
    def test_athena_restore_uses_archived_workgroup_and_role(self):
        from quicksight_migration.backup import backed_up_binding
        role = f"arn:aws:iam::{TARGET}:role/analytics"
        entry = backed_up_binding("a", {"type": "ATHENA", "dataSourceParameters": {
            "athenaParameters": {"workGroup": "prior", "roleArn": role}}})
        self.assertEqual(entry["DataSourceParameters"], {"AthenaParameters": {"WorkGroup": "prior", "RoleArn": role}})

    def test_restore_s3_secret_reference_comes_from_backup(self):
        from quicksight_migration.backup import backed_up_binding
        source = fixture_assets(TARGET)["datasource/sales"]
        secret = f"arn:aws:secretsmanager:{REGION}:{TARGET}:secret:old"
        source["credentials"] = {"secretArn": secret}
        self.assertEqual(backed_up_binding("sales", source)["Credentials"], {"SecretArn": secret})

    def test_restore_checks_the_archived_s3_secret_arn(self):
        from quicksight_migration.backup import backed_up_binding, verify_restore
        target = Environment(TARGET, REGION)
        client = aws_client("quicksight")
        label = "datasource/sales"
        source = fixture_assets(TARGET)[label]
        secret = f"arn:aws:secretsmanager:{REGION}:{TARGET}:secret:old"
        source["credentials"] = {"secretArn": secret}
        binding = backed_up_binding("sales", source)
        asset = arn("datasource", "sales", TARGET)
        plan = {"planned_assets": [label + ".json"], "override_parameters": {"DataSources": [binding]},
                "restore": {"exported_assets": {label: asset},
                            "permissions": {label: {"permissions": [], "link_sharing": []}}}}
        request = {"AwsAccountId": TARGET, "DataSourceId": "sales"}
        for actual in (None, secret + "-other", secret):
            with self.subTest(actual=actual), Stubber(client) as stub:
                data = {"Arn": asset, "Type": "S3", "Status": "UPDATE_SUCCESSFUL",
                        "DataSourceParameters": binding["DataSourceParameters"]}
                if actual:
                    data["SecretArn"] = actual
                stub.add_response("describe_data_source", {"DataSource": data}, request)
                if actual == secret:
                    stub.add_response("describe_data_source_permissions", {"DataSourceArn": asset}, request)
                    self.assertEqual(verify_restore(client, target, plan, None), 1)
                else:
                    with self.assertRaisesRegex(MigrationError, "restored secret ARN differs from backup"):
                        verify_restore(client, target, plan, None)

    def test_athena_restore_verifies_planned_workgroup_and_role(self):
        from quicksight_migration.backup import verify_restore
        client = aws_client("quicksight")
        target = Environment(TARGET, REGION)
        label = "datasource/queries"
        source = arn("datasource", "queries", TARGET)
        role = f"arn:aws:iam::{TARGET}:role/analytics"
        connection = {"WorkGroup": "analytics", "RoleArn": role}
        request = {"AwsAccountId": TARGET, "DataSourceId": "queries"}
        plan = {"planned_assets": [label + ".json"], "override_parameters": {"DataSources": [
            {"DataSourceId": "queries", "DataSourceParameters": {"AthenaParameters": connection}}]},
            "restore": {"exported_assets": {label: source},
                        "permissions": {label: {"permissions": [], "link_sharing": []}}}}
        for change in ({"WorkGroup": "other"}, {"RoleArn": role + "-other"}):
            with self.subTest(change=change), Stubber(client) as stub:
                stub.add_response("describe_data_source", {"DataSource": {
                    "Arn": source, "Type": "ATHENA", "Status": "UPDATE_SUCCESSFUL",
                    "DataSourceParameters": {"AthenaParameters": {**connection, **change}}}}, request)
                with self.assertRaisesRegex(MigrationError, "binding differs from backup"):
                    verify_restore(client, target, plan, None)

    def test_partial_schedule_restore_verifies_its_recorded_arn(self):
        from quicksight_migration.backup import verify_restore
        client = aws_client("quicksight")
        target = Environment(TARGET, REGION)
        label = "refreshSchedule/sales/nightly"
        schedule = arn("dataset", "sales/refresh-schedule/nightly", TARGET)
        entry = "refreshSchedule/nightly.json"
        plan = {"planned_assets": [entry], "override_parameters": {}, "refresh_schedule_datasets": {entry: "sales"},
                "restore": {"exported_assets": {label: schedule},
                            "permissions": {label: {"permissions": [], "link_sharing": []}}}}
        with Stubber(client) as stub:
            stub.add_response("describe_refresh_schedule", {"Arn": schedule},
                              {"AwsAccountId": TARGET, "DataSetId": "sales", "ScheduleId": "nightly"})
            self.assertEqual(verify_restore(client, target, plan, None), 1)
            stub.assert_no_pending_responses()

    def test_legacy_sql_backup_requires_archived_secret_and_vpc(self):
        from quicksight_migration.backup import backed_up_binding
        target = Environment(TARGET, REGION)
        source = {"type": "REDSHIFT", "dataSourceParameters": {
            "redshiftParameters": {"clusterId": "warehouse", "database": "sales"}}}
        with self.assertRaisesRegex(MigrationError, "missing or inconsistent archived secret ARN"):
            backed_up_binding("sales", source, target)
        secret = f"arn:aws:secretsmanager:{REGION}:{TARGET}:secret:previous"
        source["credentials"] = {"secretArn": secret}
        with self.assertRaisesRegex(MigrationError, "missing archived VPC"):
            backed_up_binding("sales", source, target)
        vpc = arn("vpcConnection", "original", TARGET)
        source["vpcConnectionProperties"] = {"vpcConnectionArn": vpc}
        old = backed_up_binding("sales", source, target)
        self.assertEqual(old["Credentials"], {"SecretArn": secret})
        self.assertEqual(old["VpcConnectionProperties"], {"VpcConnectionArn": vpc})
        recorded = {"secret_arn": None, "vpc_connection_arn": None}
        self.assertEqual(backed_up_binding("sales", source, target, recorded), old)
        recorded["vpc_connection_arn"] = vpc + "-changed"
        with self.assertRaisesRegex(MigrationError, "archived and live VPC connection ARNs differ"):
            backed_up_binding("sales", source, target, recorded)

    def test_unsupported_backup_bindings_name_the_source(self):
        from quicksight_migration.backup import backed_up_binding
        for source in ({"type": "MYSQL"}, {"type": "ATHENA", "dataSourceParameters": {
                "athenaParameters": {"workGroup": "prior", "consumerAccountRoleArn": "external"}}}):
            with self.subTest(source=source), self.assertRaisesRegex(MigrationError, "cannot restore binding for data source sales"):
                backed_up_binding("sales", source)


def add_readback(stub, *, bucket=PROD, prefix="", dataset_account=TARGET, athena_group=None):
    account = {"AwsAccountId": TARGET}
    stub.add_response("describe_dashboard", {"Dashboard": {
        "Arn": arn("dashboard", prefix + "operations", TARGET),
        "Version": {
            "Status": "CREATION_SUCCESSFUL",
            "DataSetArns": [arn("dataset", prefix + "sales", dataset_account)],
        },
    }}, {**account, "DashboardId": prefix + "operations"})
    if dataset_account != TARGET:
        return
    stub.add_response("describe_data_set", {"DataSet": {
        "Arn": arn("dataset", prefix + "sales", TARGET),
        "LogicalTableMap": {"joined": {
            "Alias": "base",
            "Source": {"DataSetArn": arn("dataset", prefix + "base", TARGET)},
        }},
    }}, {**account, "DataSetId": prefix + "sales"})
    physical = {"DataSourceArn": arn("datasource", prefix + "sales", TARGET),
                "InputColumns": [{"Name": "id", "Type": "STRING"}]}
    if athena_group:
        physical.update(Schema="analytics", Name="orders")
    stub.add_response("describe_data_set", {"DataSet": {
        "Arn": arn("dataset", prefix + "base", TARGET),
        "PhysicalTableMap": {"orders" if athena_group else "csv": {
            "RelationalTable" if athena_group else "S3Source": physical}},
    }}, {**account, "DataSetId": prefix + "base"})
    parameters = ({"AthenaParameters": {"WorkGroup": athena_group}} if athena_group else
                  {"S3Parameters": {"ManifestFileLocation": {"Bucket": bucket, "Key": KEY}}})
    stub.add_response("describe_data_source", {"DataSource": {
        "Arn": arn("datasource", prefix + "sales", TARGET),
        "Type": "ATHENA" if athena_group else "S3",
        "Status": "CREATION_SUCCESSFUL",
        "DataSourceParameters": parameters,
    }}, {**account, "DataSourceId": prefix + "sales"})


class MigrationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.config_path = self.root / "migration.json"
        self.plan_path = self.root / "promotion.plan.json"
        self.approval_path = self.root / "promotion.approval.json"
        self.bundle = self.root / "export.qs"
        self.config = {
            "source": {"account_id": SOURCE, "region": REGION},
            "target": {"account_id": TARGET, "region": REGION},
            "dashboard_ids": ["operations"],
            "bindings": {"sales": {"manifest": f"s3://{PROD}/{KEY}"}},
        }
        self.write_config()
        self.write_bundle()
        # The deployment unit tests isolate KMS. The wire tests supply it over TLS.
        verifier = patch("quicksight_migration.aws.verify_signature")
        verifier.start()
        self.addCleanup(verifier.stop)

    def write_config(self):
        self.config_path.write_text(json.dumps(self.config), encoding="utf-8")

    def write_bundle(self, assets=None):
        with ZipFile(self.bundle, "w") as archive:
            for name, document in (assets or fixture_assets()).items():
                archive.writestr(f"{name}.json", json.dumps(document))

    def plan(self):
        return build_plan(self.bundle, config_from(self.config_path))

    def apply_approved(self, plan, timeout=1, interval=1):
        return apply_plan(
            self.bundle, plan, timeout, interval, approval=approval_fixture(plan), trusted_key=TRUSTED_KEY,
        )

    def run_cli(self, *arguments):
        output, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            code = main([str(item) for item in arguments])
        return code, output.getvalue(), errors.getvalue()

    def test_analysis_selection_validation(self):
        self.config["dashboard_ids"] = []
        for ids in ([], "bad", ["a/b"], ["duplicate", "duplicate"], list(map(str, range(101)))):
            with self.subTest(ids=ids):
                self.config["analysis_ids"] = ids
                self.write_config()
                with self.assertRaises(MigrationError):
                    config_from(self.config_path)
        self.config.update(analysis_ids=["a"], dashboard_ids=list(map(str, range(100))))
        self.write_config()
        with self.assertRaisesRegex(MigrationError, "100 IDs in total"):
            config_from(self.config_path)

    def test_analysis_plan_requires_selected_assets_and_valid_dataset_paths(self):
        assets = fixture_assets()
        assets["analysis/authors"] = {"definition": {"dataSetIdentifierDeclarations": [
            {"dataSetArn": arn("dataset", "absent")}]}}
        self.write_bundle(assets)
        with self.assertRaisesRegex(MigrationError, "exactly match analysis_ids"):
            self.plan()
        self.config["analysis_ids"] = ["authors"]
        self.write_config()
        with self.assertRaisesRegex(MigrationError, "analysis authors -> dataset absent: missing"):
            self.plan()

    def test_mixed_plan_requires_review_of_each_bundled_analysis(self):
        assets = fixture_assets()
        assets["analysis/authors"] = {"definition": assets["dashboard/operations"]["definition"]}
        self.write_bundle(assets)
        self.config["analysis_ids"] = ["authors"]
        self.write_config()
        plan = self.plan()
        self.assertEqual(plan["analysis_ids"], ["authors"])
        # A dashboard that shares its dataset cannot substitute for the analysis at signing.
        binding = plan["expected_bindings"]["analysis/authors"][0]
        original = binding["path"]
        binding["path"] = original[1:]
        with self.assertRaisesRegex(MigrationError, "reviewed dataset paths differ"):
            check_plan_bundle(self.bundle, plan, plan["created_at"])
        binding["path"] = original
        del plan["expected_bindings"]["analysis/authors"]
        with self.assertRaisesRegex(MigrationError, "analysis inventory"):
            check_plan_bundle(self.bundle, plan, plan["created_at"])
        del plan["analysis_ids"]
        plan["planned_assets"].remove("analysis/authors.json")
        with self.assertRaisesRegex(MigrationError, "analysis inventory"):
            check_plan_bundle(self.bundle, plan, plan["created_at"])

    def test_analysis_permission_overrides_are_scoped_to_the_analysis(self):
        assets = fixture_assets()
        assets["analysis/operations"] = {"definition": assets["dashboard/operations"]["definition"]}
        self.write_bundle(assets)
        grant = {"Principals": [arn("group", "default/authors", TARGET)], "Actions": ["quicksight:UpdateAnalysis"]}
        rule = {"AnalysisIds": ["*"], "Permissions": grant}
        self.config.update(prefix="prod-", analysis_ids=["operations"], override_permissions={"Analyses": [rule]})
        self.write_config()
        rules = permission_rules(self.plan(), Environment(TARGET, REGION))
        self.assertEqual(set(rules), {("Analyses", "prod-operations")})
        grant["Actions"] = ["quicksight:UpdateDashboard"]
        self.write_config()
        with self.assertRaisesRegex(MigrationError, "cannot be granted on an analysis"):
            self.plan()

    def test_analysis_override_rule_count_matches_aws(self):
        assets = fixture_assets()
        for key in ("authors", "finance"):
            assets["analysis/" + key] = {"definition": assets["dashboard/operations"]["definition"]}
        self.write_bundle(assets)
        grants = {"Principals": [arn("group", "default/authors", TARGET)], "Actions": ["quicksight:UpdateAnalysis"]}
        self.config.update(analysis_ids=["authors", "finance"], override_permissions={"Analyses": [
            {"AnalysisIds": [key], "Permissions": grants} for key in ("authors", "finance")]})
        self.write_config()
        with self.assertRaisesRegex(MigrationError, "Analyses must contain exactly one rule"):
            self.plan()
        self.config["override_permissions"]["Analyses"] = [{"AnalysisIds": ["authors", "finance"], "Permissions": grants}]
        self.write_config()
        rules = permission_rules(self.plan(), Environment(TARGET, REGION))
        self.assertEqual(set(rules), {("Analyses", "authors"), ("Analyses", "finance")})

    def test_backup_inventory_cannot_omit_a_bundled_asset(self):
        plan = self.plan()
        plan["planned_assets"].remove("dashboard/operations.json")
        with self.assertRaisesRegex(MigrationError, "reviewed asset inventory differs"):
            check_plan_bundle(self.bundle, plan, plan["created_at"])
        # Plans predating the inventory field still work without backup.
        del plan["planned_assets"]
        check_plan_bundle(self.bundle, plan, plan["created_at"])

    def test_shared_dataset_does_not_hide_an_omitted_or_changed_dashboard(self):
        assets = fixture_assets()
        assets["analysis/authors"] = {"definition": assets["dashboard/operations"]["definition"]}
        self.write_bundle(assets)
        self.config.update(analysis_ids=["authors"], prefix="qa-")
        self.write_config()
        for change in ("omit", "shorten", "duplicate"):
            with self.subTest(change=change):
                plan = self.plan()
                dashboard = plan["expected_bindings"]["qa-operations"]
                if change == "omit":
                    del plan["expected_bindings"]["qa-operations"]
                elif change == "shorten":
                    dashboard[0]["path"].pop(0)
                else:
                    dashboard.append(deepcopy(dashboard[0]))
                with self.assertRaisesRegex(MigrationError, "dashboard operations: reviewed dataset paths differ"):
                    check_plan_bundle(self.bundle, plan, plan["created_at"])

    def test_dashboard_only_review_rejects_an_omitted_shared_root(self):
        assets = fixture_assets()
        extra = deepcopy(assets["dashboard/operations"])
        extra["dashboardId"] = "second"
        assets["dashboard/second"] = extra
        self.write_bundle(assets)
        self.config["dashboard_ids"].append("second")
        self.write_config()
        plan = self.plan()
        del plan["expected_bindings"]["second"]
        with self.assertRaisesRegex(MigrationError, "dashboard second: reviewed dataset paths differ"):
            check_plan_bundle(self.bundle, plan, plan["created_at"])

    def test_archive_rejects_mixed_case_core_asset_directories(self):
        for kind in ("Dashboard", "dataSet", "dataSource"):
            with self.subTest(kind=kind):
                assets = fixture_assets()
                assets[f"{kind}/extra"] = {}
                self.write_bundle(assets)
                with self.assertRaisesRegex(MigrationError, f"expected {kind.lower()}/"):
                    self.plan()

    def test_verify_unhealthy_analysis_status(self):
        target = Environment(TARGET, REGION)
        client = aws_client("quicksight")
        with Stubber(client) as stub:
            stub.add_response("describe_analysis", {"Analysis": {"Arn": arn("analysis", "authors", TARGET),
                              "Status": "UPDATE_FAILED"}}, {"AwsAccountId": TARGET, "AnalysisId": "authors"})
            with self.assertRaisesRegex(MigrationError, "analysis authors: analysis is not healthy"):
                verify_bindings(client, target, {"analysis/authors": []})
            stub.assert_no_pending_responses()

    def test_existing_plan_payloads_match_main(self):
        # Digests of the stable fields produced by main (6537817) with these same fixtures.
        def stable_digest():
            plan = self.plan()
            volatile = {"created_at", "nonce", "bundle_sha256", "plan_id"}
            return plan_digest({k: v for k, v in plan.items() if k not in volatile})

        self.assertEqual(stable_digest(), "529c63d3824f9fb5680d0c35354650a443c23e9d280f2a6aa93c280eb915174c")
        assets = fixture_assets()
        assets["datasource/sales"]["type"] = "ATHENA"
        assets["dataset/base"]["physicalTableMap"] = {"t": {"relationalTable": {
            "dataSourceArn": arn("datasource", "sales"), "schema": "analytics", "name": "orders"}}}
        self.write_bundle(assets)
        self.config["bindings"]["sales"] = {"type": "athena", "work_group": "prod"}
        self.config["athena_databases"] = ["analytics"]
        self.write_config()
        self.assertEqual(stable_digest(), "4662e5d5da734b0f1b243749d8dfa6e117190449a371cdc32ec08a5601269b6d")

    def test_sql_config_rejects_invalid_targets_and_plain_credentials(self):
        binding = {"type": "redshift", "cluster_id": "warehouse", "host": "db.example.com",
                   "port": 5439, "database": "reporting",
                   "secret_arn": f"arn:aws:secretsmanager:{REGION}:{TARGET}:secret:reporting-AbCdEf"}
        for change in ({"port": 0}, {"port": True}, {"port": 65536}, {"database": "a;b"},
                       {"host": "https://example.com"}, {"workgroup_name": "also-set"}, {"cluster_id": "bad/one"},
                       {"username": "user"}, {"password": "x"}, {"secret_arn": ""},
                       {"vpc_connection_arn": arn("vpcConnection", "wrong", SOURCE)},
                       {"host": f"prod.{TARGET}.{REGION}.redshift-serverless.amazonaws.com"}):
            self.config["bindings"]["sales"] = {**binding, **change}
            self.write_config()
            with self.subTest(change=change), self.assertRaises(MigrationError):
                config_from(self.config_path)
        self.config["bindings"]["sales"] = binding
        self.write_config()
        with self.assertRaisesRegex(MigrationError, "must match bundle data source type S3"):
            self.plan()

    def test_sql_private_source_requires_explicit_target_vpc(self):
        assets = fixture_assets()
        assets["datasource/sales"] = {"type": "POSTGRESQL", "vpcConnectionProperties": {
            "vpcConnectionArn": arn("vpcConnection", "dev")}}
        assets["dataset/base"]["physicalTableMap"] = {"t": {"relationalTable": {
            "dataSourceArn": arn("datasource", "sales"), "schema": "public", "name": "orders"}}}
        binding = {"type": "postgresql", "database": "prod", "port": 5432, "host": "db.example.com",
                   "secret_arn": f"arn:aws:secretsmanager:{REGION}:{TARGET}:secret:db-AbCdEf"}
        self.config["bindings"]["sales"] = binding
        self.write_config()
        self.write_bundle(assets)
        with self.assertRaisesRegex(MigrationError, "explicit target VPC"):
            self.plan()
        binding["vpc_connection_arn"] = arn("vpcConnection", "prod", TARGET)
        self.write_config()
        assets["vpcConnection/dev"] = {"vpcConnectionId": "dev"}
        self.write_bundle(assets)
        with self.assertRaisesRegex(MigrationError, "bundled VPC"):
            self.plan()

    def test_older_sdk_cannot_silently_verify_redshift_catalog(self):
        from quicksight_migration.sql import require_sql_readback
        reader = Mock()
        reader.meta.service_model.shape_for.return_value.members = {"Host", "Port", "Database", "ClusterId"}
        for plan in ({}, {"sql_types": {"db": "MYSQL"}}):
            require_sql_readback(reader, plan)
        reader.meta.service_model.shape_for.assert_not_called()
        with self.assertRaisesRegex(ValueError, "upgrade boto3.*FederatedCatalog"):
            require_sql_readback(reader, {"sql_types": {"db": "REDSHIFT"}})

    def test_redshift_cluster_only_archive_and_authentication_drift(self):
        from quicksight_migration.backup import backed_up_binding
        from quicksight_migration.sql import connection_comparisons
        source = {"type": "REDSHIFT", "secretArn": f"arn:aws:secretsmanager:{REGION}:{TARGET}:secret:old-AbCdEf",
                  "vpcConnectionProperties": {"vpcConnectionArn": arn("vpcConnection", "private", TARGET)},
                  "dataSourceParameters": {"redshiftParameters": {"clusterId": "warehouse", "database": "old"}}}
        override = backed_up_binding("sales", source, Environment(TARGET, REGION))
        params = {"ClusterId": "warehouse", "Database": "old", "Host": "warehouse.example.com", "Port": 5439}
        live = {"Type": "REDSHIFT", "SecretArn": source["secretArn"],
                "VpcConnectionProperties": override["VpcConnectionProperties"],
                "DataSourceParameters": {"RedshiftParameters": params}}

        def differences():
            return {key for key, current, wanted in connection_comparisons("REDSHIFT", override, live)
                    if current != wanted}

        self.assertEqual(differences(), set())
        for field, value, expected in (
            ("ClusterId", "another", "ClusterId"), ("FederatedCatalog", "db@catalog", "FederatedCatalog"),
            ("IAMParameters", {"RoleArn": "role"}, "IAMParameters"),
            ("IdentityCenterConfiguration", {"EnableIdentityPropagation": True}, "EnableIdentityPropagation"),
        ):
            with self.subTest(field=field), patch.dict(params, {field: value}):
                self.assertIn(expected, differences())

    def test_sql_plan_rejects_ambiguous_or_malformed_physical_tables(self):
        from quicksight_migration.model import sql_queries
        target = Environment(TARGET, REGION)
        ref = arn("datasource", "sales", TARGET)
        for table in ([], {"relationalTable": "bad"}, {"customSql": {"dataSourceArn": ref, "sqlQuery": "select 1"},
                      "relationalTable": {"dataSourceArn": ref, "name": "orders"}}):
            with self.subTest(table=table), self.assertRaisesRegex(MigrationError, "dataset ds, physical table t"):
                sql_queries({"physicalTableMap": {"t": table}}, target, {"sales"}, dataset_id="ds",
                            relational_sources={"sales"})

    def test_redshift_archive_requires_secret_and_vpc(self):
        from quicksight_migration.backup import backed_up_binding
        target = Environment(TARGET, REGION)
        source = {"type": "REDSHIFT", "dataSourceParameters": {"redshiftParameters": {
            "clusterId": "old", "host": "old.example.com", "port": 5439, "database": "sales"}}}
        with self.assertRaisesRegex(MigrationError, "secret ARN"):
            backed_up_binding("sales", source, target)
        source["secretArn"] = f"arn:aws:secretsmanager:{REGION}:{TARGET}:secret:sales-AbCdEf"
        with self.assertRaisesRegex(MigrationError, "VPC connection ARN"):
            backed_up_binding("sales", source, target)

    def test_export_plan_apply_verify_with_sdk_contracts(self):
        config = deepcopy(self.config)
        config["prefix"] = "prod-"
        self.config = config
        self.write_config()
        plan = self.plan()
        job_id = {"AwsAccountId": TARGET, "AssetBundleImportJobId": "qsm-" + plan["plan_id"]}
        exported = self.root / "download.qs"
        source_client = aws_client("quicksight")
        target_client = aws_client("quicksight")
        sessions = [Mock(), Mock(), Mock()]
        sessions[0].get_partition_for_region.return_value = "aws"
        sessions[0].client.return_value = source_client
        for session in sessions[1:]:
            session.client.return_value = target_client
        export_req = {"AwsAccountId": SOURCE, "AssetBundleExportJobId": "qsm-export-fixture"}
        export_options = {
            "ResourceArns": [arn("dashboard", "operations")],
            "IncludeAllDependencies": True,
            "IncludePermissions": False,
            "ExportFormat": "QUICKSIGHT_JSON",
        }
        with Stubber(source_client) as source, Stubber(target_client) as target:
            source.add_response("start_asset_bundle_export_job", {}, {**export_req, **export_options})
            source.add_response("describe_asset_bundle_export_job", {
                **export_options, "JobStatus": "SUCCESSFUL", "DownloadUrl": "https://example.invalid/asset.qs"
            }, export_req)
            target.add_client_error(
                "describe_asset_bundle_import_job", service_error_code="ResourceNotFoundException",
                expected_params=job_id,
            )
            target.add_response("start_asset_bundle_import_job", {}, {
                **job_id,
                "AssetBundleImportSource": {"Body": self.bundle.read_bytes()},
                "OverrideParameters": plan["override_parameters"],
                "FailureAction": "ROLLBACK",
            })
            target.add_response("describe_asset_bundle_import_job", {"JobStatus": "IN_PROGRESS"}, job_id)
            target.add_response("describe_asset_bundle_import_job", {"JobStatus": "SUCCESSFUL"}, job_id)
            add_readback(target, prefix="prod-")
            add_readback(target, prefix="prod-")
            with (patch("quicksight_migration.aws.connect", side_effect=sessions),
                  patch("quicksight_migration.aws.uuid.uuid4", return_value=Mock(hex="fixture")),
                  patch("quicksight_migration.aws.open_bundle_url", return_value=io.BytesIO(self.bundle.read_bytes())),
                  patch("quicksight_migration.aws.time.sleep"),
                  patch("quicksight_migration.model.secrets.token_hex", return_value=plan["nonce"]),
                  patch("quicksight_migration.model.time.time", return_value=plan["created_at"])):
                self.assertEqual(self.run_cli("export", "--config", self.config_path, "--output", exported)[0], 0)
                self.assertEqual(exported.read_bytes(), self.bundle.read_bytes())
                code, output, errors = self.run_cli(
                    "plan", "--offline", "--config", self.config_path, "--bundle", exported, "--output", self.plan_path
                )
                self.assertEqual((code, errors), (0, ""))
                self.assertIn("prod-operations -> prod-sales -> prod-base -> prod-sales", output)
                self.assertEqual(load_plan(self.plan_path), plan)
                self.approval_path.write_text(json.dumps(approval_fixture(plan)), encoding="utf-8")
                for args in (
                    ("apply", "--plan", self.plan_path, "--bundle", exported,
                     "--approval", self.approval_path, "--trusted-key-arn", TRUSTED_KEY),
                    ("verify", "--plan", self.plan_path),
                ):
                    code, output, errors = self.run_cli(*args)
                    self.assertEqual((code, errors), (0, ""))
                    self.assertIn("Verified 1", output)
            source.assert_no_pending_responses()
            target.assert_no_pending_responses()

    def test_resume_does_not_start_a_second_import(self):
        plan = self.plan()
        req = {"AwsAccountId": TARGET, "AssetBundleImportJobId": "qsm-" + plan["plan_id"]}
        client = aws_client("quicksight")
        session = Mock()
        session.client.return_value = client
        with Stubber(client) as stub, patch("quicksight_migration.aws.connect", return_value=session):
            stub.add_response("describe_asset_bundle_import_job", {"JobStatus": "SUCCESSFUL"}, req)
            stub.add_response("describe_asset_bundle_import_job", {"JobStatus": "SUCCESSFUL"}, req)
            add_readback(stub)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(self.apply_approved(plan), 1)
            stub.assert_no_pending_responses()

    def test_failed_rollback_reports_failure(self):
        describe = Mock(side_effect=[
            {"JobStatus": "FAILED_ROLLBACK_IN_PROGRESS"},
            {"JobStatus": "FAILED_ROLLBACK_COMPLETED", "Errors": [{"Type": "AccessDenied"}]},
        ])
        with patch("quicksight_migration.aws.time.sleep"):
            with self.assertRaisesRegex(MigrationError, "FAILED_ROLLBACK_COMPLETED.*AccessDenied"):
                wait_for_job(describe, "job", 2, 1)

    def test_poll_timeout_includes_the_job_id(self):
        with patch("quicksight_migration.aws.time.monotonic", side_effect=[100, 102]):
            with self.assertRaisesRegex(MigrationError, "timed out waiting for job fixture"):
                wait_for_job(lambda: {"JobStatus": "IN_PROGRESS"}, "fixture", 1, 1)

    def test_modified_bundle_never_connects_to_aws(self):
        plan = self.plan()
        self.bundle.write_bytes(self.bundle.read_bytes() + b"changed")
        with patch("quicksight_migration.aws.connect") as session:
            with self.assertRaisesRegex(MigrationError, "bundle changed"):
                self.apply_approved(plan)
            session.assert_not_called()

    def test_expired_plan_never_connects_to_aws(self):
        plan = self.plan()
        plan["created_at"] = int(time.time()) - 14 * 86400
        plan["plan_id"] = plan_digest({key: value for key, value in plan.items() if key != "plan_id"})
        with patch("quicksight_migration.aws.connect") as session:
            with self.assertRaisesRegex(MigrationError, "safe import window"):
                self.apply_approved(plan)
            session.assert_not_called()

    def test_changed_plan_is_rejected(self):
        plan = self.plan()
        plan["target"]["account_id"] = SOURCE
        self.plan_path.write_text(json.dumps(plan), encoding="utf-8")
        with self.assertRaisesRegex(MigrationError, "changed after creation"):
            load_plan(self.plan_path)

    def test_approval_that_expires_during_staging_never_starts_import(self):
        plan = self.plan()
        approval = approval_fixture(plan)
        clock = [approval["approval"]["issued_at"]]
        client = aws_client("quicksight")
        session = Mock()
        session.client.return_value = client
        req = {"AwsAccountId": TARGET, "AssetBundleImportJobId": "qsm-" + plan["plan_id"]}

        def stage(*args):
            clock[0] = approval["approval"]["expires_at"]
            return {"S3Uri": "s3://staging/fixture.qs"}

        with (Stubber(client) as stub,
              patch("quicksight_migration.aws.connect", return_value=session),
              patch("quicksight_migration.aws.import_source", side_effect=stage),
              patch("quicksight_migration.aws.time.time", side_effect=lambda: clock[0]),
              contextlib.redirect_stdout(io.StringIO())):
            stub.add_client_error(
                "describe_asset_bundle_import_job", service_error_code="ResourceNotFoundException",
                expected_params=req,
            )
            with self.assertRaisesRegex(MigrationError, "approval has expired"):
                apply_plan(self.bundle, plan, 1, 1, approval=approval, trusted_key=TRUSTED_KEY)
            stub.assert_no_pending_responses()

    def test_unsigned_plan_expiring_during_staging_never_starts_import(self):
        from quicksight_migration.aws import MAX_PLAN_AGE
        plan = self.plan()
        plan["approval"] = "none"
        plan["plan_id"] = plan_digest({k: v for k, v in plan.items() if k != "plan_id"})
        clock = [plan["created_at"] + MAX_PLAN_AGE - 1]
        client = aws_client("quicksight")
        session = Mock()
        session.client.return_value = client

        def stage(*args):
            clock[0] += 1
            return {"Body": b"fixture"}

        with (Stubber(client) as stub, patch("quicksight_migration.aws.connect", return_value=session),
              patch("quicksight_migration.aws.import_source", side_effect=stage),
              patch("quicksight_migration.aws.time.time", side_effect=lambda: clock[0])):
            stub.add_client_error("describe_asset_bundle_import_job", service_error_code="ResourceNotFoundException",
                                  expected_params={"AwsAccountId": TARGET, "AssetBundleImportJobId": "qsm-" + plan["plan_id"]})
            with self.assertRaisesRegex(MigrationError, "safe import window"):
                apply_plan(self.bundle, plan, 1, 1, unsigned_plan_id=plan["plan_id"])
            stub.assert_no_pending_responses()

    def test_arns_must_match_partition_and_identify_a_resource(self):
        from quicksight_migration.backup import asset_arn
        from quicksight_migration.model import permission_grants, resource_id
        target = Environment(TARGET, REGION)
        foreign = arn("dataset", "sales", TARGET).replace("arn:aws:", "arn:aws-cn:")
        with self.assertRaises(MigrationError):
            resource_id(foreign, "dataset", target)
        with self.assertRaises(MigrationError):
            asset_arn({"Arn": foreign}, "dataset/sales", target)
        principal = arn("group", "default/readers", TARGET).replace("arn:aws:", "arn:aws-cn:")
        with self.assertRaises(MigrationError):
            permission_grants({"Principals": [principal], "Actions": ["quicksight:DescribeDashboard"]}, target)
        for field, value in (("role_arn", f"arn:aws:iam::{TARGET}:role/"),
                             ("secret_arn", f"arn:aws:secretsmanager:{REGION}:{TARGET}:secret:"),
                             ("role_arn", f"arn:aws-cn:iam::{TARGET}:role/valid")):
            with self.subTest(value=value):
                self.config["bindings"]["sales"][field] = value
                self.write_config()
                with self.assertRaisesRegex(MigrationError, field):
                    config_from(self.config_path)
                del self.config["bindings"]["sales"][field]
        self.assertEqual(Environment(TARGET, "cn-north-1").partition, "aws-cn")
        self.assertEqual(Environment(TARGET, "us-gov-west-1").partition, "aws-us-gov")

    def test_same_environment_requires_prefix(self):
        self.config["target"]["account_id"] = SOURCE
        self.write_config()
        with self.assertRaisesRegex(MigrationError, "require a target prefix"):
            self.plan()

    def test_wrong_permission_asset_and_source_role_are_rejected(self):
        grant = {
            "DashboardIds": ["operations"],
            "Permissions": {
                "Principals": [arn("group", "default/prod-readers", TARGET)],
                "Actions": ["quicksight:DescribeDashboard"],
            },
        }
        self.config["prefix"] = "prod-"
        self.config["override_permissions"] = {"Dashboards": [grant]}
        self.write_config()
        with self.assertRaisesRegex(MigrationError, "including any prefix"):
            self.plan()

        for role in (f"arn:aws:iam::{SOURCE}:role/quick-dev", f"arn:aws:iam::{TARGET}:user/quick-prod"):
            with self.subTest(role=role):
                self.config["bindings"]["sales"]["role_arn"] = role
                self.write_config()
                with self.assertRaisesRegex(MigrationError, "role_arn for sales"):
                    self.plan()

    def test_verified_theme_grants_and_dashboard_link_sharing_use_native_api_shapes(self):
        assets = fixture_assets()
        assets["theme/custom"] = {"resourceType": "theme"}
        self.write_bundle(assets)
        namespace = arn("namespace", "default", TARGET)
        group = arn("group", "default/maintainers", TARGET)
        self.config["override_permissions"] = {
            "Dashboards": [{
                "DashboardIds": ["operations"],
                "LinkSharingConfiguration": {"Permissions": {
                    "Principals": [namespace], "Actions": ["quicksight:QueryDashboard"],
                }},
            }],
            "Themes": [{
                "ThemeIds": ["custom"],
                "Permissions": {"Principals": [group], "Actions": ["quicksight:DescribeTheme", "quicksight:ListThemeVersions"]},
            }],
        }
        self.write_config()
        target = Environment(TARGET, REGION)
        rules = permission_rules(self.plan(), target)
        client = aws_client("quicksight")
        with Stubber(client) as stub:
            stub.add_response("describe_dashboard_permissions", {
                "DashboardArn": arn("dashboard", "operations", TARGET),
                "LinkSharingConfiguration": {"Permissions": [
                    {"Principal": namespace, "Actions": ["quicksight:QueryDashboard"]},
                ]},
            }, {"AwsAccountId": TARGET, "DashboardId": "operations"})
            stub.add_response("describe_theme_permissions", {
                "ThemeArn": arn("theme", "custom", TARGET),
                "Permissions": [{"Principal": group, "Actions": ["quicksight:ListThemeVersions", "quicksight:DescribeTheme"]}],
            }, {"AwsAccountId": TARGET, "ThemeId": "custom"})
            verify_permissions(client, target, rules)
            stub.assert_no_pending_responses()

    def test_overlapping_permission_rules_require_an_unambiguous_plan(self):
        grant = {
            "Permissions": {
                "Principals": [arn("group", "default/prod-readers", TARGET)],
                "Actions": ["quicksight:DescribeDashboard"],
            },
        }
        self.config["override_permissions"] = {"Dashboards": [
            {**grant, "DashboardIds": ["*"]}, {**grant, "DashboardIds": ["operations"]},
        ]}
        self.write_config()
        with self.assertRaisesRegex(MigrationError, "overlapping permission rules for dashboard operations"):
            self.plan()

    def test_foreign_source_arn_is_rejected_offline(self):
        assets = fixture_assets()
        assets["dataset/base"]["physicalTableMap"]["csv"]["s3Source"]["dataSourceArn"] = arn(
            "datasource", "sales", TARGET
        )
        self.write_bundle(assets)
        with self.assertRaisesRegex(MigrationError, "ARN does not belong"):
            self.plan()

    def test_missing_binding_and_unsupported_connector_fail_offline(self):
        for mode in ("missing", "athena"):
            with self.subTest(mode=mode):
                assets = fixture_assets()
                if mode == "missing":
                    del assets["datasource/sales"]
                    expected = "exactly match"
                else:
                    assets["datasource/sales"]["type"] = "ATHENA"
                    expected = "must match bundle data source type ATHENA"
                self.write_bundle(assets)
                with self.assertRaisesRegex(MigrationError, expected):
                    self.plan()

    def test_athena_only_plan_without_role(self):
        assets = fixture_assets()
        assets["datasource/sales"]["type"] = "ATHENA"
        assets["dataset/base"]["physicalTableMap"] = {
            "orders": {"relationalTable": {"dataSourceArn": arn("datasource", "sales"), "schema": "analytics", "name": "orders"}}
        }
        self.write_bundle(assets)
        self.config["athena_databases"] = ["Analytics"]
        self.config["bindings"]["sales"] = {"type": "athena", "work_group": "primary"}
        self.write_config()
        plan = self.plan()
        self.assertEqual(plan["override_parameters"]["DataSources"][0]["DataSourceParameters"],
                         {"AthenaParameters": {"WorkGroup": "primary"}})
        self.assertEqual(plan["expected_bindings"]["operations"][0]["work_group"], "primary")

        client = aws_client("quicksight")
        target = Environment.parse(plan["target"], "target")
        with Stubber(client) as stub:
            add_readback(stub, athena_group="primary")
            self.assertEqual(verify_bindings(client, target, plan["expected_bindings"],
                                             athena_tables=plan["athena_tables"]), 1)
            stub.assert_no_pending_responses()

    def test_same_account_athena_requires_explicit_shared_database(self):
        assets = fixture_assets()
        assets["datasource/sales"]["type"] = "ATHENA"
        assets["dataset/base"]["physicalTableMap"] = {"t": {"relationalTable": {
            "dataSourceArn": arn("datasource", "sales"), "schema": "dev_analytics", "name": "sales"}}}
        self.write_bundle(assets)
        self.config.update(target=self.config["source"], prefix="prod-")
        self.config["bindings"]["sales"] = {"type": "athena", "work_group": "prod"}
        self.write_config()
        with self.assertRaisesRegex(MigrationError, "athena_databases"):
            self.plan()
        self.config["athena_databases"] = ["prod_analytics"]
        self.write_config()
        with self.assertRaisesRegex(MigrationError, "dataset base.*dev_analytics is not allowed"):
            self.plan()
        self.config["athena_databases"] = ["AWSDATACATALOG.Dev_Analytics"]
        self.write_config()
        with self.assertRaisesRegex(MigrationError, "athena_shared_databases: true"):
            self.plan()
        self.config["athena_shared_databases"] = True
        self.write_config()
        plan = self.plan()
        self.assertTrue(plan["athena_shared_databases"])
        self.assertEqual(plan["athena_databases"], ["AWSDATACATALOG.Dev_Analytics"])
        self.assertEqual(plan["athena_tables"]["prod-base"]["t"], {
            "data_source": "prod-sales", "catalog": "AwsDataCatalog", "database": "dev_analytics", "table": "sales"})
        del plan["athena_tables"]
        plan.pop("plan_id")
        plan["plan_id"] = plan_digest(plan)
        self.plan_path.write_text(json.dumps(plan))
        with self.assertRaisesRegex(MigrationError, "regenerate the Athena plan"):
            load_plan(self.plan_path)

    def test_custom_sql_sharing_policy_and_ineffective_flag_warning(self):
        assets = fixture_assets()
        assets["datasource/sales"]["type"] = "ATHENA"
        assets["dataset/base"]["physicalTableMap"] = {"q": {"customSql": {
            "dataSourceArn": arn("datasource", "sales"), "sqlQuery": "SELECT 1"}}}
        self.write_bundle(assets)
        self.config.update(bindings={"sales": {"type": "athena", "work_group": "prod"}},
                           athena_databases=["db"], athena_custom_sql="reviewed", prefix="prod-")
        for account, region in [(SOURCE, REGION), (TARGET, REGION), (SOURCE, "eu-west-1")]:
            with self.subTest(account=account, region=region):
                same = (account, region) == (SOURCE, REGION)
                self.config["target"] = {"account_id": account, "region": region}
                self.config.pop("athena_shared_databases", None)
                self.write_config()
                if same:
                    with self.assertRaisesRegex(MigrationError, "dataset base: custom SQL in the same account and "
                                                "region queries the source databases; set athena_shared_databases: true"):
                        self.plan()
                else:
                    self.assertEqual(self.plan()["athena_custom_sql"], "reviewed")
                self.config["athena_shared_databases"] = True
                self.write_config()
                result, summary, error = self.run_cli("plan", "--offline", "--config", self.config_path,
                                                     "--bundle", self.bundle, "--output", self.plan_path)
                self.assertEqual(result, 0, error)
                self.assertEqual("athena_shared_databases has no effect" in summary, not same)
                self.plan_path.unlink()

    def test_athena_field_errors_identify_the_dataset_and_physical_table(self):
        assets = fixture_assets()
        assets["datasource/sales"]["type"] = "ATHENA"
        self.config.update(bindings={"sales": {"type": "athena", "work_group": "prod"}}, athena_databases=["db"])
        self.write_config()
        for shape, fields, reason in [
            ("relationalTable", {"name": "orders"}, "Athena database (schema) is missing"),
            ("relationalTable", {"schema": "db"}, "Athena table name is missing"),
            ("relationalTable", {"catalog": None}, "Athena catalog is missing"),
            ("customSql", {}, "Athena custom SQL (sqlQuery) is missing"),
        ]:
            with self.subTest(reason=reason):
                assets["dataset/base"]["physicalTableMap"] = {"t": {shape: {
                    "dataSourceArn": arn("datasource", "sales"), **fields}}}
                self.write_bundle(assets)
                with self.assertRaises(MigrationError) as failure:
                    self.plan()
                self.assertIn(f"dataset base, physical table t: {reason}", str(failure.exception))

    def test_s3_only_config_rejects_athena_settings(self):
        for key, value in [("athena_shared_databases", False), ("athena_databases", []),
                           ("athena_custom_sql", "reviewed"), ("athena_typo", True)]:
            with self.subTest(key=key):
                self.config[key] = value
                self.write_config()
                with self.assertRaises(MigrationError) as failure:
                    config_from(self.config_path)
                self.assertEqual(str(failure.exception), "athena_* settings require at least one Athena binding")
                del self.config[key]

    def test_invalid_athena_bindings_and_unsupported_connectors(self):
        for binding, error in [
            ({"type": "athena"}, "missing fields"),
            ({"type": "athena", "work_group": "x" * 129}, "work_group"),
            ({"type": "athena", "work_group": "bad group"}, "work_group"),
            ({"type": "athena", "work_group": "qa", "manifest": "s3://qa/data"}, "unknown fields"),
            ({"type": "athena", "work_group": "qa", "role_arn": f"arn:aws:iam::{SOURCE}:role/bad"}, "target account"),
            ({"type": "redshift"}, "exactly one"),
            ({"type": "rds"}, "missing fields"),
            ({"type": "snowflake"}, "not supported yet"),
        ]:
            with self.subTest(binding=binding):
                self.config["bindings"]["sales"] = binding
                self.write_config()
                with self.assertRaisesRegex(MigrationError, error):
                    self.plan()
        self.config["bindings"]["sales"] = {"type": "s3", "manifest": f"s3://{PROD}/{KEY}"}
        self.write_config()
        self.assertIn("S3Parameters", self.plan()["override_parameters"]["DataSources"][0]["DataSourceParameters"])
        assets = fixture_assets()
        assets["datasource/sales"]["type"] = "REDSHIFT"
        self.write_bundle(assets)
        with self.assertRaisesRegex(MigrationError, "must match bundle data source type REDSHIFT"):
            self.plan()

    def test_refresh_reconciles_conflict_and_ambiguous_create_without_retry(self):
        from quicksight_migration.refresh import refresh_dataset
        dataset = "sales"
        plan_id = "a" * 64
        ingestion = "qsm-" + hashlib.sha256(f"{plan_id}/{dataset}/1".encode()).hexdigest()
        request = {"AwsAccountId": TARGET, "DataSetId": dataset, "IngestionId": ingestion}
        client = aws_client("quicksight")
        for error, status in [("ResourceExistsException", 409), ("InternalFailureException", 500)]:
            with self.subTest(error=error), Stubber(client) as stub:
                stub.add_client_error("describe_ingestion", "ResourceNotFoundException", expected_params=request)
                stub.add_client_error("create_ingestion", error, http_status_code=status,
                                      expected_params={**request, "IngestionType": "FULL_REFRESH"})
                if status == 500:
                    stub.add_client_error("describe_ingestion", "ResourceNotFoundException", expected_params=request)
                stub.add_response("describe_ingestion", {"Ingestion": {
                    "Arn": arn("dataset", f"{dataset}/ingestion/{ingestion}", TARGET), "CreatedTime": 1,
                    "IngestionStatus": "COMPLETED", "IngestionId": ingestion,
                }}, request)
                with patch("quicksight_migration.refresh.time.sleep"), contextlib.redirect_stdout(io.StringIO()) as output:
                    refresh_dataset(client, client, TARGET, dataset, plan_id, 5, 1)
                self.assertIn("RowsIngested=unavailable", output.getvalue())
                stub.assert_no_pending_responses()

    def test_refresh_blocks_once_or_fails_fast_on_create_refusal(self):
        from quicksight_migration.refresh import refresh_dataset
        scope = {"AwsAccountId": TARGET, "DataSetId": "sales"}
        ingestion_id = "qsm-" + hashlib.sha256(b"plan/sales/1").hexdigest()
        request = {**scope, "IngestionId": ingestion_id}
        create = {**request, "IngestionType": "FULL_REFRESH"}
        blocker = {**scope, "IngestionId": "external"}
        job = {"Arn": arn("dataset", "sales/ingestion/external", TARGET), "CreatedTime": 1,
               "IngestionId": "external", "IngestionStatus": "RUNNING"}
        client = aws_client("quicksight")
        for outcome in ("complete", "empty", "second-conflict", "LimitExceededException", "ThrottlingException"):
            with self.subTest(outcome=outcome), Stubber(client) as stub:
                stub.add_client_error("describe_ingestion", "ResourceNotFoundException", expected_params=request)
                limited = outcome in ("LimitExceededException", "ThrottlingException")
                error = outcome if limited else "ResourceExistsException"
                stub.add_client_error("create_ingestion", error, expected_params=create)
                if not limited:
                    stub.add_client_error("describe_ingestion", "ResourceNotFoundException", expected_params=request)
                    running = [{**job, "IngestionId": "older", "CreatedTime": 0}, job]
                    stub.add_response("list_ingestions", {"Ingestions": [] if outcome == "empty" else running}, scope)
                if outcome in ("complete", "second-conflict"):
                    stub.add_response("describe_ingestion", {"Ingestion": {**job, "IngestionStatus": "COMPLETED"}}, blocker)
                    stub.add_client_error("describe_ingestion", "ResourceNotFoundException", expected_params=request)
                    if outcome == "complete":
                        stub.add_response("create_ingestion", {}, create)
                        stub.add_response("describe_ingestion", {"Ingestion": {
                            **job, "IngestionId": ingestion_id, "IngestionStatus": "COMPLETED"}}, request)
                    else:
                        stub.add_client_error("create_ingestion", error, expected_params=create)
                        stub.add_client_error("describe_ingestion", "ResourceNotFoundException", expected_params=request)
                with patch("quicksight_migration.refresh.time.sleep") as sleep, contextlib.redirect_stdout(io.StringIO()) as out:
                    if outcome == "complete":
                        refresh_dataset(client, client, TARGET, "sales", "plan", 900, 1)
                        self.assertIn("waiting for running ingestion external on dataset sales", out.getvalue())
                    else:
                        with self.assertRaises(MigrationError) as failure:
                            refresh_dataset(client, client, TARGET, "sales", "plan", 900, 1)
                        if limited:
                            self.assertIn(f"dataset sales: {error}; it is safe to rerun", str(failure.exception))
                        else:
                            self.assertEqual(str(failure.exception), "dataset sales: another ingestion is running or "
                                             "AWS refused the refresh (ResourceExistsException); rerun verify --refresh later")
                    if limited or outcome == "empty":
                        sleep.assert_not_called()
                stub.assert_no_pending_responses()

    def test_refresh_rejects_missing_parent_and_cycle_before_writes(self):
        from quicksight_migration.refresh import refresh_datasets
        client = Mock()
        for graph, message in [
            ({"child": ("SPICE", {"missing"})}, "dataset child: parent missing was not verified"),
            ({"a": ("SPICE", {"b"}), "b": ("SPICE", {"a"})}, r"cycle: (a -> b -> a|b -> a -> b)"),
        ]:
            with self.subTest(graph=graph), self.assertRaisesRegex(MigrationError, message):
                refresh_datasets(client, client, TARGET, "plan", graph, 1, 1)
        self.assertFalse(client.mock_calls)

    def test_wrong_target_account_is_rejected(self):
        client = aws_client("sts")
        session = Mock()
        session.client.return_value = client
        with Stubber(client) as stub, patch("quicksight_migration.aws.boto3.Session", return_value=session):
            stub.add_response("get_caller_identity", {"Account": SOURCE}, {})
            with self.assertRaisesRegex(MigrationError, f"do not belong to account {TARGET}"):
                connect(Environment(TARGET, REGION))

    def test_successful_job_with_stale_target_manifest_fails_readback(self):
        client = aws_client("quicksight")
        with Stubber(client) as stub:
            add_readback(stub, bucket=DEV)
            with self.assertRaisesRegex(MigrationError, f"expected s3://{PROD}/.*found s3://{DEV}/"):
                verify_bindings(client, Environment(TARGET, REGION), self.plan()["expected_bindings"])
            stub.assert_no_pending_responses()

    def test_target_dashboard_bound_to_source_account_fails_readback(self):
        client = aws_client("quicksight")
        with Stubber(client) as stub:
            add_readback(stub, dataset_account=SOURCE)
            with self.assertRaisesRegex(MigrationError, "dataset ARN does not belong"):
                verify_bindings(client, Environment(TARGET, REGION), self.plan()["expected_bindings"])

    def test_staged_bundle_uses_owner_and_sha256_and_reuses_matching_content(self):
        self.config["staging_bucket"] = "target-stage"
        self.write_config()
        plan = self.plan()
        client = aws_client("s3")
        session = Mock()
        session.client.return_value = client
        size = self.bundle.stat().st_size
        key = f"qs-migrate/{plan['bundle_sha256']}.qs"
        checksum = base64.b64encode(hashlib.sha256(self.bundle.read_bytes()).digest()).decode()
        request = {"Bucket": "target-stage", "Key": key, "ExpectedBucketOwner": TARGET}
        put = {
            **request, "Body": ANY, "ContentLength": size, "IfNoneMatch": "*",
            "ChecksumSHA256": checksum, "ContentType": "application/zip",
        }
        with Stubber(client) as stub, patch("quicksight_migration.aws.BODY_LIMIT", 1):
            stub.add_response("put_object", {}, put)
            stub.add_client_error("put_object", service_error_code="PreconditionFailed", expected_params=put)
            stub.add_response("head_object", {"ContentLength": size, "ChecksumSHA256": checksum},
                              {**request, "ChecksumMode": "ENABLED"})
            for _ in range(2):
                self.assertEqual(import_source(self.bundle, plan, session, Environment(TARGET, REGION)),
                                 {"S3Uri": f"s3://target-stage/{key}"})
            stub.assert_no_pending_responses()

    def test_large_bundle_without_staging_is_rejected(self):
        with patch("quicksight_migration.aws.BODY_LIMIT", 1):
            with self.assertRaisesRegex(MigrationError, "require a target-account staging_bucket"):
                import_source(self.bundle, self.plan(), Mock(), Environment(TARGET, REGION))

    def test_planner_rejects_large_bundle_without_staging(self):
        with patch("quicksight_migration.model.BODY_LIMIT", 1):
            with self.assertRaisesRegex(MigrationError, "require a target-account staging_bucket"):
                self.plan()

    def test_successful_import_is_rejected_if_published_binding_is_wrong(self):
        plan = self.plan()
        req = {"AwsAccountId": TARGET, "AssetBundleImportJobId": "qsm-" + plan["plan_id"]}
        client = aws_client("quicksight")
        session = Mock()
        session.client.return_value = client
        with Stubber(client) as stub, patch("quicksight_migration.aws.connect", return_value=session):
            stub.add_response("describe_asset_bundle_import_job", {"JobStatus": "SUCCESSFUL"}, req)
            stub.add_response("describe_asset_bundle_import_job", {"JobStatus": "SUCCESSFUL"}, req)
            add_readback(stub, bucket=DEV)
            with contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(MigrationError, "verification failed"):
                    self.apply_approved(plan)
            stub.assert_no_pending_responses()

    def test_plan_refuses_to_overwrite_output(self):
        self.plan_path.write_text("review in progress", encoding="utf-8")
        code, _, errors = self.run_cli(
            "plan", "--offline", "--config", self.config_path, "--bundle", self.bundle, "--output", self.plan_path
        )
        self.assertEqual(code, 1)
        self.assertIn("exists", errors.lower())
        self.assertEqual(self.plan_path.read_text(), "review in progress")

    def test_two_plans_built_in_one_second_have_distinct_job_ids(self):
        with patch("quicksight_migration.model.time.time", return_value=1000):
            first, second = self.plan(), self.plan()
        self.assertNotEqual(first["plan_id"], second["plan_id"])
        self.assertEqual(first["bundle_sha256"], second["bundle_sha256"])

    def test_planner_rejects_unrelated_dataset_and_names_it(self):
        assets = fixture_assets()
        assets["dataset/unrelated"] = {"dataSetId": "unrelated"}
        self.write_bundle(assets)
        with self.assertRaisesRegex(MigrationError, "unrelated datasets: unrelated"):
            self.plan()

    def test_planner_rejects_embedded_permissions_even_on_bundled_theme(self):
        assets = fixture_assets()
        assets["theme/custom"] = {"permissions": [
            {"principal": f"arn:aws:quicksight:{REGION}:{SOURCE}:group/default/reporting"}
        ]}
        self.write_bundle(assets)
        with self.assertRaisesRegex(MigrationError, r"theme/custom.json includes source permissions"):
            self.plan()

    def test_rejects_source_link_sharing_during_plan_and_apply(self):
        plan = self.plan()
        assets = fixture_assets()
        assets["dashboard/operations"]["linkSharingConfiguration"] = {
            "permissions": [{"principal": arn("namespace", "default")}]
        }
        self.write_bundle(assets)
        with self.assertRaisesRegex(MigrationError, "includes source permissions"):
            self.plan()
        plan["bundle_sha256"] = hashlib.sha256(self.bundle.read_bytes()).hexdigest()
        plan["plan_id"] = plan_digest({k: v for k, v in plan.items() if k != "plan_id"})
        with self.assertRaisesRegex(MigrationError, "includes source permissions"):
            self.apply_approved(plan)

    def test_added_field_with_original_plan_id_reports_changed_plan(self):
        plan = self.plan()
        plan["future_option"] = True
        self.plan_path.write_text(json.dumps(plan))
        with self.assertRaisesRegex(MigrationError, "plan is unsupported or changed after creation; generate it again"):
            load_plan(self.plan_path)

    def test_unknown_plan_field_requests_regeneration_with_matching_version(self):
        plan = self.plan()
        plan.pop("plan_id")
        plan["future_option"] = True
        plan["plan_id"] = plan_digest(plan)
        self.plan_path.write_text(json.dumps(plan))
        with self.assertRaisesRegex(MigrationError, "future_option.*different version.*regenerate the plan"):
            load_plan(self.plan_path)

    def test_plan_from_before_schedule_metadata_loads(self):
        plan = self.plan()
        plan["planned_assets"].append("refreshSchedule/nightly.json")
        self.assertNotIn("refresh_schedule_datasets", plan)
        plan.pop("plan_id")
        plan["plan_id"] = plan_digest(plan)
        self.plan_path.write_text(json.dumps(plan))
        self.assertEqual(load_plan(self.plan_path), plan)

    def test_legacy_plan_requires_signature(self):
        plan = self.plan()
        self.assertEqual(plan.pop("approval"), "signed")
        plan.pop("plan_id")
        plan["plan_id"] = plan_digest(plan)
        self.plan_path.write_text(json.dumps(plan))
        legacy = load_plan(self.plan_path)
        with self.assertRaisesRegex(MigrationError, "signed apply requires"):
            apply_plan(self.bundle, legacy, 1, 1)

    def test_invalid_approval_setting_fails_planning(self):
        self.config["approval"] = False
        self.write_config()
        with self.assertRaisesRegex(MigrationError, 'approval must be "signed" or "none"'):
            self.plan()

    def test_theme_prefix_collision(self):
        self.config["target"] = self.config["source"]
        self.config["prefix"] = "qa-"
        self.write_config()
        assets = fixture_assets()
        assets.update({"theme/custom": {}, "theme/qa-custom": {}})
        self.write_bundle(assets)
        with self.assertRaisesRegex(MigrationError, "theme/custom.json collides"):
            self.plan()

    def test_mixed_bound_and_unbound_datasets(self):
        assets = fixture_assets()
        assets["dataset/empty"] = {"dataSetId": "empty"}
        assets["dashboard/operations"]["definition"]["dataSetIdentifierDeclarations"].append(
            {"dataSetArn": arn("dataset", "empty")}
        )
        self.write_bundle(assets)
        with self.assertRaisesRegex(MigrationError, "dataset path empty has no data source"):
            self.plan()

    def test_plan_survives_target_identity_and_credential_failures(self):
        args = ("plan", "--config", self.config_path, "--bundle", self.bundle, "--output", self.plan_path)
        with (patch("quicksight_migration.model.time.time", return_value=123456),
              patch("quicksight_migration.model.secrets.token_hex", return_value="fixed")):
            self.assertEqual(self.run_cli(*args, "--offline")[0], 0)
            offline = self.plan_path.read_bytes()

            def check(reason):
                self.plan_path.unlink()
                code, summary, warning = self.run_cli(*args)
                self.assertEqual(code, 0)
                self.assertIn("Bundle contains", summary)
                self.assertEqual(self.plan_path.read_bytes(), offline)
                self.assertEqual(len(warning.splitlines()), 1)
                self.assertIn("Target preview skipped:", warning)
                self.assertIn(reason, warning)
                self.assertIn("qs-migrate diff --plan", warning)
                diff_code, _, diff_error = self.run_cli("diff", "--plan", self.plan_path)
                self.assertEqual(diff_code, 1)
                self.assertIn(reason, diff_error)

            for exc in (SSOTokenLoadError(error_msg="expired SSO token"),
                        CredentialRetrievalError(provider="process", error_msg="credential process failed")):
                with self.subTest(error=type(exc).__name__), patch(
                    "quicksight_migration.aws.boto3.Session", side_effect=exc
                ):
                    check(str(exc))

            for error in ("wrong account", "AccessDeniedException", "ExpiredTokenException"):
                sts = aws_client("sts")
                with (self.subTest(error=error), Stubber(sts) as stub,
                      patch("quicksight_migration.aws.boto3.Session") as session):
                    session.return_value.client.return_value = sts
                    for _ in range(2):
                        if error == "wrong account":
                            stub.add_response("get_caller_identity", {"Account": SOURCE}, {})
                        else:
                            stub.add_client_error("get_caller_identity", service_error_code=error, expected_params={})
                    check("credentials do not belong" if error == "wrong account" else error)
                    stub.assert_no_pending_responses()

    def test_diff_describes_schedule_with_prefixed_dataset_and_schedule(self):
        from quicksight_migration.preview import preview_target
        assets = fixture_assets()
        assets["refreshSchedule/nightly"] = {"dataSetArn": arn("dataset", "base")}
        self.write_bundle(assets)
        self.config["prefix"] = "qa-"
        self.write_config()
        plan = self.plan()
        client = aws_client("quicksight")
        requests = [
            ("describe_dashboard", {"DashboardId": "qa-operations"}),
            ("describe_data_set", {"DataSetId": "qa-base"}),
            ("describe_data_set", {"DataSetId": "qa-sales"}),
            ("describe_data_source", {"DataSourceId": "qa-sales"}),
            ("describe_refresh_schedule", {"DataSetId": "qa-base", "ScheduleId": "qa-nightly"}),
        ]
        with Stubber(client) as stub:
            for operation, params in requests:
                stub.add_client_error(operation, service_error_code="ResourceNotFoundException",
                                      expected_params={"AwsAccountId": TARGET, **params})
            with patch("quicksight_migration.preview.connect") as session:
                session.return_value.client.return_value = client
                output, unknown = preview_target(plan)
                self.assertIn("5 create, 0 replace, 0 unknown", output)
                self.assertEqual(unknown, 0)
            stub.assert_no_pending_responses()

    def test_diff_rejects_incomplete_inventory_before_aws(self):
        from quicksight_migration.preview import preview_target
        plan = self.plan()
        with patch("quicksight_migration.preview.connect") as connect:
            for inventory in ([], ["unknown/id.json"], ["refreshSchedule/orphan.json"]):
                with self.subTest(inventory=inventory), self.assertRaises(MigrationError):
                    preview_target({**plan, "planned_assets": inventory}, require_complete=True)
            connect.assert_not_called()

    def test_plan_inventory_lists_bundled_dependencies(self):
        assets = fixture_assets()
        assets["theme/custom"] = {"resourceType": "theme"}
        self.write_bundle(assets)
        self.assertEqual(self.plan()["planned_assets"], sorted(name + ".json" for name in assets))

    def test_legacy_plan_still_loads_and_blocks_added_unrelated_assets(self):
        plan = self.plan()
        del plan["planned_assets"]
        del plan["nonce"]
        assets = fixture_assets()
        assets["dataset/extra"] = {"dataSetId": "extra"}
        self.write_bundle(assets)
        plan["bundle_sha256"] = hashlib.sha256(self.bundle.read_bytes()).hexdigest()
        plan["plan_id"] = plan_digest({key: value for key, value in plan.items() if key != "plan_id"})
        self.plan_path.write_text(json.dumps(plan), encoding="utf-8")
        with patch("quicksight_migration.aws.connect") as aws:
            with self.assertRaisesRegex(MigrationError, "unrelated datasets: extra"):
                self.apply_approved(load_plan(self.plan_path))
            aws.assert_not_called()

    def identity_region_grant(self, principal):
        self.config["target"]["region"] = "eu-west-1"
        self.config["override_permissions"] = {"Dashboards": [{
            "DashboardIds": ["operations"],
            "Permissions": {"Principals": [principal], "Actions": ["quicksight:DescribeDashboard"]},
        }]}
        self.write_config()

    def test_principals_from_the_identity_region_are_planned_and_verified(self):
        readers = f"arn:aws:quicksight:us-east-1:{TARGET}:group/default/prod-readers"
        self.config["target"]["identity_region"] = "us-east-1"
        self.identity_region_grant(readers)
        bundle = {name: json.loads(json.dumps(asset).replace(f":{REGION}:", ":eu-west-1:"))
                  for name, asset in fixture_assets().items()}
        self.config["source"]["region"] = "eu-west-1"
        self.write_config()
        self.write_bundle(bundle)
        plan = self.plan()
        self.assertEqual(plan["target"]["identity_region"], "us-east-1")
        target = Environment.parse(plan["target"], "target")
        rules = permission_rules(plan, target)
        client = Mock()
        client.describe_dashboard_permissions.return_value = {
            "DashboardArn": f"arn:aws:quicksight:eu-west-1:{TARGET}:dashboard/operations",
            "Permissions": [{"Principal": readers, "Actions": ["quicksight:DescribeDashboard"]}],
        }
        verify_permissions(client, target, rules)
        client.describe_dashboard_permissions.return_value["Permissions"][0]["Principal"] = (
            f"arn:aws:quicksight:us-east-1:{TARGET}:group/default/other"
        )
        with self.assertRaisesRegex(MigrationError, "1 missing, 1 unexpected"):
            verify_permissions(client, target, rules)

    def test_identity_region_principal_without_setting_explains_the_fix(self):
        self.identity_region_grant(f"arn:aws:quicksight:us-east-1:{TARGET}:group/default/prod-readers")
        with self.assertRaisesRegex(MigrationError, "set target.identity_region"):
            self.plan()

    def test_identity_region_replaces_the_target_region_for_principals(self):
        self.config["target"]["identity_region"] = "us-east-1"
        self.identity_region_grant(f"arn:aws:quicksight:eu-west-1:{TARGET}:group/default/prod-readers")
        with self.assertRaisesRegex(MigrationError, f"{TARGET}/us-east-1$"):
            self.plan()

    def test_identity_region_must_be_a_region_name(self):
        for value in ("", " us-east-1", "US_EAST_1", 1):
            with self.subTest(value=value):
                self.config["target"]["identity_region"] = value
                self.write_config()
                with self.assertRaisesRegex(MigrationError, "identity_region"):
                    config_from(self.config_path)


class PackagingTests(unittest.TestCase):
    def test_dependencies_resolve_from_pypi(self):
        try:
            import tomllib
        except ModuleNotFoundError:  # Python 3.10
            self.skipTest("tomllib requires Python 3.11")
        project = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text(encoding="utf-8"))
        for requirement in project["project"]["dependencies"]:
            self.assertNotIn("@", requirement, "PyPI rejects direct URL dependencies")
            self.assertNotRegex(requirement, r"^qs[-_]preflight\b", "the PyPI name belongs to another project")

    def test_bundle_checks_ship_inside_the_package(self):
        from quicksight_migration import preflight
        self.assertTrue(callable(preflight.check_bundle))
        for module in Path(preflight.__file__).parent.glob("*.py"):
            with self.subTest(module=module.name):
                self.assertNotRegex(module.read_text(encoding="utf-8"), r"(?m)^\s*(from|import) qs_preflight\b")


class BundleLimitTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.bundle = self.root / "export.qs"
        self.config_path = self.root / "migration.json"
        self.config_path.write_text(json.dumps({
            "source": {"account_id": SOURCE, "region": REGION},
            "target": {"account_id": TARGET, "region": REGION},
            "dashboard_ids": ["operations"],
            "bindings": {"sales": {"manifest": f"s3://{PROD}/{KEY}"}},
        }), encoding="utf-8")

    def write_bundle(self, assets, extra=()):
        with ZipFile(self.bundle, "w", ZIP_DEFLATED) as archive:
            for name, document in assets.items():
                archive.writestr(f"{name}.json", json.dumps(document))
            for name, data in extra:
                archive.writestr(name, data)

    def test_a_small_archive_that_expands_too_far_is_rejected_before_parsing(self):
        assets = fixture_assets()
        assets["dataset/base"]["padding"] = "A" * (MAX_MEMBER_BYTES + 1)
        self.write_bundle(assets)
        self.assertLess(self.bundle.stat().st_size, 1024 * 1024)
        tracemalloc.start()
        try:
            with self.assertRaisesRegex(ValueError, "dataset/base.json expands past 64 MiB"):
                build_plan(self.bundle, config_from(self.config_path))
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 16 * 1024 * 1024)

    def test_total_expanded_size_and_file_count_are_capped(self):
        self.write_bundle(fixture_assets(), [(f"theme/t{i}.json", "{}") for i in range(3)])
        with patch("quicksight_migration.preflight.MAX_EXPANDED_BYTES", 100):
            with self.assertRaisesRegex(ValueError, "bundle expands past"):
                build_plan(self.bundle, config_from(self.config_path))
        with patch("quicksight_migration.preflight.MAX_MEMBERS", 5):
            with self.assertRaisesRegex(ValueError, "more than 5 files"):
                build_plan(self.bundle, config_from(self.config_path))
        build_plan(self.bundle, config_from(self.config_path))

    def test_oversized_bundle_exits_cleanly_from_the_cli(self):
        with ZipFile(self.bundle, "w", ZIP_DEFLATED) as archive:
            archive.writestr("dashboard/operations.json", " " * (MAX_MEMBER_BYTES + 1))
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            code = main(["plan", "--offline", "--config", str(self.config_path), "--bundle", str(self.bundle),
                         "--output", str(self.root / "plan.json")])
        self.assertEqual(code, 1)
        self.assertIn("expands past", errors.getvalue())
        self.assertFalse((self.root / "plan.json").exists())


class VersionTests(unittest.TestCase):
    def test_version_flag_reports_the_installed_package(self):
        from importlib.metadata import version
        output = io.StringIO()
        with contextlib.redirect_stdout(output), self.assertRaises(SystemExit) as exit_:
            main(["--version"])
        self.assertEqual(exit_.exception.code, 0)
        self.assertEqual(output.getvalue().strip(), f"qs-migrate {version('quicksight-object-migration')}")


class AuditRoundTwoTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.bundle = self.root / "export.qs"
        self.config = {
            "source": {"account_id": SOURCE, "region": REGION},
            "target": {"account_id": TARGET, "region": REGION},
            "dashboard_ids": ["operations"],
            "bindings": {"sales": {"manifest": f"s3://{PROD}/{KEY}"}},
        }
        self.config_path = self.root / "migration.json"

    def write(self):
        self.config_path.write_text(json.dumps(self.config), encoding="utf-8")
        with ZipFile(self.bundle, "w", ZIP_DEFLATED) as archive:
            for name, document in fixture_assets().items():
                archive.writestr(f"{name}.json", json.dumps(document))

    def patch_first_member(self, local_offset, central_offset, change):
        data = bytearray(self.bundle.read_bytes())
        for signature, offset in ((b"PK\x03\x04", local_offset), (b"PK\x01\x02", central_offset)):
            change(data, data.find(signature) + offset)
        self.bundle.write_bytes(bytes(data))

    def plan_cli(self):
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            code = main(["plan", "--offline", "--config", str(self.config_path), "--bundle", str(self.bundle),
                         "--output", str(self.root / "plan.json")])
        return code, errors.getvalue()

    def test_failed_job_reports_the_aws_error_text(self):
        errors = [{"Arn": arn("datasource", f"s{i}", TARGET), "Type": "InvalidParameterValue",
                   "Message": f"RoleArn {i} cannot be assumed"} for i in range(7)]
        response = {"JobStatus": "FAILED_ROLLBACK_COMPLETED", "Errors": errors}
        with self.assertRaises(MigrationError) as failure:
            wait_for_job(lambda: response, "qsm-1", 1, 1)
        message = str(failure.exception)
        self.assertIn(f"InvalidParameterValue on {arn('datasource', 's0', TARGET)}: RoleArn 0 cannot be assumed", message)
        self.assertIn("RoleArn 4 cannot be assumed", message)
        self.assertNotIn("RoleArn 5", message)
        self.assertIn("2 more", message)

    def test_export_checks_the_output_directory_before_contacting_aws(self):
        self.write()
        with patch("quicksight_migration.aws.connect") as connect:
            errors = io.StringIO()
            with contextlib.redirect_stderr(errors):
                code = main(["export", "--config", str(self.config_path),
                             "--output", str(self.root / "missing" / "export.qs")])
        self.assertEqual(code, 1)
        self.assertIn("output directory does not exist", errors.getvalue())
        connect.assert_not_called()

    def test_manifest_bucket_characters_are_checked(self):
        for bucket in ("my bucket", "bucket@prod", "ab", "x" * 256):
            with self.subTest(bucket=bucket):
                self.config["bindings"]["sales"]["manifest"] = f"s3://{bucket}/{KEY}"
                self.write()
                with self.assertRaisesRegex(MigrationError, "manifest"):
                    config_from(self.config_path)
        # Legacy us-east-1 buckets may contain uppercase letters and underscores.
        self.config["bindings"]["sales"]["manifest"] = f"s3://Legacy_Reporting/{KEY}"
        self.write()
        config_from(self.config_path)

    def test_encrypted_bundle_exits_cleanly(self):
        self.write()

        def encrypt(data, index):
            data[index] |= 1

        self.patch_first_member(6, 8, encrypt)
        code, errors = self.plan_cli()
        self.assertEqual(code, 1)
        self.assertIn("is encrypted", errors)

    def test_unsupported_compression_exits_cleanly(self):
        self.write()

        def unknown_method(data, index):
            data[index:index + 2] = (99).to_bytes(2, "little")

        self.patch_first_member(8, 10, unknown_method)
        code, errors = self.plan_cli()
        self.assertEqual(code, 1)
        self.assertIn("unsupported compression method", errors)

    def test_nested_bundle_file_is_named_in_the_error(self):
        self.write()
        with ZipFile(self.bundle, "a") as archive:
            archive.writestr("dataset/base/refreshSchedule/daily.json", "{}")
        with self.assertRaisesRegex(MigrationError, "nested file dataset/base/refreshSchedule/daily.json"):
            build_plan(self.bundle, config_from(self.config_path))
