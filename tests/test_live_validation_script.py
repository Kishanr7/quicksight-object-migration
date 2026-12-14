"""Offline checks of live validation and cleanup. Nothing here contacts AWS."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from quicksight_migration.model import plan_digest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "live-validation.sh"
BASH = shutil.which("bash")


def bash_has_python():
    if not BASH:
        return False
    try:
        return subprocess.run([BASH, "-c", "command -v python"], capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


@unittest.skipUnless(bash_has_python(), "needs bash with python on its PATH")
class CleanupGuardTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.target = dict(profile="test-profile", account_id="0" * 12, region="us-west-2")
        self.env = {**os.environ, "DRY_RUN": "1", "WORKDIR": self.work.as_posix(),
                    "TARGET_ACCOUNT": self.target["account_id"], "TARGET_PROFILE": self.target["profile"],
                    "TARGET_REGION": self.target["region"], "SOURCE_PROFILE": "test-source",
                    "SOURCE_ACCOUNT": "1" * 12, "SOURCE_REGION": "us-east-1",
                    "DASHBOARD_ID": "sales", "SOURCE_DATASOURCE_ID": "orders",
                    "TARGET_MANIFEST": "s3://example-private/manifest.json",
                    "APPROVAL_KEY_ARN": "arn:test:kms:region:fake:key/example", "SIGNER_PROFILE": "test-signer"}
        for name in ("PREFIX", "QS_MIGRATE_REQUIRE_SIGNED", "QS_MIGRATE_UNSIGNED_ACCOUNTS"):
            self.env.pop(name, None)

    def invoke(self, *args, stdin=None):
        result = subprocess.run(args, cwd=self.work, env=self.env, input=stdin, capture_output=True,
                                text=True, timeout=120)
        return result.returncode, result.stdout + result.stderr

    def guard(self, step, stdin=None):
        return self.invoke(sys.executable, str(SCRIPT.with_name("live_validation.py")), step, stdin=stdin)

    def prepare(self, prefix="qa-"):
        config = {"target": self.target, "prefix": prefix, "bindings": {}}
        plan = dict(schema_version=1, created_at="", source={}, target=self.target, bundle_sha256="",
                    expected_bindings={}, planned_assets=["dashboard/sales.json", "dataset/orders.json"],
                    override_parameters={"ResourceIdOverrideConfiguration": {"PrefixForAllResources": prefix}})
        plan["plan_id"] = plan_digest(plan)
        (self.work / "plan.json").write_text(json.dumps(plan))
        (self.work / "migration.json").write_text(json.dumps(config))
        return plan

    def cleanup(self, *, config_prefix="qa-", env_prefix=None, diff=None, proof=True, **changes):
        plan = self.prepare(config_prefix)
        if diff is None:
            diff = f"CREATE  dashboard/{config_prefix}sales\nCREATE  dataset/{config_prefix}orders\n"
        (self.work / "diff.txt").write_bytes(diff.encode())
        if proof:
            digest = hashlib.sha256(diff.encode()).hexdigest()
            (self.work / "applied.txt").write_text(f"{plan['plan_id']} {digest}")
        if env_prefix is not None:
            self.env["PREFIX"] = env_prefix
        self.env.update(changes)
        return self.invoke(BASH, SCRIPT.as_posix(), "cleanup")

    def test_unsigned_runner_policy_checked_before_doctor(self):
        self.env.pop("APPROVAL_KEY_ARN")
        for value in (self.env["SOURCE_ACCOUNT"], "", "malformed"):
            with self.subTest(value=value):
                self.env["QS_MIGRATE_UNSIGNED_ACCOUNTS"] = value
                code, output = self.invoke(BASH, SCRIPT.as_posix())
                self.assertNotEqual(code, 0)
                self.assertIn("QS_MIGRATE_UNSIGNED_ACCOUNTS", output)
                self.assertNotIn(self.env["TARGET_ACCOUNT"], output)
                self.assertNotIn("qs-migrate doctor", output)

    def test_unsigned_runner_defaults_and_explicit_allowlist(self):
        self.env.pop("APPROVAL_KEY_ARN")
        for value in (None, self.env["SOURCE_ACCOUNT"] + ", " + self.env["TARGET_ACCOUNT"]):
            with self.subTest(value=value):
                if value is not None:
                    self.env["QS_MIGRATE_UNSIGNED_ACCOUNTS"] = value
                code, output = self.invoke(BASH, SCRIPT.as_posix())
                self.assertEqual(code, 0, output)
                self.assertIn("--unsigned-plan-id", output)

    def test_signed_only_policy_and_signed_run(self):
        self.env.update(QS_MIGRATE_REQUIRE_SIGNED="1", QS_MIGRATE_UNSIGNED_ACCOUNTS=self.env["SOURCE_ACCOUNT"])
        code, output = self.invoke(BASH, SCRIPT.as_posix())
        self.assertEqual(code, 0, output)
        self.assertIn("qs-migrate sign", output)
        self.env.pop("APPROVAL_KEY_ARN")
        code, output = self.invoke(BASH, SCRIPT.as_posix())
        self.assertNotEqual(code, 0)
        self.assertIn("QS_MIGRATE_REQUIRE_SIGNED", output)
        self.assertNotIn("qs-migrate doctor", output)

    def test_identity_region_must_match_plan_and_config(self):
        self.target["identity_region"] = "us-east-1"
        code, output = self.cleanup()
        self.assertEqual(code, 0, output)
        self.assertIn("--dashboard-id qa-sales", output)
        self.assertEqual(self.guard("review")[0], 0)
        config = self.work / "migration.json"
        changed = json.loads(config.read_text())
        changed["target"]["identity_region"] = "eu-west-1"
        config.write_text(json.dumps(changed))
        for step in ("review", "cleanup"):
            code, output = self.guard(step)
            self.assertNotEqual(code, 0)
            self.assertIn("identity region", output)

    def test_cleanup_requires_matching_destination(self):
        for field in ("TARGET_PROFILE", "TARGET_ACCOUNT", "TARGET_REGION"):
            with self.subTest(field=field):
                code, output = self.cleanup(**{field: "other"})
                self.assertNotEqual(code, 0)
                self.assertIn("differs from the config or plan", output)
                self.assertNotIn("delete-dashboard", output)

    def test_no_cleanup_for_missing_proof_or_incomplete_inventory(self):
        for options in (dict(proof=False), dict(diff=""), dict(diff="CREATE  dashboard/qa-sales\n"),
                        dict(diff="CREATE  dashboard/qa-sales\nCREATE  dataset/qa-other\n")):
            with self.subTest(options=options):
                code, output = self.cleanup(**options)
                self.assertNotEqual(code, 0)
                self.assertNotIn("delete-dashboard", output)

    def test_diff_and_receipt_must_match_successful_run(self):
        self.prepare()
        lines = "CREATE  dashboard/qa-sales\nCREATE  dataset/qa-orders\n"
        summary = f"Target preview for {self.target['account_id']}/us-west-2: 2 create, 0 replace, 0 unknown\n"
        for raw in (lines, lines + summary.replace("us-west-2", "us-east-1"), lines + summary):
            code, output = self.guard("diff", raw)
            self.assertEqual(code, 0, output)
            self.assertNotIn(self.target["account_id"], output)
            code, token = self.guard("receipt")
            self.assertEqual(code, 0, token)
            (self.work / "applied.txt").write_text(token)
            self.assertEqual(self.guard("cleanup")[0] == 0, raw == lines + summary)
        (self.work / "applied.txt").write_text("stale")
        self.assertNotEqual(self.guard("cleanup")[0], 0)

    def test_mask_output_and_confirm_each_write(self):
        code, output = self.invoke(BASH, SCRIPT.as_posix())
        self.assertEqual(code, 0, output)
        for prompt, action in (("Start the source export", "qs-migrate export"),
                               ("Sign the reviewed plan", "qs-migrate sign"),
                               ("Import the reviewed plan", "qs-migrate apply")):
            self.assertLess(output.index(prompt), output.index(action))
        code, filtered = self.guard("redact", 'DENIED ' + self.env["APPROVAL_KEY_ARN"] + " " +
                                    self.env["TARGET_MANIFEST"] + ' "Bucket": "other-private" ' +
                                    self.target["account_id"])
        self.assertEqual(code, 0, filtered)
        self.assertIn("DENIED", filtered)
        for value in ("example-private", "other-private", self.target["account_id"], "arn:test", "test-signer"):
            self.assertNotIn(value, output + filtered)

    def test_embedded_account_is_private_in_commands_inventory_and_cleanup(self):
        account = self.target["account_id"]
        prefix = f"team-{account}-"
        self.env["PREFIX"] = prefix
        code, output = self.invoke(BASH, SCRIPT.as_posix())
        self.assertEqual(code, 0)
        self.assertNotIn(account, output)
        self.assertIn("--dashboard-id team-<account>-sales", output)
        code, output = self.cleanup(config_prefix=prefix)
        self.assertEqual(code, 0)
        self.assertNotIn(account, output)
        self.assertIn("1 dashboard team-<account>-sales", output)
        self.assertIn("Delete the dashboard on line 1 of diff.txt?", output)
        self.assertIn("--dashboard-id team-<account>-sales", output)
        code, output = self.guard("review")
        self.assertEqual(code, 0)
        self.assertNotIn(account, output)
        self.assertIn("dashboard/team-<account>-sales", output)
        # The private inventory passed to the delete loop retains the real ID.
        self.assertIn(f"1 dashboard {prefix}sales", self.guard("cleanup")[1])

    def test_failed_or_pending_source_never_passes_a_matching_manifest(self):
        for status in ("UPDATE_SUCCESSFUL", "CREATION_FAILED", "UPDATE_FAILED", "CREATION_IN_PROGRESS", None):
            with self.subTest(status=status):
                payload = json.dumps([status, {"Bucket": "example-private", "Key": "manifest.json"}])
                code, output = self.guard("manifest", payload)
                self.assertEqual(code == 0, status == "UPDATE_SUCCESSFUL")
                self.assertEqual("manifest matches" in output, code == 0)
                self.assertNotIn("example-private", output)

    def test_independent_job_and_dashboard_status(self):
        for step, status, expected in (("job", "SUCCESSFUL", 0), ("job", "FAILED", 1),
                                       ("dashboard", "UPDATE_SUCCESSFUL", 0),
                                       ("dashboard", "CREATION_SUCCESSFUL", 0),
                                       ("dashboard", "UPDATE_FAILED", 1), ("dashboard", "", 1)):
            with self.subTest(step=step, status=status):
                code, output = self.guard(step, status + "\n")
                self.assertEqual(code, expected, output)

    def test_private_manifest_comparison(self):
        for bucket, expected in (("example-private", 0), ("different-private", 1)):
            payload = json.dumps(["CREATION_SUCCESSFUL", {"Bucket": bucket, "Key": "manifest.json"}])
            code, output = self.guard("manifest", payload)
            self.assertEqual(code, expected, output)
            self.assertNotIn(bucket, output)

    def test_tamper_changes_west_region_offline(self):
        original = self.prepare()
        code, output = self.guard("tamper")
        self.assertEqual(code, 0, output)
        self.assertIn("changed after creation", output)
        changed = json.loads((self.work / "tampered.plan.json").read_text())
        self.assertNotEqual(original["target"]["region"], changed["target"]["region"])
        self.assertEqual(original["plan_id"], changed["plan_id"])

    def test_prefix_comes_from_migration_json_even_when_variable_unset(self):
        code, output = self.cleanup(config_prefix="qa-")
        self.assertEqual(code, 0, output)
        self.assertIn("--dashboard-id qa-sales", output)
        self.assertIn("--data-set-id qa-orders", output)
        self.assertNotIn("--dashboard-id sales", output)

    def test_mismatched_prefix_variable_is_refused(self):
        code, output = self.cleanup(config_prefix="qa-", env_prefix="other-")
        self.assertEqual(code, 1, output)
        self.assertIn("differs from the prefix", output)
        self.assertNotIn("delete-dashboard", output)

    def test_no_prefix_run_lists_plain_ids(self):
        code, output = self.cleanup(config_prefix="")
        self.assertEqual(code, 0, output)
        self.assertIn("--dashboard-id sales", output)

    def test_replace_in_diff_blocks_cleanup(self):
        code, output = self.cleanup(config_prefix="qa-", diff="REPLACE dashboard/qa-sales\n")
        self.assertEqual(code, 1, output)
        self.assertNotIn("delete-dashboard", output)


if __name__ == "__main__":
    unittest.main()
