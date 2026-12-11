"""Dry-run checks of the live-validation cleanup guard. Nothing here contacts AWS."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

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
    def cleanup(self, *, config_prefix, env_prefix=None, diff="CREATE  dashboard/sales\n"):
        with tempfile.TemporaryDirectory() as work:
            work = Path(work)
            (work / "plan.json").write_text(json.dumps(
                {"planned_assets": ["dashboard/sales.json", "dataset/orders.json"]}), encoding="utf-8")
            config = {"prefix": config_prefix} if config_prefix else {}
            (work / "migration.json").write_text(json.dumps(config), encoding="utf-8")
            (work / "diff.txt").write_text(diff, encoding="utf-8")
            env = {**os.environ, "DRY_RUN": "1", "WORKDIR": work.as_posix(),
                   **{name: "x" for name in ("SOURCE_PROFILE", "SOURCE_ACCOUNT", "SOURCE_REGION", "TARGET_PROFILE",
                                             "TARGET_ACCOUNT", "TARGET_REGION", "DASHBOARD_ID",
                                             "SOURCE_DATASOURCE_ID", "TARGET_MANIFEST")}}
            env.pop("PREFIX", None)
            if env_prefix is not None:
                env["PREFIX"] = env_prefix
            result = subprocess.run([BASH, SCRIPT.as_posix(), "cleanup"], env=env, capture_output=True,
                                    text=True, timeout=120)
            return result.returncode, result.stdout + result.stderr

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
