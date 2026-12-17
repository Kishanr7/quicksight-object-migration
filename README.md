# QuickSight Object Migration

[![Checks](https://github.com/Kishanr7/quicksight-object-migration/actions/workflows/checks.yml/badge.svg)](https://github.com/Kishanr7/quicksight-object-migration/actions/workflows/checks.yml)

Promoting Amazon QuickSight assets from a development AWS account to a production account is hard because dashboards and analyses depend on datasets and data sources. A dashboard can look right in production while still reading development data. Teams often rebuild assets by hand or rely on fragile workarounds. I ran into this problem on two client projects at two consulting firms and built the first version of this pipeline in pure Python.

`qs-migrate` uses AWS's `StartAssetBundleExportJob` and `StartAssetBundleImportJob` APIs to move the assets. It asks QuickSight to include dependencies, shows reviewers which data sources the target will use, and checks that the bundle matches the approved plan. After import, it reads back the deployed connections and any permissions specified in the plan.

## 30-second quickstart

With Python 3.10 or newer, install the [PyPI release](https://pypi.org/project/quicksight-object-migration/).

```sh
python -m pip install quicksight-object-migration
```

For one S3-backed dashboard, start with the exported bundle, reviewed plan and signed approval from the [0.4.1 workflow](https://github.com/Kishanr7/quicksight-object-migration/blob/v0.4.1/README.md). Use the same version for every step. With target AWS credentials configured and `APPROVAL_KEY_ARN` set to the trusted signing key, this command imports the dashboard and verifies it.

```sh
qs-migrate apply --plan prod.plan.json --bundle dashboards.qs \
  --approval prod.approval.json --trusted-key-arn "$APPROVAL_KEY_ARN"
```

For one S3 binding, expect output like this with the identifiers redacted.

```text
Import job qsm-<plan_id> in <target_account>/<region>
Verified 1 S3 manifest binding(s).
```

## What it handles

- **PyPI 0.4.1** promotes S3-backed dashboards, checks signed approvals and verifies target S3 manifests and explicit permissions.
- **0.5.0 on `main`** adds analyses, Athena, Redshift, RDS, Aurora, PostgreSQL and MySQL. It can preview replacements, back up existing assets and refresh SPICE datasets.

## Limits

- You supply a target connection for every data source. The tool rejects unsupported source types and bundles that include source permissions.
- Athena datasets keep their table names and custom SQL. Changing the workgroup alone can leave production querying development tables.
- Verification checks connections and explicit grants. You still need to check the data, dashboard rendering and access as a reader.

## Install

Requires Python 3.10 or newer.

```sh
python -m pip install quicksight-object-migration
```

> **Release status.** PyPI currently has 0.4.1. This README and `docs/` describe 0.5.0, which is on `main` and not yet released. To use it now, install from source: `python -m pip install "git+https://github.com/Kishanr7/quicksight-object-migration.git"`.

The wheel includes the offline bundle checks from qs-preflight, so there is no separate dependency. 0.5.0 requires `boto3>=1.44.23,<2` at runtime (installed automatically) and `setuptools>=84.2.1` for source builds. Update CI images or Lambda environments pinned to older boto3 before upgrading. Export, apply and verify use the AWS credential chain or named profiles. `plan` needs no AWS access with `--offline`.

## Quick start

Copy [examples/migration.json](https://github.com/Kishanr7/quicksight-object-migration/blob/main/examples/migration.json) to `migration.json`. Set the source and target accounts, regions and profiles, the source dashboard IDs, and one target binding per data source. Then:

```sh
qs-migrate doctor --config migration.json --step export     # optional: check the runner's IAM first
qs-migrate export --config migration.json --output dashboards.qs
qs-migrate plan --config migration.json --bundle dashboards.qs --output prod.plan.json
qs-migrate sign --plan prod.plan.json --bundle dashboards.qs --signer-profile quicksight-approver \
  --key-arn "$APPROVAL_KEY_ARN" --output prod.approval.json
qs-migrate apply --plan prod.plan.json --bundle dashboards.qs --approval prod.approval.json \
  --trusted-key-arn "$APPROVAL_KEY_ARN"
qs-migrate verify --plan prod.plan.json
```

Review `prod.plan.json` (or `qs-migrate diff --plan prod.plan.json`) before signing. For a sandbox without KMS, see [optional approval](https://github.com/Kishanr7/quicksight-object-migration/blob/main/docs/approvals.md#optional-approval-for-a-sandbox).

## What it checks, and what it doesn't

- **At plan time:** rejects unrelated datasets, exported permissions, and bindings that don't match the bundle's data sources.
- **At apply time:** refuses a plan or bundle that changed after review, an expired or invalid approval, and a target account that doesn't match the credentials. It requests AWS rollback if the import job fails.
- **After import:** verify reads back each dashboard or analysis, its data source bindings, configured roles, and the explicit permission overrides.
- **Not checked:** the contents of the data behind a binding, SPICE freshness, dashboard visuals, group membership, and inherited access. Those need separate acceptance checks.

Also included: `diff` previews creates and replacements, `doctor` checks the runner's IAM without writing anything, `apply --backup` and `restore-plan` roll a replaced asset back, and `verify --refresh` refreshes SPICE datasets. Supported data sources: S3, Athena, Redshift (provisioned and Serverless), RDS, PostgreSQL, MySQL and Aurora; the planner rejects other types.

## Status and live validation

The test suite runs on Python 3.10 to 3.14 in CI, including Windows. Its integration tests drive the real CLI against a local TLS-served stand-in for AWS. That shows the tool behaves as designed; it does not show how the real QuickSight service behaves in every case, and some live-AWS checks are still open.

To validate against real AWS, follow [Live validation](https://github.com/Kishanr7/quicksight-object-migration/blob/main/docs/live-validation.md): a step-by-step script and checklist for moving one dashboard between two accounts or regions, with the IAM permissions it needs and how to clean up. [Sandbox acceptance](https://github.com/Kishanr7/quicksight-object-migration/blob/main/docs/sandbox-test.md) is the full run covering Athena, SQL sources, backup and restore.

## Documentation

| Topic | Page |
| --- | --- |
| All commands, flags and exit codes | [commands.md](https://github.com/Kishanr7/quicksight-object-migration/blob/main/docs/commands.md) |
| Signed and optional approval, KMS roles, runner controls | [approvals.md](https://github.com/Kishanr7/quicksight-object-migration/blob/main/docs/approvals.md) |
| S3, Athena, Redshift, RDS and Aurora bindings | [data-sources.md](https://github.com/Kishanr7/quicksight-object-migration/blob/main/docs/data-sources.md) |
| Backup, restore and rollback | [backup-restore.md](https://github.com/Kishanr7/quicksight-object-migration/blob/main/docs/backup-restore.md) |
| Retries, SPICE refresh, diff, staging and transport | [operations.md](https://github.com/Kishanr7/quicksight-object-migration/blob/main/docs/operations.md) |
| Accounts, roles, cross-account and same-account setup | [migration-setup.md](https://github.com/Kishanr7/quicksight-object-migration/blob/main/docs/migration-setup.md) |
| Validate against real AWS | [live-validation.md](https://github.com/Kishanr7/quicksight-object-migration/blob/main/docs/live-validation.md) |
| Full sandbox acceptance run | [sandbox-test.md](https://github.com/Kishanr7/quicksight-object-migration/blob/main/docs/sandbox-test.md) |
| Release notes | [CHANGELOG.md](https://github.com/Kishanr7/quicksight-object-migration/blob/main/CHANGELOG.md) |

## Development

```sh
python -m pip install -e .
python -m unittest discover -s tests -v
```

The integration tests need OpenSSL and an installed `qs-migrate` command. They start an isolated TLS server, use synthetic credentials, and exercise the AWS SDK and real CLI subprocesses without connecting to AWS. Changes to `main` go through pull requests and CI; see [CONTRIBUTING.md](https://github.com/Kishanr7/quicksight-object-migration/blob/main/CONTRIBUTING.md) and [SECURITY.md](https://github.com/Kishanr7/quicksight-object-migration/blob/main/SECURITY.md). Licensed under MIT.
