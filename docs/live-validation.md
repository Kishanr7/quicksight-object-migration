# Live validation: migrate one dashboard between two AWS accounts

The automated tests run the real CLI against a local, TLS-served stand-in for AWS. They do not prove that the real QuickSight service behaves the same way. This guide is how you check that on your own accounts, with one S3-backed dashboard and harmless data.

> **Status.** The commands and the helper script were written against the code and its tests. They have **not** been run against real AWS by the author of this guide. The script's logic was exercised only in `DRY_RUN=1` mode and against a local synthetic bundle. Treat the first real run as the validation, and expect to adjust IAM. For the full 13-step acceptance run (Athena, SQL sources, backup and restore, SPICE refresh) use [sandbox-test.md](sandbox-test.md).

## What you need

- Two QuickSight-enabled AWS accounts, or two regions of one account. Source and target must not be the same account **and** region unless you set `PREFIX`.
- A published source dashboard that uses one S3 manifest data source and a dataset built on it. Use data that is safe to copy.
- In the target account: the manifest file and the data it lists, plus a QuickSight S3 access role that can read them (see [Accounts, identities, and data](migration-setup.md#accounts-identities-and-data)). Use data that differs from the source, so you can see which side a dashboard reads.
- AWS CLI v2, Python 3.10 or newer, bash, and `qs-migrate` installed from a checkout of this repository (`python -m pip install -e .`).
- One named AWS profile per account, assuming the roles below.
- Optional, for the signed path: an ML-DSA KMS key. Without it the script uses the sandbox-only unsigned path (`"approval": "none"`).

## IAM permissions

These examples cover one S3-backed dashboard with an inline bundle and the default namespace. They still need live validation. Replace uppercase placeholders with your own values privately.

The statements starting with `Doctor` allow diagnostic reads. A denied diagnostic read stops this script even when export or import would otherwise work. Set each namespace resource to the account’s QuickSight identity region. It defaults to the deployment region. If they differ, set `identity_region` in the corresponding section of `migration.json` and adjust that namespace resource accordingly.

For IAM simulation, optionally allow each runner `iam:SimulatePrincipalPolicy` on its own IAM identity and `iam:GetRole` on its own role to resolve role paths. Without simulation, review the UNKNOWN actions before continuing. The source check can also report UNKNOWN until a bundle inventories all dependencies.

**Source role** (export only):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DoctorAccountReads",
      "Effect": "Allow",
      "Action": ["quicksight:DescribeAccountSettings", "quicksight:ListDataSources"],
      "Resource": "*"
    },
    {
      "Sid": "DoctorNamespace",
      "Effect": "Allow",
      "Action": "quicksight:DescribeNamespace",
      "Resource": "arn:aws:quicksight:SOURCE_REGION:SOURCE_ACCOUNT:namespace/default"
    },
    {
      "Sid": "ExportJob",
      "Effect": "Allow",
      "Action": ["quicksight:StartAssetBundleExportJob", "quicksight:DescribeAssetBundleExportJob"],
      "Resource": "arn:aws:quicksight:SOURCE_REGION:SOURCE_ACCOUNT:asset-bundle-export-job/*"
    },
    {
      "Sid": "ReadSourceAssets",
      "Effect": "Allow",
      "Action": [
        "quicksight:DescribeDashboard", "quicksight:DescribeDataSet", "quicksight:DescribeDataSource",
        "quicksight:DescribeDataSetRefreshProperties", "quicksight:DescribeTheme", "quicksight:DescribeAnalysis"
      ],
      "Resource": [
        "arn:aws:quicksight:SOURCE_REGION:SOURCE_ACCOUNT:dashboard/*",
        "arn:aws:quicksight:SOURCE_REGION:SOURCE_ACCOUNT:dataset/*",
        "arn:aws:quicksight:SOURCE_REGION:SOURCE_ACCOUNT:datasource/*",
        "arn:aws:quicksight:SOURCE_REGION:SOURCE_ACCOUNT:theme/*",
        "arn:aws:quicksight:SOURCE_REGION:SOURCE_ACCOUNT:analysis/*"
      ]
    },
    {"Sid": "ListSchedules", "Effect": "Allow", "Action": "quicksight:ListRefreshSchedules", "Resource": "*"}
  ]
}
```

**Target deploy role** (import, read back, and the `diff` preview). Add the `Update*Permissions` and `Describe*Permissions` actions only if your config uses `override_permissions`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DoctorAccountReads",
      "Effect": "Allow",
      "Action": ["quicksight:DescribeAccountSettings", "quicksight:ListDataSources"],
      "Resource": "*"
    },
    {
      "Sid": "DoctorNamespace",
      "Effect": "Allow",
      "Action": "quicksight:DescribeNamespace",
      "Resource": "arn:aws:quicksight:TARGET_REGION:TARGET_ACCOUNT:namespace/default"
    },
    {
      "Sid": "ImportJob",
      "Effect": "Allow",
      "Action": ["quicksight:StartAssetBundleImportJob", "quicksight:DescribeAssetBundleImportJob"],
      "Resource": "arn:aws:quicksight:TARGET_REGION:TARGET_ACCOUNT:asset-bundle-import-job/*"
    },
    {"Sid": "CreateDataSource", "Effect": "Allow", "Action": "quicksight:CreateDataSource", "Resource": "*"},
    {
      "Sid": "ManageImportedAssets",
      "Effect": "Allow",
      "Action": [
        "quicksight:DescribeDashboard", "quicksight:CreateDashboard", "quicksight:UpdateDashboard", "quicksight:DeleteDashboard",
        "quicksight:UpdateDashboardLinks", "quicksight:UpdateDashboardPublishedVersion",
        "quicksight:DescribeDataSet", "quicksight:CreateDataSet", "quicksight:UpdateDataSet", "quicksight:DeleteDataSet",
        "quicksight:DescribeDataSetRefreshProperties", "quicksight:PutDataSetRefreshProperties",
        "quicksight:DeleteDataSetRefreshProperties", "quicksight:PassDataSet",
        "quicksight:DescribeDataSource", "quicksight:UpdateDataSource",
        "quicksight:DeleteDataSource", "quicksight:PassDataSource"
      ],
      "Resource": [
        "arn:aws:quicksight:TARGET_REGION:TARGET_ACCOUNT:dashboard/*",
        "arn:aws:quicksight:TARGET_REGION:TARGET_ACCOUNT:dataset/*",
        "arn:aws:quicksight:TARGET_REGION:TARGET_ACCOUNT:datasource/*"
      ]
    },
    {"Sid": "ListSchedules", "Effect": "Allow", "Action": "quicksight:ListRefreshSchedules", "Resource": "*"},
    {
      "Sid": "PassTheS3AccessRole",
      "Effect": "Allow",
      "Action": "iam:PassRole",
      "Resource": "arn:aws:iam::TARGET_ACCOUNT:role/QUICKSIGHT_S3_ROLE",
      "Condition": {"StringEquals": {"iam:PassedToService": "quicksight.amazonaws.com"}}
    },
    {
      "Sid": "DoctorApprovalKey",
      "Effect": "Allow",
      "Action": ["kms:DescribeKey", "kms:GetPublicKey"],
      "Resource": "APPROVAL_KEY_ARN"
    },
    {"Sid": "VerifyApproval", "Effect": "Allow", "Action": "kms:Verify", "Resource": "APPROVAL_KEY_ARN"}
  ]
}
```

The [QuickSight IAM reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonquicksight.html) lists no resource type for `CreateDataSource`. Its separate statement uses `Resource: "*"` so the other asset operations stay scoped.

Drop `PassTheS3AccessRole` if the binding sets no `role_arn`. For an unsigned run omit both `VerifyApproval` and `DoctorApprovalKey`. Add analysis, theme and refresh-schedule actions if the bundle contains them; `doctor` lists them.

**Approver role** (signed path only): `kms:Sign` on the approval key. Keep it separate from the deploy role.

The independent AWS CLI checks in step 9 need `quicksight:DescribeAssetBundleImportJob`, `DescribeDashboard` and `DescribeDataSource` on the target. The cleanup step needs the `Delete*` actions above.

## Run it

For unsigned runs, the script checks the runner’s policy before contacting AWS, including during a dry run. `QS_MIGRATE_REQUIRE_SIGNED=1` blocks unsigned runs. An unset `QS_MIGRATE_UNSIGNED_ACCOUNTS` defaults to the selected target. An empty or malformed list, or a list that excludes the target, stops the run. A signed run uses the approval key independently of the unsigned allowlist.

Export the variables, then run the script. It masks sensitive command arguments and filters account IDs, ARNs and S3 locations from command output. Inspect the full destination and bindings privately in `plan.json`. Treat any remaining output as private, especially asset IDs and service errors. The script asks for `yes` separately before export, KMS signing, each apply and each deletion.

```sh
export SOURCE_PROFILE=qs-src SOURCE_ACCOUNT=111122223333 SOURCE_REGION=us-east-1
export TARGET_PROFILE=qs-dst TARGET_ACCOUNT=444455556666 TARGET_REGION=us-east-1
export DASHBOARD_ID=operations SOURCE_DATASOURCE_ID=sales-s3
export TARGET_MANIFEST=s3://target-bucket/manifests/sales.json
export TARGET_ROLE_ARN=arn:aws:iam::444455556666:role/QUICKSIGHT_S3_ROLE   # optional
export PREFIX=val-           # required when source and target share an account and region
# Signed path only:
# export APPROVAL_KEY_ARN=arn:aws:kms:us-east-1:444455556666:key/KEY_ID SIGNER_PROFILE=qs-approver

DRY_RUN=1 scripts/live-validation.sh   # first: print the whole sequence without running it
scripts/live-validation.sh             # then: run it for real
```

Use a fresh private directory for each run. The default `./live-validation/` is gitignored. Keep any custom `WORKDIR` outside the repository. Dry runs do not generate a config. A dashboard with several data sources needs one binding per source: edit `migration.json` when the script pauses after generating it.

## Checklist

Tick each box and keep the output as evidence. A step passes only if the **expected** column holds.

| # | Phase (script step) | Expected | Done |
| --- | --- | --- | --- |
| 1 | `doctor --step export` on the source | Exit 0, or UNKNOWN results you have read. No DENIED lines. | ☐ |
| 2 | `export` | Writes `dashboards.qs`; the export job ID is printed. | ☐ |
| 3 | `plan` | Check the plan ID and binding paths. Confirm the target account, region and manifest privately in `plan.json` because the displayed values are masked. | ☐ |
| 4 | Review `plan.json` | Only the assets you expect. Approval mode matches your intent (`signed`, or `none` for the sandbox path). | ☐ |
| 5 | `diff` | Every line is `CREATE` on a first run. A `REPLACE` line means a target asset with that ID already exists. | ☐ |
| 6 | `doctor` on the target (plan and bundle) | Exit 0, or UNKNOWN results you have read. No DENIED lines. | ☐ |
| 7 | `apply` (signed: `sign` first) | Prints the import job ID, then `Verified N S3 manifest binding(s).` | ☐ |
| 8 | `verify` | Same verified line. Exit 0. | ☐ |
| 9 | AWS CLI read-back | The job must be `SUCCESSFUL`. The dashboard and data source must each be `CREATION_SUCCESSFUL` or `UPDATE_SUCCESSFUL`. The script stops on any other status or a manifest mismatch. | ☐ |
| 10 | Rerun `apply` | Reuses the same import job ID; no second job is created; verification passes. | ☐ |
| 11 | Tampered plan | The same plan loader used by apply reports `changed after creation` for a modified region. This runs offline without invoking apply. | ☐ |
| 12 | Open the dashboard as a reader in the target console | It renders and shows the **target** data, not the source data. (Not checkable by the tool.) | ☐ |

Record, for the write-up: the plan ID, the import job ID, UTC times, the tool version (`qs-migrate --version`), and anything unexpected, with the exact error text. If a step fails, stop and fix it; do not work around a refused plan.

### What a pass shows

It shows that, for this one dashboard, the real QuickSight asset bundle APIs accepted the reviewed plan, that the deployed data source points at the target manifest, and that the tool refuses a modified plan. It does not show visual correctness, SPICE freshness, Athena or SQL sources, backup and restore, or behaviour with permission overrides. Those are covered in [sandbox-test.md](sandbox-test.md).

## Clean up

1. **Target assets.** Run `scripts/live-validation.sh cleanup`. The profile, account, region and prefix must match the saved config and reviewed plan. The script requires a complete CREATE-only inventory in `diff.txt` and a matching `applied.txt` recorded after successful apply. Older runs without this evidence require manual review. These local files cannot prove ownership if someone recreated an asset since the run. The displayed list masks account IDs even inside asset names. Match each numbered prompt to the exact ID on that line of the private `diff.txt` and stop if unsure. Confirm the list and each dashboard, analysis, dataset or data source deletion separately. Other types are listed for manual review. Starting deletion consumes the record, so an interrupted cleanup also requires manual review.
2. **Local files.** Delete `./live-validation/`. The bundle, plan and approval contain resource names and principals.
3. **Staged objects.** If you used a `staging_bucket`, remove `s3://BUCKET/qs-migrate/`. The tool never deletes them; see [the lifecycle rule](operations.md#large-bundles-and-staging).
4. **Test infrastructure you created.** The S3 manifests and data, the QuickSight S3 access role, the deploy and approver roles, and the profiles. If you created a KMS key only for this, schedule its deletion: `aws kms schedule-key-deletion --key-id KEY_ID --pending-window-in-days 7` (7 days is the minimum).
5. **Job history.** Neither this tool nor the cleanup script removes asset bundle export and import job records. AWS keeps them for its job-history window (the README's retry guidance assumes 14 days).
6. **Source account.** The export is read-only; nothing in the source needs cleaning except the export job record.

Verify the target is clean: `aws quicksight describe-dashboard ...` for the prefixed ID should now return `ResourceNotFoundException`.
