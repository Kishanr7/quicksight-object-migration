# QuickSight Object Migration

`qs-migrate` promotes Amazon QuickSight dashboards and analyses backed by S3, Athena, Redshift, RDS or Aurora between AWS
environments. It exports their dependencies, produces a reviewable plan,
requires a signed approval by default before import, and verifies each target dashboard and analysis against its planned data source bindings.

## Install

Requires Python 3.10 or newer. The wheel installs the AWS SDK and includes
the offline bundle checks from qs-preflight. Export, apply, and
verify use the AWS credential chain or named profiles. Plan needs no AWS access.
It attempts a read-only preview with target credentials after saving the plan.
Use `plan --offline` to skip this attempt.

Version 0.5.0 requires `boto3>=1.44.19,<2` at runtime and `setuptools>=84.2.1` for source builds. Update CI images or Lambda environments pinned to older boto3 versions before upgrading.

```sh
python -m pip install quicksight-object-migration
```

Check runner permissions before the first migration with `qs-migrate doctor --config migration.json`. When checking a reviewed plan, pass `--plan PLAN --bundle BUNDLE` so doctor can skip S3 staging checks for inline imports. [Source and target examples](docs/migration-setup.md#check-permissions-first)

## Promote a dashboard

Copy [examples/migration.json](https://github.com/Kishanr7/quicksight-object-migration/blob/main/examples/migration.json) to `migration.json`.
Set the source and target accounts, regions, profiles, and source asset IDs. To include an editable analysis, add `"analysis_ids": ["operations-authoring"]`. For an analysis-only export, omit `dashboard_ids` or set it to `[]`. Map each source data source ID to its target manifest, Athena workgroup or database connection.
See [Cross-account and same-account setup](https://github.com/Kishanr7/quicksight-object-migration/blob/main/docs/migration-setup.md) for role
permissions and examples for QA and production in one account.

```sh
qs-migrate export --config migration.json --output dashboards.qs
qs-migrate plan --config migration.json --bundle dashboards.qs --output prod.plan.json
qs-migrate sign --plan prod.plan.json --bundle dashboards.qs --signer-profile quicksight-approver \
  --key-arn "$APPROVAL_KEY_ARN" --output prod.approval.json
qs-migrate apply --plan prod.plan.json --bundle dashboards.qs --approval prod.approval.json \
  --trusted-key-arn "$APPROVAL_KEY_ARN"
qs-migrate verify --plan prod.plan.json
```

You can also start with a QuickSight JSON export made with all dependencies
and without source permissions.
Review the bundle inventory and bindings listed in the plan JSON before applying.
The planner rejects unrelated datasets and exported permissions. Apply verifies
the planned bundle, applicable approval, and target AWS identity before it starts
an import. It imports every asset in the reviewed bundle. The destination
IDs are preserved unless you set `prefix`. Use a prefix for imports into
the same account and region. A migration can update existing target assets
whose IDs match.

Apply requests AWS rollback for failed import jobs, then checks the published
dashboard or analysis, configured S3 access roles, and explicit permission overrides.
A read-back mismatch fails apply and leaves
the job ID in the output. A successful AWS import with a read-back mismatch
requires a corrective import. Verify is read-only by default.

### Refresh SPICE after deployment

```sh
qs-migrate verify --plan prod.plan.json --refresh
```

After bindings and grants pass verification, refresh starts or resumes one full
ingestion per SPICE dataset, parents first. Direct-query datasets are skipped.
The CLI prints ingestion IDs, status, and available ingested, dropped and total
row counts. Rerun the same command after a timeout to resume. Completed
ingestions are reported again without a new refresh. Failed or cancelled
ingestions return a nonzero exit code. Correct the cause and use
`--refresh --refresh-attempt 2` to start a new ingestion with the same plan.
Attempts start at 1. Reuse the same number to resume. After re-applying the
same plan, use a new attempt number to refresh its data again.

### Athena bindings

Use a source ID as the key and specify the destination workgroup. The target
IAM role is optional. Keep existing S3 entries in the same bindings object.

```json
{
  "athena_databases": ["analytics"],
  "bindings": {
    "orders": {"type": "athena", "work_group": "qa-analytics", "role_arn": "arn:aws:iam::111122223333:role/qs-athena"},
    "sales": {"manifest": "s3://qa-sales/manifests/sales.json"}
  }
}
```

Athena import overrides change only the workgroup and access role. Datasets
retain their catalog, database, table names and custom SQL. For the cross-account
example above, `analytics` means `AwsDataCatalog.analytics` in the destination.
Use environment-neutral names backed by the intended data in each account.

Within one account and region, `dev_analytics.sales` still resolves to the same
table after import, even with a production workgroup or a prefixed dashboard ID.
To share it deliberately, set `"athena_databases": ["AwsDataCatalog.dev_analytics"]`
and `"athena_shared_databases": true`. For separate databases, change the source
dataset to the intended references before exporting. For custom SQL, review the
actual query in the export and set `"athena_custom_sql": "reviewed"` alongside
the database list. The CLI pins the SQL hash; it cannot establish which databases
the SQL accesses. Same-account, same-region custom SQL also requires
`"athena_shared_databases": true`. Catalog and database names in the allowlist
are matched without regard to case. The plan preserves their original spelling. Apply and verify compare the deployed queries to the reviewed plan.

### Preview destination changes

Run `qs-migrate diff --plan prod.plan.json` to check every planned destination
ID using the target profile. The preview applies the configured prefix and
reports CREATE or REPLACE. Existing data sources also show current and planned
S3 manifests or Athena workgroups and role values. An unspecified planned role means the import
supplies no explicit role override. The counts describe the target at the time
of the check. Rerun diff just before approval if the target may have changed.

The automatic preview runs after the plan summary. A preview failure prints a
warning and the saved plan remains usable.

Standalone `diff` requires target STS and Describe access. Only a resource-not-found
response counts as CREATE. Credential, identity and service errors fail the command.
An unsupported inventory entry is reported as UNKNOWN alongside the results for
other assets. Any UNKNOWN makes diff exit nonzero. For existing data sources,
diff shows the current type and flags a mismatch with the planned connector type.
Refresh schedule lookup assumes `refreshSchedule/<id>.json` files containing
`dataSetId` or `dataSetArn`. This assumption still needs checking against a real export.

### Set up the approval roles

- Provision an asymmetric AWS KMS key with `KeyUsage=SIGN_VERIFY` and an ML-DSA
  key spec such as `ML_DSA_65`. Use the full key ARN. Store the trusted ARN in
  protected deployment settings, outside the plan and approval artifacts.
- Give the human approval role `kms:Sign` on that key. Give the deploy role
  `kms:Verify` on the same key and the target QuickSight permissions. Limit
  both key grants to `ML_DSA_SHAKE_256`. For cross-account roles, configure the
  key policy and the role's IAM policy.
- Review the bundle inventory, expected target bindings, and permission
  overrides before signing. The detached approval binds the entire plan,
  including its bundle digest and destination. It defaults to one hour and
  supports at most 24 hours via `--valid-for`. An expired approval is rejected.
  A new approval for the same unexpired plan retains the AWS job ID.
- Give QuickSight write access only to the protected deployment runner.
  Signature enforcement applies to this CLI. A role that can call the import
  API directly can bypass the CLI.

[KMS key specs](https://docs.aws.amazon.com/kms/latest/developerguide/symm-asymm-choose-key-spec.html)
and [ML-DSA permissions guidance](https://aws.amazon.com/blogs/security/quantum-resistant-signing-on-aws-part-2-enforce-your-ml-dsa-algorithm-policy-with-scps-and-iam/).

### Optional approval for a sandbox

Keep signed approval (the default) for production. To opt out for a sandbox,
set the top-level configuration field `"approval": "none"` and generate a new
plan. Review its destination, grants, bundle and plan ID. Supply the ID recorded
at review time when applying:

```sh
qs-migrate apply --plan sandbox.plan.json --bundle dashboards.qs --unsigned-plan-id "$REVIEWED_PLAN_ID"
```

Unsigned apply prints a warning and skips KMS. Keep the reviewed ID in the
deployment owner's trusted settings. Reading it from the incoming plan during
deployment defeats the independent check. Legacy plans require signed approval.

Set `QS_MIGRATE_REQUIRE_SIGNED=1` in the production runner environment to reject
unsigned apply. On sandbox runners, set `QS_MIGRATE_UNSIGNED_ACCOUNTS` to a
comma-separated list of permitted 12-digit target account IDs. An unset allowlist
permits any target for an otherwise valid unsigned apply. Empty or malformed
lists reject unsigned apply. A signed-only runner takes precedence over the list.
These controls belong in trusted runner settings, outside the config and plan.

The plan summary shows its approval mode. A signed approval expires after at most
24 hours. A reviewed unsigned plan ID stays usable for the plan's 13-day apply
window, measured from plan creation. Generate and review a fresh sandbox plan for
each deployment instead of reusing an old one.

### Upgrading from 0.4.1

Run plan and apply with the same tool version. Version 0.4.1 rejects the approval
field in newer plans. Regenerate the plan after aligning versions and review it again.

### Credentials, permissions, and retries

- Use QuickSight-enabled source and target accounts. The identities need
  source export and export-job describe permissions, and target import,
  import-job describe, and asset describe permissions. See
  [AWS import guidance](https://docs.aws.amazon.com/quicksight/latest/developerguide/assetbundle-import.html)
  for the resource-level permissions.
- A binding can include `role_arn` for a target S3 access role and
  `secret_arn` for a supported credentials override. Both must belong to
  the target account. Configure sharing with optional `override_permissions`
  in AWS `OverridePermissions` format. Exports omit source permissions.
  The planner checks that the supplied principals belong to the destination
  and the verifier reads back the grants that the plan explicitly overrides.
  QuickSight users and groups live in the account's identity region. If it
  differs from the target region, set `"identity_region"` in `target`, for
  example `"us-east-1"`, and use principal ARNs from that region.
- Rerun apply with the same bundle, plan, and a valid approval to resume or recheck the same
  AWS import job. Plans expire for apply after 13 days, within AWS's 14-day
  job history. If export times
  out, reuse the printed job ID with `export --resume-job ID`.
- For bundles over 20 MiB, set `staging_bucket` to an existing bucket in
  the target account and region. Apply stores a checksum-named object under
  `qs-migrate/`. The caller needs put and read access, including checksum
  retrieval. The maximum bundle size is 1 GiB.
- Keep reviewed plans, approvals, and bundles private in your CI artifact store. They
  contain environment resource names and may identify target principals.

After a terminal import failure, address the reported cause and run apply with `--import-attempt 2` or increment the last attempt number. Rerun with the same number to resume that job. Attempt 1 is the default and keeps the original job ID. A new attempt uses the same reviewed plan and any matching backup. The 13-day plan window and signed approval expiry still apply. If IAM restricts job IDs, pass the same `--import-attempt` to `doctor` with the reviewed plan to check the suffixed job ID.

### Transport and storage

Staged objects under `qs-migrate/<sha256>.qs` contain the reviewed bundle. The tool does not delete them. Add an S3 Lifecycle rule to expire the prefix after your retention period.

```json
{
  "Rules": [{
    "ID": "expire-quicksight-staged-bundles",
    "Status": "Enabled",
    "Filter": {"Prefix": "qs-migrate/"},
    "Expiration": {"Days": 30}
  }]
}
```

Choose a retention period that covers your replay window. For versioned buckets, configure noncurrent version expiration to remove retained versions. [S3 Lifecycle examples](https://docs.aws.amazon.com/AmazonS3/latest/userguide/lifecycle-configuration-examples.html)


AWS requests and export downloads require HTTPS with certificate verification.
Downloads reject redirects to plaintext HTTP. The AWS SDK and Python's TLS
implementation handle network encryption. SHA-256 checks bundle integrity.
Local plans, approvals, and exports are plaintext and created with owner-only permissions
on POSIX. On Windows, use a private directory with appropriate ACLs.
Use encrypted storage for sensitive artifacts. Staged objects inherit the
destination S3 bucket's encryption settings.

Use a maintained Python runtime with current OpenSSL security updates in
production. Hybrid post-quantum TLS requires support from both the endpoint
and your runtime. For supported AWS endpoints such as Amazon S3, use a
patched runtime linked to OpenSSL 3.5 or newer and see
[AWS's hybrid TLS guidance](https://docs.aws.amazon.com/sdkref/latest/guide/pqtls-details.html)
for runtime requirements and handshake verification.

## Redshift, RDS and Aurora

Bind each SQL data source to an existing target database and Secrets Manager ARN. Specify a VPC connection ARN for private access. Review the endpoint or instance ID, database, tables and any custom SQL before signing. SQL statements require `"sql_custom_sql": "reviewed"`; the plan pins their hashes. Apply, verify and diff use QuickSight readback without retrieving the password.

Backup reads the SQL secret ARN and optional VPC connection ARN with `DescribeDataSource` on the target. Public endpoints can be backed up and restored. A SQL source with only console username/password credentials has no secret ARN to restore.

Config examples and IAM requirements are in the [SQL setup guide](docs/migration-setup.md#redshift-rds-and-aurora-bindings), including [provisioned Redshift](docs/migration-setup.md#provisioned-redshift), [Serverless](docs/migration-setup.md#redshift-serverless), [RDS instance IDs](docs/migration-setup.md#rds-instance), [Aurora PostgreSQL](docs/migration-setup.md#aurora-postgresql), [PostgreSQL](docs/migration-setup.md#postgresql), [MySQL](docs/migration-setup.md#mysql) and [Aurora MySQL](docs/migration-setup.md#aurora-mysql).

## Backup and rollback

Add `--backup snapshots` to the reviewed `apply` command to save the current target assets it will replace, including their QuickSight permissions. Set `QS_MIGRATE_REQUIRE_BACKUP=1` on production runners. Grant the target role `quicksight:StartAssetBundleExportJob`, `quicksight:DescribeAssetBundleExportJob`, and the asset-specific Describe actions used by `diff`.

The backup JSON records each live SQL source's secret ARN and VPC connection ARN (null for public access). Restore uses these when the export omits them. An absent secret ARN in both places blocks the forward import.

Keep the resulting `<plan_id>.backup.qs` and `.backup.json` together. To roll back, run `qs-migrate restore-plan --backup snapshots/<plan_id>.backup.qs --config config.json --output restore.json`. Review the plan and the assets listed as left in place. Sign the restore plan, apply it with the backup bundle, then run `qs-migrate verify --plan restore.json`. The ordinary unsigned sandbox policy also applies. Restore reads data source bindings from the backup and imports into the recorded target without a prefix.

Newly created assets stay in place. Restoring definitions cannot reverse a SPICE data refresh or recover data source credentials changed outside QuickSight. [Full rollback commands and permissions](docs/migration-setup.md#backup-and-rollback)

Allow time for the backup export in the approval window. If the approval expires, sign again and rerun apply. If the import never started, the rerun reuses a matching backup after checking its digest, restore metadata and which target assets exist. It does not compare live definitions. A partial or mismatched backup is refused and never overwritten. With `--backup`, a target data source the tool cannot restore (such as Oracle) blocks the forward import. Production runners with `QS_MIGRATE_REQUIRE_BACKUP=1` need the unsupported binding resolved before deployment.

Before importing, a fresh or reused backup must match the live dashboard and analysis permissions, including dashboard link sharing. The backup runner needs `quicksight:DescribeDashboardPermissions` and `quicksight:DescribeAnalysisPermissions` for the corresponding assets.

Restore applies the embedded grants. Review the principals, actions and dashboard link sharing under **Grants restored from backup**. Give the verifier the corresponding `quicksight:Describe*Permissions` actions on the restored assets. Missing and extra grants fail verification by default. Whether AWS adds imported grants to existing permissions is pending a sandbox check. If it does, and you have confirmed the extras were granted by the forward import, optionally append `--allow-extra-grants` to the restore apply command. Apply and standalone verify then warn about extras and still fail on missing grants. Both commands reject the flag for forward plans.

Example restore apply command (optionally append `--allow-extra-grants` under the conditions above):

```sh
qs-migrate apply --plan restore.json --bundle BACKUP.backup.qs --approval restore.approval.json --trusted-key-arn "$KEY_ARN" --backup before-restore
```

## Supported scope

The tool handles dashboards and analyses backed by S3, Athena, Redshift, PostgreSQL, MySQL and Aurora, including mixed-source assets and their bundled dependencies
through the native Asset Bundle APIs. The planner rejects other data source
types. Verification checks published bindings, configured roles, explicitly planned secret ARNs, and explicit
grants. S3 object contents, SPICE freshness, dashboard visuals, group membership,
and inherited access need separate acceptance checks.

## Development

```sh
python -m pip install -e .
python -m unittest discover -s tests -v
```

The integration tests need OpenSSL and an installed `qs-migrate` command.
They start an isolated TLS server, use synthetic credentials, and exercise
the AWS SDK and real CLI subprocesses without connecting to AWS.
Changes to `main` go through pull requests and CI.
