# QuickSight migration setup

## Check permissions first

Run `qs-migrate doctor` before the first export or deployment. The source runner can check its configured source profile with:

```sh
qs-migrate doctor --config migration.json --step export
```

On the target runner, use the reviewed plan and protected signing key ARN. Repeat `--step` to select operations; omit it for all applicable steps. Use the intended signing identity as the target profile when diagnosing `--step sign`.

```sh
qs-migrate doctor --config migration.json --plan promotion.json --step apply --step verify --key-arn "$KEY_ARN"
qs-migrate doctor --config migration.json --step backup --step refresh --json
```

Every check identifies its step, IAM action and resource. STS confirms the account and principal. Doctor simulates permissions against the identity's own IAM role or user. For assumed roles, `iam:GetRole` lets it resolve paths, including IAM Identity Center roles. If simulation is unavailable, the report lists the actions as UNKNOWN. Doctor makes read-only service probes for QuickSight account settings, one page of data sources, namespaces and named users/groups in the identity region, staging bucket access and KMS key metadata/public key access. A DENIED summary means at least one reported check was denied. The detail labels diagnostic reads. For example, a runner may have permission to verify bindings even if it cannot list data sources. The plan step checks online preview permissions; offline plan generation needs no AWS permissions.

To check a retry, run `qs-migrate doctor --config migration.json --plan promotion.json --step apply --import-attempt 2 --key-arn "$KEY_ARN"`. For a restore retry, pass the restore plan and use `--step restore`. The default checks attempt 1.

Without a plan, doctor lists the known IDs and flags the incomplete dependency inventory as UNKNOWN. For deployment steps, the config's target profile and identity region must match the reviewed plan. A restore estimate made with a forward plan is also UNKNOWN. Supply the actual restore plan to check its import job, staging object, bindings and grants.

Doctor includes backup export permissions when the runner requires backups. Supplying `--key-arn` selects checks for signed deployment, including for a plan that permits unsigned apply. The runner's signed-only and unsigned-account settings are honored. A signing key must be enabled and support ML-DSA. For refresh, doctor reads each inventoried target dataset's current import mode and skips ingestion checks for direct-query datasets. Check again after deployment if the mode changes. A simulated implicit denial on a generated ARN pattern is inconclusive for individual resource IDs.

Pass `--bundle BUNDLE` with `--plan PLAN` so doctor can verify the bundle digest and skip S3 staging checks for inline imports (up to 20 MiB). Use the restore plan and its backup bundle to check a restore. Without a bundle, doctor checks the configured staging bucket conservatively. For a staged import, doctor checks bucket ownership and default encryption. For a secret-backed binding it reads secret metadata. It simulates the KMS permissions for encrypted uploads, checksum reads and secret decryption when it can identify the key. An unresolved key is UNKNOWN. Predefined AWS aliases are never queried because KMS can create their backing keys on lookup. Staging requires upload and read permissions. S3 Lifecycle handles cleanup. These checks cannot establish the key on a previously staged object, service-role access to source data, or the effective resource policy. Use trusted AWS profiles, including any configured credential helpers. [AWS KMS DescribeKey](https://docs.aws.amazon.com/kms/latest/APIReference/API_DescribeKey.html) · [S3 checksum permissions](https://docs.aws.amazon.com/AmazonS3/latest/API/API_HeadObject.html)

Exit codes are **0** when all checks are OK, **1** for any DENIED, and **2** for UNKNOWN results with no denial. JSON contains `checks`, `summary`, `notice` and `exit_code`. OK means likely allowed. Doctor cannot establish effective access under SCPs, asset or KMS resource policies, or session policies. It never starts a job, changes a resource or retrieves secret values. [IAM simulator scope and limitations](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_testing-policies.html)

## Accounts, identities, and data

Enable QuickSight in every account and region used by the migration. Register
the destination QuickSight users or groups before granting access. Migrations
deploy dashboard and analysis definitions and their bundled dependencies. Prepare the S3
manifest files and the data they reference separately.

| Identity | Required access |
| --- | --- |
| Source export profile | `StartAssetBundleExportJob`, `DescribeAssetBundleExportJob`, and read access to the selected dashboards, analyses and exported dependencies. |
| Destination deploy profile | `StartAssetBundleImportJob`, `DescribeAssetBundleImportJob`, and the resource-level create, update, describe, and rollback permissions for the imported assets. Grant the relevant `Update*Permissions` and `Describe*Permissions` actions for explicitly reviewed sharing overrides. |
| Approval and deployment identities | Give the approver `kms:Sign` and the deployer `kms:Verify` for the pinned ML-DSA key. A key in another account requires the KMS key policy and the caller's IAM policy to allow the operation. |
| Target QuickSight data access role | Trust the QuickSight service. Grant read access to the destination manifest and the objects it lists. Add bucket listing for referenced prefixes if required. The deploy role needs `iam:PassRole` on the approved destination role supplied as `role_arn`. |

Use separate short-lived profiles. The CLI checks the selected export and
deploy identities with STS. Configure the AWS profiles to assume the roles in
the respective accounts.

If the destination data lives in another account, the data access role and the
bucket policy must both allow the S3 reads. For SSE-KMS data, the relevant key
policy and IAM permissions must allow decryption. The staging bucket for
imports over 20 MiB belongs to the destination account and region. Grant the
deployer `s3:PutObject` and `s3:GetObject` on the staging prefix, with the
additional KMS permissions required by that bucket's encryption and checksum
configuration.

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

[QuickSight asset bundle IAM actions](https://docs.aws.amazon.com/quicksight/latest/developerguide/assetbundle-permissions.html)
· [AWS import troubleshooting](https://repost.aws/knowledge-center/quicksight-troubleshoot-asset-bundle)
· [Cross-account KMS key policy](https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-modifying-external-accounts.html)

## Retry a failed import

After a terminal import failure, address the reported cause and run apply with `--import-attempt 2` or increment the last attempt number. Rerun with the same number to resume that job. Attempt 1 is the default and keeps the original job ID. A new attempt uses the same reviewed plan and any matching backup. The 13-day plan window and signed approval expiry still apply. If IAM restricts job IDs, allow the suffixed job ID for the new attempt.

## Choose the deployment approval policy

Use `"approval": "signed"` for production, or omit the field for the same
behavior. Existing plans without this field still require the trusted key and
detached signature. Keep the production runner configured with its pinned key.

For a sandbox where the deployment owner accepts unsigned imports, set
`"approval": "none"` in the migration configuration before planning. Review the
plan and record its full ID separately, then skip the signing step and run
`qs-migrate apply --plan sandbox.plan.json --bundle dashboards.qs --unsigned-plan-id "$REVIEWED_PLAN_ID"`.
The ID binds this decision to the exact plan. Supply it again to resume the
same job. The sandbox profile needs the usual QuickSight and data permissions;
KMS approval-key permissions are optional for this workflow.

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

Use the same CLI version to plan and apply. Regenerate plans with unknown fields.

## Cross-account promotion

Start with [the cross-account config](../examples/migration.json). Set the
source and target account IDs, regions, and profile names. Map each source data
source ID to its target S3 manifest URI, Athena workgroup or SQL connection and, when applicable, a destination
`role_arn`. Use the destination account's QuickSight principal ARNs in
`override_permissions`. Users and groups belong to the account's QuickSight
identity region. When the target region is a different region, add
`"identity_region"` to `target` and use principal ARNs from that region. Source sharing permissions are excluded from
tool-created exports. AWS leaves existing asset permissions in place when the
import supplies neither exported permissions nor overrides.

Export once, then run `plan → sign → apply → verify` for the destination.
The planner supports grants on dashboards, analyses, datasets, data sources, and themes,
including dashboard link-sharing overrides. Explicit IDs are the destination
IDs, with any prefix already applied. A single `"*"` selects every bundled
asset of that type. Use non-overlapping rules for a given grant type.

After import, `apply` and `verify` check the actual manifest, any specified
S3 access role, and the direct or link-sharing grants in the plan.
Review group membership and access inherited from folders separately.
[AWS asset bundle override behavior](https://docs.aws.amazon.com/quicksight/latest/developerguide/assetbundle-import.html#assetbundle-import-permissions)

## Promote editable analyses

This configuration exports a dashboard and an analysis with their dependencies. To promote only the analysis, omit `dashboard_ids` or set it to an empty list. Select 1 to 100 assets in total. IDs must be unique within each list. A dashboard and an analysis can share an ID.

```json
{
  "source": {"account_id": "111122223333", "region": "us-east-1", "profile": "quicksight-dev"},
  "target": {"account_id": "444455556666", "region": "us-east-1", "profile": "quicksight-prod"},
  "dashboard_ids": ["operations"],
  "analysis_ids": ["operations-authoring"],
  "bindings": {"sales": {"manifest": "s3://prod-reporting/manifests/sales.json"}}
}
```

Use the same export, plan, sign, apply and verify commands. The plan lists bundled themes and identifies each analysis binding as `analysis/<target-id>`. Verify checks the analysis status, reported errors and dataset paths. To grant editing access, use `override_permissions.Analyses` with `AnalysisIds`, the target author or group ARN, and its approved analysis actions. AWS accepts one analysis permission rule per import. Put analyses that share a grant in the same `AnalysisIds` list (up to 50 IDs), or use `["*"]` for all bundled analyses. IDs in permission rules must include any target prefix. The target user needs QuickSight author access.

Add `quicksight:DescribeAnalysis` for the source export and target readback. Target import and rollback can require `quicksight:CreateAnalysis`, `quicksight:UpdateAnalysis` and `quicksight:DeleteAnalysis`. Grant `quicksight:DescribeAnalysisPermissions` for grant checks and backups, and `quicksight:UpdateAnalysisPermissions` for sharing overrides or restores. Include the corresponding theme permissions when a custom theme is bundled. The backup and restore workflow covers existing analyses and themes. [AWS asset bundle permissions](https://docs.aws.amazon.com/quicksight/latest/developerguide/assetbundle-permissions.html)

For an author who should have full control of the analysis, AWS documents this resource grant. It permits editing, deletion and sharing. Replace the group and target analysis ID before including it in `override_permissions`. AWS validates the action combination during import. [AWS analysis permission example](https://docs.aws.amazon.com/quicksight/latest/developerguide/update-analysis-permissions.html)

```json
{"Analyses": [{"AnalysisIds": ["operations-authoring"], "Permissions": {
  "Principals": ["arn:aws:quicksight:us-east-1:444455556666:group/default/authors"],
  "Actions": ["quicksight:DescribeAnalysis", "quicksight:QueryAnalysis", "quicksight:UpdateAnalysis",
             "quicksight:DeleteAnalysis", "quicksight:RestoreAnalysis",
             "quicksight:DescribeAnalysisPermissions", "quicksight:UpdateAnalysisPermissions"]
}}]}
```

Plans containing analyses record their target IDs so older runners reject them before import. Regenerate analysis plans made with an earlier PR build. Dashboard-only plans keep their existing format. Before an import with backup, the runner compares each exported analysis's dataset references, topic references, explicit theme and direct grants with the target. For an analysis using a topic, the import role can also need `quicksight:PassTopic` on that topic. When reusing a snapshot, it also checks the analysis's last update time. If an author has edited the analysis, take a fresh backup in a new directory.

## Athena workgroups

Create the target Athena SQL workgroup and make the catalog, database, tables,
and query result location available to the QuickSight data access role.
Keep dataset table references valid in the destination. The migration maps the
data source's workgroup and optional role. It does not create Athena infrastructure
or validate query results. Grant the deploy profile permission to pass the
specified target role to QuickSight.

For each Athena source ID use `{"type":"athena","work_group":"qa-analytics"}`
and add `role_arn` when overriding the default role. The planner requires an exact
source ID and connector type match for every source. S3 bindings still default to
`s3` when the type is omitted. After import, apply and verify check the live Athena
type, workgroup, and any configured role. The AWS connector also exposes Identity
Center and consumer-account role chaining; these settings have no binding overrides
in this version. [AWS Athena parameter reference](https://docs.aws.amazon.com/quicksight/latest/APIReference/API_AthenaParameters.html)

### Review the databases and queries before import

An Athena override changes only the workgroup and role. The dataset keeps its
catalog, schema, table names and custom SQL. A prefix changes QuickSight IDs.
In one account and region, the same names still point to the same tables.
Environment-neutral names simplify promotion where separate environments resolve
them to their intended data; confirm that resolution before signing.

For a cross-account promotion, include the allowed target databases:

```json
{"bindings":{"orders":{"type":"athena","work_group":"prod"}},
 "athena_databases":["analytics","ReportingCatalog.reports"]}
```

A bare database name uses `AwsDataCatalog`, also the default for an exported
table with no catalog. For an intentional same-account, same-region shared
database, use the following config fields:

```json
{"prefix":"prod-", "bindings":{"orders":{"type":"athena","work_group":"prod"}},
 "athena_databases":["AwsDataCatalog.shared_reporting"], "athena_shared_databases":true}
```

If production should query a different database, prepare the dataset with the
desired references before exporting. Review each custom SQL statement in the
export, including qualified names and joins, then add `"athena_custom_sql":"reviewed"`.
The database list is still required. Same-account, same-region custom SQL also requires
`"athena_shared_databases": true`. Catalog and database names in the allowlist
are matched without regard to case. The plan preserves their original spelling. SQL database access cannot be inferred from
its hash. The plan records physical table IDs, data sources, relational names or
full SHA-256 hashes of the exact UTF-8 query text. Diff compares current and
planned queries. Apply and verify fail on drift, including whitespace changes to
SQL. The reviewed bundle is imported byte-for-byte.

## Redshift, RDS and Aurora bindings

Each example is one value in the configuration's `bindings` object, keyed by the exported QuickSight data source ID. Replace the sample secret, endpoint and database with target values. All SQL bindings require a Secrets Manager ARN in the target account and region. For private connectivity add `"vpc_connection_arn": "arn:aws:quicksight:us-east-1:444455556666:vpcConnection/reporting"`. A source using a VPC connection requires an explicit target connection.

### Provisioned Redshift

Supply the existing cluster ID and endpoint. Verification checks both against the deployed Redshift parameters.

```json
{
  "type": "redshift",
  "cluster_id": "analytics",
  "host": "analytics.example.com",
  "port": 5439,
  "database": "reporting",
  "secret_arn": "arn:aws:secretsmanager:us-east-1:444455556666:secret:reporting-AbCdEf"
}
```

### Redshift Serverless

Supply the workgroup name and its standard endpoint in the target account and region. QuickSight stores the host and port. The tool verifies the workgroup through the endpoint. Custom domains and IAM-only express endpoints are outside this binding format.

```json
{
  "type": "redshift",
  "workgroup_name": "analytics",
  "host": "analytics.444455556666.us-east-1.redshift-serverless.amazonaws.com",
  "port": 5439,
  "database": "reporting",
  "secret_arn": "arn:aws:secretsmanager:us-east-1:444455556666:secret:reporting-AbCdEf"
}
```

### RDS instance

Use the RDS instance ID for an exported PostgreSQL or MySQL data source. The plan preserves its exported engine and uses RdsParameters for the target instance and database.

```json
{
  "type": "rds",
  "instance_id": "reporting-prod",
  "database": "reporting",
  "secret_arn": "arn:aws:secretsmanager:us-east-1:444455556666:secret:reporting-AbCdEf"
}
```

### Aurora PostgreSQL

Use the target cluster endpoint for AURORA_POSTGRESQL.

```json
{
  "type": "aurora_postgresql",
  "host": "orders.cluster-example.us-east-1.rds.amazonaws.com",
  "port": 5432,
  "database": "reporting",
  "secret_arn": "arn:aws:secretsmanager:us-east-1:444455556666:secret:reporting-AbCdEf"
}
```

### PostgreSQL

Use the endpoint for a POSTGRESQL data source.

```json
{
  "type": "postgresql",
  "host": "postgres.example.com",
  "port": 5432,
  "database": "reporting",
  "secret_arn": "arn:aws:secretsmanager:us-east-1:444455556666:secret:reporting-AbCdEf"
}
```

### MySQL

Use the endpoint for a MYSQL data source.

```json
{
  "type": "mysql",
  "host": "mysql.example.com",
  "port": 3306,
  "database": "reporting",
  "secret_arn": "arn:aws:secretsmanager:us-east-1:444455556666:secret:reporting-AbCdEf"
}
```

### Aurora MySQL

The config spelling aurora_mysql maps to QuickSight type AURORA and AuroraParameters.

```json
{
  "type": "aurora_mysql",
  "host": "orders.cluster-example.us-east-1.rds.amazonaws.com",
  "port": 3306,
  "database": "reporting",
  "secret_arn": "arn:aws:secretsmanager:us-east-1:444455556666:secret:reporting-AbCdEf"
}
```

### SQL review, permissions and rollback

A dataset-only restore records its table references and custom SQL hashes even when the referenced data source is outside the snapshot. Review these under `restore-plan`. Regenerate and reapprove an older partial restore plan if its reviewed fields differ from the backup. A provisioned Redshift backup can identify the connection by cluster ID and database alone. In that case AWS may supply the live host and port. The forward binding still requires both. Diff and verification report unexpected Redshift federated catalogs, IAM authentication and enabled identity propagation on a secret-backed binding. Older boto3 service models omit the catalog field from AWS responses. Redshift apply, diff and verify require a model that exposes it, and apply checks this before starting an import.

Plan records the physical table IDs, source IDs and available catalog, schema and table names. Custom SQL requires the top-level setting `"sql_custom_sql": "reviewed"`. Review the exact statement in the bundle, including fully qualified references. Plan pins its SHA-256 and verification compares the deployed query. Athena retains its separate database and custom SQL policies.

Use the existing import, readback and optional backup permissions. The target runner needs the relevant QuickSight import-job, create/update and describe actions for the assets. Grant `quicksight:PassDataSource` to use the data source in a dataset. Scope `quicksight:DescribeVPCConnection` to the existing target connection and allow use of that connection when creating/updating the data source. The import caller needs `secretsmanager:DescribeSecret` and `secretsmanager:GetSecretValue` on the designated secret. Authorize QuickSight to use the secret, including `kms:Decrypt` on its customer-managed key where applicable. The CLI only passes and compares ARNs. [AWS asset bundle permissions](https://docs.aws.amazon.com/quicksight/latest/developerguide/assetbundle-permissions.html) · [Import credentials](https://docs.aws.amazon.com/quicksight/latest/developerguide/assetbundle-import.html) · [QuickSight secret access](https://docs.aws.amazon.com/quicksuite/latest/userguide/secrets-manager-integration.html)

Provision the clusters or workgroups, databases, secrets, QuickSight VPC connections, routes and security groups before promotion. SQL forward plans reject bundled VPC connection definitions because importing them could provision networking. If an export includes one, request an export of the required dashboard, datasets and sources with dependency expansion disabled. Backup records the target SQL source's secret ARN and optional VPC connection ARN from `DescribeDataSource`. Restore uses the recorded ARNs when the export omits them. Public endpoints can be backed up and restored without a VPC connection. A source with no secret ARN, such as one configured with a username and password in the console, cannot be restored.

## Preview destination changes

Run `qs-migrate diff --plan prod.plan.json` to check every planned destination
ID using the target profile. The preview applies the configured prefix and
reports CREATE or REPLACE. Existing data sources also show current and planned
S3 manifests or Athena workgroups and role values. An unspecified planned role means the import
supplies no explicit role override. The counts describe the target at the time
of the check. Rerun diff just before approval if the target may have changed.

Plan needs no AWS access. It saves the plan, prints its summary, then attempts
a read-only preview with target credentials. A preview failure prints a warning
and planning still succeeds. Use `plan --offline` to skip credential lookup and
all AWS calls.

Standalone `diff` requires target STS and Describe access. Only a resource-not-found
response counts as CREATE. Credential, identity and service errors fail the command.
An unsupported inventory entry is reported as UNKNOWN alongside the results for
other assets. Any UNKNOWN makes diff exit nonzero. For existing data sources,
diff shows the current type and flags a mismatch with the planned connector type.
Refresh schedule lookup assumes `refreshSchedule/<id>.json` files containing
`dataSetId` or `dataSetArn`. This assumption still needs checking against a real export.

## Dev, QA, and production in one account

Use the [QA config](../examples/same-account-qa.json) and the
[production config](../examples/same-account-prod.json). Both start from the
same unprefixed dev dashboard and reuse the same exported bundle. An import
into the source account and region requires a nonempty prefix. The examples
create or update `qa-operations` and `prod-operations`, with separate data
roles, buckets, and reader groups. A prefix changes asset IDs. Scope each
deployment profile to its own assets and data role to isolate environments.

```sh
qs-migrate export --config examples/same-account-qa.json --output dev.qs
qs-migrate plan --config examples/same-account-qa.json --bundle dev.qs --output qa.plan.json
qs-migrate sign --plan qa.plan.json --bundle dev.qs --signer-profile qs-approver \
  --key-arn "$QA_APPROVAL_KEY_ARN" --output qa.approval.json
qs-migrate apply --plan qa.plan.json --bundle dev.qs --approval qa.approval.json \
  --trusted-key-arn "$QA_APPROVAL_KEY_ARN"
qs-migrate verify --plan qa.plan.json

qs-migrate plan --config examples/same-account-prod.json --bundle dev.qs --output prod.plan.json
qs-migrate sign --plan prod.plan.json --bundle dev.qs --signer-profile qs-approver \
  --key-arn "$PROD_APPROVAL_KEY_ARN" --output prod.approval.json
qs-migrate apply --plan prod.plan.json --bundle dev.qs --approval prod.approval.json \
  --trusted-key-arn "$PROD_APPROVAL_KEY_ARN"
qs-migrate verify --plan prod.plan.json
```

Run the production plan after QA passes. Re-exporting the QA asset changes the
source IDs to `qa-*`. The AWS import prefix is additive, so promoting that new
export with `prod-` would produce `prod-qa-*` IDs.

## Refresh SPICE data

For a post-deployment full refresh, grant the target verification identity
`quicksight:DescribeIngestion`, `quicksight:CreateIngestion` and `quicksight:ListIngestions` on the intended
datasets. Run `qs-migrate verify --plan qa.plan.json --refresh`. Ordinary verify
and apply do not call ingestion APIs. The optional refresh consumes the AWS
manual refresh quota for each new ingestion.
[AWS CreateIngestion reference](https://docs.aws.amazon.com/quicksight/latest/APIReference/API_CreateIngestion.html)

The CLI verifies the target first, reads each dataset's live import mode, and
refreshes SPICE parents before children. It stops on the first failure and
reports the dataset, ingestion ID, available row counts and AWS error details.
Missing row counts are reported as unavailable. Use `--timeout` (default 900
seconds per dataset) and `--poll-interval` (default 5 seconds) when waiting.
A timeout leaves an active AWS ingestion running. Rerun with the same plan and
attempt number to resume or report its terminal result. Attempt 1 is the default.
Use `verify --plan qa.plan.json --refresh --refresh-attempt 2` for a new full
refresh. After re-applying the same plan, choose a new attempt before refreshing
its data again. If another ingestion holds the dataset, the CLI looks for an
active ingestion on the newest page, waits within the original deadline, and
tries once more. A quota or throttling error can be retried with the same attempt.

## Backup and rollback

Set `QS_MIGRATE_REQUIRE_BACKUP=1` on production runners. The target role needs `quicksight:StartAssetBundleExportJob`, `quicksight:DescribeAssetBundleExportJob`, permission to export the selected resources and their grants, and the asset-specific `Describe*` actions listed under target preview. Serialize changes to the same assets while taking the backup and importing. QuickSight runs those operations separately.

1. Add `--backup snapshots` to the approved forward apply. The tool describes the planned assets, exports the existing ones with permissions and without dependencies, then prints the backup path and SHA-256 before starting the import. An empty target needs no export. A failed export, an unsupported restore binding or a mismatched backup stops the new import. Resuming an existing import job skips snapshot creation.
2. Store `<plan_id>.backup.qs` with `<plan_id>.backup.json` in a private directory. The JSON identifies the target, export time, SHA-256, replaced ARNs, observed dashboard versions, and assets that the import would create. For SQL sources, `sql_connections` records live secret and VPC connection ARNs and is checked again before backup reuse. Restore can use a public endpoint when the export and live source both omit the VPC connection. It requires a secret ARN from the export or the live source. Older backups without this metadata still require both ARNs in the export. Each snapshot can cover up to 100 replaced assets. For a backup over 20 MiB, the forward plan must specify a target staging bucket.
3. For rollback, substitute the saved filename for `BACKUP.backup.qs` below (keep the original `.backup.qs` suffix). Use the config for the original target. Restore checks the target and bundle digest, retains the exported resource IDs, and derives all supported data source bindings from the backup. From the config it reads only the source and target environments and approval mode. Review the plan, including its list of assets left in place.
4. Run the usual signing, apply and verification commands. Capture a separate backup of the current state when applying the restore.

```sh
qs-migrate restore-plan --backup BACKUP.backup.qs --config config.json --output restore.json
qs-migrate sign --plan restore.json --bundle BACKUP.backup.qs --key-arn "$KEY_ARN" --signer-profile approver --output restore.approval.json
# Optional for reviewed forward-import grants: append --allow-extra-grants.
qs-migrate apply --plan restore.json --bundle BACKUP.backup.qs --approval restore.approval.json --trusted-key-arn "$KEY_ARN" --backup before-restore
qs-migrate verify --plan restore.json
```

For an explicitly unsigned sandbox restore, supply the reviewed **restore** plan ID to `apply --unsigned-plan-id` in place of the signing arguments. All runner approval controls apply. A restore leaves forward-created assets in place, cannot undo earlier SPICE refreshes and cannot recover credentials changed outside QuickSight. Compare the restored dashboard with the recorded pre-import version in the sandbox.

Allow time for the backup export in the approval window. If the approval expires, sign again and rerun apply. If the import never started, the rerun reuses a matching backup after checking its digest, restore metadata and which target assets exist. It checks dashboard published versions and analysis update times. Both fresh and reused backups must match live dashboard and analysis grants, including dashboard link sharing. Other assets can change at the same ARN; keep them stable until import. A partial or mismatched backup is refused and never overwritten. With `--backup`, a target data source the tool cannot restore (such as Oracle) blocks the forward import. Production runners with `QS_MIGRATE_REQUIRE_BACKUP=1` need the unsupported binding resolved before deployment.

Restore applies the embedded grants. Review the principals, actions and dashboard link sharing under **Grants restored from backup**. Give the verifier the corresponding `quicksight:Describe*Permissions` actions on the restored assets. Missing and extra grants fail verification by default. Whether AWS adds imported grants to existing permissions is pending a sandbox check. If it does, and you have confirmed the extras were granted by the forward import, optionally append `--allow-extra-grants` to the restore apply command. Apply and standalone verify then warn about extras and still fail on missing grants. Both commands reject the flag for forward plans.

## Live sandbox acceptance

Use an S3-backed test dashboard with harmless data and two QuickSight-enabled
sandbox accounts. Run the cross-account case first. Then use separate dev, QA,
and production prefixes in one sandbox account. Confirm the published
dashboard queries the destination data as a viewer, QA still has its QA binding
after production deployment, and each environment has its intended direct
grants. Check existing destination assets before reusing their IDs.
