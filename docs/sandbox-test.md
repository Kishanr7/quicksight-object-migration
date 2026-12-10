# 0.5.0 sandbox acceptance

Use two QuickSight-enabled sandbox accounts. This run deploys **A**, replaces it with **B**, then restores **A**. Keep the same asset IDs throughout. Record each plan ID, AWS job ID, UTC time and result in a private evidence directory. A check is complete only after its expected result is observed.

## Prepare the fixture

Use Bash, AWS CLI v2, jq, unzip and sha256sum. Install the release candidate from the checkout with `python -m pip install -e .`. Use the same installed version on each runner. The examples assume named profiles on one sandbox workstation. On separate runners, transfer the exact configs, bundles, plans and detached approvals to the indicated runner.

- Prepare a source dashboard published from an analysis with a custom theme, a visible title **Sandbox A**, and harmless data. Include an S3-backed SPICE dataset, an Athena dataset with both a relational table and custom SQL, and a private-target SQL binding. Include a refresh schedule and, if available, a SPICE child dataset. Use a schedule outside the test window so it cannot be mistaken for an import-triggered refresh.
- Use distinguishable source and target rows. Prepare target S3 data and manifest, Glue tables, Athena workgroup/results access, SQL database, secret, VPC connection/routes, and reader/author groups. The SQL example below uses PostgreSQL on RDS. Include every SQL variant in the fixture if you want all variant checks completed in this pass. [Binding examples and IAM](migration-setup.md)
- Use an enabled ML-DSA signing key, a signer profile, a target deployment profile and a separate unsigned sandbox deployment profile with equivalent QuickSight access and no KMS approval permissions. The unsigned runner must already permit this target via `QS_MIGRATE_UNSIGNED_ACCOUNTS`. Keep production runner policies intact.
- Choose a fresh prefix whose target **asset IDs** are empty. Reuse existing infrastructure such as the database and VPC connection. SQL plans reject bundled VPC connection definitions. Use a source fixture whose dependency export can succeed under that constraint. If the export includes a VPC asset, record the blocker before continuing with another fixture.
- Create a fresh working directory. Use `umask 077` and `mkdir evidence`. Save the following as `a.json`, substituting actual IDs, account numbers, region, profiles, endpoints and ARNs. IDs are QuickSight IDs, not display names. Add `identity_region` if groups live in another region. The evidence profile also needs dashboard and analysis definition and grant readback and ingestion history access. Add a target `staging_bucket` for bundles over 20 MiB. Keep the data-source keys identical to the source IDs.

```json
{
  "source": {"profile":"qs-src","account_id":"111122223333","region":"us-east-1"},
  "target": {"profile":"qs-dst","account_id":"444455556666","region":"us-east-1"},
  "dashboard_ids":["sales-board"], "analysis_ids":["sales-authoring"],
  "prefix":"accept05-", "approval":"signed",
  "athena_databases":["AwsDataCatalog.reporting"], "athena_custom_sql":"reviewed",
  "bindings":{
    "sales-s3":{"manifest":"s3://target-sandbox/manifests/sales.json","role_arn":"arn:aws:iam::444455556666:role/qs-target-s3"},
    "sales-athena":{"type":"athena","work_group":"sandbox","role_arn":"arn:aws:iam::444455556666:role/qs-target-athena"},
    "sales-sql":{"type":"postgresql","host":"db.sandbox.example","port":5432,"database":"reporting","secret_arn":"arn:aws:secretsmanager:us-east-1:444455556666:secret:sandbox-db-AbCdEf","vpc_connection_arn":"arn:aws:quicksight:us-east-1:444455556666:vpcConnection/sandbox"}
  },
  "override_permissions":{
    "Dashboards":[{"DashboardIds":["accept05-sales-board"],"Permissions":{
      "Principals":["arn:aws:quicksight:us-east-1:444455556666:group/default/readers-a"],
      "Actions":["quicksight:DescribeDashboard","quicksight:ListDashboardVersions","quicksight:QueryDashboard"]}}],
    "Analyses":[{"AnalysisIds":["accept05-sales-authoring"],"Permissions":{
      "Principals":["arn:aws:quicksight:us-east-1:444455556666:group/default/authors"],
      "Actions":["quicksight:DescribeAnalysis","quicksight:QueryAnalysis","quicksight:UpdateAnalysis","quicksight:DeleteAnalysis","quicksight:RestoreAnalysis","quicksight:DescribeAnalysisPermissions","quicksight:UpdateAnalysisPermissions"]}}]
  }
}
```

Set the fixture-specific variables below, including the IDs of the two datasets and the Athena custom SQL physical table key. Use `set -o pipefail` so a failing command piped to `tee` remains visible. Stop on an unexpected nonzero status.

```bash
set -o pipefail
qs-migrate --version                     # qs-migrate 0.5.0
REGION=$(jq -r .target.region a.json); TARGET=$(jq -r .target.account_id a.json)
DEPLOY=$(jq -r .target.profile a.json); PREFIX=$(jq -r .prefix a.json)
BOARD="$PREFIX$(jq -r '.dashboard_ids[0]' a.json)"
ANALYSIS="$PREFIX$(jq -r '.analysis_ids[0]' a.json)"
SPICE="${PREFIX}sales-spice"; ATHENA_ID=sales-athena-dataset; TABLE_KEY=custom-table
SQL_ID="${PREFIX}sales-sql"; UNSIGNED=qs-dst-unsigned; SIGNER=qs-signer
KEY_ARN='arn:aws:kms:us-east-1:444455556666:key/REPLACE-WITH-TRUSTED-KEY-ID'
IDENTITY_REGION=$(jq -r '.target.identity_region // .target.region' a.json)
GROUP_B="arn:aws:quicksight:$IDENTITY_REGION:$TARGET:group/default/readers-b"
qs() { aws --no-cli-pager --output json --profile "$DEPLOY" --region "$REGION" quicksight "$@" --aws-account-id "$TARGET"; }
snapshot() {
  local mark=$1
  qs describe-dashboard --dashboard-id "$BOARD" > "evidence/$mark.dashboard.json" &&
  qs describe-dashboard-definition --dashboard-id "$BOARD" > "evidence/$mark.definition.json" &&
  qs describe-dashboard-permissions --dashboard-id "$BOARD" > "evidence/$mark.grants.json" &&
  qs describe-analysis-definition --analysis-id "$ANALYSIS" > "evidence/$mark.analysis-definition.json" &&
  qs describe-analysis --analysis-id "$ANALYSIS" > "evidence/$mark.analysis.json" &&
  qs describe-analysis-permissions --analysis-id "$ANALYSIS" > "evidence/$mark.authors.json" &&
  qs describe-data-source --data-source-id "$SQL_ID" > "evidence/$mark.sql.json"
}
```

## Execute in order

### 1. Doctor on the source and target runners

- [ ] Run the source export check, then the target deployment checks. Check the STS account and principal on every report. Exit 1 means a denial. Exit 2 can be expected before a plan exists because the inventory is incomplete. Review each UNKNOWN and rerun with the plan in step 3. A simulated OK is only likely access.

```bash
qs-migrate doctor --config a.json --step export | tee evidence/source-doctor.txt
qs-migrate doctor --config a.json --step plan --step apply --step verify --step refresh --step backup \
  --key-arn "$KEY_ARN" | tee evidence/target-doctor.txt
```

### 2. Export A with dependencies

- [ ] Expect an export job ID and `Exported a.qs`. Inspect the archive locally. Find the selected dashboard and analysis, their shared datasets, data sources, custom theme and schedule. Check the schedule's `dataSetId` or `dataSetArn`. Inspect actual parameter **field names** for each source and compare with the setup guide. Keep exported SQL and connection details inside the sandbox.

```bash
qs-migrate export --config a.json --output a.qs
unzip -Z1 a.qs | tee evidence/a-inventory.txt
unzip -p a.qs "dataset/$ATHENA_ID.json" | jq '.physicalTableMap | map_values(keys)'
unzip -p a.qs datasource/sales-sql.json | jq '{type,parameterShapes:(.dataSourceParameters|keys)}'
```

### 3. Plan A with its target preview

- [ ] Expect `Approval: signed`, the theme, separate analysis and dashboard paths, the target manifest and workgroup, relational table names, a custom SQL warning/hash and the SQL binding details. Review the SQL itself. Athena imports keep its text and table names. Check the allowlist and every target ID. Expect CREATE for all planned assets. If preview is skipped, correct credentials or inventory and use step 4 before proceeding.

```bash
qs-migrate plan --config a.json --bundle a.qs --output a.plan.json | tee evidence/a-plan.txt
qs-migrate doctor --config a.json --plan a.plan.json --bundle a.qs --step apply --step verify --key-arn "$KEY_ARN"
jq '{plan_id,planned_assets,refresh_schedule_datasets,athena_tables,sql_types}' a.plan.json
```

### 4. Run strict diff

- [ ] Expect zero replacements, zero unknowns and exit 0. If an asset already exists, choose a fresh prefix, update the permission IDs, and generate a fresh plan. A diff is a point-in-time read.

```bash
qs-migrate diff --plan a.plan.json | tee evidence/a-diff.txt
```

### 5. Sign A

- [ ] The approver independently reviews the bundle and plan. Use the trusted key ARN from runner settings. Expect `Signed plan` with the reviewed ID. Store the detached approval alongside the unchanged files.

```bash
qs-migrate sign --plan a.plan.json --bundle a.qs --key-arn "$KEY_ARN" \
  --signer-profile "$SIGNER" --output a.approval.json
```

### 6. Apply A to the empty target and capture the baseline

- [ ] Expect a successful import followed by verified bindings and grants. The empty-target backup check should report no existing target assets. Immediately list ingestions **before requesting a refresh**. Record IDs, creation times, request source and their relationship to the import job time. Open A as the target reader and confirm target-only rows. Open the analysis as a target author and confirm edit access and the custom theme. Capture the title and theme for the restore comparison.

```bash
qs-migrate apply --bundle a.qs --plan a.plan.json --approval a.approval.json \
  --trusted-key-arn "$KEY_ARN" --backup before-a | tee evidence/a-apply.txt
qs list-ingestions --data-set-id "$SPICE" > evidence/after-import-ingestions.json
snapshot A
(
  set -eo pipefail
  qs describe-data-set --data-set-id "$PREFIX$ATHENA_ID" > evidence/a-athena.json
  unzip -p a.qs "dataset/$ATHENA_ID.json" | jq -ej --arg k "$TABLE_KEY" \
    '.physicalTableMap[$k].customSql.sqlQuery | strings | select(length > 0)' > evidence/export.sql
  jq -ej --arg k "$TABLE_KEY" '.DataSet.PhysicalTableMap[$k].CustomSql.SqlQuery | strings | select(length > 0)' \
    evidence/a-athena.json > evidence/deployed.sql
  test -s evidence/export.sql && test -s evidence/deployed.sql || exit 1
  cmp evidence/export.sql evidence/deployed.sql
  echo "Confirmed byte-for-byte SQL readback"
)
jq '.DataSource | {Type,DataSourceParameters,SecretArn,VpcConnectionProperties}' evidence/A.sql.json
```

Check off SQL readback only when the confirmation line prints. If built-in verification fails after import, retain the job ID and still capture the readbacks for diagnosis. Check the Athena query history/workgroup, results access and caller's role-passing permission. Compare secret ARN, VPC ARN and SQL endpoint or instance ID to A's plan for each private SQL source.

### 7. Refresh SPICE and verify rerun behavior

- [ ] Start refresh. Expect verified bindings first, then parent-before-child SPICE ingestion IDs, terminal status and row counts. While a job is running, interrupt the waiting CLI once and rerun with the same plan and attempt. Confirm it resumes or reports the same ID. Compare counts in QuickSight. A subsequent attempt number requests a new job.

```bash
qs-migrate verify --plan a.plan.json --refresh --refresh-attempt 1 | tee evidence/refresh-1.txt
qs-migrate verify --plan a.plan.json --refresh --refresh-attempt 1 | tee evidence/refresh-resume.txt
qs list-ingestions --data-set-id "$SPICE" > evidence/refresh-history.json
```

If import started a competing ingestion, capture its actual `CreateIngestion` outcome from CloudTrail and the CLI log. For a controlled overlap, while a sufficiently long ingestion is still RUNNING on this **sandbox** dataset, run the command below in a second terminal with the same variables. Record the real error code or the returned new job ID. If it succeeds, let the new job finish. If there was no overlap, mark this check unobserved. Record natural refresh failures (dataset ID, error type/message, dropped rows), denied actions and quotas if encountered. Avoid exhausting quota just to trigger an error.

```bash
qs create-ingestion --data-set-id "$SPICE" --ingestion-id "overlap-$(date +%s)" \
  --ingestion-type FULL_REFRESH 2>&1 | tee evidence/overlap.txt
```

### 8. Change the source and export B

- [ ] In the **source** analysis change a visible title to **Sandbox B** and republish the same dashboard ID. In B's config retain the A reader grant and add the temporary readers-b group. This provides a measurable grant difference for rollback. Choose the dedicated unsigned runner for this sandbox leg. Export again and plan. Expect a new plan ID, `Approval: none` and replacements in the preview. Review the new bundle, diff and grants independently.

```bash
jq --arg p "$UNSIGNED" --arg g "$GROUP_B" \
  '.target.profile=$p | .approval="none" | .override_permissions.Dashboards[0].Permissions.Principals += [$g]' \
  a.json > b.json
qs-migrate export --config b.json --output b.qs
qs-migrate plan --config b.json --bundle b.qs --output b.plan.json | tee evidence/b-plan.txt
qs-migrate diff --plan b.plan.json
qs-migrate doctor --config b.json --plan b.plan.json --bundle b.qs --step apply --step backup
```

### 9. Apply B with backup

- [ ] On the B runner, enter the **independently reviewed** plan ID. Confirm the unsigned warning, backup path and SHA-256 appear before import starts its write. Expect verified bindings/grants and the B title. Check the saved metadata, hash and file list. Query the backup export job using the ID printed during this apply. Compare its requested ARNs with the pre-apply REPLACE rows; confirm `IncludeAllDependencies=false` and `IncludePermissions=true`. Reapply B once and confirm it resumes the same import job without a new backup.

```bash
read -r -p 'Reviewed B plan ID: ' B_ID
qs-migrate apply --plan b.plan.json --bundle b.qs --unsigned-plan-id "$B_ID" --backup snapshots 2>&1 | tee evidence/b-apply.txt
BACKUP="snapshots/$B_ID.backup.qs"; META="snapshots/$B_ID.backup.json"
jq '{exported_assets,left_in_place,dashboard_versions,bundle_sha256}' "$META"
printf '%s  %s\n' "$(jq -r .bundle_sha256 "$META")" "$BACKUP" | sha256sum -c -
unzip -Z1 "$BACKUP"
read -r -p 'Target backup export job ID: ' EXPORT_JOB
qs describe-asset-bundle-export-job --asset-bundle-export-job-id "$EXPORT_JOB" \
  --query '{assets:ResourceArns,dependencies:IncludeAllDependencies,permissions:IncludePermissions}'
snapshot B
qs-migrate apply --plan b.plan.json --bundle b.qs --unsigned-plan-id "$B_ID" --backup snapshots
```

### 10. Diff after B

- [ ] Expect REPLACE for the existing dashboard, analysis, datasets, data sources, custom theme and schedule, with zero unknowns. Compare the live-to-planned SQL fields and manifests. An existing matching asset still appears as REPLACE.

```bash
qs-migrate diff --plan b.plan.json | tee evidence/b-diff-after.txt
```

### 11. Build and sign the restore plan

- [ ] Use A's signed target configuration and the **backup bundle**. Expect the original target account, unprefixed import overrides (the archived IDs already contain the prefix), archived bindings and original grants. Compare with baseline A. Any assets listed as `left in place` survive rollback.

```bash
qs-migrate restore-plan --backup "$BACKUP" --config a.json --output restore.plan.json
qs-migrate doctor --config a.json --plan restore.plan.json --bundle "$BACKUP" --step restore --key-arn "$KEY_ARN"
qs-migrate sign --plan restore.plan.json --bundle "$BACKUP" --key-arn "$KEY_ARN" \
  --signer-profile "$SIGNER" --output restore.approval.json
```

### 12. Apply the restore

- [ ] Expect `Verified … restored asset(s)`. Keep strict grant checking for this first observation. If it reports `restore import completed, but verification failed`, the import already occurred. Save the output and capture step 13's evidence. Missing grants, binding mismatches and unexpected extra principals are failures to investigate.

```bash
qs-migrate apply --plan restore.plan.json --bundle "$BACKUP" --approval restore.approval.json \
  --trusted-key-arn "$KEY_ARN" --backup before-restore 2>&1 | tee evidence/restore-apply.txt
```

### 13. Verify the restore against A

- [ ] Run strict verify and compare evidence even if the restore reported a post-import verification failure. Expect A's dashboard definition, target data bindings, analysis datasets/theme and direct grants. A restored dashboard may get a **new version number**. Compare content with the version recorded before B. Open the restored dashboard as a reader and analysis as an author. Check the A title, rendered custom theme and target data.

```bash
qs-migrate verify --plan restore.plan.json 2>&1 | tee evidence/restore-verify.txt
(
  set -eo pipefail
  snapshot restored
  for m in A B restored; do
    for kind in analysis-definition definition authors grants; do
      test -s "evidence/$m.$kind.json"
    done
    for kind in analysis-definition definition; do
      jq -eS '.Definition | objects | select(length > 0)' "evidence/$m.$kind.json" > "evidence/$m.$kind.sorted.json"
    done
    for kind in authors grants; do
      jq -eS 'def grants: arrays | map(.Actions |= sort) | sort_by(.Principal);
              {direct: (.Permissions | grants), link: ((.LinkSharingConfiguration.Permissions // []) | grants)}' \
        "evidence/$m.$kind.json" > "evidence/$m.$kind.sorted.json"
    done
  done
  for kind in definition analysis-definition; do
    if cmp -s "evidence/A.$kind.sorted.json" "evidence/B.$kind.sorted.json"; then
      echo "Missing expected A-to-B change in $kind" >&2
      exit 1
    fi
    diff -u "evidence/A.$kind.sorted.json" "evidence/restored.$kind.sorted.json"
  done
  echo "Confirmed both restored definitions match A"
  diff -u evidence/A.authors.sorted.json evidence/restored.authors.sorted.json
  diff -u evidence/A.grants.sorted.json evidence/restored.grants.sorted.json
  echo "Confirmed restored grants match A"
)
for m in A restored; do
  jq -S '.DataSource | {Type,DataSourceParameters,SecretArn,VpcConnectionProperties}' "evidence/$m.sql.json"
  jq -S '.Analysis | {DataSetArns,ThemeArn,TopicArns,Status,Errors}' "evidence/$m.analysis.json"
done
```

If **only** B's specifically reviewed extra grant remains, record that AWS added or retained the grant and run `qs-migrate verify --plan restore.plan.json --allow-extra-grants`. Expect a warning for that extra. The strict result remains part of the evidence. This option never excuses missing grants. Restore does not roll back SPICE rows, external credentials or newly created assets.

## Live AWS evidence ledger

Mark each item **observed**, **failed**, or **unobserved**, with an evidence filename/job ID. A fixture with one SQL variant cannot certify the others.

| Open check | Step and evidence |
| --- | --- |
| Source/target identity, simulation vs actual runner actions, identity-region groups, signing with real ML-DSA, and unsigned deployment/rerun without approval-key access | 1, 3, 5–6, 8–9, 11–12. Compare doctor, IAM outcomes, signed and unsigned job IDs and target grants. |
| Real bundle inventory, schedule filename/parent, prefix behavior, preview and strict diff versus import | 2–4, 6, 9–10. Match source entries to planned IDs and observed creates/replacements. |
| S3 manifest and role; Athena workgroup, role, results access, catalog/schema/name, data source ARN, custom SQL shape and verbatim deployed SQL | 2–3 and 6. Compare archive, plan, live PhysicalTableMap, exact SQL bytes and reader-visible target data. |
| Exported parameters, credentials, VPC, tables and custom SQL **per SQL variant**: provisioned Redshift, Serverless Redshift, RDS instance, PostgreSQL, MySQL, Aurora PostgreSQL and Aurora MySQL | 2–3, 6 and 9–13. Inspect both exports, SQL hashes where present, and each live DescribeDataSource, including SecretArn and VpcConnectionProperties.VpcConnectionArn. Compare cluster/workgroup endpoint or RDS instance. Track each absent variant separately or repeat with it. |
| Does each target SQL export include the secret ARN and VPC connection ARN? | 9 and 11. Compare the archived data source JSON with the sidecar's `sql_connections`, the pre-import `DescribeDataSource` response and the restore plan. Backup can use the live ARNs when the export omits them. A public endpoint should have no VPC override. |
| Import-triggered SPICE ingestion, competing CreateIngestion code, interruption/resume, parent order, rows, failures, IAM and quota behavior | 6–7. Compare timestamps, request sources, IDs, actual AWS errors and counts with QuickSight/CloudTrail. Record failure/quota cases as unobserved unless exercised. |
| Export exactly the replaced target assets without dependencies; backup permissions included; restored sources with additional live parameter fields | 9, 11–13. Compare requested/exported ARNs and flags, archived definitions and raw pre/post DescribeDataSource for **each** engine. Record additional fields and whether verification accepted them. |
| Dashboard matches its pre-import version, grants replace versus accumulate, restored analysis editable and custom theme rendered | 6, 8–9, 12–13. Compare A/B/restored definitions, grant sets, dashboard version recorded by backup, analysis author access and visual evidence. |
| Non-identity-region permission readback | 1, 6, 13. With a distinct identity region, inspect the principal ARNs in the dashboard and analysis grant files. Record unobserved if both regions are the same. |
| S3 data source with optional secret credentials | 2–3, 6. If a dedicated sandbox S3 binding includes `secret_arn`, record whether AWS accepts the credentials override and verifies the binding. The role-only example leaves this older open question unobserved. |
| Same-account QA and production isolation | Separate fixture variant of 3–7: use the [same-account setup](migration-setup.md#dev-qa-and-production-in-one-account) with separate prefixes, roles and keys. Verify QA again after the production deployment. A cross-account pass alone leaves this check open. |
