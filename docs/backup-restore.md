# Backup and rollback

Add `--backup snapshots` to the reviewed `apply` command to save the current target assets it will replace, including their QuickSight permissions. Set `QS_MIGRATE_REQUIRE_BACKUP=1` on production runners to refuse `apply` without `--backup`. Grant the target role `quicksight:StartAssetBundleExportJob`, `quicksight:DescribeAssetBundleExportJob`, and the asset-specific Describe actions used by `diff`.

The backup JSON records each live SQL source's secret ARN and VPC connection ARN (null for public access). Restore uses these when the export omits them. An absent secret ARN in both places blocks the forward import.

## Roll back

Keep the resulting `<plan_id>.backup.qs` and `.backup.json` together. To roll back, run:

```sh
qs-migrate restore-plan --backup snapshots/<plan_id>.backup.qs --config config.json --output restore.json
```

Review the plan and the assets listed as left in place. Sign the restore plan, apply it with the backup bundle, then run `qs-migrate verify --plan restore.json`. The ordinary unsigned sandbox policy also applies. Restore reads data source bindings from the backup and imports into the recorded target without a prefix.

```sh
qs-migrate apply --plan restore.json --bundle BACKUP.backup.qs --approval restore.approval.json --trusted-key-arn "$KEY_ARN" --backup before-restore
```

Newly created assets stay in place. Restoring definitions cannot reverse a SPICE data refresh or recover data source credentials changed outside QuickSight. Full rollback commands and permissions: [Backup and rollback in the setup guide](migration-setup.md#backup-and-rollback).

## Retries

Allow time for the backup export in the approval window. If the approval expires, sign again and rerun apply. If the import never started, the rerun reuses a matching backup after checking its digest, restore metadata and which target assets exist. It does not compare live definitions. A partial or mismatched backup is refused and never overwritten. With `--backup`, a target data source the tool cannot restore (such as Oracle) blocks the forward import. Production runners with `QS_MIGRATE_REQUIRE_BACKUP=1` need the unsupported binding resolved before deployment.

## Permissions in a restore

Before importing, a fresh or reused backup must match the live dashboard and analysis permissions, including dashboard link sharing. The backup runner needs `quicksight:DescribeDashboardPermissions` and `quicksight:DescribeAnalysisPermissions` for the corresponding assets.

Restore applies the embedded grants. Review the principals, actions and dashboard link sharing under **Grants restored from backup**. Give the verifier the corresponding `quicksight:Describe*Permissions` actions on the restored assets. Missing and extra grants fail verification by default. Whether AWS adds imported grants to existing permissions is pending a sandbox check. If it does, and you have confirmed the extras were granted by the forward import, optionally append `--allow-extra-grants` to the restore apply command. Apply and standalone verify then warn about extras and still fail on missing grants. Both commands reject the flag for forward plans.
