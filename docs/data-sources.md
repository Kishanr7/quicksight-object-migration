# Data source bindings

Exports carry the source environment's data source settings. The `bindings` object in the config maps each exported data source ID to its target settings. The plan rejects bundles whose data sources are not bound, and `apply` and `verify` read the deployed settings back and compare them with the plan.

Supported types: S3 manifests, Athena, Redshift (provisioned and Serverless), RDS, PostgreSQL, MySQL, Aurora PostgreSQL and Aurora MySQL. The planner rejects other types. Mixed dashboards, with several types, are supported.

## S3

```json
"bindings": {
  "sales": {"manifest": "s3://prod-reporting/manifests/sales.json", "role_arn": "arn:aws:iam::444455556666:role/quicksight-prod-s3"}
}
```

`role_arn` is the target S3 access role. `secret_arn` is accepted for a supported credentials override. Both must belong to the target account. See [examples/migration.json](../examples/migration.json).

## Athena

Use a source ID as the key and specify the destination workgroup. The target IAM role is optional. Keep existing S3 entries in the same bindings object.

```json
{
  "athena_databases": ["analytics"],
  "bindings": {
    "orders": {"type": "athena", "work_group": "qa-analytics", "role_arn": "arn:aws:iam::111122223333:role/qs-athena"},
    "sales": {"manifest": "s3://qa-sales/manifests/sales.json"}
  }
}
```

Athena import overrides change only the workgroup and access role. Datasets retain their catalog, database, table names and custom SQL. For the cross-account example above, `analytics` means `AwsDataCatalog.analytics` in the destination. Use environment-neutral names backed by the intended data in each account.

Within one account and region, `dev_analytics.sales` still resolves to the same table after import, even with a production workgroup or a prefixed dashboard ID. To share it deliberately, set `"athena_databases": ["AwsDataCatalog.dev_analytics"]` and `"athena_shared_databases": true`. For separate databases, change the source dataset to the intended references before exporting. For custom SQL, review the actual query in the export and set `"athena_custom_sql": "reviewed"` alongside the database list. The CLI pins the SQL hash; it cannot establish which databases the SQL accesses. Same-account, same-region custom SQL also requires `"athena_shared_databases": true`. Catalog and database names in the allowlist are matched without regard to case. The plan preserves their original spelling. Apply and verify compare the deployed queries to the reviewed plan.

More detail: [Athena workgroups](migration-setup.md#athena-workgroups).

## Redshift, RDS and Aurora

Bind each SQL data source to an existing target database and Secrets Manager ARN. Specify a VPC connection ARN for private access. Review the endpoint or instance ID, database, tables and any custom SQL before signing. SQL statements require `"sql_custom_sql": "reviewed"`; the plan pins their hashes. Apply, verify and diff use QuickSight readback without retrieving the password.

Backup reads the SQL secret ARN and optional VPC connection ARN with `DescribeDataSource` on the target. Public endpoints can be backed up and restored. A SQL source with only console username/password credentials has no secret ARN to restore.

Config examples and IAM requirements are in the [SQL setup guide](migration-setup.md#redshift-rds-and-aurora-bindings), including [provisioned Redshift](migration-setup.md#provisioned-redshift), [Serverless](migration-setup.md#redshift-serverless), [RDS instance IDs](migration-setup.md#rds-instance), [Aurora PostgreSQL](migration-setup.md#aurora-postgresql), [PostgreSQL](migration-setup.md#postgresql), [MySQL](migration-setup.md#mysql) and [Aurora MySQL](migration-setup.md#aurora-mysql).

## What the tool does not create

It does not create or change the data behind a binding: S3 objects and manifests, Glue tables, Athena workgroups, databases, secrets, VPC connections or network routes. Prepare those in the target first.
