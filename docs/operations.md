# Operations

## Credentials and permissions

- Use QuickSight-enabled source and target accounts. The identities need source export and export-job describe permissions, and target import, import-job describe and asset describe permissions. See [AWS import guidance](https://docs.aws.amazon.com/quicksight/latest/developerguide/assetbundle-import.html) for the resource-level permissions. Run [`qs-migrate doctor`](migration-setup.md#check-permissions-first) to check them first.
- A binding can include `role_arn` for a target S3 access role and `secret_arn` for a supported credentials override. Both must belong to the target account. Configure sharing with optional `override_permissions` in AWS `OverridePermissions` format. Exports omit source permissions. The planner checks that the supplied principals belong to the destination and the verifier reads back the grants that the plan explicitly overrides. QuickSight users and groups live in the account's identity region. If it differs from the target region, set `"identity_region"` in `target`, for example `"us-east-1"`, and use principal ARNs from that region.
- Keep reviewed plans, approvals and bundles private in your CI artifact store. They contain environment resource names and may identify target principals.

Role-by-role permission tables: [Accounts, identities, and data](migration-setup.md#accounts-identities-and-data).

## Retries and resuming

- Rerun apply with the same bundle, plan and a valid approval to resume or recheck the same AWS import job. Plans expire for apply after 13 days, within AWS's 14-day job history. If export times out, reuse the printed job ID with `export --resume-job ID`.
- After a terminal import failure, address the reported cause and run apply with `--import-attempt 2` or increment the last attempt number. Rerun with the same number to resume that job. Attempt 1 is the default and keeps the original job ID. A new attempt uses the same reviewed plan and any matching backup. The 13-day plan window and signed approval expiry still apply. If IAM restricts job IDs, pass the same `--import-attempt` to `doctor` with the reviewed plan to check the suffixed job ID.
- If AWS refuses to start the import and no job exists, apply stops with the AWS error instead of waiting for a timeout. Retry later with the same plan.

## Refresh SPICE after deployment

```sh
qs-migrate verify --plan prod.plan.json --refresh
```

After bindings and grants pass verification, refresh starts or resumes one full ingestion per SPICE dataset, parents first. Direct-query datasets are skipped. The CLI prints ingestion IDs, status, and available ingested, dropped and total row counts. Rerun the same command after a timeout to resume. Completed ingestions are reported again without a new refresh. Failed or cancelled ingestions return a nonzero exit code. Correct the cause and use `--refresh --refresh-attempt 2` to start a new ingestion with the same plan. Attempts start at 1. Reuse the same number to resume. After re-applying the same plan, use a new attempt number to refresh its data again.

## Preview destination changes

Run `qs-migrate diff --plan prod.plan.json` to check every planned destination ID using the target profile. The preview applies the configured prefix and reports CREATE or REPLACE. Existing data sources also show current and planned S3 manifests or Athena workgroups and role values. An unspecified planned role means the import supplies no explicit role override. The counts describe the target at the time of the check. Rerun diff just before approval if the target may have changed.

The automatic preview runs after the plan summary. A preview failure prints a warning and the saved plan remains usable.

Standalone `diff` requires target STS and Describe access. Only a resource-not-found response counts as CREATE. Credential, identity and service errors fail the command. An unsupported inventory entry is reported as UNKNOWN alongside the results for other assets. Any UNKNOWN makes diff exit nonzero. For existing data sources, diff shows the current type and flags a mismatch with the planned connector type. Refresh schedule lookup assumes `refreshSchedule/<id>.json` files containing `dataSetId` or `dataSetArn`. This assumption still needs checking against a real export.

## Large bundles and staging

For bundles over 20 MiB, set `staging_bucket` to an existing bucket in the target account and region. Apply stores a checksum-named object under `qs-migrate/`. The caller needs put and read access, including checksum retrieval. The maximum bundle size is 1 GiB.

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

## Transport and storage

AWS requests and export downloads require HTTPS with certificate verification. Downloads reject redirects to plaintext HTTP. The AWS SDK and Python's TLS implementation handle network encryption. SHA-256 checks bundle integrity. Local plans, approvals and exports are plaintext and created with owner-only permissions on POSIX. On Windows, use a private directory with appropriate ACLs. Use encrypted storage for sensitive artifacts. Staged objects inherit the destination S3 bucket's encryption settings.

Use a maintained Python runtime with current OpenSSL security updates in production. Hybrid post-quantum TLS requires support from both the endpoint and your runtime. For supported AWS endpoints such as Amazon S3, use a patched runtime linked to OpenSSL 3.5 or newer and see [AWS's hybrid TLS guidance](https://docs.aws.amazon.com/sdkref/latest/guide/pqtls-details.html) for runtime requirements and handshake verification.

## Scope

Verification checks published bindings, configured roles, explicitly planned secret ARNs and explicit grants. S3 object contents, SPICE freshness, dashboard visuals, group membership and inherited access need separate acceptance checks.
