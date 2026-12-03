# QuickSight Object Migration

`qs-migrate` promotes S3-backed Amazon QuickSight dashboards between AWS
environments. It exports dashboard dependencies, produces a reviewable plan,
imports through the Asset Bundle APIs, and reads back the published dashboard
to verify its S3 manifest bindings.

## Install

Requires Python 3.10 or newer. The wheel installs the AWS SDK and
[qs-preflight](https://github.com/Kishanr7/qs-preflight). Export, apply, and
verify use the AWS credential chain or named profiles. Plan works offline.
Install from the GitHub release assets.

```sh
python -m pip install https://github.com/Kishanr7/quicksight-object-migration/releases/download/v0.1.1/quicksight_object_migration-0.1.1-py3-none-any.whl
```

## Promote a dashboard

Copy [examples/migration.json](examples/migration.json) to `migration.json`.
Set the source and target accounts, regions, profiles, and source dashboard
IDs. Map each source data source ID to its exact target manifest URI.

```sh
qs-migrate export --config migration.json --output dashboards.qs
qs-migrate plan --config migration.json --bundle dashboards.qs --output prod.plan.json
qs-migrate apply --plan prod.plan.json --bundle dashboards.qs
qs-migrate verify --plan prod.plan.json
```

You can also start with a QuickSight JSON export made with all dependencies
and without source permissions.
Review the bundle inventory and bindings listed in the plan JSON before applying.
The planner rejects unrelated datasets and exported permissions. Apply verifies the planned bundle and
target AWS identity, then imports every asset in the bundle. The destination
IDs are preserved unless you set `prefix`. Use a prefix for imports into
the same account and region. A migration can update existing target assets
whose IDs match.

Apply requests AWS rollback for failed import jobs, then checks the published
dashboard after a successful import. A binding mismatch fails apply and leaves
the job ID in the output. A successful AWS import with a read-back mismatch
requires a corrective import. Verify is a read-only recheck.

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
- Rerun apply with the same bundle and plan to resume or recheck the same
  AWS import job. Plans expire for apply after 13 days, within AWS's 14-day
  job history. Create a fresh plan to start a new import. If export times
  out, reuse the printed job ID with `export --resume-job ID`.
- For bundles over 20 MiB, set `staging_bucket` to an existing bucket in
  the target account and region. Apply stores a checksum-named object under
  `qs-migrate/`. The caller needs put and read access, including checksum
  retrieval. Configure a bucket lifecycle rule to expire staged bundles
  after your replay window. The maximum bundle size is 1 GiB.
- Keep reviewed plans and bundles private in your CI artifact store. They
  contain environment resource names and may identify target principals.

### Transport and storage

AWS requests and export downloads require HTTPS with certificate verification.
Downloads reject redirects to plaintext HTTP. The AWS SDK and Python's TLS
implementation handle network encryption. SHA-256 checks bundle integrity.
Local plans and exports are plaintext and created with owner-only permissions
on POSIX. On Windows, use a private directory with appropriate ACLs.
Use encrypted storage for sensitive artifacts. Staged objects inherit the
destination S3 bucket's encryption settings.

Use a maintained Python runtime with current OpenSSL security updates in
production. Hybrid post-quantum TLS requires support from both the endpoint
and your runtime. For supported AWS endpoints such as Amazon S3, use a
patched runtime linked to OpenSSL 3.5 or newer and see
[AWS's hybrid TLS guidance](https://docs.aws.amazon.com/sdkref/latest/guide/pqtls-details.html)
for runtime requirements and handshake verification.

## Supported scope

The tool handles S3 manifest-backed dashboards and their bundled dependencies
through the native Asset Bundle APIs. The planner rejects other data source
types. The verifier checks published dashboard bindings and manifest
locations. S3 object contents, SPICE freshness, dashboard visuals, and
effective user permissions need separate acceptance checks.

## Development

```sh
python -m pip install -e .
python -m unittest discover -s tests -v
```

The integration tests need OpenSSL and an installed `qs-migrate` command.
They start an isolated TLS server, use synthetic credentials, and exercise
the AWS SDK and real CLI subprocesses without connecting to AWS.
Changes to `main` go through pull requests and CI.
