# Command reference

`qs-migrate` has one subcommand per step of a promotion. Run `qs-migrate <command> --help` for the exact flags of your installed version.

| Command | What it does | Needs AWS access |
| --- | --- | --- |
| `doctor` | Checks the runner's identity and the IAM actions each step needs. Never writes to AWS. | Yes (read-only) |
| `export` | Exports the configured dashboards and analyses, with their dependencies and without source permissions. | Source account |
| `plan` | Validates a bundle against the config and saves a reviewable plan. Tries a read-only target preview afterwards. | No, unless it previews |
| `diff` | Reports whether each planned target asset would be created or replaced. | Target account (read-only) |
| `sign` | Approves a reviewed plan with an AWS KMS ML-DSA key. | KMS |
| `apply` | Verifies the bundle, plan and approval, runs the import and reads the result back. | Target account |
| `verify` | Reads the target back and compares it with the plan. Optionally refreshes SPICE datasets. | Target account |
| `restore-plan` | Builds a plan that restores a target backup taken by `apply --backup`. | No |

## Flags

Flags shared by `export`, `apply` and `verify`: `--timeout SECONDS` (default 900) and `--poll-interval SECONDS` (default 5).

| Command | Flags |
| --- | --- |
| `doctor` | `--config` (required), `--plan`, `--bundle`, `--import-attempt N`, `--step {export,plan,sign,apply,verify,refresh,backup,restore}` (repeatable), `--key-arn`, `--json` |
| `export` | `--config`, `--output` (required), `--resume-job ID` |
| `plan` | `--config`, `--bundle`, `--output` (required), `--offline` |
| `diff` | `--plan` (required) |
| `sign` | `--plan`, `--bundle`, `--key-arn`, `--signer-profile`, `--output` (required), `--valid-for SECONDS` (default 3600, at most 24 hours) |
| `apply` | `--bundle`, `--plan` (required), `--approval`, `--trusted-key-arn`, `--unsigned-plan-id`, `--backup DIR`, `--import-attempt N`, `--allow-extra-grants` |
| `verify` | `--plan` (required), `--refresh`, `--refresh-attempt N`, `--allow-extra-grants` |
| `restore-plan` | `--backup`, `--config`, `--output` (required) |

`--offline` skips every target AWS call and credential lookup during `plan`. `--resume-job` continues a timed-out export with the job ID that the command printed. `--allow-extra-grants` is accepted only for restore plans. `--refresh-attempt` is valid only with `--refresh`.

See [Approvals](approvals.md) for `sign`, `--approval`, `--trusted-key-arn` and `--unsigned-plan-id`, [Backup and rollback](backup-restore.md) for `--backup` and `restore-plan`, and [Operations](operations.md) for `--refresh`, `--import-attempt`, `diff` and retries.

## Exit codes

Every command exits 0 on success and 1 on a runtime failure, which prints a `qs-migrate:` message to standard error. Invalid command-line usage exits 2. Two commands add detail:

- `diff` exits 1 when any asset is reported as `UNKNOWN`.
- `doctor` exits 1 when any check is `DENIED`, and 2 when results are `UNKNOWN` but nothing is denied.

## How a promotion works

Review the bundle inventory and bindings listed in the plan JSON before applying. The planner rejects unrelated datasets and exported permissions. Apply verifies the planned bundle, the applicable approval and the target AWS identity before it starts an import. It imports every asset in the reviewed bundle. The destination IDs are preserved unless you set `prefix`. Use a prefix for imports into the same account and region. A migration can update existing target assets whose IDs match.

You can also start from a QuickSight JSON export made with all dependencies and without source permissions.

Apply requests AWS rollback for failed import jobs, then checks the published dashboard or analysis, configured S3 access roles and explicit permission overrides. A read-back mismatch fails apply and leaves the job ID in the output. A successful AWS import with a read-back mismatch requires a corrective import. Verify is read-only by default.
