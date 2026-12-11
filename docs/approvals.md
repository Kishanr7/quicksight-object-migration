# Approvals and runner controls

`apply` requires a signed approval by default. The approval is a detached signature, made with an AWS KMS ML-DSA key, over the entire reviewed plan, including its bundle digest and destination. A plan that is edited after review, or applied with a different bundle, fails before any import starts.

## Set up the approval roles

- Provision an asymmetric AWS KMS key with `KeyUsage=SIGN_VERIFY` and an ML-DSA key spec such as `ML_DSA_65`. Use the full key ARN. Store the trusted ARN in protected deployment settings, outside the plan and approval artifacts.
- Give the human approval role `kms:Sign` on that key. Give the deploy role `kms:Verify` on the same key and the target QuickSight permissions. Limit both key grants to `ML_DSA_SHAKE_256`. For cross-account roles, configure the key policy and the role's IAM policy.
- Review the bundle inventory, expected target bindings and permission overrides before signing. The approval defaults to one hour and supports at most 24 hours via `--valid-for`. An expired approval is rejected. A new approval for the same unexpired plan retains the AWS job ID.
- Give QuickSight write access only to the protected deployment runner. Signature enforcement applies to this CLI. A role that can call the import API directly can bypass the CLI.

[KMS key specs](https://docs.aws.amazon.com/kms/latest/developerguide/symm-asymm-choose-key-spec.html)
and [ML-DSA permissions guidance](https://aws.amazon.com/blogs/security/quantum-resistant-signing-on-aws-part-2-enforce-your-ml-dsa-algorithm-policy-with-scps-and-iam/).

```sh
qs-migrate sign --plan prod.plan.json --bundle dashboards.qs --signer-profile quicksight-approver \
  --key-arn "$APPROVAL_KEY_ARN" --output prod.approval.json
qs-migrate apply --plan prod.plan.json --bundle dashboards.qs --approval prod.approval.json \
  --trusted-key-arn "$APPROVAL_KEY_ARN"
```

## Optional approval for a sandbox

Keep signed approval (the default) for production. To opt out for a sandbox, set the top-level configuration field `"approval": "none"` and generate a new plan. Review its destination, grants, bundle and plan ID. Supply the ID recorded at review time when applying:

```sh
qs-migrate apply --plan sandbox.plan.json --bundle dashboards.qs --unsigned-plan-id "$REVIEWED_PLAN_ID"
```

Unsigned apply prints a warning and skips KMS. Keep the reviewed ID in the deployment owner's trusted settings. Reading it from the incoming plan during deployment defeats the independent check. Legacy plans require signed approval.

The plan summary shows its approval mode. A signed approval expires after at most 24 hours. A reviewed unsigned plan ID stays usable for the plan's 13-day apply window, measured from plan creation. Generate and review a fresh sandbox plan for each deployment instead of reusing an old one.

## Runner controls

Set these in trusted runner settings, outside the config and plan.

| Variable | Effect |
| --- | --- |
| `QS_MIGRATE_REQUIRE_SIGNED=1` | Rejects unsigned apply. Takes precedence over the account list below. Any value other than `0` or `1` is an error. |
| `QS_MIGRATE_UNSIGNED_ACCOUNTS` | Comma-separated 12-digit target account IDs that may receive an unsigned apply. Unset permits any target for an otherwise valid unsigned apply. Empty or malformed lists reject unsigned apply. |
| `QS_MIGRATE_REQUIRE_BACKUP=1` | Refuses `apply` without `--backup DIR`. See [Backup and rollback](backup-restore.md). |

## Upgrading from 0.4.1

Run plan and apply with the same tool version. Version 0.4.1 rejects the approval field in newer plans. Plans from 0.4.1 still load in 0.5.0 and still require signed apply. Regenerate the plan after aligning versions and review it again.
