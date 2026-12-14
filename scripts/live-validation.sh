#!/usr/bin/env bash
# Live validation: promote ONE S3-backed dashboard between two real AWS accounts or
# regions with qs-migrate, then check the result independently with the AWS CLI.
#
# Guide: docs/live-validation.md. Read it first.
# Usage:  scripts/live-validation.sh            run every phase, asking before each write
#         scripts/live-validation.sh cleanup    delete the assets this run created
#         DRY_RUN=1 scripts/live-validation.sh  print the commands without running them
#
# Every command is printed before it runs. Phases that write to the target account
# stop and ask you to type "yes". Requires: bash, python, qs-migrate, AWS CLI v2.
set -euo pipefail
umask 077

DRY_RUN="${DRY_RUN:-0}"
: "${SOURCE_PROFILE:?set SOURCE_PROFILE}" "${SOURCE_ACCOUNT:?set SOURCE_ACCOUNT}" "${SOURCE_REGION:?set SOURCE_REGION}"
: "${TARGET_PROFILE:?set TARGET_PROFILE}" "${TARGET_ACCOUNT:?set TARGET_ACCOUNT}" "${TARGET_REGION:?set TARGET_REGION}"
: "${DASHBOARD_ID:?set DASHBOARD_ID (the source dashboard ID)}"
: "${SOURCE_DATASOURCE_ID:?set SOURCE_DATASOURCE_ID (the S3 data source ID in the bundle)}"
: "${TARGET_MANIFEST:?set TARGET_MANIFEST (s3://bucket/key.json in the target)}"
PREFIX="${PREFIX:-}"                    # required when source and target are the same account AND region
TARGET_ROLE_ARN="${TARGET_ROLE_ARN:-}"  # optional QuickSight S3 access role in the target account
APPROVAL_KEY_ARN="${APPROVAL_KEY_ARN:-}"  # set for signed approval (production path)
SIGNER_PROFILE="${SIGNER_PROFILE:-}"      # AWS profile allowed to kms:Sign (signed path)
WORKDIR="${WORKDIR:-./live-validation}"

log() { printf '\n== %s\n' "$*"; }
GUARD="$(cd "$(dirname "$0")" && pwd)/live_validation.py"
guard() { python "$GUARD" "$@"; }
command_line() {
  local arg hide=0
  printf '+'
  for arg in "$@"; do
    if [ "$hide" = 1 ]; then printf ' <redacted>'; hide=0; continue; fi
    printf ' %q' "$arg"
    case "$arg" in
      --profile|--signer-profile|--aws-account-id|--key-arn|--trusted-key-arn) hide=1 ;;
    esac
  done
  printf '\n'
}
show() { command_line "$@" | guard redact; }
run() {
  show "$@"
  if [ "$DRY_RUN" != 1 ]; then "$@" 2>&1 | guard redact; fi
}
confirm() {
  if [ "$DRY_RUN" = 1 ]; then echo "[dry run] would ask: $1"; return 0; fi
  local answer; read -r -p "$1 Type yes to continue: " answer </dev/tty
  [ "$answer" = yes ] || { echo "Stopped."; exit 1; }
}
plan_id() {
  if [ "$DRY_RUN" != 1 ] && [ -f plan.json ]; then
    python -c 'import json,sys; print(json.load(open(sys.argv[1]))["plan_id"])' plan.json | tr -d '\r'
  else echo "<plan-id>"; fi
}
aws_target() { run aws "$1" "$2" --profile "$TARGET_PROFILE" --region "$TARGET_REGION" --aws-account-id "$TARGET_ACCOUNT" "${@:3}"; }
doctor() {  # exit 0 = ok, 1 = a permission is denied, 2 = some results are unknown
  local rc=0
  run qs-migrate doctor "$@" || rc=$?
  case $rc in
    0) ;;
    2) confirm "doctor could not decide some checks (see UNKNOWN above)." ;;
    *) echo "doctor reported a denied permission or an error. Fix IAM and rerun."; exit 1 ;;
  esac
}

mkdir -p "$WORKDIR"; cd "$WORKDIR"

if [ "${1:-}" = cleanup ]; then
  log "Cleanup: delete the assets this run created in the target account"
  [ -f plan.json ] && [ -f diff.txt ] && [ -f migration.json ] || { echo "plan.json, diff.txt and migration.json not found in $WORKDIR; nothing to clean."; exit 1; }
  assets="$(guard cleanup | tr -d '\r')"
  echo "Reviewed target matches. Planned assets (only supported types will be deleted):"
  printf '%s\n' "$assets" | guard redact
  echo "Check the numbered lines against private diff.txt before confirming."
  confirm "Delete the supported assets listed above?"
  if [ "$DRY_RUN" != 1 ]; then mv applied.txt cleanup-started.txt; fi
  for kind in dashboard analysis dataset datasource; do
    while read -r number k ident; do
      [ "$k" = "$kind" ] || continue
      confirm "Delete the $kind on line $number of diff.txt?"
      case $kind in
        dashboard)  aws_target quicksight delete-dashboard --dashboard-id "$ident" ;;
        analysis)   aws_target quicksight delete-analysis --analysis-id "$ident" --force-delete-without-recovery ;;
        dataset)    aws_target quicksight delete-data-set --data-set-id "$ident" ;;
        datasource) aws_target quicksight delete-data-source --data-source-id "$ident" ;;
      esac
    done <<< "$assets"
  done
  if grep -qEv '^[0-9]+ (dashboard|analysis|dataset|datasource) ' <<< "$assets"; then
    echo "Other asset types listed above require manual review."
  fi
  echo "Also remove: local files in $WORKDIR, any staged objects under qs-migrate/, test IAM roles and the test KMS key (see docs/live-validation.md)."
  exit 0
fi

log "0. Config"
if [ -z "$APPROVAL_KEY_ARN" ]; then
  # Default only when unset. Even an empty runner allowlist must fail closed.
  export QS_MIGRATE_UNSIGNED_ACCOUNTS="${QS_MIGRATE_UNSIGNED_ACCOUNTS-$TARGET_ACCOUNT}"
  guard unsigned
fi
if [ "$DRY_RUN" != 1 ] && [ ! -f migration.json ]; then
  python - <<'PY'
import json, os
env = os.environ
config = {
    "source": {"profile": env["SOURCE_PROFILE"], "account_id": env["SOURCE_ACCOUNT"], "region": env["SOURCE_REGION"]},
    "target": {"profile": env["TARGET_PROFILE"], "account_id": env["TARGET_ACCOUNT"], "region": env["TARGET_REGION"]},
    "dashboard_ids": [env["DASHBOARD_ID"]],
    "bindings": {env["SOURCE_DATASOURCE_ID"]: {"manifest": env["TARGET_MANIFEST"]}},
}
if env.get("TARGET_ROLE_ARN"): config["bindings"][env["SOURCE_DATASOURCE_ID"]]["role_arn"] = env["TARGET_ROLE_ARN"]
if env.get("PREFIX"): config["prefix"] = env["PREFIX"]
if not env.get("APPROVAL_KEY_ARN"): config["approval"] = "none"  # sandbox-only unsigned path
with open("migration.json", "w") as stream: json.dump(config, stream, indent=2); stream.write("\n")
PY
  echo "Wrote $WORKDIR/migration.json. A dashboard with several data sources needs one binding for each."
  echo "Edit it now if needed."
  confirm "Is migration.json correct?"
fi

log "1. Doctor on the source runner (read-only)"
doctor --config migration.json --step export

log "2. Export from the source (read-only on the source account; creates an export job)"
confirm "Start the source export job?"
run qs-migrate export --config migration.json --output dashboards.qs

log "3. Plan (reads the target to preview; writes nothing to AWS)"
run qs-migrate plan --config migration.json --bundle dashboards.qs --output plan.json

log "4. Review the plan: destination, assets and bindings"
if [ "$DRY_RUN" != 1 ]; then guard review; fi
echo "Inspect the private plan.json locally for exact bindings and destination."
confirm "Do the target, assets and bindings above match what you intend to deploy?"

log "5. Diff: which target assets would be created or replaced"
show qs-migrate diff --plan plan.json
if [ "$DRY_RUN" != 1 ]; then
  qs-migrate diff --plan plan.json 2>&1 | guard diff
  reviewed="$(guard receipt | tr -d '\r')"
fi
echo "For a clean first run every line should say CREATE. A REPLACE line overwrites an existing target asset."
confirm "Is the diff what you expect?"

log "6. Doctor on the target runner (read-only)"
DOCTOR_KEY=()
[ -z "$APPROVAL_KEY_ARN" ] || DOCTOR_KEY=(--key-arn "$APPROVAL_KEY_ARN")
doctor --config migration.json --plan plan.json --bundle dashboards.qs --step apply --step verify ${DOCTOR_KEY[@]+"${DOCTOR_KEY[@]}"}

log "7. Apply (WRITES to the reviewed target)"
if [ -n "$APPROVAL_KEY_ARN" ]; then
  : "${SIGNER_PROFILE:?set SIGNER_PROFILE for the signed path}"
  confirm "Sign the reviewed plan with KMS?"
  run qs-migrate sign --plan plan.json --bundle dashboards.qs --signer-profile "$SIGNER_PROFILE" \
    --key-arn "$APPROVAL_KEY_ARN" --output approval.json
  APPLY_AUTH=(--approval approval.json --trusted-key-arn "$APPROVAL_KEY_ARN")
else
  if [ "$DRY_RUN" = 1 ]; then REVIEWED_ID="<reviewed-plan-id>"
  else read -r -p "Paste the plan_id you reviewed in step 4: " REVIEWED_ID </dev/tty; fi
  APPLY_AUTH=(--unsigned-plan-id "$REVIEWED_ID")
fi
confirm "Import the reviewed plan into the target?"
if [ "$DRY_RUN" != 1 ]; then
  [ "$reviewed" = "$(guard receipt | tr -d '\r')" ] || { echo "Plan or diff changed."; exit 1; }
fi
run qs-migrate apply --plan plan.json --bundle dashboards.qs "${APPLY_AUTH[@]}"

if [ "$DRY_RUN" != 1 ]; then printf '%s\n' "$reviewed" > applied.txt; fi

log "8. Verify (read-only)"
run qs-migrate verify --plan plan.json

log "9. Independent check with the AWS CLI (read-only; does not use qs-migrate)"
TARGET_DASHBOARD="${PREFIX}${DASHBOARD_ID}"
TARGET_SOURCE="${PREFIX}${SOURCE_DATASOURCE_ID}"
read_back() {
  local check="$1"; shift
  local cmd=(aws quicksight "$1" --profile "$TARGET_PROFILE" --region "$TARGET_REGION"
    --aws-account-id "$TARGET_ACCOUNT" "${@:2}")
  show "${cmd[@]}"
  if [ "$DRY_RUN" != 1 ]; then "${cmd[@]}" 2>&1 | guard "$check"; fi
}
read_back job describe-asset-bundle-import-job --asset-bundle-import-job-id "qsm-$(plan_id)" \
  --query JobStatus --output text
read_back dashboard describe-dashboard --dashboard-id "$TARGET_DASHBOARD" \
  --query 'Dashboard.Version.Status' --output text
read_back manifest describe-data-source --data-source-id "$TARGET_SOURCE" \
  --query 'DataSource.[Status,DataSourceParameters.S3Parameters.ManifestFileLocation]' --output json

log "10. Rerun apply: it must resume the existing job and import nothing new"
confirm "Rerun the same apply command?"
run qs-migrate apply --plan plan.json --bundle dashboards.qs "${APPLY_AUTH[@]}"

log "11. Check the plan loader offline with a changed target region"
if [ "$DRY_RUN" != 1 ]; then guard tamper; fi

log "Done"
echo "Now open the dashboard in the target QuickSight console as a reader and confirm it shows the target data."
echo "Fill in the checklist in docs/live-validation.md, then run: $0 cleanup"
