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
run() { printf '+'; printf ' %q' "$@"; printf '\n'; if [ "$DRY_RUN" != 1 ]; then "$@"; fi; }
confirm() {
  if [ "$DRY_RUN" = 1 ]; then echo "[dry run] would ask: $1"; return 0; fi
  local answer; read -r -p "$1 Type yes to continue: " answer </dev/tty
  [ "$answer" = yes ] || { echo "Stopped."; exit 1; }
}
plan_id() {
  if [ -f plan.json ]; then
    python -c 'import json,sys; print(json.load(open(sys.argv[1]))["plan_id"])' plan.json | tr -d '\r'
  else echo "<plan-id>"; fi
}
aws_target() { run aws "$1" "$2" --profile "$TARGET_PROFILE" --region "$TARGET_REGION" --aws-account-id "$TARGET_ACCOUNT" "${@:3}"; }
doctor() {  # exit 0 = ok, 1 = a permission is denied, 2 = some results are unknown
  local rc=0; printf '+ qs-migrate doctor %s\n' "$*"
  if [ "$DRY_RUN" != 1 ]; then qs-migrate doctor "$@" || rc=$?; fi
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
  if grep -q '^REPLACE' diff.txt; then
    echo "diff.txt shows REPLACE lines: this run overwrote assets that already existed."
    echo "Deleting them could destroy data you wanted. Restore from a backup or delete by hand."; exit 1
  fi
  # The prefix used for the run is in migration.json; never trust the shell variable alone.
  CONFIG_PREFIX="$(python -c 'import json; print(json.load(open("migration.json")).get("prefix", ""))' | tr -d '\r')"
  if [ -n "$PREFIX" ] && [ "$PREFIX" != "$CONFIG_PREFIX" ]; then
    echo "PREFIX=\"$PREFIX\" differs from the prefix in $WORKDIR/migration.json (\"$CONFIG_PREFIX\")."
    echo "Refusing to guess which assets to delete. Unset PREFIX or fix it, then rerun."; exit 1
  fi
  PREFIX="$CONFIG_PREFIX"
  python - "$PREFIX" <<'PY' | tr -d '\r' > cleanup-list.txt
import json, re, sys
prefix = sys.argv[1]
for name in json.load(open("plan.json"))["planned_assets"]:
    kind, ident = re.fullmatch(r"([a-z]+)/(.+)\.json", name).groups()
    print(kind, prefix + ident)
PY
  echo "Prefix in use: \"${PREFIX}\" (from migration.json)"
  echo "These target assets will be deleted from account $TARGET_ACCOUNT ($TARGET_REGION):"; cat cleanup-list.txt
  confirm "Delete exactly the assets listed above?"
  for kind in dashboard analysis dataset datasource; do
    while read -r k ident; do
      [ "$k" = "$kind" ] || continue
      case $kind in
        dashboard)  aws_target quicksight delete-dashboard --dashboard-id "$ident" ;;
        analysis)   aws_target quicksight delete-analysis --analysis-id "$ident" --force-delete-without-recovery ;;
        dataset)    aws_target quicksight delete-data-set --data-set-id "$ident" ;;
        datasource) aws_target quicksight delete-data-source --data-source-id "$ident" ;;
      esac
    done < cleanup-list.txt
  done
  grep -Ev '^(dashboard|analysis|dataset|datasource) ' cleanup-list.txt | sed 's/^/Delete by hand (not handled here): /' || true
  echo "Also remove: local files in $WORKDIR, any staged objects under qs-migrate/, test IAM roles and the test KMS key (see docs/live-validation.md)."
  exit 0
fi

log "0. Config"
if [ ! -f migration.json ]; then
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
run qs-migrate export --config migration.json --output dashboards.qs

log "3. Plan (reads the target to preview; writes nothing to AWS)"
run qs-migrate plan --config migration.json --bundle dashboards.qs --output plan.json

log "4. Review the plan: destination, assets and bindings"
if [ "$DRY_RUN" != 1 ]; then
  python - <<'PY'
import json
plan = json.load(open("plan.json"))
print("plan_id    :", plan["plan_id"])
print("target     :", plan["target"])
print("approval   :", plan.get("approval", "signed"))
print("assets     :", *plan["planned_assets"], sep="\n  ")
print("bindings   :")
for dashboard, bindings in plan["expected_bindings"].items():
    for binding in bindings:
        print("  ", dashboard, "->", " -> ".join(binding["path"]), ":", binding.get("manifest") or binding)
PY
fi
confirm "Do the target, assets and bindings above match what you intend to deploy?"

log "5. Diff: which target assets would be created or replaced"
printf '+ qs-migrate diff --plan plan.json | tee diff.txt\n'
if [ "$DRY_RUN" != 1 ]; then qs-migrate diff --plan plan.json | tee diff.txt; fi
echo "For a clean first run every line should say CREATE. A REPLACE line overwrites an existing target asset."
confirm "Is the diff what you expect?"

log "6. Doctor on the target runner (read-only)"
DOCTOR_KEY=()
[ -z "$APPROVAL_KEY_ARN" ] || DOCTOR_KEY=(--key-arn "$APPROVAL_KEY_ARN")
doctor --config migration.json --plan plan.json --bundle dashboards.qs --step apply --step verify ${DOCTOR_KEY[@]+"${DOCTOR_KEY[@]}"}

log "7. Apply (WRITES to target account $TARGET_ACCOUNT in $TARGET_REGION)"
confirm "About to import into the target account."
if [ -n "$APPROVAL_KEY_ARN" ]; then
  : "${SIGNER_PROFILE:?set SIGNER_PROFILE for the signed path}"
  run qs-migrate sign --plan plan.json --bundle dashboards.qs --signer-profile "$SIGNER_PROFILE" \
    --key-arn "$APPROVAL_KEY_ARN" --output approval.json
  APPLY_AUTH=(--approval approval.json --trusted-key-arn "$APPROVAL_KEY_ARN")
else
  export QS_MIGRATE_UNSIGNED_ACCOUNTS="$TARGET_ACCOUNT"  # unsigned apply only for this account
  if [ "$DRY_RUN" = 1 ]; then REVIEWED_ID="<reviewed-plan-id>"
  else read -r -p "Paste the plan_id you reviewed in step 4: " REVIEWED_ID </dev/tty; fi
  APPLY_AUTH=(--unsigned-plan-id "$REVIEWED_ID")
fi
run qs-migrate apply --plan plan.json --bundle dashboards.qs "${APPLY_AUTH[@]}"

log "8. Verify (read-only)"
run qs-migrate verify --plan plan.json

log "9. Independent check with the AWS CLI (read-only; does not use qs-migrate)"
TARGET_DASHBOARD="${PREFIX}${DASHBOARD_ID}"
TARGET_SOURCE="${PREFIX}${SOURCE_DATASOURCE_ID}"
aws_target quicksight describe-asset-bundle-import-job --asset-bundle-import-job-id "qsm-$(plan_id)" \
  --query JobStatus --output text
aws_target quicksight describe-dashboard --dashboard-id "$TARGET_DASHBOARD" \
  --query 'Dashboard.Version.Status' --output text
aws_target quicksight describe-data-source --data-source-id "$TARGET_SOURCE" \
  --query 'DataSource.[Status,DataSourceParameters.S3Parameters.ManifestFileLocation]' --output json
echo "Expect SUCCESSFUL, CREATION_SUCCESSFUL, and the target manifest $TARGET_MANIFEST."

log "10. Rerun apply: it must resume the existing job and import nothing new"
confirm "Rerun the same apply command?"
run qs-migrate apply --plan plan.json --bundle dashboards.qs "${APPLY_AUTH[@]}"

log "11. A tampered plan must be refused before any AWS call"
if [ "$DRY_RUN" != 1 ]; then
  python - <<'PY'
import json
plan = json.load(open("plan.json")); plan["target"]["region"] = "us-west-2"
json.dump(plan, open("tampered.plan.json", "w"))
PY
  if qs-migrate apply --plan tampered.plan.json --bundle dashboards.qs "${APPLY_AUTH[@]}"; then
    echo "FAIL: a tampered plan was accepted"; exit 1
  else echo "OK: the tampered plan was refused"; fi
else echo "+ (tamper with a copy of plan.json and expect apply to refuse it)"; fi

log "Done"
echo "Now open the dashboard in the target QuickSight console as a reader and confirm it shows the target data."
echo "Fill in the checklist in docs/live-validation.md, then run: $0 cleanup"
