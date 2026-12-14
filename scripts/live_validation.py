"""Local guards for live-validation.sh. This module never calls AWS."""

import hashlib
import json
import os
from pathlib import Path
import re
import sys


def redact(lines):
    hidden = {os.environ.get(key, "") for key in (
        "SOURCE_ACCOUNT", "TARGET_ACCOUNT", "SOURCE_PROFILE", "TARGET_PROFILE",
        "SIGNER_PROFILE", "TARGET_ROLE_ARN", "APPROVAL_KEY_ARN")}
    manifests = [os.environ.get("TARGET_MANIFEST", "")]
    if Path("migration.json").exists():
        config = json.loads(Path("migration.json").read_text())
        manifests.extend(b.get("manifest", "") for b in config["bindings"].values())
        hidden.add(config.get("staging_bucket", ""))
    hidden.update(m.split("/")[2] for m in manifests if m.startswith("s3://"))
    for line in lines:
        line = re.sub(r"""(?:arn:[^:\s]+:|s3://)[^\s'",}]+""", "<resource>", line)
        line = re.sub(r'("Bucket"\s*:\s*)"[^"]+"', r'\1"<bucket>"', line)
        line = re.sub(r"(?<!\d)\d{12}(?!\d)", "<account>", line)
        for value in sorted(filter(None, hidden), key=len, reverse=True):
            line = line.replace(value, "<redacted>")
        print(line, end="", flush=True)


def check_unsigned():
    from quicksight_migration.aws import check_unsigned_runner
    from quicksight_migration.model import MigrationError

    try:
        check_unsigned_runner(os.environ["TARGET_ACCOUNT"])
    except MigrationError as exc:
        sys.exit(str(exc).replace(os.environ["TARGET_ACCOUNT"], "<account>"))


def check_status(kind, status):
    successful = ("SUCCESSFUL",) if kind == "job" else ("CREATION_SUCCESSFUL", "UPDATE_SUCCESSFUL")
    if status not in successful:
        label = status if isinstance(status, str) and re.fullmatch("[A-Z_]+", status) else "unknown"
        sys.exit(f"Target {kind} status is {label}. Stopping validation.")
    print(kind, status)


def check_manifest():
    status, location = json.load(sys.stdin)
    check_status("data source", status)
    if f"s3://{location['Bucket']}/{location['Key']}" != os.environ["TARGET_MANIFEST"]:
        sys.exit("Target data source manifest differs from TARGET_MANIFEST.")
    print("manifest matches TARGET_MANIFEST")


def checked_plan():
    from quicksight_migration.model import Environment, load_plan, read_json

    plan = load_plan(Path("plan.json"))
    config = read_json(Path("migration.json"))
    planned = Environment.parse(plan["target"], "plan target")
    configured = Environment.parse(config["target"], "config target")
    if (planned != configured or planned.profile != os.environ["TARGET_PROFILE"]
            or planned.key() != (os.environ["TARGET_ACCOUNT"], os.environ["TARGET_REGION"])):
        sys.exit("Target profile, account, region or identity region differs from the config or plan.")
    prefix = plan["override_parameters"].get("ResourceIdOverrideConfiguration", {}).get("PrefixForAllResources", "")
    if prefix != config.get("prefix", "") or (os.environ.get("PREFIX") or prefix) != prefix:
        sys.exit("PREFIX differs from the prefix in the config or plan.")
    return plan


def inventory(plan):
    from quicksight_migration.preview import target_assets

    assets, unknown = target_assets(plan)
    labels = [asset[0] for asset in assets]
    if unknown or len(set(labels)) != len(labels):
        sys.exit("Cannot establish a unique target inventory.")
    return labels


def receipt(plan):
    digest = hashlib.sha256(Path("diff.txt").read_bytes()).hexdigest()
    return f"{plan['plan_id']} {digest}"


def record_diff(plan):
    labels = inventory(plan)
    target = plan["target"]
    summary = (f"Target preview for {target['account_id']}/{target['region']}: "
               f"{len(labels)} create, 0 replace, 0 unknown")
    lines = sys.stdin.read().splitlines()
    complete = lines == [*(f"CREATE  {label}" for label in labels), summary]
    # Keep only inventory evidence. Omit destinations, accounts and roles.
    evidence = [f"CREATE  {label}" for label in labels] if complete else ["Incomplete or non-CREATE diff"]
    Path("diff.txt").write_text("\n".join(evidence) + "\n", encoding="utf-8")
    redact(line + "\n" for line in lines)


def cleanup(plan):
    labels = inventory(plan)
    if Path("diff.txt").read_text(encoding="utf-8").splitlines() != [f"CREATE  {label}" for label in labels]:
        sys.exit("Cleanup requires a complete CREATE-only diff for this plan.")
    proof = Path("applied.txt")
    if not proof.exists() or proof.read_text().strip() != receipt(plan):
        sys.exit("Missing or mismatched successful apply record. Refusing cleanup.")
    # Private input for the shell. Only display the filtered copy.
    for number, label in enumerate(labels, 1):
        print(number, label.replace("/", " ", 1))


def tamper(plan):
    from quicksight_migration.model import load_plan, MigrationError

    path = Path("tampered.plan.json")
    plan["target"]["region"] = "us-east-1" if plan["target"]["region"] == "us-west-2" else "us-west-2"
    path.write_text(json.dumps(plan), encoding="utf-8")
    try:
        load_plan(path)
    except MigrationError as exc:
        if "changed after creation" in str(exc):
            print("OK:", exc)
            return
        raise
    sys.exit("FAIL: the plan loader accepted a changed region")


def main(command):
    if command == "redact":
        return redact(sys.stdin)
    if command == "unsigned":
        return check_unsigned()
    if command in ("job", "dashboard"):
        return check_status(command, sys.stdin.read().strip())
    if command == "manifest":
        return check_manifest()
    plan = checked_plan()
    if command == "diff":
        record_diff(plan)
    elif command == "receipt":
        print(receipt(plan))
    elif command == "cleanup":
        cleanup(plan)
    elif command == "tamper":
        tamper(plan)
    elif command == "review":
        print("Plan", plan["plan_id"], "approval", plan.get("approval", "signed"))
        print("Target matches the supplied profile, account and region.")
        redact(label + "\n" for label in inventory(plan))
    else:
        sys.exit("Unknown validation step")


if __name__ == "__main__":
    try:
        main(sys.argv[1])
    except Exception as exc:
        sys.exit(f"Validation stopped ({type(exc).__name__}). Inspect private run files locally.")
