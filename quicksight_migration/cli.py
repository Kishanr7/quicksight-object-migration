"""Export, plan, sign, apply and verify a QuickSight dashboard promotion."""

import argparse
import json
import sys
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from zipfile import BadZipFile

from botocore.exceptions import BotoCoreError, ClientError

from .backup import restore_plan
from .doctor import STEPS, diagnose, print_report
from .preview import preview_target
from .approval import read_approval
from .aws import apply_plan, export_bundle, private_opener, sign_plan, verify_plan
from .model import read_json, build_plan, config_from, identifier, load_plan, query_label


def positive_integer(value):
    try:
        seconds = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected a positive integer") from exc
    if seconds < 1:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return seconds


def package_version():
    try:
        return version("quicksight-object-migration")
    except PackageNotFoundError:
        return "unknown"


def parser():
    root = argparse.ArgumentParser(prog="qs-migrate", description=__doc__)
    root.add_argument("--version", action="version", version=f"%(prog)s {package_version()}")
    commands = root.add_subparsers(dest="command", required=True)
    doctor = commands.add_parser("doctor", help="check migration permissions without writing to AWS")
    doctor.add_argument("--config", type=Path, required=True)
    doctor.add_argument("--plan", type=Path)
    doctor.add_argument("--bundle", type=Path, help="reviewed bundle to determine whether apply needs staging")
    doctor.add_argument("--import-attempt", type=positive_integer, default=1,
                        help="import job attempt for apply and restore checks (default: 1)")
    doctor.add_argument("--step", choices=STEPS, action="append")
    doctor.add_argument("--key-arn", help="KMS signing key ARN for read-only diagnostics")
    doctor.add_argument("--json", action="store_true", help="print a machine-readable report")
    export = commands.add_parser("export", help="export dashboards and analyses with dependencies")
    export.add_argument("--config", required=True, type=Path)
    export.add_argument("--output", required=True, type=Path)
    export.add_argument("--resume-job")
    plan = commands.add_parser("plan", help="validate a bundle and save a reviewed import plan")
    plan.add_argument("--config", required=True, type=Path)
    plan.add_argument("--bundle", required=True, type=Path)
    plan.add_argument("--output", required=True, type=Path)
    plan.add_argument("--offline", action="store_true", help="skip all target AWS calls and credential discovery")
    restore = commands.add_parser("restore-plan", help="plan rollback from a target backup")
    for option in ("--backup", "--config", "--output"):
        restore.add_argument(option, required=True, type=Path)
    diff = commands.add_parser("diff", help="preview target creates and replacements without writing to AWS")
    diff.add_argument("--plan", required=True, type=Path)
    sign = commands.add_parser("sign", help="approve the reviewed plan with an AWS KMS ML-DSA key")
    sign.add_argument("--plan", required=True, type=Path)
    sign.add_argument("--bundle", required=True, type=Path)
    sign.add_argument("--key-arn", required=True, help="full KMS signing key ARN")
    sign.add_argument("--signer-profile", required=True, help="AWS profile for the approval role")
    sign.add_argument("--valid-for", type=positive_integer, default=3600, help="approval lifetime in seconds")
    sign.add_argument("--output", required=True, type=Path)
    apply = commands.add_parser("apply", help="run the planned import and verify the result")
    apply.add_argument("--bundle", required=True, type=Path)
    apply.add_argument("--plan", required=True, type=Path)
    apply.add_argument("--import-attempt", type=positive_integer, default=1, help="import job attempt (default: 1)")
    apply.add_argument("--backup", type=Path, metavar="DIR")
    apply.add_argument("--approval", type=Path, help="detached signed approval")
    apply.add_argument("--trusted-key-arn", help="full KMS key ARN from protected deployment settings")
    apply.add_argument("--unsigned-plan-id", help="reviewed plan ID for an explicitly unsigned deployment")
    verify = commands.add_parser("verify", help="verify the target and optionally refresh SPICE datasets")
    verify.add_argument("--plan", required=True, type=Path)
    for command in (apply, verify):
        command.add_argument("--allow-extra-grants", action="store_true", help="warn about extra grants on restored assets")
    verify.add_argument("--refresh", action="store_true", help="start or resume a full refresh of verified SPICE datasets")
    verify.add_argument("--refresh-attempt", type=int, help="positive ingestion attempt number with --refresh (default: 1)")
    for command in (export, apply, verify):
        command.add_argument("--timeout", type=positive_integer, default=900)
        command.add_argument("--poll-interval", type=positive_integer, default=5)
    return root


def print_verified(plan, checked):
    if "restore" in plan:
        print(f"Verified {checked} restored asset(s).", flush=True)
        return
    has_sql = bool(plan.get("sql_types")) or any(binding.get("type") == "athena"
                     for bindings in plan["expected_bindings"].values() for binding in bindings)
    label = "data source" if has_sql else "S3 manifest"
    print(f"Verified {checked} {label} binding(s).")
    if "override_permissions" in plan:
        print("Verified the approved QuickSight permission overrides.")
    sys.stdout.flush()


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.command == "doctor":
            plan = load_plan(args.plan) if args.plan else None
            config = read_json(args.config) if plan and "restore" in plan else config_from(args.config)
            report = diagnose(config, plan, args.step, args.key_arn, import_attempt=args.import_attempt, bundle=args.bundle)
            print_report(report, args.json)
            return report["exit_code"]
        if args.command == "export":
            job_id = identifier(args.resume_job, "export job ID") if args.resume_job else None
            export_bundle(config_from(args.config), args.output, args.timeout, args.poll_interval, job_id)
            print(f"Exported {args.output}")
        elif args.command in {"plan", "restore-plan"}:
            plan = (restore_plan(args.backup, args.config) if args.command == "restore-plan"
                    else build_plan(args.bundle, config_from(args.config)))
            if args.output.exists():
                raise FileExistsError(f"output already exists: {args.output}")
            with open(args.output, "x", encoding="utf-8", opener=private_opener) as stream:
                json.dump(plan, stream, indent=2, sort_keys=True)
                stream.write("\n")
            target = plan["target"]
            print(f"Plan {plan['plan_id']} for {target['account_id']}/{target['region']}: {args.output}")
            mode = plan["approval"]
            detail = " (unsigned apply allowed with the reviewed plan ID)" if mode == "none" else ""
            print(f"Approval: {mode}{detail}")
            print(f"Bundle contains {len(plan['planned_assets'])} asset file(s).")
            for entry in plan["planned_assets"]:
                if entry.startswith("theme/"):
                    print(f"  Theme: {entry}")
            for dashboard, bindings in sorted(plan["expected_bindings"].items()):
                for binding in bindings:
                    source_id = binding["path"][-1]
                    if source_id in plan.get("sql_types", {}):
                        override = next(item for item in plan["override_parameters"]["DataSources"]
                                        if item["DataSourceId"] == source_id)
                        params = next(iter(override["DataSourceParameters"].values()))
                        endpoint = f"{params['Host']}:{params['Port']}" if "Host" in params else params["InstanceId"]
                        destination = f"{plan['sql_types'][source_id]} {endpoint}/{params['Database']}"
                        if "ClusterId" in params:
                            destination += f" cluster {params['ClusterId']}"
                        elif "RedshiftParameters" in override["DataSourceParameters"]:
                            destination += f" workgroup {endpoint.partition('.')[0]}"
                        destination += f" VPC {override.get('VpcConnectionProperties', {}).get('VpcConnectionArn', '(none)')}"
                        destination += f" secret {override['Credentials']['SecretArn']}"
                    else:
                        destination = (f"Athena work group {binding['work_group']}"
                                       if binding.get("type") == "athena" else binding["manifest"])
                    print(f"  {dashboard} -> {' -> '.join(binding['path'])}: {destination}")
                    if binding.get("type") == "athena" or source_id in plan.get("sql_types", {}):
                        dataset, source = binding["path"][-2:]
                        for query in plan.get("sql_tables", plan.get("athena_tables", {}))[dataset].values():
                            if query["data_source"] != source:
                                continue
                            if "custom_sql_sha256" in query:
                                print(f"    {query_label(query, short=True)}")
                                if source_id in plan.get("sql_types", {}):
                                    print(f"    WARNING: dataset {dataset} uses reviewed custom SQL; inspect its query targets.")
                                    continue
                                print(f"    WARNING: dataset {dataset} uses reviewed custom SQL; "
                                      "its databases cannot be checked against the allowlist.")
                            else:
                                print(f"    queries {query_label(query)}")
            source = plan["source"]
            if plan.get("athena_shared_databases") and (source["account_id"], source["region"]) != (
                target["account_id"], target["region"]
            ):
                print("WARNING: athena_shared_databases has no effect across accounts or regions.")
            if args.command == "restore-plan":
                print("Grants restored from backup:")
                for label, scopes in sorted(plan["restore"]["permissions"].items()):
                    print(f"  {label}" + ("" if any(scopes.values()) else ": no grants"))
                    for scope, grants in scopes.items():
                        for grant in grants:
                            print(f"    {scope}: {grant['principal']} {', '.join(grant['actions'])}")
                for entry in plan["restore"]["left_in_place"]:
                    print(f"  left in place: {entry}")
                for binding in plan["override_parameters"].get("DataSources", []):
                    detail = json.dumps(binding['DataSourceParameters'], sort_keys=True)
                    if binding["DataSourceId"] in plan.get("sql_types", {}):
                        vpc = binding.get('VpcConnectionProperties', {}).get('VpcConnectionArn', '(none)')
                        detail += f" VPC {vpc} secret {binding['Credentials']['SecretArn']}"
                    print(f"  {binding['DataSourceId']}: {detail}")
                for dataset, queries in sorted(plan.get("sql_tables", {}).items()):
                    for table, query in sorted(queries.items()):
                        print(f"  dataset {dataset}, physical table {table} ({query['data_source']}): {query_label(query)}")
            elif not args.offline:
                sys.stdout.flush()
                try:
                    preview, _ = preview_target(plan, require_complete=True)
                except Exception as exc:
                    reason = " ".join(str(exc).splitlines()) or type(exc).__name__
                    print(f'Target preview skipped: {reason}. Run qs-migrate diff --plan "{args.output}" '
                          "with target credentials.", file=sys.stderr)
                else:
                    print(preview)
        elif args.command == "diff":
            preview, unknown = preview_target(load_plan(args.plan))
            print(preview)
            return int(unknown > 0)
        elif args.command == "sign":
            if args.output.exists():
                raise FileExistsError(f"output already exists: {args.output}")
            plan = load_plan(args.plan)
            approval = sign_plan(args.bundle, plan, args.key_arn, args.signer_profile, args.valid_for)
            with open(args.output, "x", encoding="utf-8", opener=private_opener) as stream:
                json.dump(approval, stream, indent=2, sort_keys=True)
                stream.write("\n")
            print(f"Signed plan {plan['plan_id']}: {args.output}")
        else:
            if args.command == "verify" and args.refresh_attempt is not None:
                if not args.refresh:
                    raise ValueError("--refresh-attempt requires --refresh")
                if args.refresh_attempt < 1:
                    raise ValueError("--refresh-attempt must be a positive integer")
            plan = load_plan(args.plan)
            if args.command == "apply":
                checked = apply_plan(
                    args.bundle, plan, args.timeout, args.poll_interval,
                    approval=read_approval(args.approval) if args.approval is not None else None,
                    trusted_key=args.trusted_key_arn, unsigned_plan_id=args.unsigned_plan_id, backup=args.backup,
                    allow_extra_grants=args.allow_extra_grants, plan_path=args.plan, import_attempt=args.import_attempt,
                )
                print_verified(plan, checked)
            else:
                verify_plan(plan, refresh=args.refresh, timeout=args.timeout, interval=args.poll_interval,
                            attempt=args.refresh_attempt or 1, on_verified=print_verified,
                            allow_extra_grants=args.allow_extra_grants)
    except ClientError as exc:
        print(f"qs-migrate: AWS {exc.operation_name}: {exc.response['Error']['Code']}", file=sys.stderr)
        return 1
    except KeyError as exc:
        print(f"qs-migrate: required field {exc} is missing", file=sys.stderr)
        return 1
    except (ValueError, OSError, BadZipFile, BotoCoreError, TypeError) as exc:
        print(f"qs-migrate: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
