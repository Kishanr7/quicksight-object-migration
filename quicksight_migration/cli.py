"""Export, plan, apply and verify a QuickSight dashboard promotion."""

import argparse
import json
import sys
from pathlib import Path
from zipfile import BadZipFile

from botocore.exceptions import BotoCoreError, ClientError

from .aws import apply_plan, export_bundle, private_opener, verify_plan
from .model import build_plan, config_from, identifier, load_plan


def positive_seconds(value):
    try:
        seconds = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected a positive number of seconds") from exc
    if seconds < 1:
        raise argparse.ArgumentTypeError("expected a positive number of seconds")
    return seconds


def parser():
    root = argparse.ArgumentParser(description=__doc__)
    commands = root.add_subparsers(dest="command", required=True)
    export = commands.add_parser("export", help="export dashboards with dependencies")
    export.add_argument("--config", required=True, type=Path)
    export.add_argument("--output", required=True, type=Path)
    export.add_argument("--resume-job")
    plan = commands.add_parser("plan", help="validate a bundle and save a reviewed import plan")
    plan.add_argument("--config", required=True, type=Path)
    plan.add_argument("--bundle", required=True, type=Path)
    plan.add_argument("--output", required=True, type=Path)
    apply = commands.add_parser("apply", help="run the planned import and verify the result")
    apply.add_argument("--bundle", required=True, type=Path)
    apply.add_argument("--plan", required=True, type=Path)
    verify = commands.add_parser("verify", help="read back the target without modifying AWS")
    verify.add_argument("--plan", required=True, type=Path)
    for command in (export, apply):
        command.add_argument("--timeout", type=positive_seconds, default=900)
        command.add_argument("--poll-interval", type=positive_seconds, default=5)
    return root


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.command == "export":
            job_id = identifier(args.resume_job, "export job ID") if args.resume_job else None
            export_bundle(config_from(args.config), args.output, args.timeout, args.poll_interval, job_id)
            print(f"Exported {args.output}")
        elif args.command == "plan":
            plan = build_plan(args.bundle, config_from(args.config))
            with open(args.output, "x", encoding="utf-8", opener=private_opener) as stream:
                json.dump(plan, stream, indent=2, sort_keys=True)
                stream.write("\n")
            target = plan["target"]
            print(f"Plan {plan['plan_id']} for {target['account_id']}/{target['region']}: {args.output}")
            print(f"Bundle contains {len(plan['planned_assets'])} asset file(s).")
            for dashboard, bindings in sorted(plan["expected_bindings"].items()):
                for binding in bindings:
                    print(f"  {dashboard} -> {' -> '.join(binding['path'])}: {binding['manifest']}")
        else:
            plan = load_plan(args.plan)
            if args.command == "apply":
                checked = apply_plan(args.bundle, plan, args.timeout, args.poll_interval)
            else:
                checked = verify_plan(plan)
            print(f"Verified {checked} S3 manifest binding(s).")
    except ClientError as exc:
        print(f"qs-migrate: AWS {exc.operation_name}: {exc.response['Error']['Code']}", file=sys.stderr)
        return 1
    except (ValueError, OSError, BadZipFile, BotoCoreError, KeyError, TypeError) as exc:
        print(f"qs-migrate: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
