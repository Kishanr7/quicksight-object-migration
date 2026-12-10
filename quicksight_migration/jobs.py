"""Shared AWS clients, asset bundle jobs and permission readback."""

import os
import ssl
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

from .model import MigrationError, STAGED_LIMIT, resource_id
from .preflight import load_bundle


ACTIVE = {"QUEUED_FOR_IMMEDIATE_EXECUTION", "IN_PROGRESS", "FAILED_ROLLBACK_IN_PROGRESS"}


def connect(environment):
    session = boto3.Session(profile_name=environment.profile, region_name=environment.region)
    sts = https_client(session, "sts")
    if sts.get_caller_identity()["Account"] != environment.account_id:
        raise MigrationError(f"AWS credentials do not belong to account {environment.account_id}")
    return session


def https_client(session, service, **kwargs):
    client = session.client(service, **kwargs)
    if urllib.parse.urlsplit(client.meta.endpoint_url).scheme != "https":
        raise MigrationError(f"{service} must use an HTTPS endpoint")
    return client


def quicksight(session):
    # Reconcile writes with Describe rather than blindly retrying Start.
    return https_client(session, "quicksight", config=Config(retries={"total_max_attempts": 1}))


def quicksight_reader(session):
    # Describe calls are read-only, so retry throttling and transient faults.
    return https_client(session, "quicksight", config=Config(retries={"mode": "standard", "total_max_attempts": 8}))


def job_errors(response, limit=5):
    """Summarise a failed job's errors, including the text AWS returned."""
    entries = [entry for entry in response.get("Errors") or [] if isinstance(entry, dict)]
    details = []
    for entry in entries[:limit]:
        detail = str(entry.get("Type") or "unspecified")
        if entry.get("Arn"):
            detail += f" on {entry['Arn']}"
        if entry.get("Message"):
            detail += f": {str(entry['Message'])[:300]}"
        details.append(detail)
    if len(entries) > limit:
        details.append(f"{len(entries) - limit} more")
    return details


def import_job_id(plan_id, import_attempt):
    if type(import_attempt) is not int or import_attempt < 1:
        raise MigrationError("--import-attempt must be a positive integer")
    job_id = "qsm-" + plan_id
    if import_attempt > 1:
        job_id += f"-{import_attempt}"
    if len(job_id) > 512:
        raise MigrationError("--import-attempt is too large for a QuickSight job ID")
    return job_id


class JobFailed(MigrationError):
    def __init__(self, job_id, status, detail):
        super().__init__(f"job {job_id} ended with {status}{detail}")
        self.status = status


def wait_for_job(describe, job_id, timeout, interval):
    deadline = time.monotonic() + timeout
    while True:
        try:
            response = describe()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in {
                "ResourceNotFoundException", "ThrottlingException", "TooManyRequestsException",
                "InternalFailureException",
            }:
                raise
        else:
            status = response.get("JobStatus")
            if status == "SUCCESSFUL":
                return response
            if status not in ACTIVE:
                details = job_errors(response)
                detail = f" ({'; '.join(details)})" if details else ""
                raise JobFailed(job_id, status, detail)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise MigrationError(f"timed out waiting for job {job_id}")
        time.sleep(min(interval, remaining))


class HTTPSOnlyRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme != "https":
            raise MigrationError("bundle download refused a redirect to a non-HTTPS endpoint")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def open_bundle_url(url):
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), HTTPSOnlyRedirect())
    return opener.open(url, timeout=60)


def private_opener(path, flags):
    return os.open(path, flags, 0o600)


def download_bundle(url, output, *, backup=False, opener=open_bundle_url):
    if not isinstance(url, str) or urllib.parse.urlsplit(url).scheme != "https":
        raise MigrationError("AWS did not return an HTTPS bundle download URL")
    if output.exists():
        raise MigrationError(f"output already exists: {output}")
    with tempfile.TemporaryDirectory(dir=output.parent) as directory:
        candidate = Path(directory) / "export.qs"
        try:
            with opener(url) as response, open(candidate, "xb", opener=private_opener) as stream:
                total = 0
                for chunk in iter(lambda: response.read(1024 * 1024), b""):
                    total += len(chunk)
                    if total > STAGED_LIMIT:
                        raise MigrationError("export exceeds the 1 GiB import limit")
                    stream.write(chunk)
        except (urllib.error.URLError, TimeoutError) as exc:
            raise MigrationError("bundle download failed; resume the export to refresh the URL") from exc
        load_bundle(candidate, require_dashboard=not backup)
        os.link(candidate, output)


def export_assets(client, reader, source, arns, output, timeout, interval, *, job_id=None, backup=False, opener=open_bundle_url):
    if job_id is None:
        job_id = "qsm-export-" + uuid.uuid4().hex
        print(f"Export job {job_id}", flush=True)
        client.start_asset_bundle_export_job(
            AwsAccountId=source.account_id,
            AssetBundleExportJobId=job_id,
            ResourceArns=arns,
            IncludeAllDependencies=not backup,
            IncludePermissions=backup,
            ExportFormat="QUICKSIGHT_JSON",
        )
    result = wait_for_job(
        lambda: reader.describe_asset_bundle_export_job(
            AwsAccountId=source.account_id, AssetBundleExportJobId=job_id
        ),
        job_id, timeout, interval,
    )
    if (set(result.get("ResourceArns", ())) != set(arns)
            or result.get("IncludeAllDependencies") != (not backup)
            or result.get("IncludePermissions", False) != backup
            or result.get("ExportFormat") != "QUICKSIGHT_JSON"):
        raise MigrationError(f"export job {job_id} does not match the requested asset export")
    download_bundle(result.get("DownloadUrl"), output, backup=backup, opener=opener)


def live_permissions(client, target, kind, stem, operation, asset_id):
    request = {"AwsAccountId": target.account_id, f"{stem}Id": asset_id}
    grants = {"Permissions": set(), "LinkSharingConfiguration": set()}
    while True:
        response = getattr(client, operation)(**request)
        arn_key = "Arn" if kind == "folder" else f"{stem}Arn"
        if resource_id(response[arn_key], kind, target) != asset_id:
            raise MigrationError(f"AWS returned unexpected permissions for {kind} {asset_id}")
        for scope, actual in grants.items():
            parent = response.get(scope, {}) if scope == "LinkSharingConfiguration" else response
            actual.update((grant["Principal"], action)
                          for grant in parent.get("Permissions", []) for action in grant["Actions"])
        if not response.get("NextToken"):
            return grants
        request["NextToken"] = response["NextToken"]
