"""Run the installed console command over TLS against isolated AWS-shaped endpoints."""

import base64
import hashlib
import hmac
import io
import json
import os
import re
import shutil
import ssl
import stat
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit
from zipfile import ZipFile

from quicksight_migration.model import plan_digest
from test_migration import DEV, KEY, PROD, REGION, SOURCE, TARGET, TRUSTED_KEY, arn, fixture_assets


SOURCE_KEY = "QSLOCALTESTSOURCE"
TARGET_KEY = "QSLOCALTESTTARGET"
QA_KEY = "QSLOCALTESTQA"
APPROVER_KEY = "QSLOCALTESTAPPROVER"
APPROVER = "777788889999"
STAGING_BUCKET = "destination-staging"
QA_APPROVAL_KEY = TRUSTED_KEY[:-1] + "9"
VIEWER_ACTIONS = ["quicksight:DescribeDashboard", "quicksight:ListDashboardVersions", "quicksight:QueryDashboard"]
ANALYSIS_AUTHOR_ACTIONS = ["quicksight:" + action for action in (
    "DescribeAnalysis", "QueryAnalysis", "UpdateAnalysis", "DeleteAnalysis", "RestoreAnalysis",
    "DescribeAnalysisPermissions", "UpdateAnalysisPermissions")]
SANDBOX_RESOURCES = {
    "analyses": ("Analyses", "Analysis", "analysis", {"operations"}),
    "themes": ("Themes", "Theme", "theme", {"brand"}),
    "dashboards": ("Dashboards", "Dashboard", "dashboard", {"operations"}),
    "data-sets": ("DataSets", "DataSet", "dataset", {"sales", "base"}),
    "data-sources": ("DataSources", "DataSource", "datasource", {"sales"}),
}


def dashboard_access(asset, group, account=TARGET):
    return {"Dashboards": [{
        "DashboardIds": [asset],
        "Permissions": {
            "Principals": [arn("group", f"default/{group}", account)],
            "Actions": VIEWER_ACTIONS,
        },
    }]}


def openssl_path():
    command = shutil.which("openssl")
    if not command and os.name == "nt" and shutil.which("git"):
        candidate = Path(shutil.which("git")).resolve().parents[1] / "usr" / "bin" / "openssl.exe"
        if candidate.is_file():
            command = str(candidate)
    if not command:
        raise RuntimeError("TLS integration tests require OpenSSL")
    return command


class Sandbox(ThreadingHTTPServer):
    def __init__(self, certificate, key):
        super().__init__(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate, key)
        self.socket = context.wrap_socket(self.socket, server_side=True)
        self.endpoint = f"https://127.0.0.1:{self.server_port}"
        self.bundle = b""
        self.backup_bundle = b""
        self.preexisting = {}
        self.backup_failure = False
        self.publish_during_backup = False
        self.exports = {}
        self.imports = {}
        self.ingestions = {}
        self.ingestion_status = "COMPLETED"
        self.import_modes = {"base": "SPICE", "sales": "DIRECT_QUERY"}
        self.objects = {}
        self.operations = []
        self.doctor_requests = None
        self.simulation_decision = "allowed"
        self.outcomes = ["SUCCESSFUL"]
        self.import_error = None
        self.import_conflict_after_start = False
        self.lost_start_response = False
        self.drift = None
        self.download_error = False
        self.download_redirect = None
        self.source_account = SOURCE
        self.permission_drift = False
        self.preexisting_dashboard_grants = {}
        self.restored_dashboard_grants = {}
        self.analysis_grants = []
        self.throttled_reads = 0
        self.deploy_prefixes = {TARGET_KEY: ""}
        self.approval_keys = {TRUSTED_KEY: TARGET_KEY}

    def calls(self, name):
        return [payload for operation, payload in self.operations if operation == name]


class Handler(BaseHTTPRequestHandler):
    def parse_request(self):
        valid = super().parse_request()
        if valid and self.server.doctor_requests is not None:
            self.server.doctor_requests.append((self.command, urlsplit(self.path).path))
        return valid

    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        pass

    def respond(self, body, status=200, headers=None):
        if isinstance(body, dict):
            body = json.dumps(body).encode()
            headers = {"Content-Type": "application/json", **(headers or {})}
        self.send_response(status)
        for key, value in (headers or {}).items():
            self.send_header(key, str(value))
        if self.command != "HEAD":
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def error(self, kind, status):
        self.respond({"Message": kind}, status, {"x-amzn-errortype": kind})

    def read_body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", "0")))

    def role_key(self):
        match = re.search(r"Credential=([^/]+)/", self.headers.get("Authorization", ""))
        return match[1] if match else None

    def identity(self):
        accounts = {SOURCE_KEY: self.server.source_account, TARGET_KEY: TARGET, QA_KEY: TARGET, APPROVER_KEY: APPROVER}
        return accounts.get(self.role_key())

    def kms(self, operation, payload):
        key_id = payload.get("KeyId")
        if key_id not in self.server.approval_keys or payload.get("SigningAlgorithm") != "ML_DSA_SHAKE_256":
            return self.kms_error("ValidationException")
        if payload.get("MessageType") != "RAW":
            return self.kms_error("ValidationException")
        message = base64.b64decode(payload["Message"], validate=True)
        # Deterministic stand-in for KMS. Real signature algorithm tests use OpenSSL.
        signature = (hmac.digest(b"wire test only", message, "sha256") * 104)[:3309]
        response = {"KeyId": key_id, "SigningAlgorithm": "ML_DSA_SHAKE_256"}
        if operation == "TrentService.Sign" and self.role_key() == APPROVER_KEY:
            self.server.operations.append(("kms-sign", json.loads(message)))
            return self.respond({**response, "Signature": base64.b64encode(signature).decode("ascii")})
        if operation == "TrentService.Verify" and self.role_key() == self.server.approval_keys[key_id]:
            self.server.operations.append(("kms-verify", json.loads(message)))
            submitted = base64.b64decode(payload["Signature"], validate=True)
            if not hmac.compare_digest(signature, submitted):
                return self.kms_error("KMSInvalidSignatureException")
            return self.respond({**response, "SignatureValid": True})
        return self.kms_error("AccessDeniedException")

    def kms_error(self, kind):
        self.respond({"__type": f"com.amazonaws.kms#{kind}", "message": kind}, 400)

    def do_POST(self):
        path = urlsplit(self.path).path
        account = self.identity()
        operation = self.headers.get("X-Amz-Target", "")
        if path == "/" and operation.startswith("TrentService."):
            return self.kms(operation, json.loads(self.read_body()))
        if path == "/" and account:
            body = self.read_body()
            if b"Action=SimulatePrincipalPolicy" in body:
                args = parse_qs(body.decode())
                self.server.operations.append(("simulate", args))
                if self.server.simulation_decision is None:
                    return self.respond(b"<ErrorResponse><Error><Code>AccessDenied</Code></Error></ErrorResponse>",
                                        403, {"Content-Type": "text/xml"})
                rows = "".join(f"<member><EvalActionName>{v[0]}</EvalActionName>"
                               f"<EvalResourceName>{args['ResourceArns.member.1'][0]}</EvalResourceName>"
                               f"<EvalDecision>{self.server.simulation_decision}</EvalDecision></member>"
                               for k, v in args.items() if k.startswith("ActionNames.member."))
                return self.respond(('<SimulatePrincipalPolicyResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/">'
                                     "<SimulatePrincipalPolicyResult><EvaluationResults>" + rows +
                                     "</EvaluationResults></SimulatePrincipalPolicyResult></SimulatePrincipalPolicyResponse>"
                                     ).encode(), headers={"Content-Type": "text/xml"})
            if b"Action=GetCallerIdentity" not in body:
                return self.error("InvalidAction", 400)
            self.server.operations.append(("identity", account))
            return self.respond((
                '<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">'
                "<GetCallerIdentityResult>"
                f"<Account>{account}</Account><Arn>arn:aws:iam::{account}:user/test</Arn>"
                "<UserId>TEST</UserId></GetCallerIdentityResult></GetCallerIdentityResponse>"
            ).encode(), headers={"Content-Type": "text/xml"})
        payload = json.loads(self.read_body())
        if path == f"/accounts/{TARGET}/asset-bundle-export-jobs/export" and self.role_key() == TARGET_KEY:
            self.server.operations.append(("backup-export", payload))
            if self.server.publish_during_backup:
                self.server.preexisting["dashboards", "operations"]["Dashboard"]["Version"]["VersionNumber"] += 1
            if self.server.backup_failure:
                return self.error("AccessDeniedException", 403)
            self.server.exports[payload["AssetBundleExportJobId"]] = payload
            return self.respond({})
        if path == f"/accounts/{self.server.source_account}/asset-bundle-export-jobs/export" and self.role_key() == SOURCE_KEY:
            self.server.operations.append(("export", payload))
            self.server.exports[payload["AssetBundleExportJobId"]] = payload
            return self.respond({})
        if (path == f"/accounts/{TARGET}/asset-bundle-import-jobs/import"
                and self.role_key() in self.server.deploy_prefixes):
            required_prefix = self.server.deploy_prefixes[self.role_key()]
            prefix = payload["OverrideParameters"].get("ResourceIdOverrideConfiguration", {}).get("PrefixForAllResources")
            if required_prefix and prefix != required_prefix:
                return self.error("AccessDeniedException", 403)
            self.server.operations.append(("import", payload))
            if self.server.import_error:
                return self.error(*self.server.import_error)
            source = payload["AssetBundleImportSource"]
            body = base64.b64decode(source["Body"]) if "Body" in source else self.server.objects[
                urlsplit(source["S3Uri"]).path.lstrip("/")
            ]
            if body not in (self.server.bundle, self.server.backup_bundle) or payload["FailureAction"] != "ROLLBACK":
                return self.error("InvalidParameterValueException", 400)
            job = payload.copy()
            if body == self.server.backup_bundle or any("S3Parameters" not in item["DataSourceParameters"]
                                                      for item in payload["OverrideParameters"].get("DataSources", [])):
                with ZipFile(io.BytesIO(body)) as archive:
                    if "dataset/base.json" in archive.namelist():
                        job["testPhysicalTables"] = json.loads(archive.read("dataset/base.json"))["physicalTableMap"]
                    job["sourceTypes"] = {name[11:-5]: json.loads(archive.read(name))["type"]
                                          for name in archive.namelist() if name.startswith("datasource/")}
            self.server.imports[payload["AssetBundleImportJobId"]] = job
            if self.server.import_conflict_after_start:
                return self.error("ResourceExistsException", 409)
            if self.server.lost_start_response:
                return self.error("InternalFailureException", 500)
            return self.respond({})
        return self.error("AccessDeniedException", 403)

    def do_PUT(self):
        path = urlsplit(self.path).path
        ingestion = re.fullmatch(rf"/accounts/{TARGET}/data-sets/([^/]+)/ingestions/([^/]+)", path)
        if ingestion and self.role_key() == TARGET_KEY:
            key = ingestion.groups()
            self.server.operations.append(("create-ingestion", key))
            if key in self.server.ingestions:
                return self.error("ResourceExistsException", 409)
            if json.loads(self.read_body()) != {"IngestionType": "FULL_REFRESH"}:
                return self.error("InvalidParameterValueException", 400)
            self.server.ingestions[key] = {
                "IngestionId": key[1], "CreatedTime": 1, "Arn": arn("dataset", f"{key[0]}/ingestion/{key[1]}", TARGET)
            }
            return self.respond({"IngestionId": key[1], "IngestionStatus": "INITIALIZED"}, 201)
        if self.role_key() != TARGET_KEY or not path.startswith(f"/{STAGING_BUCKET}/qs-migrate/"):
            return self.error("AccessDenied", 403)
        if self.headers.get("x-amz-expected-bucket-owner") != TARGET or self.headers.get("If-None-Match") != "*":
            return self.error("InvalidRequest", 400)
        key = path.removeprefix(f"/{STAGING_BUCKET}/")
        self.server.operations.append(("stage", key))
        body = self.read_body()
        if key in self.server.objects:
            return self.respond(
                b"<Error><Code>PreconditionFailed</Code><Message>exists</Message></Error>", 412
            )
        expected = base64.b64encode(hashlib.sha256(body).digest()).decode()
        if self.headers.get("x-amz-checksum-sha256") != expected:
            return self.error("BadDigest", 400)
        self.server.objects[key] = body
        return self.respond(b"")

    def do_HEAD(self):
        key = urlsplit(self.path).path.removeprefix(f"/{STAGING_BUCKET}/")
        if self.role_key() != TARGET_KEY or key not in self.server.objects:
            return self.respond(b"", 404)
        self.server.operations.append(("stage-head", key))
        body = self.server.objects[key]
        self.respond(b"", headers={
            "Content-Length": len(body),
            "x-amz-checksum-sha256": base64.b64encode(hashlib.sha256(body).digest()).decode(),
        })

    def read_permissions(self, resource, asset_id, job):
        group, stem, kind, _ = SANDBOX_RESOURCES[resource]
        result = {f"{stem}Arn": arn(kind, asset_id, TARGET), "Permissions": []}
        for rule in job.get("OverridePermissions", {}).get(group, []):
            ids = rule[f"{stem}Ids"]
            if ids != ["*"] and asset_id not in ids:
                continue
            if "Permissions" in rule:
                grant = rule["Permissions"]
                result["Permissions"].extend(
                    {"Principal": principal, "Actions": grant["Actions"]} for principal in grant["Principals"]
                )
            if "LinkSharingConfiguration" in rule:
                grant = rule["LinkSharingConfiguration"].get("Permissions", {})
                result["LinkSharingConfiguration"] = {"Permissions": [
                    {"Principal": principal, "Actions": grant["Actions"]}
                    for principal in grant.get("Principals", [])
                ]}
        if resource == "analyses" and (not job or "OverridePermissions" not in job):
            result["Permissions"] = self.server.analysis_grants
        if resource == "analyses" and self.server.drift == "analysis-grants":
            result["Permissions"] = []
        if resource == "dashboards":
            result.update(self.server.restored_dashboard_grants if self.server.imports
                          else self.server.preexisting_dashboard_grants)
        if self.server.permission_drift and resource == "dashboards":
            result["Permissions"].append({
                "Principal": arn("group", "default/unreviewed", TARGET), "Actions": ["quicksight:QueryDashboard"],
            })
        self.server.operations.append((f"{resource}-permissions", asset_id))
        return self.respond(result)

    def do_GET(self):
        path = urlsplit(self.path).path
        if self.identity() and path in {f"/accounts/{self.identity()}/{resource}" for resource in
                                        ("settings", "namespaces/default", "data-sources")}:
            self.server.operations.append(("doctor-probe", path))
            return self.respond({})
        if path == "/backup.qs":
            return self.respond(self.server.backup_bundle, headers={"Content-Type": "application/zip"})
        if path.startswith(f"/accounts/{TARGET}/asset-bundle-export-jobs/") and self.role_key() == TARGET_KEY:
            job = self.server.exports[path.rsplit("/", 1)[-1]]
            return self.respond({**job, "JobStatus": "SUCCESSFUL", "DownloadUrl": self.server.endpoint + "/backup.qs"})
        if path == "/download.qs":
            self.server.operations.append(("download", None))
            if self.server.download_error:
                return self.error("ExpiredToken", 403)
            if self.server.download_redirect:
                return self.respond(b"", 302, {"Location": self.server.download_redirect})
            return self.respond(self.server.bundle, headers={"Content-Type": "application/zip"})
        if (path.startswith(f"/accounts/{self.server.source_account}/asset-bundle-export-jobs/")
                and self.role_key() == SOURCE_KEY):
            job = self.server.exports.get(path.rsplit("/", 1)[-1])
            if job is None:
                return self.error("ResourceNotFoundException", 404)
            return self.respond({**job, "JobStatus": "SUCCESSFUL", "DownloadUrl": self.server.endpoint + "/download.qs"})
        if not path.startswith(f"/accounts/{TARGET}/") or self.role_key() not in self.server.deploy_prefixes:
            return self.error("AccessDeniedException", 403)
        if self.server.throttled_reads:
            self.server.throttled_reads -= 1
            self.server.operations.append(("throttled", path))
            return self.error("ThrottlingException", 429)
        resource, _, asset_id = path.removeprefix(f"/accounts/{TARGET}/").partition("/")
        required_prefix = self.server.deploy_prefixes[self.role_key()]
        if resource == "asset-bundle-import-jobs":
            self.server.operations.append(("describe-import-job", asset_id))
            job = self.server.imports.get(asset_id)
            if job is None:
                return self.error("ResourceNotFoundException", 404)
            prefix = job["OverrideParameters"].get("ResourceIdOverrideConfiguration", {}).get("PrefixForAllResources")
            if required_prefix and prefix != required_prefix:
                return self.error("AccessDeniedException", 403)
            status = self.server.outcomes[0]
            if len(self.server.outcomes) > 1:
                self.server.outcomes.pop(0)
            return self.respond({"JobStatus": status})
        asset_id, _, suffix = asset_id.partition("/")
        if resource == "data-sets" and suffix.startswith("ingestions/"):
            key = (asset_id, suffix.split("/", 1)[1])
            self.server.operations.append(("describe-ingestion", key))
            if key not in self.server.ingestions:
                return self.error("ResourceNotFoundException", 404)
            result = dict(self.server.ingestions[key], IngestionStatus=self.server.ingestion_status)
            result["RowInfo"] = {"RowsIngested": 73, "RowsDropped": 2, "TotalRowsInDataset": 73}
            if result["IngestionStatus"] == "FAILED":
                result["ErrorInfo"] = {"Type": "DATA_SOURCE_FAILURE", "Message": "Source read failed"}
            return self.respond({"Ingestion": result})
        if required_prefix and not asset_id.startswith(required_prefix):
            return self.error("AccessDeniedException", 403)
        if resource not in SANDBOX_RESOURCES:
            return self.error("ResourceNotFoundException", 404)
        if not self.server.imports and (resource, asset_id) in self.server.preexisting:
            if suffix == "permissions":
                return self.read_permissions(resource, asset_id, {})
            return self.respond(self.server.preexisting[resource, asset_id])
        for job in reversed(self.server.imports.values()):
            latest = job["OverrideParameters"]
            prefix = latest.get("ResourceIdOverrideConfiguration", {}).get("PrefixForAllResources", "")
            connections = {item["DataSourceId"]: item["DataSourceParameters"] for item in latest.get("DataSources", [])}
            ids = connections if resource == "data-sources" else {prefix + name for name in SANDBOX_RESOURCES[resource][3]}
            if asset_id in ids:
                break
        else:
            return self.error("ResourceNotFoundException", 404)
        if suffix == "permissions":
            return self.read_permissions(resource, asset_id, job)
        self.server.operations.append((resource, asset_id))
        if resource == "analyses":
            source = {"Arn": arn("analysis", asset_id, TARGET), "Status": "UPDATE_SUCCESSFUL",
                      "DataSetArns": [arn("dataset", prefix + "sales", TARGET)]}
            if self.server.backup_bundle:
                source["ThemeArn"] = arn("theme", "brand" if self.server.drift != "analysis-theme" else "other", TARGET)
            if self.server.drift == "analysis-dataset":
                source["DataSetArns"] = [arn("dataset", prefix + "base", TARGET)]
            if self.server.drift == "analysis-errors":
                source["Errors"] = [{"Type": "DATA_SET_NOT_FOUND", "Message": "missing dataset"}]
            return self.respond({"Analysis": source})
        if resource == "themes":
            return self.respond({"Theme": {"Arn": arn("theme", asset_id, TARGET)}})
        if resource == "dashboards":
            dataset_account = SOURCE if self.server.drift == "foreign" else TARGET
            version = {
                "Status": "UPDATE_FAILED" if self.server.drift == "dashboard" else "UPDATE_SUCCESSFUL",
                "DataSetArns": [arn("dataset", prefix + "sales", dataset_account)],
            }
            return self.respond({"Dashboard": {"Arn": arn("dashboard", asset_id, TARGET), "Version": version}})
        if resource == "data-sets":
            data = {"Arn": arn("dataset", asset_id, TARGET),
                    "ImportMode": self.server.import_modes.get(asset_id.removeprefix(prefix))}
            if asset_id == prefix + "sales":
                data["LogicalTableMap"] = {"child": {"Source": {"DataSetArn": arn("dataset", prefix + "base", TARGET)}}}
            elif self.server.drift != "missing-path":
                physical = {}
                for source_id, params in connections.items():
                    if "S3Parameters" in params:
                        physical[source_id] = {"S3Source": {"DataSourceArn": arn("datasource", source_id, TARGET)}}
                if "testPhysicalTables" in job:
                    for table_id, entry in job["testPhysicalTables"].items():
                        for kind in ("relationalTable", "customSql"):
                            if kind not in entry:
                                continue
                            table = {k[0].upper() + k[1:]: v for k, v in entry[kind].items()}
                            source_id = prefix + table["DataSourceArn"].rsplit("/", 1)[1]
                            table["DataSourceArn"] = arn("datasource", source_id, TARGET)
                            if kind == "customSql" and self.server.drift == "sql":
                                table["SqlQuery"] += " "
                            if kind == "relationalTable" and self.server.drift in ("schema", "table", "catalog"):
                                field = {"schema": "Schema", "table": "Name", "catalog": "Catalog"}[self.server.drift]
                                table[field] = "unexpected"
                            physical[table_id] = {kind[0].upper() + kind[1:]: table}
                data["PhysicalTableMap"] = physical
            return self.respond({"DataSet": data})
        if resource == "data-sources":
            if "AthenaParameters" in connections[asset_id]:
                if self.server.drift == "source-type":
                    return self.respond({"DataSource": {
                        "Arn": arn("datasource", asset_id, TARGET), "Type": "S3", "Status": "CREATION_SUCCESSFUL",
                        "DataSourceParameters": {"S3Parameters": {"ManifestFileLocation": {"Bucket": DEV, "Key": KEY}}},
                    }})
                athena = connections[asset_id]["AthenaParameters"].copy()
                if self.server.drift == "work-group":
                    athena["WorkGroup"] = "old-group"
                if self.server.drift == "data-role":
                    athena.pop("RoleArn", None)
                return self.respond({"DataSource": {
                    "Arn": arn("datasource", asset_id, TARGET),
                    "Type": "ATHENA",
                    "Status": "CREATION_SUCCESSFUL",
                    "DataSourceParameters": {"AthenaParameters": athena},
                }})
            if "S3Parameters" not in connections[asset_id]:
                entry = next(e for e in latest["DataSources"] if e["DataSourceId"] == asset_id)
                result = {"Arn": arn("datasource", asset_id, TARGET), "Status": "UPDATE_SUCCESSFUL",
                          "Type": job["sourceTypes"][asset_id.removeprefix(prefix)],
                          "DataSourceParameters": json.loads(json.dumps(connections[asset_id])),
                          "SecretArn": entry["Credentials"]["SecretArn"]}
                if "VpcConnectionProperties" in entry:
                    result["VpcConnectionProperties"] = entry["VpcConnectionProperties"]
                params = next(iter(result["DataSourceParameters"].values()))
                if self.server.drift in ("Host", "Database") and self.server.drift in params:
                    params[self.server.drift] = "wrong"
                if self.server.drift == "FederatedCatalog" and "RedshiftParameters" in connections[asset_id]:
                    params["FederatedCatalog"] = "other@warehouse"
                if self.server.drift in ("ClusterId", "InstanceId", "Port") and self.server.drift in params:
                    params[self.server.drift] = 1 if self.server.drift == "Port" else "other"
                if self.server.drift == "SecretArn":
                    result["SecretArn"] += "-other"
                if self.server.drift == "VpcConnectionArn":
                    result.pop("VpcConnectionProperties", None)
                return self.respond({"DataSource": result})
            params = connections[asset_id]["S3Parameters"]
            entry = next(e for e in latest["DataSources"] if e["DataSourceId"] == asset_id)
            credentials = entry.get("Credentials", {}).copy()
            if self.server.drift == "wrong-s3-secret":
                credentials["SecretArn"] += "-other"
            elif self.server.drift == "missing-s3-secret":
                credentials.clear()
            location = params["ManifestFileLocation"].copy()
            if self.server.drift == "restore-manifest":
                location["Bucket"] = PROD
            if self.server.drift == "manifest":
                location["Bucket"] = DEV
            return self.respond({"DataSource": {
                "Arn": arn("datasource", asset_id, TARGET),
                **credentials,
                "Type": "ATHENA" if self.server.drift == "source-type" else "S3",
                "Status": "UPDATE_FAILED" if self.server.drift == "source" else "UPDATE_SUCCESSFUL",
                "DataSourceParameters": {"S3Parameters": {
                    **params, "ManifestFileLocation": location,
                    **({"RoleArn": f"arn:aws:iam::{TARGET}:role/wrong"} if self.server.drift == "data-role" else {}),
                }},
            }})
        return self.error("ResourceNotFoundException", 404)


class WireTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        shared = tempfile.TemporaryDirectory()
        cls.addClassCleanup(shared.cleanup)
        cls.certificate = Path(shared.name) / "localhost.pem"
        cls.key = Path(shared.name) / "localhost.key"
        subprocess.run([
            openssl_path(), "req", "-x509", "-nodes", "-days", "2", "-newkey", "rsa:2048",
            "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
            "-keyout", str(cls.key), "-out", str(cls.certificate),
        ], check=True, capture_output=True, timeout=20)
        cls.executable = shutil.which("qs-migrate")
        if cls.executable is None:
            raise RuntimeError("install the package to run console integration tests")

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.bundle = self.root / "assets.qs"
        self.plan = self.root / "promotion.plan.json"
        self.approval = self.root / "promotion.approval.json"
        self.config = self.root / "config.json"
        credentials = self.root / "credentials"
        credentials.write_text(
            f"[test-source]\naws_access_key_id={SOURCE_KEY}\naws_secret_access_key=local-source-secret\n"
            f"[test-target]\naws_access_key_id={TARGET_KEY}\naws_secret_access_key=local-target-secret\n"
            f"[test-qa]\naws_access_key_id={QA_KEY}\naws_secret_access_key=local-qa-secret\n"
            f"[test-approver]\naws_access_key_id={APPROVER_KEY}\naws_secret_access_key=local-approver-secret\n",
            encoding="ascii",
        )
        aws_config = self.root / "aws-config"
        aws_config.write_text("", encoding="ascii")
        self.settings = {
            "source": {"account_id": SOURCE, "region": REGION, "profile": "test-source"},
            "target": {"account_id": TARGET, "region": REGION, "profile": "test-target"},
            "dashboard_ids": ["operations"],
            "bindings": {"sales": {"manifest": f"s3://{PROD}/{KEY}"}},
        }
        self.server = Sandbox(self.certificate, self.key)
        self.addCleanup(self.server.server_close)
        thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(self.server.shutdown)
        self.env = {
            key: value for key, value in os.environ.items()
            if not key.upper().startswith(("AWS_", "QS_MIGRATE_")) and not key.lower().endswith("_proxy")
        }
        self.env.update({
            "AWS_CONFIG_FILE": str(aws_config),
            "AWS_SHARED_CREDENTIALS_FILE": str(credentials),
            "AWS_ENDPOINT_URL": self.server.endpoint,
            "AWS_CA_BUNDLE": str(self.certificate),
            "AWS_EC2_METADATA_DISABLED": "true",
            "SSL_CERT_FILE": str(self.certificate),
            "NO_PROXY": "127.0.0.1",
        })

    def prepare(self, *, assets=None):
        self.config.write_text(json.dumps(self.settings), encoding="utf-8")
        fixture = self.root / "fixture.qs"
        with ZipFile(fixture, "w") as archive:
            for path, value in (assets or fixture_assets()).items():
                archive.writestr(path + ".json", json.dumps(value))
        self.server.bundle = fixture.read_bytes()

    def run_cli(self, verb, *args, fail=None, code=None):
        result = subprocess.run(
            [self.executable, verb, *(str(arg) for arg in args)], cwd=self.root, env=self.env,
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(result.returncode, int(fail is not None) if code is None else code, result.stdout + result.stderr)
        if fail:
            self.assertIn(fail, result.stderr)
        return result

    def export(self, *args, fail=None):
        return self.run_cli("export", "--config", self.config, "--output", self.bundle,
                            "--timeout", 3, "--poll-interval", 1, *args, fail=fail)

    def plan_bundle(self, fail=None, *, offline=True):
        return self.run_cli("plan", "--config", self.config, "--bundle", self.bundle,
                            "--output", self.plan, *(["--offline"] if offline else []), fail=fail)

    def sign(self, profile="test-approver", fail=None, *, key=TRUSTED_KEY):
        return self.run_cli(
            "sign", "--plan", self.plan, "--bundle", self.bundle, "--key-arn", key,
            "--signer-profile", profile, "--output", self.approval, fail=fail,
        )

    def apply(self, *args, fail=None, key=TRUSTED_KEY):
        return self.run_cli("apply", "--plan", self.plan, "--bundle", self.bundle,
                            "--approval", self.approval, "--trusted-key-arn", key,
                            "--timeout", 3, "--poll-interval", 1, *args, fail=fail)

    def generate_plan(self):
        self.bundle.write_bytes(self.server.bundle)
        self.plan_bundle()
        self.sign()

    def prepare_partial_backup(self, *, dashboard=None):
        self.prepare()
        self.generate_plan()
        assets = fixture_assets(TARGET)
        assets["dashboard/operations"].update(dashboard or {})
        if dashboard:
            def grants(scope):
                return [{"Principal": g["principal"], "Actions": g["actions"]} for g in scope["permissions"]]
            self.server.preexisting_dashboard_grants = {
                "Permissions": grants(dashboard),
                "LinkSharingConfiguration": {"Permissions": grants(dashboard["linkSharingConfiguration"])},
            }
        self.server.preexisting = {
            ("dashboards", "operations"): {"Dashboard": {"Arn": arn("dashboard", "operations", TARGET),
                                                        "Version": {"VersionNumber": 7}}},
            ("data-sources", "sales"): {"DataSource": {"Arn": arn("datasource", "sales", TARGET)}},
        }
        buffer = io.BytesIO()
        with ZipFile(buffer, "w") as archive:
            for name in ("dashboard/operations", "datasource/sales"):
                archive.writestr(name + ".json", json.dumps(assets[name]))
        self.server.backup_bundle = buffer.getvalue()
        return self.root / "snapshots"

    def test_analysis_only_promotion_and_partial_restore_with_theme(self):
        del self.settings["dashboard_ids"]
        self.settings["analysis_ids"] = ["operations"]
        self.settings["override_permissions"] = {"Analyses": [{"AnalysisIds": ["operations"], "Permissions": {
            "Principals": [arn("group", "default/authors", TARGET)], "Actions": ANALYSIS_AUTHOR_ACTIONS}}]}
        assets = fixture_assets()
        definition = assets.pop("dashboard/operations")["definition"]
        assets["analysis/operations"] = {"analysisId": "operations", "definition": definition}
        assets["theme/brand"] = {"themeId": "brand"}
        self.prepare(assets=assets)
        self.export()
        export, = self.server.calls("export")
        self.assertEqual(export["ResourceArns"], [arn("analysis", "operations")])
        self.assertTrue(export["IncludeAllDependencies"])
        output = self.plan_bundle().stdout
        self.assertIn("analysis/operations -> sales -> base -> sales", output)
        self.assertIn("Theme: theme/brand.json", output)
        plan = json.loads(self.plan.read_text())
        self.assertEqual(set(plan["expected_bindings"]), {"analysis/operations"})
        self.assertIn("theme/brand.json", plan["planned_assets"])
        self.sign()

        self.server.preexisting = {("analyses", "operations"): {"Analysis": {"Arn": arn("analysis", "operations", TARGET),
                                   "ThemeArn": arn("theme", "brand", TARGET), "DataSetArns": [arn("dataset", "sales", TARGET)], "LastUpdatedTime": 10}},
                                   ("themes", "brand"): {"Theme": {"Arn": arn("theme", "brand", TARGET)}}}
        preview = self.run_cli("diff", "--plan", self.plan).stdout
        self.assertIn("REPLACE analysis/operations", preview)
        self.assertIn("REPLACE theme/brand", preview)
        original_author = arn("group", "default/original-authors", TARGET)
        archived_grants = [{"principal": original_author, "actions": ANALYSIS_AUTHOR_ACTIONS}]
        buffer = io.BytesIO()
        with ZipFile(buffer, "w") as archive:
            archive.writestr("analysis/operations.json", json.dumps({"analysisId": "operations", "permissions": archived_grants, "themeArn": arn("theme", "brand", TARGET), "definition":
                             fixture_assets(TARGET)["dashboard/operations"]["definition"]}))
            archive.writestr("theme/brand.json", json.dumps(assets["theme/brand"]))
        self.server.backup_bundle = buffer.getvalue()
        snapshots = self.root / "snapshots"
        live_analysis = self.server.preexisting["analyses", "operations"]["Analysis"]
        live_analysis["TopicArns"] = [arn("topic", "unarchived", TARGET)]
        self.apply("--backup", snapshots, fail="theme or topics differ from backup")
        del live_analysis["TopicArns"]
        self.apply("--backup", snapshots, fail="missing restored grant")
        self.assertFalse(self.server.calls("import"))
        self.assertFalse(list(snapshots.glob("*.qs")))
        self.server.analysis_grants = [{"Principal": original_author, "Actions": ANALYSIS_AUTHOR_ACTIONS}]
        self.server.import_error = ("AccessDeniedException", 403)
        self.apply("--backup", snapshots, fail="AccessDeniedException")
        self.server.import_error = None
        analysis = self.server.preexisting["analyses", "operations"]["Analysis"]
        analysis["LastUpdatedTime"] = 11
        imports = len(self.server.calls("import"))
        self.apply("--backup", snapshots, fail="target analysis differs from its backup")
        self.assertEqual(len(self.server.calls("import")), imports)
        analysis["LastUpdatedTime"] = 10
        self.assertIn("Verified 1 S3 manifest binding", self.apply("--backup", snapshots).stdout)
        backup = self.server.calls("backup-export")[-1]
        self.assertEqual(set(backup["ResourceArns"]), {arn("analysis", "operations", TARGET), arn("theme", "brand", TARGET)})
        self.assertTrue(self.server.calls("analyses-permissions"))
        self.assertFalse(self.server.calls("dashboards"))
        self.server.drift = "analysis-errors"
        self.run_cli("verify", "--plan", self.plan, fail="analysis is not healthy")
        self.server.drift = "analysis-grants"
        self.run_cli("verify", "--plan", self.plan, fail="missing")
        self.server.drift = None

        self.bundle, = snapshots.glob("*.qs")
        self.plan = self.root / "restore.json"
        self.approval = self.root / "restore.approval"
        self.run_cli("restore-plan", "--backup", self.bundle, "--config", self.config, "--output", self.plan)
        self.assertEqual(json.loads(self.plan.read_text())["restore"]["analysis_datasets"], {"operations": ["sales"]})
        self.sign()
        self.assertIn("Verified 2 restored asset(s)", self.apply().stdout)
        self.server.drift = "analysis-errors"
        self.run_cli("verify", "--plan", self.plan, fail="restored analysis is unhealthy")
        self.server.drift = "analysis-theme"
        self.run_cli("verify", "--plan", self.plan, fail="theme or topics differ")
        self.server.drift = "analysis-grants"
        self.run_cli("verify", "--plan", self.plan, "--allow-extra-grants", fail="missing restored grant")

    def test_analysis_and_dashboard_can_share_id_and_prefixed_dataset(self):
        self.settings.update(analysis_ids=["operations"], prefix="prod-")
        assets = fixture_assets()
        assets["analysis/operations"] = {"definition": assets["dashboard/operations"]["definition"]}
        self.prepare(assets=assets)
        self.export()
        export, = self.server.calls("export")
        self.assertEqual(export["ResourceArns"], [arn("dashboard", "operations"), arn("analysis", "operations")])
        output = self.plan_bundle().stdout
        for key in ("prod-operations", "analysis/prod-operations"):
            self.assertIn(key + " -> prod-sales -> prod-base -> prod-sales", output)
        self.sign()
        self.assertIn("Verified 2 S3 manifest binding(s)", self.apply().stdout)
        self.assertEqual(self.server.calls("data-sets"), ["prod-sales", "prod-base"])
        self.assertEqual(self.server.calls("analyses"), ["prod-operations"])
        self.assertEqual(self.server.calls("dashboards"), ["prod-operations"])
        self.server.drift = "analysis-dataset"
        self.run_cli("verify", "--plan", self.plan, fail="analysis prod-operations: unexpected binding")

    def test_backup_exports_replacements_before_import_and_signed_restore(self):
        directory = self.prepare_partial_backup()
        result = self.apply("--backup", directory)
        plan_id = json.loads(self.plan.read_text())["plan_id"]
        archive = directory / (plan_id + ".backup.qs")
        metadata = json.loads(archive.with_suffix(".json").read_text())
        self.assertEqual(archive.read_bytes(), self.server.backup_bundle)
        self.assertIn(metadata["bundle_sha256"], result.stdout)
        self.assertEqual(metadata["dashboard_versions"], {"dashboard/operations": 7})
        request, = self.server.calls("backup-export")
        self.assertEqual(set(request["ResourceArns"]), {arn("dashboard", "operations", TARGET),
                                                       arn("datasource", "sales", TARGET)})
        self.assertFalse(request["IncludeAllDependencies"])
        self.assertTrue(request["IncludePermissions"])
        operations = [name for name, _ in self.server.operations]
        self.assertLess(operations.index("backup-export"), operations.index("import"))
        self.bundle = archive
        self.approval = self.root / "restore.approval"
        self.plan = self.root / "restore.plan"
        result = self.run_cli("restore-plan", "--backup", archive, "--config", self.config, "--output", self.plan)
        self.assertIn("left in place: dataset/base", result.stdout)
        self.assertIn("Approval: signed", result.stdout)
        self.sign()
        self.apply()
        self.assertIn("Verified 2 restored asset(s)", self.run_cli("verify", "--plan", self.plan).stdout)
        params = self.server.calls("import")[-1]["OverrideParameters"]
        self.assertNotIn("ResourceIdOverrideConfiguration", params)
        self.assertEqual(params["DataSources"][0]["DataSourceParameters"]["S3Parameters"]
                         ["ManifestFileLocation"]["Bucket"], DEV)

    def test_backup_rejects_unexported_dashboard_link_grants(self):
        directory = self.prepare_partial_backup()
        self.server.preexisting_dashboard_grants["LinkSharingConfiguration"] = {"Permissions": [{
            "Principal": arn("group", "default/users", TARGET), "Actions": ["quicksight:QueryDashboard"],
        }]}
        self.apply("--backup", directory, fail="link_sharing: extra grant not in backup")
        self.assertFalse(self.server.calls("import"))
        self.assertFalse(list(directory.glob("*.backup.*")))

    def test_dashboard_published_during_backup_blocks_import(self):
        directory = self.prepare_partial_backup()
        self.server.publish_during_backup = True
        self.apply("--backup", directory, fail="published version changed during backup")
        self.assertFalse(self.server.calls("import"))
        self.assertFalse(list(directory.glob("*.backup.*")))

    def test_required_backup_is_reused_after_refused_import(self):
        directory = self.prepare_partial_backup()
        self.env["QS_MIGRATE_REQUIRE_BACKUP"] = "1"
        self.server.import_error = ("AccessDeniedException", 403)
        self.apply("--backup", directory, fail="AccessDeniedException")
        manifest, = directory.glob("*.json")
        original = json.loads(manifest.read_text())
        self.server.import_error = None
        for change in ({"plan_id": "other"}, {"bundle_sha256": "0"*64}, {"target": self.settings["source"]}):
            manifest.write_text(json.dumps({**original, **change}))
            self.apply("--backup", directory, fail="exists but does not match this plan")
        manifest.write_text(json.dumps(original))
        self.server.preexisting["data-sets", "base"] = {"DataSet": {"Arn": arn("dataset", "base", TARGET)}}
        self.apply("--backup", directory, fail="target changed since the backup")
        del self.server.preexisting["data-sets", "base"]
        version = self.server.preexisting["dashboards", "operations"]["Dashboard"]["Version"]
        version["VersionNumber"] = 8
        self.apply("--backup", directory, fail="target changed since the backup")
        version["VersionNumber"] = 7
        self.server.preexisting_dashboard_grants["Permissions"] = [{
            "Principal": arn("group", "default/users", TARGET), "Actions": ["quicksight:QueryDashboard"],
        }]
        self.apply("--backup", directory, fail="permissions: extra grant not in backup")
        self.server.preexisting_dashboard_grants.clear()
        self.assertEqual(len(self.server.calls("import")), 1)
        result = self.apply("--backup", directory)
        self.assertIn("Reusing backup", result.stdout)
        self.assertRegex(result.stdout, r"sha256 [0-9a-f]{64} \(taken .*\+00:00\)")
        self.assertEqual(len(self.server.calls("backup-export")), 1)
        self.assertEqual(len(self.server.calls("import")), 2)

    def test_restore_reviews_and_verifies_direct_and_link_grants(self):
        principal = arn("group", "default/users", TARGET)
        action = "quicksight:QueryDashboard"
        grant = {"principal": principal, "actions": [action]}
        directory = self.prepare_partial_backup(dashboard={
            "permissions": [grant], "linkSharingConfiguration": {"permissions": [grant]}})
        self.apply("--backup", directory)
        archive, = directory.glob("*.qs")
        plan = self.root / "restore.plan"
        result = self.run_cli("restore-plan", "--backup", archive, "--config", self.config, "--output", plan)
        for line in ("Grants restored from backup:", "datasource/sales: no grants",
                     f"permissions: {principal} {action}", f"link_sharing: {principal} {action}"):
            self.assertIn(line, result.stdout)
        reviewed = json.loads(plan.read_text())
        reviewed["restore"]["permissions"]["dashboard/operations"]["permissions"] = []
        tampered = self.root / "tampered.plan"
        tampered.write_text(json.dumps(reviewed))
        self.run_cli("verify", "--plan", tampered, fail="changed after creation")
        self.bundle, self.plan, self.approval = archive, plan, self.root / "restore.approval"
        self.sign()
        self.server.permission_drift = True
        mixed = self.apply(fail="restore import completed, but verification failed")
        self.assertIn("missing restored grant", mixed.stderr)
        self.assertIn("extra grant not in backup", mixed.stderr)
        self.assertNotIn("--allow-extra-grants", mixed.stderr)
        missing = self.apply("--allow-extra-grants", fail="missing restored grant")
        self.assertIn("restore import completed", missing.stderr)
        live = {"Principal": principal, "Actions": [action]}
        self.server.restored_dashboard_grants = {"Permissions": [live]}
        self.run_cli("verify", "--plan", plan, "--allow-extra-grants", fail="link_sharing: missing restored grant")
        self.server.restored_dashboard_grants["LinkSharingConfiguration"] = {"Permissions": [live]}
        self.server.permission_drift = True
        strict = self.apply(fail="restore import completed, but verification failed")
        self.assertIn(f'qs-migrate verify --plan "{plan}" --allow-extra-grants', strict.stderr)
        allowed = self.apply("--allow-extra-grants")
        self.assertIn("WARNING: dashboard/operations permissions: extra grant not in backup", allowed.stderr)
        self.assertIn("Verified 2 restored asset(s)", allowed.stdout)
        self.run_cli("verify", "--plan", plan, fail="extra grant not in backup")
        self.server.drift = "data-role"  # AWS returns a RoleArn the archived binding did not set.
        result = self.run_cli("verify", "--plan", plan, "--allow-extra-grants")
        self.assertIn("WARNING: dashboard/operations permissions: extra grant not in backup", result.stderr)
        self.server.drift = "restore-manifest"
        self.run_cli("verify", "--plan", plan, "--allow-extra-grants", fail="binding differs from backup")

    def test_forward_apply_and_verify_refuse_extra_grants_before_aws(self):
        self.prepare()
        self.generate_plan()
        self.server.operations.clear()
        message = "--allow-extra-grants applies only to restore plans"
        self.apply("--allow-extra-grants", fail=message)
        self.run_cli("verify", "--plan", self.plan, "--allow-extra-grants", fail=message)
        self.assertFalse(self.server.operations)

    def test_backup_policy_and_empty_target(self):
        self.prepare()
        self.generate_plan()
        self.server.operations.clear()
        self.env["QS_MIGRATE_REQUIRE_BACKUP"] = "invalid"
        self.apply(fail="must be 0 or 1")
        self.env["QS_MIGRATE_REQUIRE_BACKUP"] = "1"
        self.apply(fail="requires --backup")
        self.assertFalse(self.server.operations)
        result = self.apply("--backup", self.root / "snapshots")
        self.assertIn("No existing target assets to back up", result.stdout)
        self.assertFalse(self.server.calls("backup-export"))
        self.assertEqual(len(self.server.calls("import")), 1)

    def test_backup_failure_and_existing_files_prevent_import(self):
        directory = self.prepare_partial_backup()
        self.server.backup_failure = True
        self.apply("--backup", directory, fail="AccessDeniedException")
        self.assertFalse(list(directory.iterdir()))
        plan_id = json.loads(self.plan.read_text())["plan_id"]
        for suffix in ("qs", "json"):
            path = directory / f"{plan_id}.backup.{suffix}"
            path.write_bytes(b"original")
            self.apply("--backup", directory, fail="exists but does not match this plan")
            self.assertEqual(path.read_bytes(), b"original")
            path.unlink()
        self.assertEqual(len(self.server.calls("backup-export")), 1)
        self.assertFalse(self.server.calls("import"))

    def test_restore_rejects_digest_and_target_mismatch(self):
        directory = self.prepare_partial_backup()
        self.apply("--backup", directory)
        archive, = directory.glob("*.qs")
        manifest = archive.with_suffix(".json")
        original = json.loads(manifest.read_text())
        for change, reason in (({"bundle_sha256": "0"*64}, "sha256"),
                               ({"target": self.settings["source"]}, "target differs")):
            manifest.write_text(json.dumps({**original, **change}))
            self.run_cli("restore-plan", "--backup", archive, "--config", self.config,
                         "--output", self.root / "rollback", fail=reason)

    def test_unsigned_plan_with_refresh_schedule_previews_and_applies(self):
        self.settings["approval"] = "none"
        self.settings["prefix"] = "qa-"
        assets = fixture_assets()
        assets["refreshSchedule/nightly"] = {"dataSetId": "base"}
        self.prepare(assets=assets)
        self.bundle.write_bytes(self.server.bundle)

        lines = self.plan_bundle(offline=False).stdout.splitlines()
        self.assertTrue(lines[0].startswith("Plan "))
        self.assertEqual(lines[1], "Approval: none (unsigned apply allowed with the reviewed plan ID)")
        schedule = "CREATE  refreshSchedule/qa-base/qa-nightly"
        self.assertIn(schedule, lines)
        self.assertIn("5 create, 0 replace, 0 unknown", lines[-1])
        self.assertIn(schedule, self.run_cli("diff", "--plan", self.plan).stdout)

        plan = json.loads(self.plan.read_text())
        self.assertEqual(plan["refresh_schedule_datasets"], {"refreshSchedule/nightly.json": "base"})
        result = self.run_cli("apply", "--plan", self.plan, "--bundle", self.bundle,
                              "--unsigned-plan-id", plan["plan_id"])
        self.assertIn("without signed approval", result.stderr)
        self.assertIn("Verified 1 S3 manifest binding", result.stdout)
        self.assertEqual(len(self.server.calls("import")), 1)
        self.assertFalse(self.server.calls("kms-verify"))

    def test_doctor_skips_staging_for_a_verified_inline_bundle(self):
        self.settings.update(approval="none", staging_bucket=STAGING_BUCKET)
        self.prepare()
        self.server.doctor_requests = []
        self.bundle.write_bytes(self.server.bundle)
        self.plan_bundle()
        result = self.run_cli("doctor", "--config", self.config, "--plan", self.plan,
                              "--bundle", self.bundle, "--step", "apply", "--json")
        report = json.loads(result.stdout)
        self.assertEqual(report["summary"], {"apply": "OK"})
        self.assertFalse(any(row["action"].startswith("s3:") for row in report["checks"]))
        self.assertFalse(any("staging" in path for _, path in self.server.doctor_requests))
        self.bundle.write_bytes(b"changed")
        before = list(self.server.operations)
        self.run_cli("doctor", "--config", self.config, "--plan", self.plan, "--bundle", self.bundle,
                     "--step", "apply", fail="bundle changed after planning")
        self.run_cli("doctor", "--config", self.config, "--bundle", self.bundle, fail="--bundle requires --plan")
        self.assertEqual(self.server.operations, before)

    def test_doctor_full_report_only_uses_read_operations(self):
        self.settings["approval"] = "none"
        self.prepare()
        self.server.doctor_requests = []
        result = subprocess.run([self.executable, "doctor", "--config", str(self.config), "--json"],
                                env=self.env, capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 2, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(set(report["summary"]), {"export", "plan", "apply", "verify", "refresh", "backup", "restore"})
        self.assertEqual(set(report["summary"].values()), {"UNKNOWN"})
        self.assertEqual(report["exit_code"], 2)
        self.assertIn("likely allowed", report["notice"])
        self.assertTrue(all(set(row) == {"status", "action", "resource", "step", "detail"} for row in report["checks"]))
        self.assertEqual(set(name for name, _ in self.server.operations), {"identity", "simulate", "doctor-probe"})
        self.assertEqual(set(self.server.calls("identity")), {SOURCE, TARGET})
        posts = [request for request in self.server.doctor_requests if request[0] != "GET"]
        self.assertEqual(posts, [("POST", "/")] * (len(self.server.calls("identity")) + len(self.server.calls("simulate"))))
        self.assertTrue(all(path.endswith(("/settings", "/namespaces/default", "/data-sources"))
                            for method, path in self.server.doctor_requests if method == "GET"))
        self.bundle.write_bytes(self.server.bundle)
        self.plan_bundle()
        exact = json.loads(self.run_cli("doctor", "--config", self.config, "--plan", self.plan,
                                        "--step", "apply", "--json").stdout)
        self.assertEqual(exact["summary"], {"apply": "OK"})
        self.assertEqual(set(name for name, _ in self.server.operations), {"identity", "simulate", "doctor-probe"})
        retry = json.loads(self.run_cli("doctor", "--config", self.config, "--plan", self.plan,
                                        "--step", "apply", "--import-attempt", 2, "--json").stdout)
        base_job, = {row["resource"] for row in exact["checks"] if "ImportJob" in row["action"]}
        self.assertEqual({row["resource"] for row in retry["checks"] if "ImportJob" in row["action"]},
                         {base_job + "-2"})
        before = list(self.server.operations)
        self.run_cli("doctor", "--config", self.config, "--import-attempt", 2,
                     fail="--import-attempt requires --plan")
        self.run_cli("doctor", "--config", self.config, "--import-attempt", 0,
                     fail="expected a positive integer", code=2)
        self.assertEqual(self.server.operations, before)
        for decision, code, status in (("implicitDeny", 1, "DENIED"), ("explicitDeny", 1, "DENIED"),
                                       (None, 2, "UNKNOWN")):
            self.server.simulation_decision = decision
            result = subprocess.run([self.executable, "doctor", "--config", str(self.config), "--step", "export", "--json"],
                                    env=self.env, capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, code, result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report["summary"], {"export": status})
            job = next(r for r in report["checks"] if r["action"] == "quicksight:StartAssetBundleExportJob")
            self.assertEqual(job["status"], "UNKNOWN" if decision == "implicitDeny" else status)
            self.assertIn(decision or "simulation unavailable", job["detail"])
        self.settings["target"]["profile"] = "test-source"
        self.prepare()
        self.server.operations.clear()
        result = subprocess.run([self.executable, "doctor", "--config", str(self.config), "--step", "apply", "--json"],
                                env=self.env, capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(json.loads(result.stdout)["summary"], {"apply": "DENIED"})
        self.assertEqual(self.server.operations, [("identity", SOURCE)])

    def test_mixed_sql_engines_plan_apply_diff_and_verify(self):
        self.settings["prefix"] = "prod-"
        assets = fixture_assets()
        secret = f"arn:aws:secretsmanager:{REGION}:{TARGET}:secret:analytics-AbCdEf"
        vpc = arn("vpcConnection", "prod", TARGET)
        host = "db.internal.example"
        endpoint = {"host": host, "port": 5432}
        variants = [
            ("warehouse", "REDSHIFT", "redshift", dict(endpoint, cluster_id="warehouse")),
            ("serverless", "REDSHIFT", "redshift", {"port": 5439, "workgroup_name": "prod",
              "host": f"prod.{TARGET}.{REGION}.redshift-serverless.amazonaws.com"}),
            ("instance", "MYSQL", "rds", {"instance_id": "analytics"}),
            ("aurorapg", "AURORA_POSTGRESQL", "aurora_postgresql", endpoint),
            ("postgres", "POSTGRESQL", "postgresql", endpoint),
            ("mysql", "MYSQL", "mysql", dict(endpoint, port=3306)),
            ("auroramysql", "AURORA", "aurora_mysql", dict(endpoint, port=3306)),
        ]
        physical = assets["dataset/base"]["physicalTableMap"]
        for key, engine, kind, fields in variants:
            assets["datasource/" + key] = {"type": engine, "dataSourceId": key}
            self.settings["bindings"][key] = {"type": kind, "database": "reporting", "secret_arn": secret,
                                              "vpc_connection_arn": vpc, **fields}
            physical[key] = {"relationalTable": {"dataSourceArn": arn("datasource", key), "schema": "public", "name": "orders"}}
        physical["custom"] = {"customSql": {"dataSourceArn": arn("datasource", "warehouse"), "sqlQuery": "select 1"}}
        assets["datasource/lake"] = {"type": "ATHENA"}
        physical["lake"] = {"relationalTable": {"dataSourceArn": arn("datasource", "lake"), "schema": "lake", "name": "orders"}}
        self.settings["bindings"]["lake"] = {"type": "athena", "work_group": "prod"}
        self.settings["athena_databases"] = ["lake"]
        self.prepare(assets=assets)
        self.bundle.write_bytes(self.server.bundle)
        self.plan_bundle(fail="requires sql_custom_sql")
        self.settings["sql_custom_sql"] = "reviewed"
        self.prepare(assets=assets)
        self.bundle.write_bytes(self.server.bundle)
        output = self.plan_bundle().stdout
        for part in (host + ":5432/reporting", "cluster warehouse", "workgroup prod", vpc, secret,
                     "public.orders", "uses reviewed custom SQL", "AwsDataCatalog.lake.orders"):
            self.assertIn(part, output)
        reviewed = json.loads(self.plan.read_text())
        self.assertEqual(reviewed["sql_types"]["prod-warehouse"], "REDSHIFT")
        self.assertEqual(reviewed["sql_tables"]["prod-base"]["warehouse"]["data_source"], "prod-warehouse")
        del reviewed["sql_tables"]["prod-base"]["lake"]
        reviewed.pop("plan_id")
        reviewed["plan_id"] = plan_digest(reviewed)
        inconsistent = self.root / "inconsistent.json"
        inconsistent.write_text(json.dumps(reviewed))
        self.server.operations.clear()
        self.run_cli("verify", "--plan", inconsistent, fail="inconsistent Athena and SQL query records")
        self.assertFalse(self.server.operations)
        self.sign()
        self.apply()
        self.run_cli("verify", "--plan", self.plan)
        output = self.run_cli("diff", "--plan", self.plan).stdout
        for part in ("InstanceId: analytics -> analytics", "WorkgroupName: prod -> prod", f"SecretArn: {secret} -> {secret}"):
            self.assertIn(part, output)
        for field in ("Host", "Port", "Database", "ClusterId", "InstanceId", "FederatedCatalog", "SecretArn", "VpcConnectionArn", "sql"):
            self.server.drift = field
            self.run_cli("verify", "--plan", self.plan, fail="query differs" if field == "sql" else field)

    def test_dataset_only_restore_pins_external_tables_and_custom_sql(self):
        self.prepare()
        self.generate_plan()
        dataset = {"dataSetId": "base", "physicalTableMap": {
            "orders": {"relationalTable": {"dataSourceArn": arn("datasource", "external", TARGET),
                                           "schema": "prior", "name": "orders"}},
            "totals": {"customSql": {"dataSourceArn": arn("datasource", "external", TARGET),
                                     "sqlQuery": "select sum(amount) from prior.orders"}}}}
        self.server.preexisting["data-sets", "base"] = {"DataSet": {"Arn": arn("dataset", "base", TARGET)}}
        buf = io.BytesIO()
        with ZipFile(buf, "w") as archive:
            archive.writestr("dataset/base.json", json.dumps(dataset))
        self.server.backup_bundle = buf.getvalue()
        directory = self.root / "snapshots"
        self.apply("--backup", directory)
        self.bundle, = directory.glob("*.qs")
        self.plan, self.approval = self.root / "rollback.plan", self.root / "rollback.approval"
        result = self.run_cli("restore-plan", "--backup", self.bundle, "--config", self.config, "--output", self.plan)
        self.assertIn("prior.orders", result.stdout)
        self.assertIn("custom SQL", result.stdout)
        self.sign()
        self.apply()
        for drift in ("sql", "schema", "table"):
            self.server.drift = drift
            self.run_cli("verify", "--plan", self.plan, fail="restored SQL queries differ")
            preview = self.run_cli("diff", "--plan", self.plan).stdout
            self.assertIn(" -> ", preview)
            self.assertIn("prior.orders", preview)

    def prepare_redshift_backup(self, *, secret=True, private=False, exported=None):
        self.prepare()
        self.generate_plan()
        source = {"type": "REDSHIFT", "dataSourceId": "sales",
                  "dataSourceParameters": {"redshiftParameters": {"clusterId": "original", "host": "old.example.com",
                                                                   "port": 5439, "database": "old"}}}
        source.update(exported or {})
        live = {"Arn": arn("datasource", "sales", TARGET), "Type": "REDSHIFT"}
        if secret:
            live["SecretArn"] = f"arn:aws:secretsmanager:{REGION}:{TARGET}:secret:previous-AbCdEf"
        if private:
            live["VpcConnectionProperties"] = {"VpcConnectionArn": arn("vpcConnection", "original", TARGET)}
        self.server.preexisting["data-sources", "sales"] = {"DataSource": live}
        buffer = io.BytesIO()
        with ZipFile(buffer, "w") as archive:
            archive.writestr("datasource/sales.json", json.dumps(source))
        self.server.backup_bundle = buffer.getvalue()
        return self.root / "snapshots", live

    def check_redshift_restore(self, private):
        directory, live = self.prepare_redshift_backup(private=private)
        self.apply("--backup", directory)
        self.bundle, = directory.glob("*.qs")
        metadata = json.loads(self.bundle.with_suffix(".json").read_text())
        self.assertEqual(metadata["sql_connections"], {"datasource/sales": {
            "secret_arn": live["SecretArn"],
            "vpc_connection_arn": live.get("VpcConnectionProperties", {}).get("VpcConnectionArn")}})
        self.plan, self.approval = self.root / "rollback.json", self.root / "rollback.approval"
        summary = self.run_cli("restore-plan", "--backup", self.bundle, "--config", self.config, "--output", self.plan)
        shown_vpc = live.get("VpcConnectionProperties", {}).get("VpcConnectionArn", "(none)")
        self.assertIn(f"VPC {shown_vpc} secret {live['SecretArn']}", summary.stdout)
        self.sign()
        self.apply()
        self.run_cli("verify", "--plan", self.plan)
        entry, = self.server.calls("import")[-1]["OverrideParameters"]["DataSources"]
        self.assertEqual(entry["Credentials"]["SecretArn"], live["SecretArn"])
        self.assertEqual(entry.get("VpcConnectionProperties"), live.get("VpcConnectionProperties"))
        self.assertEqual(entry["DataSourceParameters"]["RedshiftParameters"]["ClusterId"], "original")

    def test_redshift_backup_and_restore_public_endpoint(self):
        self.check_redshift_restore(False)

    def test_redshift_backup_and_restore_private_endpoint(self):
        self.check_redshift_restore(True)

    def test_restore_plan_loads_sql_backup_without_connection_metadata(self):
        secret = f"arn:aws:secretsmanager:{REGION}:{TARGET}:secret:previous-AbCdEf"
        vpc = arn("vpcConnection", "original", TARGET)
        directory, _ = self.prepare_redshift_backup(private=True, exported={
            "secretArn": secret, "vpcConnectionProperties": {"vpcConnectionArn": vpc}})
        self.apply("--backup", directory)
        archive, = directory.glob("*.qs")
        sidecar = archive.with_suffix(".json")
        metadata = json.loads(sidecar.read_text())
        del metadata["sql_connections"]
        sidecar.write_text(json.dumps(metadata))
        summary = self.run_cli("restore-plan", "--backup", archive, "--config", self.config,
                               "--output", self.root / "old-restore.plan")
        self.assertIn(f"VPC {vpc} secret {secret}", summary.stdout)

    def test_redshift_backup_refuses_missing_secret(self):
        directory, _ = self.prepare_redshift_backup(secret=False)
        self.apply("--backup", directory, fail="data source sales has no secret ARN; it can't be restored by this tool")
        self.assertFalse(self.server.calls("import"))
        self.assertFalse(list(directory.glob("*.backup.*")))

    def test_redshift_backup_refuses_conflicting_secret(self):
        directory, _ = self.prepare_redshift_backup(exported={"credentials": {
            "secretArn": f"arn:aws:secretsmanager:{REGION}:{TARGET}:secret:other"}})
        self.apply("--backup", directory, fail="archived and live secret ARNs differ")
        self.assertFalse(self.server.calls("import"))

    def test_redshift_backup_reuse_detects_secret_and_vpc_changes(self):
        directory, live = self.prepare_redshift_backup(private=True)
        self.server.import_error = ("AccessDeniedException", 403)
        self.apply("--backup", directory, fail="AccessDeniedException")
        self.server.import_error = None
        for key in ("SecretArn", "VpcConnectionProperties"):
            with self.subTest(key=key):
                original = live.pop(key)
                self.apply("--backup", directory, fail="target changed since the backup")
                live[key] = original
        self.assertEqual(len(self.server.calls("import")), 1)
        self.assertIn("Reusing backup", self.apply("--backup", directory).stdout)

    def test_mixed_athena_and_s3_promotion_and_drift(self):
        assets = fixture_assets()
        assets["datasource/queries"] = {"dataSourceId": "queries", "type": "ATHENA",
                                         "dataSourceParameters": {"athenaParameters": {"workGroup": "dev"}}}
        assets["dataset/base"]["physicalTableMap"]["orders"] = {
            "relationalTable": {"dataSourceArn": arn("datasource", "queries"), "schema": "analytics", "name": "orders"}
        }
        role = f"arn:aws:iam::{TARGET}:role/athena-reader"
        self.settings["athena_databases"] = ["analytics"]
        self.settings["bindings"]["queries"] = {"type": "athena", "work_group": "qa-queries", "role_arn": role}
        self.settings["prefix"] = "qa-"
        self.prepare(assets=assets)
        self.export()
        summary = self.plan_bundle().stdout
        self.assertIn("Athena work group qa-queries", summary)
        self.assertIn("    queries AwsDataCatalog.analytics.orders", summary)
        self.sign()
        self.assertIn("Verified 2 data source binding", self.apply().stdout)
        request, = self.server.calls("import")
        entries = {e["DataSourceId"]: e for e in request["OverrideParameters"]["DataSources"]}
        self.assertEqual(entries["qa-queries"]["DataSourceParameters"],
                         {"AthenaParameters": {"WorkGroup": "qa-queries", "RoleArn": role}})
        self.assertIn("S3Parameters", entries["qa-sales"]["DataSourceParameters"])
        self.run_cli("verify", "--plan", self.plan)
        for drift in ("schema", "table", "catalog"):
            with self.subTest(drift=drift):
                self.server.drift = drift
                self.run_cli("verify", "--plan", self.plan, fail="dataset qa-base Athena query differs")
                diff = self.run_cli("diff", "--plan", self.plan).stdout
                self.assertIn("unexpected", diff)
                self.assertIn(" -> AwsDataCatalog.analytics.orders [qa-queries]", diff)
        self.server.drift = "manifest"
        self.run_cli("verify", "--plan", self.plan, fail=f"found s3://{DEV}/{KEY}")
        self.server.drift = "work-group"
        self.run_cli("verify", "--plan", self.plan, fail="expected qa-queries, found old-group")
        preview = self.run_cli("diff", "--plan", self.plan).stdout
        self.assertIn("work group: old-group -> qa-queries", preview)
        self.assertIn(f"role: {role} -> {role}", preview)
        self.server.drift = "data-role"
        self.run_cli("verify", "--plan", self.plan, fail="ATHENA access role differs")
        self.server.drift = "source-type"
        self.run_cli("verify", "--plan", self.plan, fail="expected type ATHENA, found S3")
        preview = self.run_cli("diff", "--plan", self.plan).stdout
        self.assertIn(f"destination: s3://{DEV}/{KEY} -> qa-queries", preview)
        self.assertEqual(len(self.server.calls("import")), 1)

    def test_reviewed_athena_sql_is_pinned_and_verified_byte_for_byte(self):
        sql = "SELECT * FROM analytics.orders\n"
        digest = hashlib.sha256(sql.encode()).hexdigest()
        assets = fixture_assets()
        assets["datasource/sales"]["type"] = "ATHENA"
        assets["dataset/base"]["physicalTableMap"] = {
            "q": {"customSql": {"dataSourceArn": arn("datasource", "sales"), "sqlQuery": sql, "name": "q"}}
        }
        self.settings["bindings"]["sales"] = {"type": "athena", "work_group": "prod"}
        self.settings["athena_databases"] = ["analytics"]
        self.prepare(assets=assets)
        self.export()
        self.plan_bundle(fail='athena_custom_sql: "reviewed"')
        self.settings["athena_custom_sql"] = "reviewed"
        self.config.write_text(json.dumps(self.settings))
        summary = self.plan_bundle().stdout
        self.assertIn("custom SQL " + digest[:12], summary)
        self.assertIn("WARNING: dataset base", summary)
        plan = json.loads(self.plan.read_text())
        self.assertEqual(plan["athena_custom_sql"], "reviewed")
        self.assertEqual(plan["athena_tables"]["base"]["q"], {"data_source": "sales", "custom_sql_sha256": digest})
        self.assertNotIn("SELECT", self.plan.read_text())
        self.sign()
        self.apply()
        self.server.drift = "sql"
        self.apply(fail="dataset base Athena query differs")
        self.run_cli("verify", "--plan", self.plan, fail="dataset base Athena query differs")
        self.assertIn(" -> custom SQL " + digest, self.run_cli("diff", "--plan", self.plan).stdout)

    def test_s3_only_legacy_plan_applies_without_athena_metadata(self):
        self.prepare()
        self.export()
        self.plan_bundle()
        plan = json.loads(self.plan.read_text())
        self.assertFalse(any(key.startswith("athena_") for key in plan))
        self.assertEqual(plan["expected_bindings"]["operations"][0],
                         {"path": ["sales", "base", "sales"], "manifest": f"s3://{PROD}/{KEY}"})
        self.sign()
        self.assertIn("Verified 1 S3 manifest binding", self.apply().stdout)
        self.assertIn("Verified 1 S3 manifest binding", self.run_cli("verify", "--plan", self.plan).stdout)

    def test_refresh_resumes_after_timeout_and_skips_direct_query(self):
        self.settings["prefix"] = "qa-"
        self.prepare()
        self.generate_plan()
        self.apply()
        args = ("--plan", self.plan, "--refresh", "--timeout", 1, "--poll-interval", 1)
        self.run_cli("verify", "--plan", self.plan)
        self.assertFalse(self.server.calls("describe-ingestion"))
        self.server.ingestion_status = "RUNNING"
        self.run_cli("verify", *args, fail="timed out")
        key, = self.server.calls("create-ingestion")
        self.assertEqual(key[0], "qa-base")
        self.server.ingestion_status = "COMPLETED"
        for _ in range(2):
            result = self.run_cli("verify", *args)
            self.assertIn(key[1], result.stdout)
            self.assertIn("RowsIngested=73, RowsDropped=2, TotalRowsInDataset=73", result.stdout)
        self.assertEqual(self.server.calls("create-ingestion"), [key])

    def test_refresh_new_plan_gets_new_ids_and_finishes_parent_before_child(self):
        self.prepare()
        self.generate_plan()
        self.apply()
        self.server.import_modes["sales"] = "SPICE"
        args = ("--plan", self.plan, "--refresh")
        self.run_cli("verify", *args)
        self.plan.unlink()
        self.plan_bundle()
        self.server.ingestion_status = "CANCELLED"
        self.run_cli("verify", *args, fail="CANCELLED")
        calls = self.server.calls("create-ingestion")
        self.assertEqual([dataset for dataset, _ in calls], ["base", "sales", "base"])
        self.assertEqual(len({ingestion for _, ingestion in calls}), 3)

    def test_retry_failed_refresh_with_new_attempt(self):
        self.settings["override_permissions"] = dashboard_access("operations", "prod-readers")
        self.prepare()
        self.generate_plan()
        self.apply()
        args = ("--plan", self.plan)
        self.run_cli("verify", *args, "--refresh-attempt", 1, fail="requires --refresh")
        self.run_cli("verify", *args, "--refresh", "--refresh-attempt", 0, fail="must be a positive integer")
        self.assertFalse(self.server.calls("create-ingestion"))
        self.server.ingestion_status = "FAILED"
        for extra in ((), ("--refresh-attempt", 1)):
            failed = self.run_cli("verify", *args, "--refresh", *extra, fail="FAILED")
            self.assertIn("to refresh again, rerun with --refresh-attempt 2", failed.stdout)
            self.assertLess(failed.stdout.index("Verified 1"), failed.stdout.index("Dataset base"))
            self.assertLess(failed.stdout.index("Verified the approved QuickSight permission"), failed.stdout.index("Dataset base"))
        self.server.ingestion_status = "COMPLETED"
        self.run_cli("verify", *args, "--refresh", "--refresh-attempt", 2)
        repeated = self.run_cli("verify", *args, "--refresh", "--refresh-attempt", 2)
        self.assertIn("to refresh again, rerun with --refresh-attempt 3", repeated.stdout)
        plan_id = json.loads(self.plan.read_text())["plan_id"]
        expected = [("base", "qsm-" + hashlib.sha256(f"{plan_id}/base/{n}".encode()).hexdigest()) for n in (1, 2)]
        self.assertEqual(self.server.calls("create-ingestion"), expected)

    def test_refresh_requires_verified_target_and_reports_parent_failure(self):
        self.prepare()
        self.generate_plan()
        self.apply()
        args = ("--plan", self.plan, "--refresh")
        self.server.import_modes["sales"] = "SPICE"
        self.server.drift = "manifest"
        self.run_cli("verify", *args, fail="verification failed")
        self.assertFalse(self.server.calls("create-ingestion"))
        self.server.drift = None
        self.server.ingestion_status = "FAILED"
        for _ in range(2):
            result = self.run_cli("verify", *args, fail="DATA_SOURCE_FAILURE Source read failed")
            self.assertIn("FAILED; RowsIngested=73", result.stderr)
        key, = self.server.calls("create-ingestion")
        self.assertEqual(key[0], "base")
        self.server.import_modes = {"sales": "DIRECT_QUERY", "base": "DIRECT_QUERY"}
        self.assertIn("No SPICE datasets", self.run_cli("verify", *args).stdout)
        self.assertEqual(self.server.calls("create-ingestion"), [key])

    def test_online_plan_and_diff_preview_prefixed_assets(self):
        self.settings["prefix"] = "qa-"
        role = f"arn:aws:iam::{TARGET}:role/reader"
        self.settings["bindings"]["sales"]["role_arn"] = role
        self.prepare()
        self.bundle.write_bytes(self.server.bundle)
        before = self.plan_bundle(offline=False).stdout
        self.assertIn("CREATE  dashboard/qa-operations", before)
        self.assertIn("4 create, 0 replace", before)
        self.assertFalse(self.server.calls("import"))
        self.sign()
        self.apply()
        self.server.drift = "manifest"
        after = self.run_cli("diff", "--plan", self.plan).stdout
        self.assertIn("REPLACE datasource/qa-sales", after)
        self.assertIn(f"s3://{DEV}/{KEY} -> s3://{PROD}/{KEY}", after)
        self.assertIn(f"role: {role} -> {role}", after)
        self.server.drift = "data-role"
        drifted = self.run_cli("diff", "--plan", self.plan).stdout
        self.assertIn(f"role: arn:aws:iam::{TARGET}:role/wrong -> {role}", drifted)
        self.assertIn("type: S3 -> S3", after)
        self.server.drift = "source-type"
        changed = self.run_cli("diff", "--plan", self.plan).stdout
        self.assertIn("type: ATHENA -> S3 (type mismatch)", changed)
        self.assertIn("0 create, 4 replace, 0 unknown", after)
        self.assertEqual(len(self.server.calls("import")), 1)

    def test_unresolved_inventory_warns_on_plan_and_diff_reports_other_assets(self):
        for name, asset, reason in [
            ("future/item", {}, "unknown asset type"),
            ("refreshSchedule/night", {"dataSetId": "other"}, "belongs to dataset other, which is not in this plan"),
            ("refreshSchedule/night", {}, "names no dataset"),
        ]:
            with self.subTest(name=name, reason=reason):
                assets = fixture_assets()
                assets[name] = asset
                self.prepare(assets=assets)
                self.bundle.write_bytes(self.server.bundle)
                self.plan_bundle()
                offline = json.loads(self.plan.read_text())
                self.plan.unlink()
                result = self.plan_bundle(offline=False)
                self.assertEqual(len(result.stderr.splitlines()), 1)
                self.assertIn("Target preview skipped:", result.stderr)
                self.assertIn(reason, result.stderr)
                self.assertIn("qs-migrate diff --plan", result.stderr)
                online = json.loads(self.plan.read_text())
                for saved in (online, offline):
                    digest = saved.pop("plan_id")
                    self.assertEqual(digest, plan_digest(saved))
                    del saved["nonce"], saved["created_at"]
                self.assertEqual(online, offline)
                result = self.run_cli("diff", "--plan", self.plan, fail="")
                self.assertIn(f"UNKNOWN {name}.json:", result.stdout)
                self.assertIn(reason, result.stdout)
                self.assertIn("CREATE  dashboard/operations", result.stdout)
                self.assertIn("4 create, 0 replace, 1 unknown", result.stdout)
                self.plan.unlink()

    def test_diff_access_denied_is_not_a_create(self):
        self.prepare()
        self.bundle.write_bytes(self.server.bundle)
        self.plan_bundle()
        self.server.deploy_prefixes[TARGET_KEY] = "restricted-"
        self.run_cli("diff", "--plan", self.plan, fail="AccessDeniedException")
        self.assertFalse(self.server.calls("import"))

    def test_plan_without_target_profile_stays_offline(self):
        self.settings["target"]["profile"] = "absent"
        self.prepare()
        self.bundle.write_bytes(self.server.bundle)
        self.assertIn("Target preview skipped:", self.plan_bundle(offline=False).stderr)
        self.assertTrue(self.plan.exists())
        self.assertFalse(self.server.operations)

    def test_complete_promotion_with_two_profiles_over_tls(self):
        self.settings["prefix"] = "prod-"
        self.settings["bindings"]["sales"]["role_arn"] = f"arn:aws:iam::{TARGET}:role/quick-access"
        self.settings["bindings"]["sales"]["secret_arn"] = f"arn:aws:secretsmanager:{REGION}:{TARGET}:secret:fixture"
        self.settings["override_permissions"] = dashboard_access("prod-operations", "prod-readers")
        self.settings["override_permissions"]["DataSets"] = [{
            "DataSetIds": ["*"], "Permissions": {
                "Principals": [arn("group", "default/prod-authors", TARGET)],
                "Actions": ["quicksight:DescribeDataSet", "quicksight:PassDataSet"],
            },
        }]
        self.settings["override_permissions"]["DataSources"] = [{
            "DataSourceIds": ["prod-sales"], "Permissions": {
                "Principals": [arn("group", "default/prod-authors", TARGET)],
                "Actions": ["quicksight:DescribeDataSource", "quicksight:PassDataSource"],
            },
        }]
        self.prepare()
        self.export()
        self.assertEqual(self.bundle.read_bytes(), self.server.bundle)
        self.plan_bundle()
        self.assertEqual(self.server.calls("identity"), [SOURCE])
        self.sign()
        self.server.outcomes = ["IN_PROGRESS", "SUCCESSFUL"]
        self.assertIn("Verified 1", self.apply().stdout)
        self.assertIn("Verified 1", self.run_cli("verify", "--plan", self.plan).stdout)
        self.assertIn("Verified 1", self.apply().stdout)
        self.assertEqual(len(self.server.calls("import")), 1)
        request, = self.server.calls("import")
        self.assertEqual(request["OverrideParameters"]["DataSources"][0]["DataSourceId"], "prod-sales")
        self.assertEqual(request["OverrideParameters"]["DataSources"][0]["Credentials"]["SecretArn"],
                         self.settings["bindings"]["sales"]["secret_arn"])
        self.assertEqual(request["OverridePermissions"], self.settings["override_permissions"])
        self.assertEqual(self.server.calls("dashboards"), ["prod-operations"] * 3)
        self.assertEqual(self.server.calls("dashboards-permissions"), ["prod-operations"] * 3)
        self.assertEqual(self.server.calls("data-sets-permissions"), ["prod-base", "prod-sales"] * 3)
        self.assertEqual(self.server.calls("data-sources-permissions"), ["prod-sales"] * 3)
        self.assertEqual(len(self.server.calls("kms-sign")), 1)
        self.assertEqual(len(self.server.calls("kms-verify")), 2)

    def test_forward_s3_secret_is_verified_after_import(self):
        self.settings["bindings"]["sales"]["secret_arn"] = f"arn:aws:secretsmanager:{REGION}:{TARGET}:secret:sales"
        self.prepare()
        self.generate_plan()
        self.server.drift = "missing-s3-secret"
        self.apply(fail="secret ARN differs from the plan")
        self.server.drift = "wrong-s3-secret"
        self.run_cli("verify", "--plan", self.plan, fail="secret ARN differs from the plan")
        self.server.drift = None
        self.run_cli("verify", "--plan", self.plan)
        self.assertEqual(len(self.server.calls("import")), 1)

    def test_same_account_promotes_one_dev_bundle_into_qa_and_prod(self):
        self.server.source_account = TARGET
        self.server.deploy_prefixes = {QA_KEY: "qa-", TARGET_KEY: "prod-"}
        self.server.approval_keys[QA_APPROVAL_KEY] = QA_KEY
        self.settings["source"]["account_id"] = TARGET
        self.settings["target"]["profile"] = "test-qa"
        self.settings["prefix"] = "qa-"
        self.settings["bindings"]["sales"] = {
            "manifest": f"s3://qa-reporting/{KEY}",
            "role_arn": f"arn:aws:iam::{TARGET}:role/quick-qa",
        }
        self.settings["override_permissions"] = dashboard_access("qa-operations", "qa-readers")
        self.prepare(assets=fixture_assets(TARGET))
        self.export()
        self.plan_bundle()
        self.sign(key=QA_APPROVAL_KEY)
        self.apply(key=QA_APPROVAL_KEY)
        qa_plan = self.plan
        self.plan = self.root / "prod.plan.json"
        self.approval = self.root / "prod.approval.json"
        self.settings["target"]["profile"] = "test-target"
        self.settings["prefix"] = "prod-"
        self.settings["bindings"]["sales"] = {
            "manifest": f"s3://{PROD}/{KEY}",
            "role_arn": f"arn:aws:iam::{TARGET}:role/quick-prod",
        }
        self.settings["override_permissions"] = dashboard_access("prod-operations", "prod-readers")
        self.config.write_text(json.dumps(self.settings), encoding="utf-8")
        self.plan_bundle()
        self.sign()
        self.apply()
        self.run_cli("verify", "--plan", qa_plan)
        self.run_cli("verify", "--plan", self.plan)

        requests = self.server.calls("import")
        self.assertEqual(len(requests), 2)
        self.assertEqual({entry["OverrideParameters"]["DataSources"][0]["DataSourceId"] for entry in requests},
                         {"qa-sales", "prod-sales"})
        self.assertEqual(self.server.calls("dashboards"), ["qa-operations", "prod-operations"] * 2)
        self.assertEqual(self.server.calls("dashboards-permissions"), ["qa-operations", "prod-operations"] * 2)
        self.assertEqual(len(self.server.calls("export")), 1)
        self.assertTrue(all(base64.b64decode(entry["AssetBundleImportSource"]["Body"]) == self.server.bundle
                            for entry in requests))

    def test_same_account_qa_role_cannot_import_prod_even_after_approval(self):
        self.server.source_account = TARGET
        self.server.deploy_prefixes = {QA_KEY: "qa-", TARGET_KEY: "prod-"}
        self.server.approval_keys[QA_APPROVAL_KEY] = QA_KEY
        self.settings["source"]["account_id"] = TARGET
        self.settings["target"]["profile"] = "test-qa"
        self.settings["prefix"] = "prod-"
        self.prepare(assets=fixture_assets(TARGET))
        self.bundle.write_bytes(self.server.bundle)
        self.plan_bundle()
        self.sign(key=QA_APPROVAL_KEY)
        self.apply(key=QA_APPROVAL_KEY, fail="AccessDeniedException")
        self.assertEqual(len(self.server.calls("kms-verify")), 1)
        self.assertFalse(self.server.calls("import"))

    def test_source_role_in_same_account_cannot_verify_or_import(self):
        self.server.source_account = TARGET
        self.settings["source"]["account_id"] = TARGET
        self.settings["target"]["profile"] = "test-source"
        self.settings["prefix"] = "qa-"
        self.prepare(assets=fixture_assets(TARGET))
        self.generate_plan()
        self.apply(fail="AccessDeniedException")
        self.assertEqual(self.server.calls("identity"), [TARGET])
        self.assertFalse(self.server.calls("import"))

    def test_cross_account_source_principal_is_rejected_at_plan_time(self):
        self.settings["override_permissions"] = dashboard_access("operations", "dev-readers", SOURCE)
        self.prepare()
        self.bundle.write_bytes(self.server.bundle)
        self.plan_bundle(fail="permission principals must be QuickSight ARNs")
        self.assertFalse(self.server.operations)

    def test_verify_rejects_unapproved_dashboard_grant_after_successful_import(self):
        self.settings["override_permissions"] = dashboard_access("operations", "prod-readers")
        self.prepare()
        self.generate_plan()
        self.server.permission_drift = True
        self.apply(fail="0 missing, 1 unexpected grants")
        self.assertEqual(self.server.calls("dashboards-permissions"), ["operations"])
        self.assertEqual(len(self.server.calls("import")), 1)

    def test_verify_rejects_data_role_drift(self):
        self.settings["bindings"]["sales"]["role_arn"] = f"arn:aws:iam::{TARGET}:role/quick-prod"
        self.prepare()
        self.generate_plan()
        self.server.drift = "data-role"
        self.apply(fail="S3 access role differs from the plan")

    def test_expired_download_can_resume_without_reexporting(self):
        self.prepare()
        self.server.download_error = True
        self.export(fail="resume the export")
        self.assertFalse(self.bundle.exists())
        self.server.download_error = False
        job, = self.server.exports
        self.export("--resume-job", job)
        self.assertEqual(len(self.server.calls("export")), 1)
        self.assertEqual(self.bundle.read_bytes(), self.server.bundle)

    def test_resume_rejects_different_export_configuration(self):
        self.prepare()
        self.server.download_error = True
        self.export(fail="resume the export")
        job, = self.server.exports
        self.server.download_error = False
        self.settings["dashboard_ids"] = ["other"]
        self.prepare()
        self.export("--resume-job", job, fail="does not match")
        self.assertEqual(len(self.server.calls("download")), 1)

    def test_invalid_export_is_never_published_locally(self):
        self.prepare()
        self.server.bundle = b"not a QuickSight archive"
        self.export(fail="File is not a zip file")
        self.assertFalse(self.bundle.exists())

    def test_failed_and_rolled_back_jobs_never_verify(self):
        self.prepare()
        self.generate_plan()
        self.server.outcomes = ["FAILED_ROLLBACK_IN_PROGRESS", "FAILED_ROLLBACK_COMPLETED"]
        self.apply(fail="FAILED_ROLLBACK_COMPLETED")
        self.assertFalse(self.server.calls("dashboards"))
        self.assertEqual(len(self.server.calls("import")), 1)

    def check_import_start_conflicts(self, expected):
        job_id = "qsm-" + json.loads(self.plan.read_text(encoding="utf-8"))["plan_id"]
        self.server.import_error = ("ConflictException", 409)
        start = len(self.server.calls("describe-import-job"))
        result = self.apply(fail=f"AWS refused to start import job {job_id}: ConflictException: ConflictException")
        self.assertIn("nothing was imported. Retry later with the same plan.", result.stderr)
        self.assertEqual(self.server.calls("describe-import-job")[start:], [job_id, job_id])
        self.assertNotIn(job_id, self.server.imports)

        self.server.import_error = None
        self.server.import_conflict_after_start = True
        self.server.outcomes = ["IN_PROGRESS", "IN_PROGRESS", "SUCCESSFUL"]
        self.assertIn(expected, self.apply().stdout)
        self.assertEqual(self.server.outcomes, ["SUCCESSFUL"])

    def test_forward_import_start_conflicts(self):
        self.prepare()
        self.generate_plan()
        self.check_import_start_conflicts("Verified 1")

    def test_restore_import_start_conflicts(self):
        directory = self.prepare_partial_backup()
        self.apply("--backup", directory)
        self.bundle, = directory.glob("*.qs")
        self.plan, self.approval = self.root / "restore.plan", self.root / "restore.approval"
        self.run_cli("restore-plan", "--backup", self.bundle, "--config", self.config, "--output", self.plan)
        self.sign()
        self.check_import_start_conflicts("Verified 2 restored asset(s)")

    def test_retry_failed_import_with_next_attempt(self):
        directory = self.prepare_partial_backup()
        self.server.outcomes = ["FAILED_ROLLBACK_COMPLETED"]
        failure = self.apply("--backup", directory, fail="FAILED_ROLLBACK_COMPLETED")
        self.assertIn("to retry, rerun with --import-attempt 2; the plan and approval stay valid until they expire",
                      failure.stderr)
        job_id = "qsm-" + json.loads(self.plan.read_text(encoding="utf-8"))["plan_id"]
        # Model a completed rollback leaving the pre-import state in place.
        del self.server.imports[job_id]
        self.server.outcomes = ["SUCCESSFUL"]
        result = self.apply("--backup", directory, "--import-attempt", 2)
        self.assertIn("Reusing backup", result.stdout)
        self.assertIn("Verified 1", result.stdout)
        self.assertEqual(len(self.server.calls("backup-export")), 1)
        ids = [job["AssetBundleImportJobId"] for job in self.server.calls("import")]
        self.assertEqual(ids, [job_id, f"{job_id}-2"])
        self.apply("--import-attempt", 2)
        self.assertEqual(len(self.server.calls("import")), 2)

    def test_invalid_import_attempt_rejected_before_aws(self):
        self.prepare()
        self.generate_plan()
        before = list(self.server.operations)
        for number in (0, -1, "1.5"):
            self.run_cli("apply", "--plan", self.plan, "--bundle", self.bundle, "--import-attempt", number,
                         fail="expected a positive integer", code=2)
        self.apply("--import-attempt", "9" * 512, fail="too large for a QuickSight job ID")
        self.assertEqual(self.server.operations, before)

    def test_timeout_then_resume_never_starts_a_second_job(self):
        self.prepare()
        self.generate_plan()
        self.server.outcomes = ["IN_PROGRESS"]
        self.apply("--timeout", 1, fail="timed out waiting for job")
        self.server.outcomes = ["SUCCESSFUL"]
        self.assertIn("Verified 1", self.apply().stdout)
        self.assertEqual(len(self.server.calls("import")), 1)

    def test_throttled_reads_are_retried_without_a_second_import(self):
        self.prepare()
        self.generate_plan()
        self.server.outcomes = ["IN_PROGRESS", "SUCCESSFUL"]
        self.server.throttled_reads = 1
        self.server.lost_start_response = False
        real_respond = Handler.respond

        # Throttle the first read after each successful one, across the whole apply and verify.
        def respond(handler, body, status=200, headers=None):
            real_respond(handler, body, status, headers)
            if handler.command == "GET" and status == 200 and handler.path.startswith(f"/accounts/{TARGET}/"):
                handler.server.throttled_reads = 1

        with patch.object(Handler, "respond", respond):
            self.assertIn("Verified 1", self.apply().stdout)
            self.assertIn("Verified 1", self.run_cli("verify", "--plan", self.plan).stdout)
        self.assertEqual(len(self.server.calls("import")), 1)
        self.assertGreaterEqual(len(self.server.calls("throttled")), 8)

    def test_aws_access_denied_never_verifies(self):
        self.prepare()
        self.generate_plan()
        self.server.import_error = ("AccessDeniedException", 403)
        self.apply(fail="AccessDeniedException")
        self.assertFalse(self.server.calls("dashboards"))

    def test_wrong_target_profile_never_reaches_quicksight(self):
        self.settings["target"]["profile"] = "test-source"
        self.prepare()
        self.generate_plan()
        self.apply(fail=f"credentials do not belong to account {TARGET}")
        self.assertFalse(self.server.calls("import"))
        self.assertEqual(self.server.calls("identity"), [SOURCE])

    def test_modified_bundle_is_rejected_before_any_network_call(self):
        self.prepare()
        self.generate_plan()
        self.bundle.write_bytes(self.bundle.read_bytes() + b"changed")
        self.apply(fail="bundle changed after planning")
        self.assertEqual([item[0] for item in self.server.operations], ["kms-sign"])

    def test_successful_import_with_wrong_manifest_fails(self):
        self.prepare()
        self.generate_plan()
        self.server.drift = "manifest"
        self.apply(fail=f"found s3://{DEV}/{KEY}")
        self.assertEqual(len(self.server.calls("import")), 1)

    def test_verify_rejects_four_kinds_of_live_drift(self):
        self.prepare()
        self.generate_plan()
        self.apply()
        for drift, message in [
            ("foreign", "dataset ARN does not belong"),
            ("dashboard", "published version is not healthy"),
            ("missing-path", "dataset path sales -> base has no data source"),
            ("source", "data source sales is not healthy"),
        ]:
            with self.subTest(drift=drift):
                self.server.drift = drift
                self.run_cli("verify", "--plan", self.plan, fail=message)
        self.assertEqual(len(self.server.calls("import")), 1)

    def test_large_bundle_uses_real_s3_sdk_upload_and_checksum(self):
        self.settings["staging_bucket"] = STAGING_BUCKET
        assets = fixture_assets()
        assets["dataset/base"]["description"] = "x" * (20 * 1024 * 1024)
        self.prepare(assets=assets)
        self.generate_plan()
        self.assertIn("Verified 1", self.apply().stdout)
        key, = self.server.calls("stage")
        self.assertEqual(self.server.objects[key], self.server.bundle)
        request, = self.server.calls("import")
        self.assertEqual(request["AssetBundleImportSource"], {"S3Uri": f"s3://{STAGING_BUCKET}/{key}"})

    def test_ambiguous_start_response_is_reconciled_without_restarting(self):
        self.prepare()
        self.generate_plan()
        self.server.lost_start_response = True
        self.apply(fail="InternalFailureException")
        self.assertIn("Verified 1", self.apply().stdout)
        self.assertEqual(len(self.server.calls("import")), 1)

    def test_modified_plan_is_rejected_before_network_calls(self):
        self.prepare()
        self.generate_plan()
        plan = json.loads(self.plan.read_text(encoding="utf-8"))
        plan["target"]["account_id"] = SOURCE
        self.plan.write_text(json.dumps(plan), encoding="utf-8")
        self.apply(fail="changed after creation")
        self.assertEqual([item[0] for item in self.server.operations], ["kms-sign"])

    def test_missing_profile_never_contacts_the_server(self):
        self.settings["target"]["profile"] = "unconfigured"
        self.prepare()
        self.generate_plan()
        self.apply(fail="unconfigured")
        self.assertEqual([item[0] for item in self.server.operations], ["kms-sign"])

    def test_distinct_plans_reuse_the_same_staged_artifact_safely(self):
        self.settings["staging_bucket"] = STAGING_BUCKET
        assets = fixture_assets()
        assets["dataset/base"]["description"] = "x" * (20 * 1024 * 1024)
        self.prepare(assets=assets)
        self.generate_plan()
        self.apply()
        first = json.loads(self.plan.read_text(encoding="utf-8"))["plan_id"]
        self.plan.unlink()
        self.approval.unlink()
        self.plan_bundle()
        second = json.loads(self.plan.read_text(encoding="utf-8"))["plan_id"]
        self.assertNotEqual(first, second)
        self.sign()
        self.apply()
        self.assertEqual(len(self.server.objects), 1)
        self.assertEqual(len(self.server.calls("stage-head")), 1)
        self.assertEqual(len(self.server.calls("import")), 2)

    def test_staged_object_with_wrong_checksum_never_reaches_import(self):
        self.settings["staging_bucket"] = STAGING_BUCKET
        assets = fixture_assets()
        assets["dataset/base"]["description"] = "x" * (20 * 1024 * 1024)
        self.prepare(assets=assets)
        self.generate_plan()
        digest = hashlib.sha256(self.server.bundle).hexdigest()
        self.server.objects[f"qs-migrate/{digest}.qs"] = b"x" + self.server.bundle[1:]
        self.apply(fail="existing staged bundle does not match the plan")
        self.assertFalse(self.server.calls("import"))

    def test_plan_rejects_source_permissions_before_any_network_call(self):
        assets = fixture_assets()
        assets["dashboard/operations"]["permissions"] = [{"principal": "source-group"}]
        self.prepare(assets=assets)
        self.bundle.write_bytes(self.server.bundle)
        self.plan_bundle(fail="includes source permissions")
        self.assertFalse(self.plan.exists())
        self.assertFalse(self.server.operations)

    def test_plain_http_aws_endpoint_is_rejected_before_credentials_are_sent(self):
        self.env["AWS_ENDPOINT_URL_STS"] = self.server.endpoint.replace("https:", "http:")
        self.prepare()
        self.export(fail="sts must use an HTTPS endpoint")
        self.assertFalse(self.server.operations)

    def test_https_to_http_download_redirect_is_blocked(self):
        self.server.download_redirect = self.server.endpoint.replace("https:", "http:") + "/downgrade"
        self.prepare()
        self.export(fail="refused a redirect to a non-HTTPS endpoint")
        self.assertEqual(len(self.server.calls("download")), 1)
        self.assertFalse(self.bundle.exists())

    def test_untrusted_download_certificate_is_rejected(self):
        del self.env["SSL_CERT_FILE"]
        self.prepare()
        self.export(fail="bundle download failed")
        self.assertEqual(len(self.server.calls("export")), 1)
        self.assertFalse(self.bundle.exists())

    def test_untrusted_aws_certificate_is_rejected(self):
        del self.env["AWS_CA_BUNDLE"]
        self.prepare()
        self.export(fail="CERTIFICATE_VERIFY_FAILED")
        self.assertFalse(self.server.operations)

    @unittest.skipIf(os.name == "nt", "Windows uses inherited ACLs")
    def test_export_plan_and_approval_files_are_private_on_posix(self):
        self.prepare()
        self.export()
        self.plan_bundle()
        self.sign()
        for path in (self.bundle, self.plan, self.approval):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_apply_without_approval_cannot_reach_aws(self):
        self.prepare()
        self.bundle.write_bytes(self.server.bundle)
        lines = self.plan_bundle().stdout.splitlines()
        self.assertTrue(lines[0].startswith("Plan "))
        self.assertEqual(lines[1], "Approval: signed")
        args = ("--plan", self.plan, "--bundle", self.bundle)
        self.run_cli("apply", *args, fail="requires --approval and --trusted-key-arn")
        plan = json.loads(self.plan.read_text())
        reviewed = plan["plan_id"]
        self.run_cli("apply", *args, "--unsigned-plan-id", reviewed, fail='requires approval "none"')
        plan["approval"] = "none"
        self.plan.write_text(json.dumps(plan))
        self.run_cli("apply", *args, "--unsigned-plan-id", reviewed, fail="changed after creation")
        plan.pop("plan_id")
        plan["plan_id"] = plan_digest(plan)
        self.plan.write_text(json.dumps(plan))
        self.run_cli("apply", *args, "--unsigned-plan-id", reviewed, fail="differs from the reviewed plan")
        self.assertFalse(self.server.operations)

    def test_signed_apply_succeeds_with_restrictive_unsigned_runner_policy(self):
        self.prepare()
        self.generate_plan()
        self.env["QS_MIGRATE_REQUIRE_SIGNED"] = "1"
        self.env["QS_MIGRATE_UNSIGNED_ACCOUNTS"] = SOURCE
        self.assertIn("Verified 1 S3 manifest binding", self.apply().stdout)
        self.assertEqual(len(self.server.calls("kms-verify")), 1)
        self.assertEqual(len(self.server.calls("import")), 1)

    def test_unsigned_apply_verifies_and_resumes_without_kms(self):
        self.settings["approval"] = "none"
        self.prepare()
        self.bundle.write_bytes(self.server.bundle)
        lines = self.plan_bundle().stdout.splitlines()
        self.assertTrue(lines[0].startswith("Plan "))
        self.assertEqual(lines[1], "Approval: none (unsigned apply allowed with the reviewed plan ID)")
        reviewed = json.loads(self.plan.read_text())["plan_id"]
        args = ("--plan", self.plan, "--bundle", self.bundle, "--unsigned-plan-id", reviewed)
        self.run_cli("apply", *args, "--trusted-key-arn", TRUSTED_KEY, fail="no signing arguments")
        self.assertFalse(self.server.operations)
        for setting, value, message in [
            ("QS_MIGRATE_REQUIRE_SIGNED", "1", "forbids --unsigned-plan-id"),
            ("QS_MIGRATE_REQUIRE_SIGNED", "true", "must be 0 or 1"),
            ("QS_MIGRATE_UNSIGNED_ACCOUNTS", SOURCE, "outside QS_MIGRATE_UNSIGNED_ACCOUNTS"),
            ("QS_MIGRATE_UNSIGNED_ACCOUNTS", "", "12-digit"),
            ("QS_MIGRATE_UNSIGNED_ACCOUNTS", TARGET + ",123", "12-digit"),
            ("QS_MIGRATE_UNSIGNED_ACCOUNTS", TARGET + ",", "12-digit"),
        ]:
            with self.subTest(setting=setting, value=value):
                self.env[setting] = value
                self.run_cli("apply", *args, fail=message)
                self.assertFalse(self.server.operations)
                del self.env[setting]
        for allowlist in (None, f"{SOURCE}, {TARGET}"):
            if allowlist is not None:
                self.env["QS_MIGRATE_UNSIGNED_ACCOUNTS"] = allowlist
                self.env["QS_MIGRATE_REQUIRE_SIGNED"] = "0"
            result = self.run_cli("apply", *args)
            self.assertIn("without signed approval", result.stderr)
            self.assertIn("Verified 1 S3 manifest binding", result.stdout)
        self.assertFalse(self.server.calls("kms-sign"))
        self.assertFalse(self.server.calls("kms-verify"))
        self.assertEqual(len(self.server.calls("import")), 1)

    def test_trusted_key_cannot_be_selected_by_the_approval(self):
        self.prepare()
        self.generate_plan()
        other_key = TRUSTED_KEY[:-1] + "3"
        self.apply(key=other_key, fail="does not match this plan, destination, or trusted key")
        self.assertEqual([item[0] for item in self.server.operations], ["kms-sign"])

    def test_deploy_role_cannot_sign(self):
        self.prepare()
        self.bundle.write_bytes(self.server.bundle)
        self.plan_bundle()
        self.sign(profile="test-target", fail="AccessDeniedException")
        self.assertFalse(self.approval.exists())
        self.assertFalse(self.server.calls("import"))

    def test_changed_bundle_cannot_be_signed(self):
        self.prepare()
        self.bundle.write_bytes(self.server.bundle)
        self.plan_bundle()
        self.bundle.write_bytes(self.bundle.read_bytes() + b"changed")
        self.sign(fail="bundle changed after planning")
        self.assertFalse(self.approval.exists())
        self.assertFalse(self.server.operations)

    def test_approver_role_cannot_apply_to_target(self):
        self.settings["target"]["profile"] = "test-approver"
        self.prepare()
        self.generate_plan()
        self.apply(fail=f"credentials do not belong to account {TARGET}")
        self.assertFalse(self.server.calls("kms-verify"))
        self.assertFalse(self.server.calls("import"))

    def test_modified_bundle_plan_and_claims_with_rebuilt_hashes_fail_kms(self):
        self.prepare()
        self.generate_plan()
        with ZipFile(self.bundle, "a") as archive:
            archive.writestr("theme/unreviewed.json", "{}")
        bundle_sha256 = hashlib.sha256(self.bundle.read_bytes()).hexdigest()
        plan = json.loads(self.plan.read_text(encoding="utf-8"))
        plan.pop("plan_id")
        plan["bundle_sha256"] = bundle_sha256
        plan["planned_assets"].append("theme/unreviewed.json")
        plan_id = plan_digest(plan)
        self.plan.write_text(json.dumps({**plan, "plan_id": plan_id}), encoding="utf-8")
        package = json.loads(self.approval.read_text(encoding="utf-8"))
        package["approval"].update(plan_id=plan_id, bundle_sha256=bundle_sha256)
        self.approval.write_text(json.dumps(package), encoding="utf-8")
        self.apply(fail="KMS rejected the approval signature")
        self.assertEqual(len(self.server.calls("kms-verify")), 1)
        self.assertFalse(self.server.calls("stage"))
        self.assertFalse(self.server.calls("import"))
