"""Offline S3 manifest checks for QuickSight JSON asset bundles.

Vendored from qs-preflight 0.1.0 (MIT, same author) so the package has only
PyPI-resolvable dependencies. The PyPI name qs-preflight belongs to an
unrelated project; do not depend on it by name.
"""

import json
from pathlib import PurePosixPath
from zipfile import ZIP_BZIP2, ZIP_DEFLATED, ZIP_LZMA, ZIP_STORED, ZipFile

from .sql import SQL_ENGINES, SQL_PARAMETERS

# Expansion limits for bundle contents. zipfile stops reading a member at its
# declared size and fails the CRC check if the data runs longer, so checking
# declared sizes bounds what json.load can read.
MAX_MEMBERS = 10_000
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_EXPANDED_BYTES = 1024 * 1024 * 1024


def open_bundle(path):
    """Open a bundle archive after checking its expanded size and file count."""
    archive = ZipFile(path)
    try:
        members = archive.infolist()
        if len(members) > MAX_MEMBERS:
            raise ValueError(f"bundle contains more than {MAX_MEMBERS} files")
        total = 0
        for member in members:
            if member.flag_bits & 0x1:
                raise ValueError(f"{member.filename} is encrypted; export the bundle again")
            if member.compress_type not in {ZIP_STORED, ZIP_DEFLATED, ZIP_BZIP2, ZIP_LZMA}:
                raise ValueError(f"{member.filename} uses an unsupported compression method")
            if member.file_size > MAX_MEMBER_BYTES:
                raise ValueError(f"{member.filename} expands past {MAX_MEMBER_BYTES // 2**20} MiB")
            total += member.file_size
        if total > MAX_EXPANDED_BYTES:
            raise ValueError(f"bundle expands past {MAX_EXPANDED_BYTES // 2**20} MiB")
    except BaseException:
        archive.close()
        raise
    return archive


def object_value(value, label):
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be a JSON object")
    return value


def unique_fields(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON field {key!r}")
        obj[key] = value
    return obj


def load_bundle(path, *, require_dashboard=True):
    id_fields = {"dashboard": "dashboardId", "analysis": "analysisId", "dataset": "dataSetId", "datasource": "dataSourceId"}
    assets = {kind: {} for kind in id_fields}
    with open_bundle(path) as archive:
        for member in archive.infolist():
            entry = PurePosixPath(member.filename)
            if len(entry.parts) != 2 or entry.suffix != ".json":
                continue
            kind, _ = entry.parts
            if kind not in assets:
                continue
            if entry.stem in assets[kind]:
                raise ValueError(f"duplicate {kind} ID {entry.stem!r}")
            with archive.open(member) as content:
                asset = object_value(json.load(content, object_pairs_hook=unique_fields), member.filename)
            if asset.get(id_fields[kind], entry.stem) != entry.stem:
                raise ValueError(f"{member.filename} has a conflicting resource ID")
            assets[kind][entry.stem] = asset
    if require_dashboard and not (assets["dashboard"] or assets["analysis"]):
        raise ValueError("bundle contains no dashboard or analysis definitions")
    return assets

def promotion_roots(assets):
    for kind in ("dashboard", "analysis"):
        for asset_id, asset in sorted(assets.get(kind, {}).items()):
            yield kind, asset_id, asset


def references(node, field):
    """Collect references from nested dashboard and dataset definitions."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key == field:
                if not isinstance(value, str):
                    raise ValueError(f"{field} must be a QuickSight ARN")
                yield value
            else:
                yield from references(value, field)
    elif isinstance(node, list):
        for item in node:
            yield from references(item, field)


def manifest_location(source, params):
    if params:
        if set(params) != {"S3Parameters"}:
            raise ValueError("S3 data source override must use S3Parameters")
        s3 = object_value(params["S3Parameters"], "S3Parameters")
        location = object_value(s3.get("ManifestFileLocation"), "ManifestFileLocation")
        bucket, key = location.get("Bucket"), location.get("Key")
    else:
        config = object_value(source.get("dataSourceParameters"), "dataSourceParameters")
        s3 = object_value(config.get("s3Parameters"), "s3Parameters")
        location = object_value(s3.get("manifestFileLocation"), "manifestFileLocation")
        bucket, key = location.get("bucket"), location.get("key")
    if not isinstance(bucket, str) or not isinstance(key, str) or not bucket or not key:
        raise ValueError("manifest location requires a bucket and key")
    return f"s3://{bucket}/{key}"


def check_bundle(assets, overrides, allowlist, work_groups=()):
    checked = 0
    findings = []
    resource_arns = {}

    def resource_ids(asset, field, kind):
        ids = set()
        for arn in references(asset, field):
            parts = arn.split(":", 5)
            if len(parts) != 6 or parts[0] != "arn" or parts[2] != "quicksight":
                raise ValueError(f"{field} must be a QuickSight {kind} ARN")
            resource_kind, _, resource_id = parts[5].partition("/")
            if resource_kind != kind or not resource_id or "/" in resource_id:
                raise ValueError(f"{field} must be a QuickSight {kind} ARN")
            previous = resource_arns.setdefault((kind, resource_id), arn)
            if previous != arn:
                raise ValueError(f"conflicting ARNs for {kind} {resource_id!r}")
            ids.add(resource_id)
        return sorted(ids)

    def check_dataset(dataset_id, path, ancestors):
        nonlocal checked
        dataset = assets["dataset"].get(dataset_id)
        path = f"{path} -> dataset {dataset_id}"
        if dataset is None or dataset_id in ancestors:
            reason = "missing from bundle" if dataset is None else "cyclic dataset reference"
            findings.append(f"{path}: {reason}")
            return
        for source_id in resource_ids(dataset, "dataSourceArn", "datasource"):
            source = assets["datasource"].get(source_id)
            source_path = f"{path} -> data source {source_id}"
            if source is None:
                findings.append(f"{source_path}: missing from bundle")
            elif source.get("type") == "S3":
                try:
                    actual = manifest_location(source, overrides.get(source_id, {}))
                except ValueError as exc:
                    findings.append(f"{source_path}: {exc}")
                    continue
                checked += 1
                if actual not in allowlist:
                    findings.append(f"{source_path}: unexpected manifest {actual}")
            elif source.get("type") == "ATHENA":
                group = overrides.get(source_id, {}).get("AthenaParameters", {}).get("WorkGroup")
                if group not in work_groups:
                    findings.append(f"{source_path}: unexpected Athena work group {group}")
                checked += 1
            elif source.get("type") in SQL_ENGINES and set(overrides.get(source_id, {})) & set(SQL_PARAMETERS.values()):
                checked += 1
            elif not source.get("type"):
                findings.append(f"{source_path}: missing data source type")
        for parent_id in resource_ids(dataset, "dataSetArn", "dataset"):
            check_dataset(parent_id, path, ancestors | {dataset_id})

    for kind, asset_id, root in promotion_roots(assets):
        for dataset_id in resource_ids(root, "dataSetArn", "dataset"):
            check_dataset(dataset_id, f"{kind} {asset_id}", set())
    if not checked and not findings:
        findings.append("no analysis data source bindings found" if assets.get("analysis") else "no dashboard data source bindings found")
    return checked, findings
