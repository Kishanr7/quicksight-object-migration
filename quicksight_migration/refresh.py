"""Start or resume one full SPICE ingestion per plan, target dataset and attempt."""

import hashlib
import time
from graphlib import CycleError, TopologicalSorter

from botocore.exceptions import ClientError, ConnectionError, HTTPClientError

from .model import MigrationError


ACTIVE = {"INITIALIZED", "QUEUED", "RUNNING"}


def describe_ingestion(reader, request):
    try:
        return reader.describe_ingestion(**request)["Ingestion"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return None


def wait_for_terminal(reader, request, ingestion, deadline, interval, create_error=None):
    while ingestion is None or ingestion["IngestionStatus"] in ACTIVE:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            detail = f"; create response: {create_error}" if create_error and ingestion is None else ""
            raise MigrationError(f"dataset {request['DataSetId']}, ingestion {request['IngestionId']}: "
                                 f"timed out{detail}; rerun verify --refresh with the same plan and attempt")
        time.sleep(min(interval, remaining))
        ingestion = describe_ingestion(reader, request)
    return ingestion


def start_or_resume(reader, writer, request, deadline, interval):
    dataset_id = request["DataSetId"]
    for create_number in (1, 2):
        if create_number == 2 and time.monotonic() >= deadline:
            raise MigrationError(f"dataset {dataset_id}: timed out waiting for a refresh slot; rerun verify --refresh later")
        try:
            writer.create_ingestion(**request, IngestionType="FULL_REFRESH")
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in ("LimitExceededException", "ThrottlingException"):
                raise MigrationError(f"dataset {dataset_id}: {code}; it is safe to rerun verify --refresh later "
                                     "with the same attempt") from exc
            if code != "ResourceExistsException":
                if exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 0) < 500:
                    raise
                return describe_ingestion(reader, request), exc
            own = describe_ingestion(reader, request)
            if own is not None:
                return own, None
            refused = (f"dataset {dataset_id}: another ingestion is running or AWS refused the refresh "
                       f"({code}); rerun verify --refresh later")
            if create_number == 2:
                raise MigrationError(refused) from exc
            page = reader.list_ingestions(AwsAccountId=request["AwsAccountId"], DataSetId=dataset_id)
            running = (job for job in page["Ingestions"] if job["IngestionStatus"] in ACTIVE)
            active = max(running, key=lambda job: job["CreatedTime"], default=None)
            if active is None:
                raise MigrationError(refused) from exc
            blocking_id = active["IngestionId"]
            if blocking_id == request["IngestionId"]:
                return active, None
            print(f"waiting for running ingestion {blocking_id} on dataset {dataset_id}", flush=True)
            blocker = {**request, "IngestionId": blocking_id}
            finished = wait_for_terminal(reader, blocker, active, deadline, interval)
            if finished["IngestionStatus"] not in ("COMPLETED", "FAILED", "CANCELLED"):
                raise MigrationError(f"dataset {dataset_id}: unexpected status of ingestion {blocking_id}: "
                                     f"{finished['IngestionStatus']}")
            # Another runner may have started our ID while the blocking ingestion finished.
            own = describe_ingestion(reader, request)
            if own is not None:
                return own, None
        except (ConnectionError, HTTPClientError) as exc:
            return describe_ingestion(reader, request), exc
        else:
            return describe_ingestion(reader, request), None


def refresh_dataset(reader, writer, account, dataset_id, plan_id, timeout, interval, attempt=1):
    digest = hashlib.sha256(f"{plan_id}/{dataset_id}/{attempt}".encode()).hexdigest()
    ingestion_id = f"qsm-{digest}"
    label = f"Dataset {dataset_id}, ingestion {ingestion_id}"
    request = {"AwsAccountId": account, "DataSetId": dataset_id, "IngestionId": ingestion_id}
    print(label, flush=True)
    deadline = time.monotonic() + timeout
    ingestion = describe_ingestion(reader, request)
    create_error = None
    if ingestion is None:
        ingestion, create_error = start_or_resume(reader, writer, request, deadline, interval)
    ingestion = wait_for_terminal(reader, request, ingestion, deadline, interval, create_error)
    status = ingestion["IngestionStatus"]
    rows = ingestion.get("RowInfo", {})
    counts = ", ".join(f"{field}={rows.get(field, 'unavailable')}"
                       for field in ("RowsIngested", "RowsDropped", "TotalRowsInDataset"))
    if status == "COMPLETED":
        print(f"{label}: {status}; {counts}")
    if status in ("COMPLETED", "FAILED", "CANCELLED"):
        print(f"to refresh again, rerun with --refresh-attempt {attempt + 1}", flush=True)
    if status != "COMPLETED":
        error = ingestion.get("ErrorInfo", {})
        detail = " ".join(filter(None, (error.get("Type"), error.get("Message"))))
        raise MigrationError(f"{label}: {status}; {counts}" + (f"; {detail}" if detail else ""))


def refresh_datasets(reader, writer, account, plan_id, datasets, timeout, interval, attempt=1):
    graph = TopologicalSorter()
    for dataset_id, (mode, parents) in sorted(datasets.items()):
        if mode not in ("SPICE", "DIRECT_QUERY"):
            raise MigrationError(f"dataset {dataset_id}: unknown import mode {mode!r}")
        for parent in sorted(parents):
            if parent not in datasets:
                raise MigrationError(f"dataset {dataset_id}: parent {parent} was not verified")
        graph.add(dataset_id, *sorted(parents))
    try:
        order = tuple(graph.static_order())
    except CycleError as exc:
        raise MigrationError(f"dataset dependency cycle: {' -> '.join(exc.args[1])}") from exc
    refreshed = 0
    for dataset_id in order:
        if datasets[dataset_id][0] == "SPICE":
            refresh_dataset(reader, writer, account, dataset_id, plan_id, timeout, interval, attempt)
            refreshed += 1
    if not refreshed:
        print("No SPICE datasets in the verified plan.")
