"""Start or resume one full SPICE ingestion per plan and target dataset."""

import hashlib
import time
from graphlib import TopologicalSorter

from botocore.exceptions import ClientError, ConnectionError, HTTPClientError

from .model import MigrationError


def describe_ingestion(reader, request):
    try:
        return reader.describe_ingestion(**request)["Ingestion"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return None


def refresh_dataset(reader, writer, account, dataset_id, plan_id, timeout, interval):
    digest = hashlib.sha256(f"{plan_id}/{dataset_id}".encode()).hexdigest()
    ingestion_id = f"qsm-{digest}"
    label = f"Dataset {dataset_id}, ingestion {ingestion_id}"
    request = {"AwsAccountId": account, "DataSetId": dataset_id, "IngestionId": ingestion_id}
    print(label, flush=True)
    deadline = time.monotonic() + timeout
    ingestion = describe_ingestion(reader, request)
    create_error = None
    if ingestion is None:
        try:
            writer.create_ingestion(**request, IngestionType="FULL_REFRESH")
        except ClientError as exc:
            # A competing runner or a failed response may already have started the job.
            if (exc.response["Error"]["Code"] != "ResourceExistsException"
                    and exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 0) < 500):
                raise
            create_error = exc
        except (ConnectionError, HTTPClientError) as exc:
            # Poll the same ID after an ambiguous transport failure. Never repeat the write here.
            create_error = exc
        ingestion = describe_ingestion(reader, request)

    while True:
        if ingestion is not None:
            status = ingestion["IngestionStatus"]
            rows = ingestion.get("RowInfo", {})
            counts = ", ".join(f"{field}={rows.get(field, 'unavailable')}"
                               for field in ("RowsIngested", "RowsDropped", "TotalRowsInDataset"))
            if status == "COMPLETED":
                print(f"{label}: {status}; {counts}")
                return
            if status not in ("INITIALIZED", "QUEUED", "RUNNING"):
                error = ingestion.get("ErrorInfo", {})
                detail = " ".join(filter(None, (error.get("Type"), error.get("Message"))))
                raise MigrationError(f"{label}: {status}; {counts}" + (f"; {detail}" if detail else ""))
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            detail = f"; create response: {create_error}" if create_error and ingestion is None else ""
            raise MigrationError(f"{label}: timed out{detail}; rerun verify --refresh with the same plan")
        time.sleep(min(interval, remaining))
        ingestion = describe_ingestion(reader, request)


def refresh_datasets(reader, writer, account, plan_id, datasets, timeout, interval):
    graph = TopologicalSorter()
    for dataset_id, (mode, parents) in sorted(datasets.items()):
        if mode not in ("SPICE", "DIRECT_QUERY"):
            raise MigrationError(f"dataset {dataset_id}: unknown import mode {mode!r}")
        graph.add(dataset_id, *sorted(parents))
    refreshed = 0
    for dataset_id in graph.static_order():
        if datasets[dataset_id][0] == "SPICE":
            refresh_dataset(reader, writer, account, dataset_id, plan_id, timeout, interval)
            refreshed += 1
    if not refreshed:
        print("No SPICE datasets in the verified plan.")
