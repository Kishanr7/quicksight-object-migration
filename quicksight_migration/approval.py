"""Detached deployment approvals using AWS KMS ML-DSA."""

import base64
import json
import re
import time

from botocore.exceptions import ClientError
from qs_preflight import unique_fields

from .model import Environment, MigrationError, object_fields, plan_digest


ALGORITHM = "ML_DSA_SHAKE_256"
PURPOSE = "qs-migrate:deployment-approval:v1"
MAX_APPROVAL_AGE = 24 * 60 * 60
MAX_APPROVAL_FILE = 16 * 1024
CLOCK_SKEW = 60
# FIPS 204 signature lengths for ML-DSA-44, -65 and -87.
SIGNATURE_LENGTHS = {2420, 3309, 4627}


def key_region(arn):
    if not isinstance(arn, str) or not re.fullmatch(
        r"arn:aws(?:-[a-z0-9-]+)?:kms:[a-z0-9-]+:[0-9]{12}:key/[a-zA-Z0-9-]{1,128}", arn
    ):
        raise MigrationError("approval key must be a full KMS key ARN, with no alias")
    return arn.split(":")[3]


def approval_claims(plan, key_arn, issued_at, expires_at):
    target = Environment.parse(plan["target"], "plan target")
    unsigned_plan = {key: value for key, value in plan.items() if key != "plan_id"}
    if plan.get("plan_id") != plan_digest(unsigned_plan):
        raise MigrationError("plan changed after creation; generate it again")
    return {
        "purpose": PURPOSE,
        "key_arn": key_arn,
        "algorithm": ALGORITHM,
        "plan_id": plan["plan_id"],
        "bundle_sha256": plan["bundle_sha256"],
        "target_account_id": target.account_id,
        "target_region": target.region,
        "issued_at": issued_at,
        "expires_at": expires_at,
    }


def kms_request(claims):
    return {
        "KeyId": claims["key_arn"],
        "SigningAlgorithm": ALGORITHM,
        "MessageType": "RAW",
        "Message": json.dumps(claims, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii"),
    }


def check_approval_window(claims, now=None):
    now = int(time.time()) if now is None else now
    issued_at, expires_at = claims["issued_at"], claims["expires_at"]
    if type(issued_at) is not int or type(expires_at) is not int:
        raise MigrationError("approval timestamps must be integer UTC seconds")
    if not 1 <= expires_at - issued_at <= MAX_APPROVAL_AGE or issued_at > now + CLOCK_SKEW:
        raise MigrationError("approval validity window is invalid")
    if now >= expires_at:
        raise MigrationError("signed approval has expired")


def sign_approval(client, claims):
    check_approval_window(claims)
    result = client.sign(**kms_request(claims))
    signature = result.get("Signature")
    if (result.get("KeyId") != claims["key_arn"] or result.get("SigningAlgorithm") != ALGORITHM
            or not isinstance(signature, bytes) or len(signature) not in SIGNATURE_LENGTHS):
        raise MigrationError("KMS returned an unexpected approval signature")
    return {"approval": claims, "signature": base64.b64encode(signature).decode("ascii")}


def read_approval(path):
    with path.open("rb") as stream:
        content = stream.read(MAX_APPROVAL_FILE + 1)
    if len(content) > MAX_APPROVAL_FILE:
        raise MigrationError("approval file exceeds the supported size")
    return json.loads(content, object_pairs_hook=unique_fields)


def validate_approval(package, plan, trusted_key):
    key_region(trusted_key)
    envelope = object_fields(package, "signed approval", ("approval", "signature"))
    claims = envelope["approval"]
    if not isinstance(claims, dict) or "issued_at" not in claims or "expires_at" not in claims:
        raise MigrationError("signed approval is missing its validity window")
    check_approval_window(claims)
    if claims["issued_at"] < plan["created_at"] - CLOCK_SKEW:
        raise MigrationError("signed approval predates the plan")
    expected = approval_claims(plan, trusted_key, claims["issued_at"], claims["expires_at"])
    if claims != expected:
        raise MigrationError("signed approval does not match this plan, destination, or trusted key")
    try:
        signature = base64.b64decode(envelope["signature"], validate=True)
    except (ValueError, TypeError) as exc:
        raise MigrationError("approval signature is not valid base64") from exc
    if len(signature) not in SIGNATURE_LENGTHS:
        raise MigrationError("approval signature has an invalid ML-DSA length")
    return expected, signature


def verify_signature(client, claims, signature):
    check_approval_window(claims)
    try:
        result = client.verify(**kms_request(claims), Signature=signature)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "KMSInvalidSignatureException":
            raise
        raise MigrationError("KMS rejected the approval signature") from exc
    if (result.get("SignatureValid") is not True or result.get("KeyId") != claims["key_arn"]
            or result.get("SigningAlgorithm") != ALGORITHM):
        raise MigrationError("KMS did not verify the approval with the trusted key and algorithm")
