"""Approval validation and the AWS KMS API contract."""

import base64
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from botocore.stub import Stubber

from quicksight_migration.approval import (
    ALGORITHM, PURPOSE, approval_claims, key_region, kms_request, read_approval,
    sign_approval, validate_approval, verify_signature,
)
from quicksight_migration.model import MigrationError, plan_digest
from test_cli_integration import openssl_path
from test_migration import REGION, TARGET, TRUSTED_KEY, aws_client


NOW = 1_800_000_000
SIGNATURE = b"s" * 3309


class ApprovalTests(unittest.TestCase):
    def setUp(self):
        payload = {
            "created_at": NOW - 10,
            "bundle_sha256": "f" * 64,
            "target": {"account_id": TARGET, "region": REGION},
            "override_permissions": {"Dashboards": []},
        }
        self.plan = {**payload, "plan_id": plan_digest(payload)}
        self.claims = approval_claims(self.plan, TRUSTED_KEY, NOW, NOW + 120)
        self.package = {
            "approval": self.claims.copy(), "signature": base64.b64encode(SIGNATURE).decode("ascii"),
        }
        clock = patch("quicksight_migration.approval.time.time", return_value=NOW)
        clock.start()
        self.addCleanup(clock.stop)

    def test_sign_and_verify_send_the_same_raw_domain_separated_message(self):
        client = aws_client("kms")
        params = kms_request(self.claims)
        self.assertEqual(json.loads(params["Message"])["purpose"], PURPOSE)
        self.assertEqual(params["MessageType"], "RAW")
        response = {"KeyId": TRUSTED_KEY, "SigningAlgorithm": ALGORITHM}
        with Stubber(client) as stub:
            stub.add_response("sign", {**response, "Signature": SIGNATURE}, params)
            stub.add_response("verify", {**response, "SignatureValid": True}, {**params, "Signature": SIGNATURE})
            signed = sign_approval(client, self.claims)
            claims, signature = validate_approval(signed, self.plan, TRUSTED_KEY)
            verify_signature(client, claims, signature)
            stub.assert_no_pending_responses()

    def test_kms_invalid_signature_error_is_rejected(self):
        client = aws_client("kms")
        with Stubber(client) as stub:
            stub.add_client_error(
                "verify", service_error_code="KMSInvalidSignatureException",
                expected_params={**kms_request(self.claims), "Signature": SIGNATURE},
            )
            with self.assertRaisesRegex(MigrationError, "KMS rejected"):
                verify_signature(client, self.claims, SIGNATURE)

    def test_negative_wrong_key_or_wrong_algorithm_response_is_rejected(self):
        good = {"KeyId": TRUSTED_KEY, "SigningAlgorithm": ALGORITHM, "SignatureValid": True}
        for change in (
            {"SignatureValid": False}, {"KeyId": TRUSTED_KEY + "0"}, {"SigningAlgorithm": "ECDSA_SHA_256"},
        ):
            with self.subTest(change=change):
                client = Mock()
                client.verify.return_value = {**good, **change}
                with self.assertRaisesRegex(MigrationError, "did not verify"):
                    verify_signature(client, self.claims, SIGNATURE)

    def test_wrong_signature_length_in_sign_response_is_rejected(self):
        client = Mock()
        client.sign.return_value = {"KeyId": TRUSTED_KEY, "SigningAlgorithm": ALGORITHM, "Signature": b"short"}
        with self.assertRaisesRegex(MigrationError, "unexpected approval signature"):
            sign_approval(client, self.claims)

    def test_alias_and_bare_key_ids_are_rejected(self):
        for key in ("alias/production", TRUSTED_KEY.replace(":key/", ":alias/"), "12345678", ""):
            with self.subTest(key=key), self.assertRaisesRegex(MigrationError, "full KMS key ARN"):
                key_region(key)

    def test_changed_target_algorithm_hash_or_purpose_is_rejected(self):
        for field, value in (
            ("target_account_id", "999988887777"), ("algorithm", "ECDSA_SHA_256"),
            ("bundle_sha256", "a" * 64), ("purpose", "unrelated-signature"),
        ):
            with self.subTest(field=field):
                package = {**self.package, "approval": {**self.claims, field: value}}
                with self.assertRaisesRegex(MigrationError, "does not match"):
                    validate_approval(package, self.plan, TRUSTED_KEY)

    def test_expired_future_oversized_and_invalid_timestamp_windows_are_rejected(self):
        for timestamps, message in [
            ({"issued_at": NOW - 20, "expires_at": NOW}, "has expired"),
            ({"issued_at": NOW + 61, "expires_at": NOW + 90}, "window is invalid"),
            ({"expires_at": NOW + 86401}, "window is invalid"),
            ({"expires_at": str(NOW + 120)}, "integer UTC seconds"),
        ]:
            with self.subTest(timestamps=timestamps):
                package = {**self.package, "approval": {**self.claims, **timestamps}}
                with self.assertRaisesRegex(MigrationError, message):
                    validate_approval(package, self.plan, TRUSTED_KEY)

    def test_malformed_and_truncated_signatures_are_rejected(self):
        for signature, message in (("not!base64", "base64"), ("YQ==", "invalid ML-DSA length")):
            with self.subTest(signature=signature):
                with self.assertRaisesRegex(MigrationError, message):
                    validate_approval({**self.package, "signature": signature}, self.plan, TRUSTED_KEY)

    def test_approval_file_rejects_duplicates_and_oversize(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "approval.json"
            path.write_bytes(b'{"approval":{}, "approval":{}}')
            with self.assertRaisesRegex(ValueError, "duplicate JSON field"):
                read_approval(path)
            path.write_bytes(b"x" * (16 * 1024 + 1))
            with self.assertRaisesRegex(MigrationError, "exceeds the supported size"):
                read_approval(path)

    def test_real_ml_dsa_65_signature_rejects_a_changed_plan_hash(self):
        openssl = openssl_path()
        algorithms = subprocess.run(
            [openssl, "list", "-signature-algorithms"], capture_output=True, text=True, check=True, timeout=10,
        )
        if "ML-DSA-65" not in algorithms.stdout:
            self.skipTest("installed OpenSSL has no ML-DSA-65 support")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)

            def run(*args, check=True):
                return subprocess.run(
                    [openssl, *args], cwd=path, capture_output=True, check=check, timeout=10,
                )

            run("genpkey", "-algorithm", "ML-DSA-65", "-out", "private.pem")
            run("pkey", "-in", "private.pem", "-pubout", "-out", "public.pem")
            message = path / "message"
            message.write_bytes(kms_request(self.claims)["Message"])
            run("pkeyutl", "-sign", "-rawin", "-inkey", "private.pem", "-in", "message", "-out", "signature")
            package = {**self.package, "signature": base64.b64encode((path / "signature").read_bytes())}
            validate_approval(package, self.plan, TRUSTED_KEY)
            verify = ("pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", "public.pem",
                      "-in", "message", "-sigfile", "signature")
            run(*verify)
            message.write_bytes(kms_request({**self.claims, "plan_id": "0" * 64})["Message"])
            self.assertNotEqual(run(*verify, check=False).returncode, 0)
