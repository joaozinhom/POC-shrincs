import hashlib
import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "tools/verify_shrincs.py"
APPROVED_REFERENCE_SHA256 = (
    "37fd6d8a771bafaf73ab1baf4524ca7d17f482d6e8128be27427c14701e13020"
)


class VerifyCliTests(unittest.TestCase):
    def load_cli_module(self):
        spec = importlib.util.spec_from_file_location("verify_shrincs_under_test", CLI)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def run_cli(
        self,
        reference_source,
        message=b"hello",
        context_hex="63",
        public_key_hex="11" * 48,
        signature=b"\xff" + bytes(5776),
    ):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            reference = temp / "shrincs.py"
            message_path = temp / "message.bin"
            signature_path = temp / "signature.bin"
            reference.write_text(reference_source, encoding="utf-8")
            message_path.write_bytes(message)
            signature_path.write_bytes(signature)
            expected_hash = hashlib.sha256(reference_source.encode()).hexdigest()
            return subprocess.run(
                [
                    sys.executable,
                    str(CLI),
                    "--message",
                    str(message_path),
                    "--context-hex",
                    context_hex,
                    "--public-key-hex",
                    public_key_hex,
                    "--signature",
                    str(signature_path),
                    "--reference",
                    str(reference),
                    "--expected-reference-sha256",
                    expected_hash,
                ],
                capture_output=True,
                text=True,
                check=False,
            )

    def test_valid_result_and_exact_input_bytes(self):
        reference = (
            "def shrincs_verify(message, signature, ctx, public_key):\n"
            "    return (message == b'hello' and len(signature) == 5777 and "
            "ctx == b'c' and public_key == bytes.fromhex('11' * 48))\n"
        )
        result = self.run_cli(reference)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("VALID", result.stdout)
        self.assertIn("reference_sha256=", result.stdout)

    def test_invalid_result(self):
        reference = "def shrincs_verify(message, signature, ctx, public_key):\n    return False\n"
        result = self.run_cli(reference)
        self.assertEqual(result.returncode, 1)
        self.assertIn("INVALID", result.stdout)

    def test_bad_public_key_rejected_before_reference_call(self):
        reference = (
            "def shrincs_verify(message, signature, ctx, public_key):\n"
            "    raise AssertionError('must not be called')\n"
        )
        result = self.run_cli(reference, public_key_hex="11")
        self.assertEqual(result.returncode, 2)
        self.assertIn("exactly 48 bytes", result.stderr)

    def test_reference_hash_mismatch_fails_closed(self):
        source = "def shrincs_verify(message, signature, ctx, public_key):\n    return True\n"
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            reference = temp / "shrincs.py"
            message = temp / "message"
            signature = temp / "signature"
            reference.write_text(source, encoding="utf-8")
            message.write_bytes(b"hello")
            signature.write_bytes(b"\xff" + bytes(5776))
            result = subprocess.run(
                [
                    sys.executable,
                    str(CLI),
                    "--message",
                    str(message),
                    "--context-hex",
                    "63",
                    "--public-key-hex",
                    "11" * 48,
                    "--signature",
                    str(signature),
                    "--reference",
                    str(reference),
                    "--expected-reference-sha256",
                    "0" * 64,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("SHA-256 mismatch", result.stderr)

    def test_bad_stateless_signature_length_rejected(self):
        reference = "def shrincs_verify(message, signature, ctx, public_key):\n    return True\n"
        result = self.run_cli(reference, signature=b"\xff" + bytes(5775))
        self.assertEqual(result.returncode, 2)
        self.assertIn("exactly 5777 bytes", result.stderr)

    def test_indicator_254_signature_length_is_still_validated(self):
        reference = "def shrincs_verify(message, signature, ctx, public_key):\n    return True\n"
        result = self.run_cli(reference, signature=b"\xfe" + bytes(547))
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.run_cli(reference, signature=b"\xfe" + bytes(546))
        self.assertEqual(result.returncode, 2)
        self.assertIn("does not match its indicator byte", result.stderr)

    def test_default_reference_hash_is_the_approved_baseline(self):
        module = self.load_cli_module()
        self.assertEqual(module.DEFAULT_REFERENCE_SHA256, APPROVED_REFERENCE_SHA256)
        self.assertEqual(len(bytes.fromhex(module.DEFAULT_REFERENCE_SHA256)), 32)

    def test_default_reference_hash_is_used_when_flag_omitted(self):
        source = "def shrincs_verify(message, signature, ctx, public_key):\n    return True\n"
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            reference = temp / "shrincs.py"
            message = temp / "message"
            signature = temp / "signature"
            reference.write_text(source, encoding="utf-8")
            message.write_bytes(b"hello")
            signature.write_bytes(b"\xff" + bytes(5776))
            result = subprocess.run(
                [
                    sys.executable,
                    str(CLI),
                    "--message",
                    str(message),
                    "--context-hex",
                    "63",
                    "--public-key-hex",
                    "11" * 48,
                    "--signature",
                    str(signature),
                    "--reference",
                    str(reference),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("SHA-256 mismatch", result.stderr)
            self.assertIn(
                "expected " + APPROVED_REFERENCE_SHA256,
                result.stderr,
            )

    def test_default_reference_honors_shrincs_bip_ref_env_var(self):
        import os

        old = os.environ.get("SHRINCS_BIP_REF")
        try:
            os.environ["SHRINCS_BIP_REF"] = "/tmp/custom_shrincs_ref.py"
            module = self.load_cli_module()
            self.assertEqual(
                module.DEFAULT_REFERENCE, Path("/tmp/custom_shrincs_ref.py")
            )
        finally:
            if old is None:
                os.environ.pop("SHRINCS_BIP_REF", None)
            else:
                os.environ["SHRINCS_BIP_REF"] = old


if __name__ == "__main__":
    unittest.main()
