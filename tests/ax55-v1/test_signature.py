"""AX55 signature checks with synthetic bytes and an ephemeral OpenSSL test key."""

import hashlib
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest


ROOT = Path(__file__).resolve().parents[2]
CHECK = ROOT / "openwrt/targets/vnext/tp-link/archer-ax55-v1/build/check-sysupgrade.py"
VERIFY = ROOT / "scripts/verify-ax55.py"
AX55 = SimpleNamespace(**runpy.run_path(str(CHECK)))


def openssl(*args, data=None):
    return subprocess.run(["openssl", *args], input=data, capture_output=True, check=True).stdout


class SignatureTests(unittest.TestCase):
    def test_partial_options_rejected_before_opening_image(self):
        options = [("--signature", "image.sig"), ("--public-key", "key.pem"),
                   ("--public-key-sha256", "0" * 64)]
        for command in ([VERIFY, "output"], [CHECK, "image", "--manifest", "manifest"]):
            for mask in range(1, 7):
                flags = [arg for i, pair in enumerate(options) if mask & (1 << i) for arg in pair]
                with self.subTest(script=command[0].name, flags=flags):
                    result = subprocess.run([sys.executable, *command, "--image-sha256", "0" * 64, *flags],
                                            capture_output=True)
                    self.assertEqual(result.returncode, 2)
                    self.assertIn(b"must be given together", result.stderr)

    def test_unsigned(self):
        receipt = AX55.signature_receipt(SimpleNamespace(signature=None), b"test", None)
        self.assertEqual(receipt["status"], "NOT_CHECKED")
        self.assertFalse(receipt["verified"])

    def test_signed_and_refusals(self):
        with tempfile.TemporaryDirectory() as work:
            scratch = Path(work)
            data = b"AX55 test image"
            source = scratch / "source"
            source.write_bytes(data)
            key = openssl("genpkey", "-algorithm", "Ed25519")
            public = scratch / "public.pem"
            public.write_bytes(openssl("pkey", "-pubout", data=key))
            der = openssl("pkey", "-pubin", "-in", public, "-outform", "DER")
            signature = scratch / "test.sig"
            signature.write_bytes(openssl("pkeyutl", "-sign", "-rawin", "-inkey", "/dev/stdin", "-in", source, data=key))
            args = SimpleNamespace(signature=signature, public_key=public,
                                   public_key_sha256=hashlib.sha256(der).hexdigest())
            receipt = AX55.signature_receipt(args, data, scratch)
            self.assertEqual(receipt["status"], "VERIFIED")
            self.assertTrue(receipt["verified"])
            with self.assertRaisesRegex(AX55.CheckError, "signature did not verify"):
                AX55.signature_receipt(args, data + b"changed", scratch)
            args.public_key_sha256 = "0" * 64
            with self.assertRaisesRegex(AX55.CheckError, "unexpected public key"):
                AX55.signature_receipt(args, data, scratch)


if __name__ == "__main__":
    unittest.main()
