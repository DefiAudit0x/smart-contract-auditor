import hashlib
import unittest

from w1.lbs import ed25519
from w1.lbs.closure_crypto import frame, sha256_digest, verify_ed25519
from w1.lbs.closure_schema_registry import load_registry, registry_problems


class TestClosureCrypto(unittest.TestCase):
    def test_sha256_domain_separation_and_framing(self):
        self.assertEqual(
            sha256_digest("package", (b"abc",)),
            hashlib.sha256(frame("package", (b"abc",))).hexdigest())
        self.assertNotEqual(sha256_digest("a", ("bc",)),
                            sha256_digest("ab", ("c",)))
        self.assertNotEqual(sha256_digest("d", ("a", "bc")),
                            sha256_digest("d", ("ab", "c")))
        self.assertEqual(len(sha256_digest("d", ("x",))), 64)

    def test_ed25519_verify_and_fail_closed(self):
        seed = bytes(range(32))
        pub = ed25519.public_key(seed)
        sig = ed25519.sign(seed, b"message")
        self.assertTrue(verify_ed25519(pub, b"message", sig))
        self.assertTrue(verify_ed25519(pub.hex(), b"message", sig.hex()))
        self.assertFalse(verify_ed25519(pub, b"other", sig))
        self.assertFalse(verify_ed25519(pub, b"message", bytes(64)))
        self.assertFalse(verify_ed25519("zz", b"message", sig))
        self.assertFalse(verify_ed25519(pub.hex().upper(), b"message",
                                        sig.hex()))
        self.assertFalse(verify_ed25519(pub, "message", sig))
        self.assertFalse(verify_ed25519(None, b"message", None))

    def test_schema_registry_valid_and_open_leaves(self):
        self.assertEqual(registry_problems(), [])
        reg = load_registry()
        self.assertEqual(reg["steps_closed"], 0)
        self.assertTrue(all(x["status"] == "OPEN"
                            for x in reg["open_leaf_schemas"]))
        self.assertGreater(len(reg["types"]), 50)


if __name__ == "__main__":
    unittest.main()
