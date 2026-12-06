"""Tests for split_hmac.py; hashlib/hmac are used only as a reference."""
import hashlib
import hmac as std_hmac
import os
import unittest

from split_hmac import (
    sha256, hmac_sha256, split_message, join_message, derive_keys,
    naive_split_hmac, split_hmac, verify_split_hmac, to_hex,
)


class TestSHA256(unittest.TestCase):
    def test_known_vectors(self):
        self.assertEqual(
            to_hex(sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        self.assertEqual(
            to_hex(sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

    def test_against_hashlib(self):
        for n in list(range(0, 130)) + [1000, 4096]:
            data = os.urandom(n)
            self.assertEqual(sha256(data), hashlib.sha256(data).digest(), n)


class TestHMAC(unittest.TestCase):
    def test_rfc4231(self):
        cases = [
            (b"\x0b" * 20, b"Hi There",
             "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
            (b"Jefe", b"what do ya want for nothing?",
             "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
            (b"\xaa" * 20, b"\xdd" * 50,
             "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
            (b"\xaa" * 131, b"Test Using Larger Than Block-Size Key - Hash Key First",
             "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
        ]
        for key, msg, expected in cases:
            self.assertEqual(to_hex(hmac_sha256(key, msg)), expected)

    def test_against_stdlib(self):
        for key_len in (0, 1, 32, 63, 64, 65, 200):
            for msg_len in (0, 1, 55, 64, 100, 1000):
                key, msg = os.urandom(key_len), os.urandom(msg_len)
                self.assertEqual(
                    hmac_sha256(key, msg),
                    std_hmac.new(key, msg, hashlib.sha256).digest())


class TestSplitHMAC(unittest.TestCase):
    def test_split(self):
        self.assertEqual(split_message(b"abcdef"), (b"ace", b"bdf"))
        self.assertEqual(split_message(b"abcde"), (b"ace", b"bd"))
        self.assertEqual(split_message(b"a"), (b"a", b""))
        self.assertEqual(split_message(b""), (b"", b""))

    def test_split_is_invertible(self):
        for n in range(0, 40):
            msg = os.urandom(n)
            self.assertEqual(join_message(*split_message(msg)), msg)

    def test_tag_structure(self):
        key, msg = b"secret", b"hello world!"
        k1, k2, k3 = derive_keys(key)
        t1 = hmac_sha256(k1, b"hlowrd")
        t2 = hmac_sha256(k2, b"el ol!")
        tag = split_hmac(key, msg)
        self.assertEqual(len(tag), 32)
        self.assertEqual(tag, hmac_sha256(k3, t1 + t2))

    def test_subkeys_distinct(self):
        k1, k2, k3 = derive_keys(b"secret")
        self.assertEqual(len({k1, k2, k3}), 3)

    def test_parts_not_swappable(self):
        key = b"secret"
        self.assertNotEqual(split_hmac(key, b"abab"), split_hmac(key, b"baba"))

    def test_verify(self):
        key, msg = b"secret", b"transfer 100 to Alice"
        tag = split_hmac(key, msg)
        self.assertTrue(verify_split_hmac(key, msg, tag))
        self.assertFalse(verify_split_hmac(b"wrong", msg, tag))
        self.assertFalse(verify_split_hmac(key, msg + b"0", tag))
        tampered = bytearray(tag)
        tampered[20] ^= 1
        self.assertFalse(verify_split_hmac(key, msg, bytes(tampered)))


class TestMixAndMatch(unittest.TestCase):
    key = b"secret"
    m1, m2 = b"pay Bob $10", b"pay Eve $99"

    def forged_message(self):
        p1, _ = split_message(self.m1)
        _, p2 = split_message(self.m2)
        return join_message(p1, p2)

    def test_naive_scheme_is_forgeable(self):
        t1 = naive_split_hmac(self.key, self.m1)
        t2 = naive_split_hmac(self.key, self.m2)
        forged = self.forged_message()
        self.assertNotIn(forged, (self.m1, self.m2))
        self.assertEqual(naive_split_hmac(self.key, forged), t1[:32] + t2[32:])

    def test_two_level_scheme_resists(self):
        t1 = split_hmac(self.key, self.m1)
        t2 = split_hmac(self.key, self.m2)
        forged = self.forged_message()
        for candidate in (t1, t2, t1[:16] + t2[16:], t2[:16] + t1[16:]):
            self.assertFalse(verify_split_hmac(self.key, forged, candidate))


if __name__ == "__main__":
    unittest.main()
