"""
Tests for split_hmac.py. The standard library hashlib/hmac are used here
ONLY as a reference to check the from-scratch implementation.
Run with:  python -m unittest -v
"""
import hashlib
import hmac as std_hmac
import os
import unittest

from split_hmac import (
    sha256, hmac_sha256, split_message, split_hmac, verify_split_hmac, to_hex,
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
        # Lengths around the 55/56/64-byte padding boundaries matter most.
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
            # Key longer than block size -> gets hashed.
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
        self.assertEqual(split_message(b"abcdef"), (b"abc", b"def"))
        self.assertEqual(split_message(b"abcde"), (b"ab", b"cde"))
        self.assertEqual(split_message(b""), (b"", b""))

    def test_tag_is_concatenation(self):
        key, msg = b"secret", b"hello world!"
        tag = split_hmac(key, msg)
        self.assertEqual(len(tag), 64)
        self.assertEqual(tag[:32], hmac_sha256(key, b"hello "))
        self.assertEqual(tag[32:], hmac_sha256(key, b"world!"))

    def test_verify(self):
        key, msg = b"secret", b"transfer 100 to Alice"
        tag = split_hmac(key, msg)
        self.assertTrue(verify_split_hmac(key, msg, tag))
        self.assertFalse(verify_split_hmac(b"wrong", msg, tag))
        self.assertFalse(verify_split_hmac(key, msg + b"0", tag))
        tampered = bytearray(tag)
        tampered[40] ^= 1
        self.assertFalse(verify_split_hmac(key, msg, bytes(tampered)))

    def test_mix_and_match_forgery(self):
        """Weakness of the scheme: halves are signed independently, so halves
        of two messages of the same length can be swapped together with their
        tag halves, giving a valid tag for a message the key holder never signed."""
        key = b"secret"
        m1, m2 = b"pay Bob $10", b"pay Eve $99"
        t1, t2 = split_hmac(key, m1), split_hmac(key, m2)
        a1, _ = split_message(m1)
        _, b2 = split_message(m2)
        forged_msg = a1 + b2            # b"pay B" + b"ve $99"
        forged_tag = t1[:32] + t2[32:]
        self.assertTrue(verify_split_hmac(key, forged_msg, forged_tag))


if __name__ == "__main__":
    unittest.main()
