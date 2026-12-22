import unittest

from bsai.hanko import Hanko, admit
from bsai.hybrid import pq_available


@unittest.skipUnless(pq_available(), "cryptography has no ML-DSA")
class HankoTests(unittest.TestCase):
    def test_both_stamps_bind_the_three_blobs(self):
        hanko = Hanko()
        stamp = hanko.seal(b"weights", b"corpus", b"tools")
        self.assertTrue(admit(stamp, b"weights", b"corpus", b"tools"))

    def test_a_changed_corpus_is_refused(self):
        hanko = Hanko()
        stamp = hanko.seal(b"weights", b"corpus", b"tools")
        self.assertFalse(admit(stamp, b"weights", b"other", b"tools"))

    def test_one_signature_is_not_enough(self):
        hanko = Hanko()
        stamp = hanko.seal(b"weights", b"corpus", b"tools")
        stamp.mldsa_sig = b"\x00" * 32
        self.assertFalse(admit(stamp, b"weights", b"corpus", b"tools"))
        stamp = hanko.seal(b"weights", b"corpus", b"tools")
        stamp.ed_sig = b"\x00" * 64
        self.assertFalse(admit(stamp, b"weights", b"corpus", b"tools"))

    def test_a_missing_stamp_is_refused(self):
        self.assertFalse(admit(None, b"weights", b"corpus", b"tools"))


if __name__ == "__main__":
    unittest.main()
