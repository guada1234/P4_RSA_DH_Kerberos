import unittest

from dh import dh_keypair, dh_shared, safe_prime
from mitm import run_attack, run_signed
from rsa import is_probable_prime



class TestB1(unittest.TestCase):
    def test_check_values(self):
        p, g = 23, 5
        A, B = pow(g, 6, p), pow(g, 15, p)
        self.assertEqual((A, B), (8, 19))
        self.assertEqual(dh_shared(p, B, 6), 2)
        self.assertEqual(dh_shared(p, A, 15), 2)

    def test_rejects_out_of_range(self):
        p = 23
        for bad in (0, 1, p - 1, p, p + 5, -3):
            with self.assertRaises(ValueError):
                dh_shared(p, bad, 6)

    def test_safe_prime(self):
        p = safe_prime(128)
        self.assertEqual(p.bit_length(), 128)
        self.assertTrue(is_probable_prime(p))
        self.assertTrue(is_probable_prime((p - 1) // 2))

    def test_exchange_same_secret(self):
        p = safe_prime(256)
        a, A = dh_keypair(p, 2)
        b, B = dh_keypair(p, 2)
        self.assertEqual(dh_shared(p, B, a), dh_shared(p, A, b))


class TestB2(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.p = safe_prime(256)

    def test_mallory_reads_and_bob_unaware(self):
        sent, received = run_attack(self.p, 2)
        self.assertEqual(sent, received)

    def test_signature_accepted_without_mallory(self):
        self.assertTrue(run_signed(self.p, 2, rsa_bits=1024, with_mallory=False))

    def test_signature_detects_substitution(self):
        self.assertFalse(run_signed(self.p, 2, rsa_bits=1024, with_mallory=True))


if __name__ == "__main__":
    unittest.main()
