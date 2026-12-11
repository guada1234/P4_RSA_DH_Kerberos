import secrets
import unittest

from basics import modinv
from rsa import (decrypt, encrypt, forge_product, generate_keypair,
                 is_probable_prime, random_prime, sign, verify)

TOY_PUB, TOY_PRIV = (3233, 17), (3233, 2753)


def primes_below(limit):
    return [n for n in range(2, limit) if all(n % d for d in range(2, int(n ** 0.5) + 1))]


class TestA1(unittest.TestCase):
    def test_check_values(self):
        self.assertFalse(is_probable_prime(561))
        self.assertFalse(is_probable_prime(2**67 - 1))
        self.assertTrue(is_probable_prime(2**89 - 1))
        self.assertTrue(is_probable_prime(2**127 - 1))

    def test_all_numbers_below_10000(self):
        primes = set(primes_below(10_000))
        for n in range(10_000):
            self.assertEqual(is_probable_prime(n), n in primes, n)

    def test_carmichael_numbers(self):
        for n in (561, 1105, 1729, 2465, 2821, 6601, 8911, 41041, 825265):
            self.assertFalse(is_probable_prime(n), n)

    def test_random_prime_has_exact_bits(self):
        for bits in (16, 64, 256):
            p = random_prime(bits)
            self.assertEqual(p.bit_length(), bits)
            self.assertTrue(is_probable_prime(p))

    def test_keypair_size(self):
        (n, e), (n2, d) = generate_keypair(1024)
        self.assertEqual(n, n2)
        self.assertEqual(n.bit_length(), 1024)
        self.assertEqual(e, 65537)


class TestA2(unittest.TestCase):
    def test_toy_key(self):
        self.assertEqual(61 * 53, 3233)
        self.assertEqual(60 * 52, 3120)
        self.assertEqual(modinv(17, 3120), 2753)
        self.assertEqual(encrypt(TOY_PUB, 65), 2790)
        self.assertEqual(decrypt(TOY_PRIV, 2790), 65)

    def test_encrypt_rejects_out_of_range(self):
        with self.assertRaises(ValueError):
            encrypt(TOY_PUB, 3233)
        with self.assertRaises(ValueError):
            encrypt(TOY_PUB, 5000)
        with self.assertRaises(ValueError):
            encrypt(TOY_PUB, -1)

    def test_2048_round_trip(self):
        pub, priv = generate_keypair(2048)
        n = pub[0]
        for _ in range(50):
            m = secrets.randbelow(n)
            self.assertEqual(decrypt(priv, encrypt(pub, m)), m)
            self.assertTrue(verify(pub, m, sign(priv, m)))
        self.assertFalse(verify(pub, 12345, sign(priv, 12346)))


class TestA3(unittest.TestCase):
    def test_forgery(self):
        self.assertEqual(sign(TOY_PRIV, 2), 1027)
        self.assertEqual(sign(TOY_PRIV, 3), 1857)
        m, s = forge_product(TOY_PUB, 2, 1027, 3, 1857)
        self.assertEqual((m, s), (6, 2902))
        self.assertEqual(s, sign(TOY_PRIV, 6))
        self.assertTrue(verify(TOY_PUB, m, s))


if __name__ == "__main__":
    unittest.main()
