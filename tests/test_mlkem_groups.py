import os
import unittest

from pqlevel import curves, mlkem
from pqlevel import groups as G


class EncapsulationKeys(unittest.TestCase):
    def test_sizes_match_fips_203_table_3(self):
        self.assertEqual(mlkem.EK_LEN, {512: 800, 768: 1184, 1024: 1568})
        self.assertEqual(mlkem.CT_LEN, {512: 768, 768: 1088, 1024: 1568})

    def test_keys_pass_the_modulus_check(self):
        for level in (512, 768, 1024):
            for _ in range(5):
                ek = mlkem.encapsulation_key(level)
                self.assertEqual(len(ek), mlkem.EK_LEN[level])
                self.assertTrue(mlkem.passes_modulus_check(ek, level))
                coeffs = mlkem.decode12(ek[:-32])
                self.assertEqual(len(coeffs), 256 * mlkem.RANK[level])
                self.assertEqual(mlkem.encode12(coeffs), ek[:-32])

    def test_random_bytes_almost_never_pass(self):
        # each 12-bit value is >= 3329 with probability 767/4096, over 2048 values for ML-KEM-1024
        self.assertFalse(mlkem.passes_modulus_check(os.urandom(1568), 1024))

    def test_rejection_sampling_drops_values_at_or_above_q(self):
        first = bytes([0xFF, 0xFF, 0xFF]) + bytes([0x01, 0x00, 0x00]) * 63
        stream = iter([first] + [os.urandom(192) for _ in range(40)])
        ek = mlkem.encapsulation_key(512, lambda n: next(stream)[:n] if n == 192 else os.urandom(n))
        self.assertEqual(mlkem.decode12(ek[:3]), [1, 0])  # the two 0xFFF values were dropped

    def test_wrong_length_or_level_fails(self):
        self.assertFalse(mlkem.passes_modulus_check(mlkem.encapsulation_key(768), 1024))
        with self.assertRaises(ValueError):
            mlkem.encapsulation_key(256)


class KeyShares(unittest.TestCase):
    def test_every_share_has_the_rfc_size(self):
        for code in G.SHAREABLE:
            self.assertEqual(len(G.key_share(code)), G.BY_CODE[code].client_share, G.name(code))

    def test_rfc_10024_component_order(self):
        x = G.key_share(G.X25519MLKEM768)  # ML-KEM first: the historical exception
        self.assertTrue(mlkem.passes_modulus_check(x[:1184], 768))
        p = G.key_share(G.SECP384R1MLKEM1024)  # elliptic-curve point first
        curves.decode_point(curves.P384, p[:97])
        self.assertTrue(mlkem.passes_modulus_check(p[97:], 1024))
        q = G.key_share(G.SECP256R1MLKEM768)
        curves.decode_point(curves.P256, q[:65])
        self.assertTrue(mlkem.passes_modulus_check(q[65:], 768))

    def test_registry_facts(self):
        self.assertEqual(G.BY_CODE[0x11ED].name, "SecP384r1MLKEM1024")
        self.assertEqual(G.BY_CODE[0x0202].category, 5)
        self.assertEqual(G.BY_CODE[0x11EC].category, 3)
        self.assertEqual(G.lookup("secp384r1mlkem1024"), 0x11ED)
        self.assertEqual(G.lookup("0x11ec"), 0x11EC)
        self.assertEqual(G.level(0x11ED), "ML-KEM-1024 hybrid")
        self.assertEqual(G.level(0x0202), "ML-KEM-1024 alone")
        self.assertEqual(G.level(0x001D), "classical only")
        with self.assertRaises(KeyError):
            G.lookup("kyber512")
        with self.assertRaises(ValueError):
            G.key_share(G.KYBER_DRAFT)


if __name__ == "__main__":
    unittest.main()
