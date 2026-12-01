import unittest

from pqlevel import curves

# Public keys for these private scalars, computed by OpenSSL 3.5.7 (Node's crypto.createECDH) on 1 Dec 2026.
P256_VECTORS = [
    ("0000000000000000000000000000000000000000000000000000000000000001",
     "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"),
    ("0000000000000000000000000000000000000000000000000000000000000002",
     "047cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc4766997807775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1"),
    ("0000000000000000000000000000000000000000000000000000000000000003",
     "045ecbe4d1a6330a44c8f7ef951d4bf165e6c6b721efada985fb41661bc6e7fd6c8734640c4998ff7e374b06ce1a64a2ecd82ab036384fb83d9a79b127a27d5032"),
    ("7a3c5b2e9d1f40c6a8b7e2d3f4a5b6c7d8e9f0a1b2c3d4e5f60718293a4b5c6d",
     "040eeb2ff7d1b6403cc940d60318dfe78429b9a740d69e9153f5114823fc8741d83acbb6117f83aab3fad3eadad98b10ca354bd26f3897b9d42d79bde477607f4c"),
    ("ef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd",
     "04d6a3c78069595c4b68a45c5045c2d80a59bfd4b329715e163fbd437c81a13ed83679ee7c9208920a799c6c6b6c7c83a1abe33cd1227f2e4ce7a836fbc884ce0b"),
]
P384_VECTORS = [
    ("000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
     "04aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab73617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f"),
    ("000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002",
     "0408d999057ba3d2d969260045c55b97f089025959a6f434d651d207d19fb96e9e4fe0e86ebe0e64f85b96a9c75295df618e80f1fa5b1b3cedb7bfe8dffd6dba74b275d875bc6cc43e904e505f256ab4255ffd43e94d39e22d61501e700a940e80"),
    ("000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000003",
     "04077a41d4606ffa1464793c7e5fdc7d98cb9d3910202dcd06bea4f240d3566da6b408bbae5026580d02d7e5c70500c831c995f7ca0b0c42837d0bbe9602a9fc998520b41c85115aa5f7684c0edc111eacc24abd6be4b5d298b65f28600a2f1df1"),
    ("000000000000000000000000000000007a3c5b2e9d1f40c6a8b7e2d3f4a5b6c7d8e9f0a1b2c3d4e5f60718293a4b5c6d",
     "048326485312c176a3ae936727b51ffc76fd7e12c61c43518d96c720f56105e9bf59657bb273a632862dc9a056fcd342b2bc4e2e60e4b2180a87d2d408d3564a4b7af290560b17f35b6275f2465b63c3af7e09ded5fc0af257dd345187c0dda70d"),
    ("000000000000c0ffee0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd",
     "04a8ac18ac615ad0cdeb5459d6b989c3f487c6f4b4b522d75d380ca705eb6b65b5a845273c5baa810c1bc946bd2fc8d088bd8aa6e60ad9acc7e84761c11dcf9bdc64978c99e2400c0d6c357b3141de3ea8ad4c56c5c5255e50fd0db3f4da4a136e"),
]


class NistCurves(unittest.TestCase):
    def test_generators_lie_on_their_curves(self):
        for c in (curves.P256, curves.P384):
            self.assertTrue(c.on_curve(c.gx, c.gy), c.name)
            self.assertFalse(c.on_curve(c.gx, c.gy + 1), c.name)

    def test_public_keys_match_openssl(self):
        for c, vectors in ((curves.P256, P256_VECTORS), (curves.P384, P384_VECTORS)):
            for scalar, pub in vectors:
                pt = curves.multiply(c, int(scalar, 16))
                self.assertEqual(curves.encode_point(c, *pt).hex(), pub, (c.name, scalar))

    def test_order_minus_one_gives_the_negated_generator(self):
        for c in (curves.P256, curves.P384):
            self.assertEqual(curves.multiply(c, c.n - 1), (c.gx, (-c.gy) % c.p))
            self.assertIsNone(curves.multiply(c, c.n))

    def test_random_keys_decode_and_lie_on_the_curve(self):
        for c in (curves.P256, curves.P384):
            for _ in range(5):
                key = curves.public_key(c)
                self.assertEqual(len(key), 1 + 2 * c.size)
                x, y = curves.decode_point(c, key)
                self.assertTrue(c.on_curve(x, y))

    def test_off_curve_points_are_refused(self):
        bad = curves.encode_point(curves.P256, curves.P256.gx, curves.P256.gy ^ 1)
        with self.assertRaises(ValueError):
            curves.decode_point(curves.P256, bad)
        with self.assertRaises(ValueError):
            curves.decode_point(curves.P384, b"\x02" + bytes(48))  # compressed form is not what TLS 1.3 sends


class X25519(unittest.TestCase):
    def test_rfc_7748_vectors(self):
        k = bytes.fromhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
        u = bytes.fromhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
        self.assertEqual(curves.x25519(k, u).hex(), "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
        alice = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        bob = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
        nine = (9).to_bytes(32, "little")
        a_pub, b_pub = curves.x25519(alice, nine), curves.x25519(bob, nine)
        self.assertEqual(a_pub.hex(), "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        self.assertEqual(b_pub.hex(), "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        self.assertEqual(curves.x25519(alice, b_pub), curves.x25519(bob, a_pub))

    def test_public_keys_are_on_the_curve_not_the_twist(self):
        p = curves.X25519_P
        for _ in range(10):
            u = int.from_bytes(curves.x25519_public_key(), "little")
            rhs = (u ** 3 + 486662 * u * u + u) % p
            self.assertEqual(pow(rhs, (p - 1) // 2, p), 1)  # Euler's criterion: a square


if __name__ == "__main__":
    unittest.main()
