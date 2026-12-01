"""Probes of public sites. Off unless PQLEVEL_LIVE=1, because they leave this machine."""
import os
import unittest

from pqlevel import groups as G
from pqlevel import probe

LIVE = os.environ.get("PQLEVEL_LIVE") == "1"


@unittest.skipUnless(LIVE, "set PQLEVEL_LIVE=1 to probe public sites")
class Live(unittest.TestCase):
    def test_cloudflare_edge_offers_only_the_768_hybrid(self):
        # Cloudflare's docs list X25519MLKEM768 (and the obsolete Kyber draft) as its hybrids
        rep = probe.scan("www.cloudflare.com", timeout=15, profiles=("chrome",))
        self.assertTrue(rep.tls13, rep.errors)
        self.assertTrue(rep.has(G.X25519MLKEM768))
        self.assertFalse(rep.has(G.SECP384R1MLKEM1024))
        self.assertEqual(rep.clients["chrome"].group, G.X25519MLKEM768)

    def test_google_answers_the_empty_key_share(self):
        base = probe.baseline("www.google.com", 443, 15)
        self.assertEqual(base.kind, "hello_retry", base.describe())


if __name__ == "__main__":
    unittest.main()
