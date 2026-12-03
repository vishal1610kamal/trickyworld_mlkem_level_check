"""Probes of public sites. Off unless PQLEVEL_LIVE=1, because they leave this machine."""
import os
import unittest

from pqlevel import certs as C
from pqlevel import groups as G
from pqlevel import probe
from pqlevel import ssh as S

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

    def test_github_ssh_offers_ml_kem(self):
        info = S.fetch("github.com", 22, timeout=15)
        self.assertEqual(info.error, "")
        self.assertIn("mlkem768x25519-sha256", info.pq_kex())
        self.assertEqual(info.negotiate(S.CLIENTS["openssh-10"])[0], "mlkem768x25519-sha256")

    def test_google_certificate_is_read(self):
        rep = C.fetch("www.google.com", 443, timeout=15)
        self.assertEqual(rep.error, "")
        self.assertTrue(rep.leaf.key.label)


if __name__ == "__main__":
    unittest.main()
