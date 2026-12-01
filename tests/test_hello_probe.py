import unittest

from pqlevel import groups as G
from pqlevel import probe
from pqlevel.hello import client_hello, exchange, parse_server_hello
from pqlevel.profiles import PROFILES
from tests.fake_tls import FakeServer, alert, parse_client_hello, record, server_hello, tls13_server

HYBRIDS = {G.X25519MLKEM768, G.SECP256R1MLKEM768, G.SECP384R1MLKEM1024}
CLASSIC = {G.X25519, G.SECP256R1, G.SECP384R1}


class ClientHelloShape(unittest.TestCase):
    def test_empty_key_share_is_sent_on_purpose(self):
        h = parse_client_hello(client_hello("bank.example", (G.SECP384R1MLKEM1024,)))
        self.assertEqual(h["sni"], "bank.example")
        self.assertEqual(h["groups"], [0x11ED])
        self.assertIn(51, h["extensions"])
        self.assertEqual(h["extensions"][51], b"\x00\x00")  # an empty client_shares vector (RFC 8446 4.2.8)
        self.assertEqual(h["versions"], [0x0304, 0x0303])
        self.assertEqual(len(h["session_id"]), 32)

    def test_profile_hellos_carry_the_profile(self):
        for key, p in PROFILES.items():
            h = parse_client_hello(client_hello("x.example", p.groups, [(g, G.key_share(g)) for g in p.shares]))
            self.assertEqual(h["groups"], list(p.groups), key)
            self.assertEqual(set(h["shares"]), set(p.shares), key)
            for g, data in h["shares"].items():
                self.assertEqual(len(data), G.BY_CODE[g].client_share, (key, G.name(g)))

    def test_no_sni_for_an_ip_address(self):
        h = parse_client_hello(client_hello("127.0.0.1", (G.X25519,)))
        self.assertNotIn("sni", h)

    def test_server_hello_parsing(self):
        hrr = parse_server_hello(server_hello(group=0x11ED, hrr=True)[9:])
        self.assertEqual((hrr.kind, hrr.group, hrr.version), ("hello_retry", 0x11ED, 0x0304))
        sh = parse_server_hello(server_hello(group=0x11EC)[9:])
        self.assertEqual((sh.kind, sh.group, sh.share_len), ("server_hello", 0x11EC, 1120))
        tls12 = parse_server_hello(server_hello(group=None, version=None, cipher=0xC02F)[9:])
        self.assertEqual((tls12.kind, tls12.version, tls12.tls13), ("server_hello", 0x0303, False))


class Probes(unittest.TestCase):
    def serve(self, respond):
        srv = FakeServer(respond)
        self.addCleanup(srv.close)
        return srv

    def test_support_reads_hello_retry_and_alerts(self):
        srv = self.serve(tls13_server(HYBRIDS | CLASSIC))
        self.assertEqual(probe.support("127.0.0.1", srv.port, G.SECP384R1MLKEM1024).state, "yes")
        self.assertEqual(probe.support("127.0.0.1", srv.port, G.MLKEM1024).state, "no")
        self.assertEqual(srv.hellos[0]["shares"], {})  # no key was sent

    def test_tls12_only_and_silent_servers(self):
        tls12 = self.serve(lambda h: server_hello(group=None, version=None, cipher=0xC02F))
        s = probe.support("127.0.0.1", tls12.port, G.X25519MLKEM768)
        self.assertEqual(s.state, "no")
        self.assertIn("no TLS 1.3", s.detail)
        silent = self.serve(lambda h: None)
        self.assertEqual(probe.support("127.0.0.1", silent.port, G.X25519MLKEM768).state, "no")
        bye = self.serve(lambda h: alert(0))  # close_notify, as one bank's load balancer answers
        self.assertEqual(probe.support("127.0.0.1", bye.port, G.MLKEM1024).state, "no")
        odd = self.serve(lambda h: alert(80))  # internal_error says nothing about the group
        self.assertEqual(probe.support("127.0.0.1", odd.port, G.X25519MLKEM768).state, "unknown")

    def test_silent_servers_are_asked_again_with_a_fallback(self):
        order = [G.X25519MLKEM768, G.SECP256R1MLKEM768, G.SECP384R1, G.X25519]
        srv = self.serve(tls13_server({G.X25519MLKEM768, G.SECP256R1MLKEM768, G.SECP384R1, G.X25519},
                                      server_order=order, silent=True))
        s = probe.support("127.0.0.1", srv.port, G.SECP384R1MLKEM1024, timeout=1)
        self.assertEqual(s.state, "no", s.detail)
        self.assertIn("picks X25519MLKEM768 over secp384r1", s.detail)
        self.assertEqual(probe.support("127.0.0.1", srv.port, G.SECP256R1MLKEM768, timeout=1).state, "yes")

    def test_a_server_that_prefers_classical_groups_stays_unknown(self):
        order = [G.SECP384R1, G.X25519MLKEM768]
        srv = self.serve(tls13_server({G.X25519MLKEM768, G.SECP384R1}, server_order=order, silent=True))
        s = probe.support("127.0.0.1", srv.port, G.SECP384R1MLKEM1024, timeout=1)
        self.assertEqual(s.state, "unknown", s.detail)

    def test_unreachable_host_is_unknown(self):
        srv = self.serve(lambda h: None)
        port = srv.port
        srv.close()
        self.assertEqual(probe.support("127.0.0.1", port, G.X25519MLKEM768, timeout=2).state, "unknown")

    def test_preference_verdicts(self):
        fixed = self.serve(tls13_server(HYBRIDS, server_order=[G.X25519MLKEM768, G.SECP384R1MLKEM1024]))
        p = probe.prefer("127.0.0.1", fixed.port, G.SECP384R1MLKEM1024, G.X25519MLKEM768)
        self.assertEqual(p.verdict, "prefers X25519MLKEM768 whatever the client's order")
        follows = self.serve(tls13_server(HYBRIDS))
        p = probe.prefer("127.0.0.1", follows.port, G.SECP384R1MLKEM1024, G.X25519MLKEM768)
        self.assertEqual(p.verdict, "follows the client's order")

    def test_client_replays_follow_the_server_rule(self):
        tuples = [{G.SECP384R1MLKEM1024, G.MLKEM1024}, {G.X25519MLKEM768}, CLASSIC]
        srv = self.serve(tls13_server(HYBRIDS | {G.MLKEM1024} | CLASSIC, tuples=tuples))
        got = {k: probe.client("127.0.0.1", srv.port, k) for k in PROFILES}
        self.assertEqual(got["chrome"].group, G.X25519MLKEM768)
        self.assertEqual(got["chrome"].answer.kind, "server_hello")
        self.assertEqual(got["chrome-cnsa2"].group, G.MLKEM1024)
        self.assertEqual(got["chrome-cnsa2"].answer.kind, "hello_retry")
        self.assertEqual(got["firefox-mlkem1024"].group, G.MLKEM1024)
        self.assertEqual(got["go126"].group, G.SECP384R1MLKEM1024)
        self.assertEqual(got["max1024"].group, G.SECP384R1MLKEM1024)
        self.assertEqual(got["max1024"].answer.kind, "server_hello")
        self.assertEqual(got["java27"].level, "ML-KEM-768 hybrid")

    def test_confirm_checks_the_share_size(self):
        good = self.serve(tls13_server(HYBRIDS))
        self.assertEqual(probe.confirm("127.0.0.1", good.port, G.SECP384R1MLKEM1024).state, "yes")
        self.assertEqual(len(good.hellos[0]["shares"][G.SECP384R1MLKEM1024]), 1665)
        short = self.serve(lambda h: server_hello(group=G.SECP384R1MLKEM1024, share_len=97))
        c = probe.confirm("127.0.0.1", short.port, G.SECP384R1MLKEM1024)
        self.assertEqual(c.state, "unknown")
        self.assertIn("expected 1665 bytes", c.detail)

    def test_scan_summarises_a_host(self):
        srv = self.serve(tls13_server(HYBRIDS | CLASSIC))
        rep = probe.scan("127.0.0.1", srv.port, delay=0)
        self.assertTrue(rep.tls13)
        self.assertEqual(rep.best, "ML-KEM-1024 hybrid")
        self.assertEqual(rep.confirmed[G.SECP384R1MLKEM1024].state, "yes")
        self.assertIsNotNone(rep.preference)
        row = rep.row()
        self.assertEqual(row["SecP384r1MLKEM1024"], "yes")
        self.assertEqual(row["MLKEM1024"], "no")
        self.assertEqual(row["client_chrome"], "X25519MLKEM768")

    def test_scan_of_a_classical_server(self):
        srv = self.serve(tls13_server(CLASSIC))
        rep = probe.scan("127.0.0.1", srv.port, delay=0, profiles=("chrome",))
        self.assertEqual(rep.best, "classical only")
        self.assertEqual(rep.clients["chrome"].group, G.X25519)
        self.assertIsNone(rep.preference)

    def test_alert_and_change_cipher_spec_records(self):
        # a server that sends change_cipher_spec before its ServerHello is still read correctly
        srv = self.serve(lambda h: record(20, b"\x01") + server_hello(group=G.X25519MLKEM768, hrr=True))
        ans = exchange("127.0.0.1", srv.port, client_hello("x", (G.X25519MLKEM768,)))
        self.assertEqual((ans.kind, ans.group), ("hello_retry", G.X25519MLKEM768))


if __name__ == "__main__":
    unittest.main()
