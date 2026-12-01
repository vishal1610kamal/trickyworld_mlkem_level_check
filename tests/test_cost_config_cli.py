import contextlib
import io
import os
import tempfile
import unittest

from pqlevel import config, cost
from pqlevel import groups as G
from pqlevel.__main__ import main
from tests.fake_tls import FakeServer, tls13_server


def run(*argv) -> tuple[int, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = main(list(argv))
    return code, out.getvalue()


class Cost(unittest.TestCase):
    def test_reproduces_the_papers_ml_kem_512_number(self):
        r512 = cost.ROWS[0]
        self.assertEqual((r512.k, r512.filtration_rank), (2, 5))
        self.assertEqual(r512.sampler_rank_log2, cost.PAPER_ML_KEM_512_SAMPLER_LOG2)  # paper 1 prints 2^10400

    def test_growth_with_rank(self):
        self.assertEqual([r.sampler_rank_log2 for r in cost.ROWS], [10400, 20384, 33696])
        self.assertEqual([r.lean_exponent_over_c for r in cost.ROWS], [16384, 419904, 4194304])
        self.assertEqual(cost.ROWS[2].lean_exponent_over_c // cost.ROWS[0].lean_exponent_over_c, 256)

    def test_output_mentions_the_caveats(self):
        text = "\n".join(cost.lines())
        self.assertIn("not cost estimates", text)
        self.assertIn("2^1000", text)
        self.assertIn("q = 3329", text)


class Config(unittest.TestCase):
    def test_every_target_renders_both_variants(self):
        for target in config.TARGETS:
            for variant in config.OPENSSL_SERVER:
                self.assertTrue(config.lines(target, variant))

    def test_server_strings_name_only_known_groups(self):
        for s in list(config.OPENSSL_SERVER.values()) + [config.OPENSSL_CLIENT]:
            for tup in s.split("/"):
                for name in tup.split(":"):
                    G.lookup(name.lstrip("*?-"))

    def test_the_hybrid_variant_keeps_everything_hybrid(self):
        first = config.OPENSSL_SERVER["hybrid"].split("/")[0]
        self.assertEqual(first, "SecP384r1MLKEM1024")
        self.assertIn("MLKEM1024", config.OPENSSL_SERVER["cnsa2"].split("/")[0].split(":"))

    def test_unknown_names_are_reported(self):
        with self.assertRaises(KeyError):
            config.lines("iis")
        with self.assertRaises(KeyError):
            config.lines("nginx", "fastest")


class Cli(unittest.TestCase):
    def test_cost_config_profiles(self):
        code, out = run("cost")
        self.assertEqual(code, 0)
        self.assertIn("2^33,696", out)
        code, out = run("config", "nginx", "--variant", "cnsa2")
        self.assertIn("ssl_ecdh_curve SecP384r1MLKEM1024:MLKEM1024/", out)
        code, out = run("profiles")
        self.assertIn("PreferSlowKexAlgorithms", out)

    def test_scan_exit_codes_and_files(self):
        srv = FakeServer(tls13_server({G.X25519MLKEM768, G.SECP384R1MLKEM1024, G.X25519}))
        self.addCleanup(srv.close)
        with tempfile.TemporaryDirectory() as d:
            csv_path, json_path = os.path.join(d, "o.csv"), os.path.join(d, "o.json")
            code, out = run("scan", f"127.0.0.1:{srv.port}", "--delay", "0", "--csv", csv_path, "--json", json_path)
            self.assertEqual(code, 0, out)
            self.assertIn("strongest level on offer: ML-KEM-1024 hybrid", out)
            with open(csv_path, encoding="utf-8") as fh:
                self.assertIn("SecP384r1MLKEM1024", fh.readline())
            self.assertTrue(os.path.getsize(json_path) > 100)
        only768 = FakeServer(tls13_server({G.X25519MLKEM768, G.X25519}))
        self.addCleanup(only768.close)
        code, _ = run("scan", f"127.0.0.1:{only768.port}", "--delay", "0", "--no-confirm")
        self.assertEqual(code, 1)

    def test_scan_summary_for_several_hosts(self):
        a = FakeServer(tls13_server({G.X25519MLKEM768, G.SECP384R1MLKEM1024, G.X25519}))
        b = FakeServer(tls13_server({G.X25519}))
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        code, out = run("scan", f"127.0.0.1:{a.port}", f"127.0.0.1:{b.port}", "--delay", "0", "--clients", "chrome")
        self.assertEqual(code, 0)
        self.assertIn("2 host(s) answered (of 2); TLS 1.3 on 2", out)
        self.assertIn("SecP384r1MLKEM1024       1 of 2", out)
        self.assertIn("ML-KEM-1024 from 0, ML-KEM-768 from 1, neither from 1", out)

    def test_sections_from_the_host_file(self):
        a = FakeServer(tls13_server({G.X25519MLKEM768, G.X25519}))
        b = FakeServer(tls13_server({G.X25519}))
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "hosts.txt")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(f"# == Banks\n127.0.0.1:{a.port}\n# == Government\n127.0.0.1:{b.port}  # a comment\n")
            code, out = run("scan", "--file", path, "--delay", "0", "--no-confirm", "--clients", "chrome")
        self.assertIn("Banks: 1 host(s) answered (of 1)", out)
        self.assertIn("Government: 1 host(s) answered (of 1)", out)

    def test_bad_profile_name(self):
        code, out = run("scan", "127.0.0.1:1", "--clients", "netscape")
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
