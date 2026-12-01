"""The probe and the recommended settings against real TLS stacks on 127.0.0.1: OpenSSL 3.5+ (through Node.js)
and Go 1.26+ crypto/tls. Each part skips itself when the stack isn't installed. Nothing leaves this machine.

  PQLEVEL_NODE  path to a node whose bundled OpenSSL is 3.5 or newer (default: `node` on PATH)
  PQLEVEL_GO    path to a go 1.26+ binary (default: `go` on PATH, then ~/sdk/go1.2[6-9]*/bin/go)
"""
import glob
import os
import shutil
import subprocess
import tempfile
import unittest

from pqlevel import config, probe
from pqlevel import groups as G
from tests.fake_tls import FakeServer, tls13_server

HERE = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.join(os.path.dirname(HERE), "lab")


def _version_ok(text: str, want: tuple[int, int]) -> bool:
    try:
        parts = tuple(int(x) for x in text.strip().split(".")[:2])
    except ValueError:
        return False
    return parts >= want


def find_node():
    node = os.environ.get("PQLEVEL_NODE") or shutil.which("node")
    if not node:
        return None
    try:
        v = subprocess.run([node, "-p", "process.versions.openssl"], capture_output=True, text=True, timeout=20).stdout
    except OSError:
        return None
    return node if _version_ok(v, (3, 5)) else None


def find_go():
    cands = [os.environ.get("PQLEVEL_GO"), shutil.which("go")] + sorted(
        glob.glob(os.path.expanduser("~/sdk/go1.2[6-9]*/bin/go")), reverse=True)
    for go in filter(None, cands):
        try:
            out = subprocess.run([go, "env", "GOVERSION"], capture_output=True, text=True, timeout=30,
                                 env={**os.environ, "GOTOOLCHAIN": "local"}).stdout.strip()
        except OSError:
            continue
        if out.startswith("go") and _version_ok(out[2:], (1, 26)):
            return go
    return None


class Process:
    """Start a lab server and read its "ready ..." line."""

    def __init__(self, argv, env=None):
        self.p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
        line = self.p.stdout.readline().strip()
        if not line.startswith("ready"):
            self.stop()
            raise RuntimeError(f"lab server did not start: {line!r}")
        self.port = int(line.split()[1].rsplit(":", 1)[-1])

    def stop(self):
        self.p.terminate()
        try:
            self.p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.p.kill()
            self.p.wait(timeout=10)
        self.p.stdout.close()


NODE = find_node()
GO = find_go()
OPENSSL_CLI = shutil.which("openssl")


def make_cert(d: str) -> None:
    subprocess.run([OPENSSL_CLI, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-keyout", os.path.join(d, "key.pem"), "-out", os.path.join(d, "cert.pem"), "-days", "2",
                    "-subj", "/CN=localhost"], check=True, capture_output=True)


@unittest.skipUnless(NODE and OPENSSL_CLI, "needs node with OpenSSL 3.5+ and the openssl command")
class OpenSSLServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        make_cert(cls.tmp.name)
        script = os.path.join(LAB, "node_server.js")
        cls.servers = {name: Process([NODE, script, "0", groups, cls.tmp.name])
                       for name, groups in [("default", "auto"), ("hybrid", config.OPENSSL_SERVER["hybrid"]),
                                            ("cnsa2", config.OPENSSL_SERVER["cnsa2"])]}

    @classmethod
    def tearDownClass(cls):
        for s in cls.servers.values():
            s.stop()
        cls.tmp.cleanup()

    def port(self, name):
        return self.servers[name].port

    def test_openssl_default_accepts_only_the_768_hybrid(self):
        rep = probe.scan("127.0.0.1", self.port("default"), delay=0, profiles=())
        self.assertEqual(rep.has(G.X25519MLKEM768), True)
        self.assertEqual(rep.has(G.SECP384R1MLKEM1024), False)
        self.assertEqual(rep.has(G.MLKEM1024), False)
        self.assertEqual(rep.best, "ML-KEM-768 hybrid")

    def test_real_key_shares_are_accepted(self):
        for code in (G.X25519MLKEM768, G.SECP256R1MLKEM768, G.SECP384R1MLKEM1024):
            c = probe.confirm("127.0.0.1", self.port("hybrid"), code)
            self.assertEqual(c.state, "yes", (G.name(code), c.detail))
        self.assertEqual(probe.confirm("127.0.0.1", self.port("cnsa2"), G.MLKEM1024).state, "yes")

    def test_hybrid_string(self):
        port = self.port("hybrid")
        got = {k: probe.client("127.0.0.1", port, k).group for k in
               ("chrome", "chrome-cnsa2", "firefox-mlkem1024", "go126", "openssl35", "max1024")}
        self.assertEqual(got["chrome"], G.X25519MLKEM768)
        self.assertEqual(got["chrome-cnsa2"], G.X25519MLKEM768)  # it offers ML-KEM-1024 alone, not a hybrid
        self.assertEqual(got["firefox-mlkem1024"], G.X25519MLKEM768)
        self.assertEqual(got["go126"], G.SECP384R1MLKEM1024)  # after a HelloRetryRequest
        self.assertEqual(got["openssl35"], G.X25519MLKEM768)
        self.assertEqual(got["max1024"], G.SECP384R1MLKEM1024)
        pref = probe.prefer("127.0.0.1", port, G.SECP384R1MLKEM1024, G.X25519MLKEM768)
        self.assertEqual(pref.picks, (G.SECP384R1MLKEM1024, G.SECP384R1MLKEM1024))

    def test_cnsa2_string_serves_the_browser_settings(self):
        port = self.port("cnsa2")
        cnsa = probe.client("127.0.0.1", port, "chrome-cnsa2")
        self.assertEqual((cnsa.group, cnsa.answer.kind), (G.MLKEM1024, "hello_retry"))
        self.assertEqual(probe.client("127.0.0.1", port, "firefox-mlkem1024").group, G.MLKEM1024)
        plain = probe.client("127.0.0.1", port, "chrome")
        self.assertEqual((plain.group, plain.answer.kind), (G.X25519MLKEM768, "server_hello"))  # no extra trip

    def test_recommended_client_string_builds_the_max1024_hello(self):
        srv = FakeServer(tls13_server({G.X25519MLKEM768}))
        self.addCleanup(srv.close)
        subprocess.run([NODE, os.path.join(LAB, "node_client.js"), str(srv.port), config.OPENSSL_CLIENT],
                       capture_output=True, text=True, timeout=30)
        h = srv.hellos[0]
        self.assertEqual(h["groups"][:5], [G.SECP384R1MLKEM1024, G.X25519MLKEM768, G.X25519, G.SECP256R1,
                                           G.SECP384R1])
        self.assertEqual(set(h["shares"]), {G.SECP384R1MLKEM1024, G.X25519MLKEM768})


@unittest.skipUnless(GO, "needs a Go 1.26+ toolchain")
class GoStack(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.bin = os.path.join(cls.tmp.name, "goserver")
        env = {**os.environ, "GOTOOLCHAIN": "local", "GOFLAGS": "-mod=mod"}
        subprocess.run([GO, "build", "-o", cls.bin, "."], cwd=os.path.join(LAB, "goserver"), check=True,
                       capture_output=True, env=env, timeout=600)
        cls.server = Process([cls.bin, "-listen", "127.0.0.1:0"])

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        cls.tmp.cleanup()

    def go_client(self, port, curves=""):
        args = [self.bin, "-connect", f"127.0.0.1:{port}"] + (["-curves", curves] if curves else [])
        return subprocess.run(args, capture_output=True, text=True, timeout=30).stdout.strip()

    def test_go_server_accepts_1024_but_prefers_768(self):
        port = self.server.port
        self.assertEqual(probe.support("127.0.0.1", port, G.SECP384R1MLKEM1024).state, "yes")
        self.assertEqual(probe.confirm("127.0.0.1", port, G.SECP384R1MLKEM1024).state, "yes")
        pref = probe.prefer("127.0.0.1", port, G.SECP384R1MLKEM1024, G.X25519MLKEM768)
        self.assertEqual(pref.picks, (G.X25519MLKEM768, G.X25519MLKEM768))
        self.assertEqual(probe.client("127.0.0.1", port, "max1024").group, G.X25519MLKEM768)

    def test_go_client_settings(self):
        self.assertEqual(self.go_client(self.server.port), "group X25519MLKEM768")
        self.assertEqual(self.go_client(self.server.port, "SecP384r1MLKEM1024"), "group SecP384r1MLKEM1024")

    @unittest.skipUnless(NODE and OPENSSL_CLI, "needs node with OpenSSL 3.5+")
    def test_go_client_against_openssl_servers(self):
        with tempfile.TemporaryDirectory() as d:
            make_cert(d)
            script = os.path.join(LAB, "node_server.js")
            hybrid = Process([NODE, script, "0", config.OPENSSL_SERVER["hybrid"], d])
            default = Process([NODE, script, "0", "auto", d])
            try:
                self.assertEqual(self.go_client(hybrid.port), "group SecP384r1MLKEM1024")
                self.assertEqual(self.go_client(default.port), "group X25519MLKEM768")
                self.assertIn("handshake failure", self.go_client(default.port, "SecP384r1MLKEM1024"))
            finally:
                hybrid.stop()
                default.stop()


if __name__ == "__main__":
    unittest.main()
