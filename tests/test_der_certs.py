import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest

from pqlevel import certs as C
from pqlevel import der

FIX = os.path.join(os.path.dirname(__file__), "fixtures")


def load(name: str) -> bytes:
    with open(os.path.join(FIX, name), encoding="ascii") as fh:
        return ssl.PEM_cert_to_DER_cert(fh.read())


# A tiny DER writer, only to build a certificate-shaped object with an ML-DSA-44 key: no stdlib tool can sign one.
def tlv(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 0x80:
        return bytes([tag, n]) + body
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(raw)]) + raw + body


def oid_bytes(dotted: str) -> bytes:
    parts = [int(p) for p in dotted.split(".")]
    out = bytes([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.append(0x80 | (p & 0x7F))
            p >>= 7
        out += bytes(reversed(chunk))
    return tlv(0x06, out)


def name(cn: str) -> bytes:
    return tlv(0x30, tlv(0x31, tlv(0x30, oid_bytes("2.5.4.3") + tlv(0x0C, cn.encode()))))


def mldsa_cert() -> bytes:
    alg = tlv(0x30, oid_bytes("2.16.840.1.101.3.4.3.17"))
    validity = tlv(0x30, tlv(0x17, b"260101000000Z") + tlv(0x17, b"360101000000Z"))
    spki = tlv(0x30, alg + tlv(0x03, b"\x00" + bytes(1312)))
    tbs = tlv(0x30, tlv(0xA0, tlv(0x02, b"\x02")) + tlv(0x02, b"\x01") + alg + name("pq root") + validity
              + name("pq root") + spki)
    return tlv(0x30, tbs + alg + tlv(0x03, b"\x00" + bytes(2420)))


class Parse(unittest.TestCase):
    def test_key_types_and_sizes(self):
        cases = {
            "rsa2048.pem": ("RSA-2048", "RSA under 3072"),
            "rsa3072.pem": ("RSA-3072", "stopgap"),
            "p256.pem": ("ECDSA P-256", "256-bit curve"),
            "p384.pem": ("ECDSA P-384", "stopgap"),
            "ed25519.pem": ("Ed25519", "256-bit curve"),
        }
        for f, (label, verdict) in cases.items():
            c = der.parse(load(f))
            self.assertEqual(c.key.label, label, f)
            self.assertEqual(der.rating(c.key)[0], verdict, f)
            self.assertTrue(c.self_signed, f)
            self.assertEqual(c.subject_o, "pqlevel tests")
            self.assertTrue(c.subject_cn.endswith(".test"), f)

    def test_signature_algorithm_and_issuer(self):
        leaf = der.parse(load("leaf-p256-by-p384.pem"))
        self.assertEqual(leaf.key.label, "ECDSA P-256")
        self.assertEqual(leaf.signature, "ECDSA with SHA-384")
        self.assertEqual(leaf.issuer_cn, "pqlevel test CA")
        self.assertFalse(leaf.self_signed)
        self.assertEqual(der.parse(load("rsa2048.pem")).signature, "RSA with SHA-256")
        self.assertEqual(der.parse(load("ed25519.pem")).signature, "Ed25519")

    def test_ml_dsa(self):
        c = der.parse(mldsa_cert())
        self.assertEqual(c.key.family, "ML-DSA-44")
        self.assertEqual(c.signature, "ML-DSA-44")
        self.assertEqual(der.rating(c.key)[0], "post-quantum")
        self.assertEqual(c.subject_cn, "pq root")

    def test_oid_decoding(self):
        self.assertEqual(der.oid(oid_bytes("1.2.840.10045.3.1.7")[2:]), "1.2.840.10045.3.1.7")
        self.assertEqual(der.oid(oid_bytes("2.16.840.1.101.3.4.3.19")[2:]), "2.16.840.1.101.3.4.3.19")

    def test_ratings_for_other_keys(self):
        self.assertEqual(der.rating(der.KeyInfo("EC", 256, "secp256k1"))[0], "256-bit curve")
        self.assertEqual(der.rating(der.KeyInfo("EC", 224, "1.3.132.0.33"))[0], "other curve")
        self.assertEqual(der.rating(der.KeyInfo("EC", 521, "P-521"))[0], "stopgap")
        self.assertEqual(der.rating(der.KeyInfo("Ed448", 448))[0], "EdDSA")
        self.assertEqual(der.rating(der.KeyInfo("RSA", 4096))[0], "stopgap")

    def test_garbage(self):
        good = load("p256.pem")
        for bad in (b"", b"\x30", good[:40], b"\x30\x84\xff\xff\xff\xff", bytes([0x1F, 1, 0])):
            with self.assertRaises((der.DERError, ValueError, IndexError)):
                der.parse(bad)


@unittest.skipUnless(shutil.which("openssl"), "needs the openssl command to make a throwaway server key")
class AgainstALocalTLSServer(unittest.TestCase):
    """A real TLS server (Python's ssl) with a fresh P-384 CA and a P-256 server certificate it signed."""

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        d = cls.dir

        def run(*args):
            subprocess.run(["openssl", *args], cwd=d, check=True, capture_output=True)

        run("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-keyout", "ca.key",
            "-out", "ca.pem", "-days", "2", "-subj", "/CN=throwaway CA", "-addext", "basicConstraints=critical,CA:TRUE")
        run("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "srv.key",
            "-out", "srv.csr", "-subj", "/CN=localhost")
        run("x509", "-req", "-in", "srv.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
            "-out", "srv.pem", "-days", "2", "-sha384")
        with open(os.path.join(d, "chain.pem"), "w") as out:
            for part in ("srv.pem", "ca.pem"):
                with open(os.path.join(d, part)) as fh:
                    out.write(fh.read())
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(os.path.join(d, "chain.pem"), os.path.join(d, "srv.key"))
        cls.sock = socket.socket()
        cls.sock.bind(("127.0.0.1", 0))
        cls.sock.listen(8)
        cls.port = cls.sock.getsockname()[1]

        def serve():
            while True:
                try:
                    conn, _ = cls.sock.accept()
                except OSError:
                    return
                try:
                    with ctx.wrap_socket(conn, server_side=True) as t:
                        t.recv(1)
                except (OSError, ssl.SSLError):
                    pass

        threading.Thread(target=serve, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.sock.close()
        shutil.rmtree(cls.dir, ignore_errors=True)

    def test_chain(self):
        rep = C.fetch("127.0.0.1", self.port, timeout=5)
        self.assertEqual(rep.error, "")
        self.assertTrue(rep.tls_version.startswith("TLSv1."))
        self.assertEqual(rep.leaf.key.label, "ECDSA P-256")
        self.assertEqual(rep.leaf.signature, "ECDSA with SHA-384")
        self.assertEqual(rep.leaf.issuer_cn, "throwaway CA")
        if rep.chain_complete:  # Python 3.13+
            self.assertEqual([c.key.label for c in rep.certs], ["ECDSA P-256", "ECDSA P-384"])
            self.assertTrue(rep.certs[1].self_signed)
        self.assertEqual(rep.weakest(), "256-bit curve")
        row = rep.row()
        self.assertEqual(row["leaf_rating"], "256-bit curve")
        text = "\n".join(C.report_lines(rep))
        self.assertIn("ECDSA P-256", text)

    def test_nothing_listening(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        rep = C.fetch("127.0.0.1", port, timeout=2)
        self.assertTrue(rep.error)
        self.assertIn("no answer", C.report_lines(rep)[1])


if __name__ == "__main__":
    unittest.main()
