import struct
import unittest

from pqlevel import ssh as S
from tests.fake_ssh import FakeSSH, kexinit_payload

# The lists three code hosts sent on 3 December 2026 (results/ssh-2026-12-03.json).
GITHUB = ("mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,"
          "curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,"
          "diffie-hellman-group-exchange-sha256,kex-strict-s-v00@openssh.com").split(",")
GITLAB = ("mlkem768x25519-sha256,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,"
          "ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group14-sha256,diffie-hellman-group14-sha1,"
          "kex-strict-s-v00@openssh.com").split(",")
AZURE = ("diffie-hellman-group14-sha256,diffie-hellman-group16-sha512,diffie-hellman-group-exchange-sha256,"
         "diffie-hellman-group18-sha512").split(",")


def info(kex, hostkeys=("ssh-ed25519",)):
    i = S.ServerInfo("x", 22, "SSH-2.0-test")
    i.lists = {"kex": tuple(kex), "hostkey": tuple(hostkeys)}
    return i


class KexinitFormat(unittest.TestCase):
    def test_round_trip(self):
        p = kexinit_payload(GITHUB, ["ssh-ed25519", "rsa-sha2-512"])
        lists = S.parse_kexinit(p)
        self.assertEqual(list(lists["kex"]), GITHUB)
        self.assertEqual(lists["hostkey"], ("ssh-ed25519", "rsa-sha2-512"))
        self.assertEqual(lists["lang_c2s"], ())

    def test_wrong_message_and_truncation(self):
        with self.assertRaises(S.SSHError):
            S.parse_kexinit(b"\x15" + bytes(40))
        with self.assertRaises(S.SSHError):
            S.parse_kexinit(kexinit_payload(GITHUB, ["ssh-ed25519"])[:60])

    def test_packet_padding_rules(self):
        for n in range(0, 40):
            pkt = S.packet(bytes(n))
            length, pad = struct.unpack("!IB", pkt[:5])
            self.assertEqual(len(pkt), 4 + length)
            self.assertEqual(len(pkt) % 8, 0)
            self.assertGreaterEqual(pad, 4)

    def test_our_kexinit_parses(self):
        payload = S.kexinit()[5:]
        length, pad = struct.unpack("!IB", S.kexinit()[:5])
        lists = S.parse_kexinit(S.kexinit()[5:4 + length - pad])
        self.assertEqual(lists["kex"][0], "mlkem768x25519-sha256")
        self.assertIn("ext-info-c", lists["kex"])
        self.assertTrue(payload)


class Negotiation(unittest.TestCase):
    """RFC 4253 7.1: the first method on the CLIENT's list that the server also has."""

    def test_github(self):
        i = info(GITHUB)
        self.assertEqual(i.negotiate(S.CLIENTS["openssh-8.9"])[0], "curve25519-sha256")
        self.assertEqual(i.negotiate(S.CLIENTS["openssh-9.0"])[0], "sntrup761x25519-sha512@openssh.com")
        self.assertEqual(i.negotiate(S.CLIENTS["openssh-9.9"])[0], "sntrup761x25519-sha512")
        self.assertEqual(i.negotiate(S.CLIENTS["openssh-10"])[0], "mlkem768x25519-sha256")

    def test_gitlab_has_mlkem_but_not_sntrup(self):
        i = info(GITLAB)
        self.assertEqual(i.negotiate(S.CLIENTS["openssh-9.0"])[0], "curve25519-sha256")
        self.assertEqual(i.negotiate(S.CLIENTS["openssh-9.9"])[0], "mlkem768x25519-sha256")
        self.assertEqual(i.verdict(), "post-quantum key exchange offered")

    def test_finite_field_only(self):
        i = info(AZURE, ("rsa-sha2-512", "rsa-sha2-256"))
        self.assertEqual(i.pq_kex(), [])
        self.assertEqual(i.verdict(), "classical key exchange only")
        self.assertEqual(i.negotiate(S.CLIENTS["openssh-10"]), ("diffie-hellman-group-exchange-sha256", "rsa-sha2-512"))

    def test_pseudo_methods_are_not_methods(self):
        i = info(["kex-strict-s-v00@openssh.com", "ext-info-s", "curve25519-sha256"])
        self.assertEqual(i.kex, ("curve25519-sha256",))

    def test_host_keys(self):
        i = info(GITHUB, ("rsa-sha2-512", "ssh-ed25519", "ssh-mldsa44-ed25519"))
        # OpenSSH 10.6 lists the ML-DSA hybrid after every classical type, so a first connection picks ed25519
        self.assertEqual(i.negotiate(S.CLIENTS["openssh-10"])[1], "ssh-ed25519")
        self.assertEqual(i.pq_hostkeys(), ["ssh-mldsa44-ed25519"])
        self.assertEqual(info(GITHUB, ("ssh-mldsa44-ed25519",)).negotiate(S.CLIENTS["openssh-10"])[1],
                         "ssh-mldsa44-ed25519")
        self.assertEqual(info(GITHUB, ("ssh-mldsa44-ed25519",)).negotiate(S.CLIENTS["openssh-9.0"])[1], "")

    def test_old_pq_method_alone(self):
        i = info(["sntrup4591761x25519-sha512@tinyssh.org", "curve25519-sha256"])
        self.assertEqual(i.verdict(), "only a superseded post-quantum method")

    def test_client_lists_are_ordered_like_openssh(self):
        self.assertEqual(S.CLIENTS["openssh-8.9"].kex[0], "curve25519-sha256")
        self.assertEqual(S.CLIENTS["openssh-8.9"].kex.index("sntrup761x25519-sha512@openssh.com"), 5)
        self.assertEqual(S.CLIENTS["openssh-9.0"].kex[0], "sntrup761x25519-sha512@openssh.com")
        self.assertNotIn("mlkem768x25519-sha256", S.CLIENTS["openssh-9.0"].kex)
        self.assertEqual(S.CLIENTS["openssh-10"].hostkeys[-1], "ssh-mldsa44-ed25519")


class AgainstFakeServers(unittest.TestCase):
    def test_eager_server(self):
        srv = FakeSSH(kex=GITLAB, hostkeys=("ssh-ed25519", "ssh-dss"), banner=b"SSH-2.0-GitLab-SSHD")
        try:
            i = S.fetch("127.0.0.1", srv.port, timeout=5)
        finally:
            srv.close()
        self.assertEqual(i.error, "")
        self.assertEqual(i.banner, "SSH-2.0-GitLab-SSHD")
        self.assertEqual(i.pq_kex(), ["mlkem768x25519-sha256"])
        self.assertFalse(i.sent_kexinit)
        self.assertEqual(srv.received[0], b"SSH-2.0-pqlevel\r")
        text = "\n".join(S.report_lines(i))
        self.assertIn("ssh-dss (DSA)", text)
        self.assertIn("gets curve25519-sha256 [CLASSICAL]", text)

    def test_lines_before_the_version(self):
        srv = FakeSSH(kex=GITHUB, pre_lines=(b"Welcome", b"Authorised use only"))
        try:
            i = S.fetch("127.0.0.1", srv.port, timeout=5)
        finally:
            srv.close()
        self.assertEqual(i.error, "")
        self.assertEqual(i.banner, "SSH-2.0-OpenSSH_10.6")

    def test_server_that_waits_for_the_client(self):
        srv = FakeSSH(kex=GITHUB, mode="lazy")
        try:
            i = S.fetch("127.0.0.1", srv.port, timeout=8, wait_for_server=0.5)
        finally:
            srv.close()
        self.assertEqual(i.error, "")
        self.assertTrue(i.sent_kexinit)
        self.assertEqual(i.pq_kex()[0], "mlkem768x25519-sha256")

    def test_errors(self):
        for mode, needle in (("http", "not an SSH server"), ("huge", "implausible"), ("silent", "timed out")):
            srv = FakeSSH(mode=mode)
            try:
                i = S.fetch("127.0.0.1", srv.port, timeout=2, wait_for_server=0.3)
            finally:
                srv.close()
            self.assertIn(needle.lower(), i.error.lower(), (mode, i.error))
            self.assertEqual(i.verdict(), "no answer")

    def test_nothing_listening(self):
        import socket
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        i = S.fetch("127.0.0.1", port, timeout=2)
        self.assertTrue(i.error)


if __name__ == "__main__":
    unittest.main()
