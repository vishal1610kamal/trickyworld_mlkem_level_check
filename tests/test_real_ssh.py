"""Against a real OpenSSH server started for the test (on 127.0.0.1, as the current user, with a throwaway host key),
and the real ssh client. Skipped when sshd, ssh or ssh-keygen is missing. PQLEVEL_SSHD can point to another sshd.
"""
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
import unittest

from pqlevel import local as L
from pqlevel import ssh as S

SSHD = os.environ.get("PQLEVEL_SSHD") or shutil.which("sshd") or ("/usr/sbin/sshd" if os.path.exists("/usr/sbin/sshd") else None)
HAVE = bool(SSHD and shutil.which("ssh") and shutil.which("ssh-keygen"))
MOZILLA_KEX = ("curve25519-sha256@libssh.org,ecdh-sha2-nistp521,ecdh-sha2-nistp384,ecdh-sha2-nistp256,"
               "diffie-hellman-group-exchange-sha256")
NO_AUTH = ["-F", "/dev/null", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o",
           "UserKnownHostsFile=/dev/null", "-o", "GlobalKnownHostsFile=/dev/null", "-o", "PubkeyAuthentication=no",
           "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no", "-o",
           "GSSAPIAuthentication=no", "-o", "IdentitiesOnly=yes", "-o", "IdentityFile=/dev/null", "-o",
           "ConnectTimeout=5"]


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@unittest.skipUnless(HAVE, "needs sshd, ssh and ssh-keygen")
class RealOpenSSH(unittest.TestCase):
    def start(self, extra: str = "") -> int:
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "pqlevel-test", "-f",
                        os.path.join(d, "hostkey")], check=True)
        port = free_port()
        cfg = os.path.join(d, "sshd_config")
        with open(cfg, "w") as fh:
            fh.write(f"Port {port}\nListenAddress 127.0.0.1\nHostKey {d}/hostkey\nPidFile {d}/pid\n"
                     f"UsePAM no\nStrictModes no\n{extra}")
        self.cfg = cfg
        log = open(os.path.join(d, "sshd.log"), "wb")
        self.addCleanup(log.close)
        proc = subprocess.Popen([SSHD, "-D", "-e", "-f", cfg], stdout=subprocess.DEVNULL, stderr=log)
        self.addCleanup(proc.wait)
        self.addCleanup(proc.terminate)
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                return port
            except OSError:
                if proc.poll() is not None:
                    with open(os.path.join(d, "sshd.log"), "rb") as fh:
                        self.skipTest(f"sshd would not start: {fh.read().decode()[:200]}")
                time.sleep(0.1)
        self.skipTest("sshd did not start listening")

    def client_kex(self, port: int, kex: list[str] | None = None) -> str:
        args = ["ssh", "-v", *NO_AUTH, "-p", str(port)]
        if kex:
            args += ["-o", "KexAlgorithms=" + ",".join(kex)]
        out = subprocess.run(args + ["127.0.0.1", "true"], capture_output=True, text=True, timeout=30).stderr
        m = re.search(r"kex: algorithm: (\S+)", out)
        self.assertTrue(m, out[-500:])
        return m.group(1)

    def test_default_server_offers_a_post_quantum_method(self):
        port = self.start()
        info = S.fetch("127.0.0.1", port, timeout=5)
        self.assertEqual(info.error, "")
        self.assertTrue(info.banner.startswith("SSH-2.0-OpenSSH_"))
        self.assertTrue(info.pq_kex(), info.kex)
        self.assertEqual(info.hostkeys, ("ssh-ed25519",))
        self.assertIsNone(L.sshd_kex_setting(self.cfg))

    def test_a_copied_hardening_line_removes_it(self):
        port = self.start(f"KexAlgorithms {MOZILLA_KEX}\n")
        info = S.fetch("127.0.0.1", port, timeout=5)
        self.assertEqual(info.pq_kex(), [])
        self.assertEqual(info.verdict(), "classical key exchange only")
        found = L.sshd_kex_setting(self.cfg)
        self.assertEqual(found[1], MOZILLA_KEX)
        self.assertEqual(L.sshd_kex_items("sshd", found[1])[0].level, "change")

    def test_predictions_match_the_real_client(self):
        """For each OpenSSH generation, give the real ssh client that generation's default order (the methods this
        client knows) and check that the server picks what negotiate() predicts."""
        port = self.start()
        info = S.fetch("127.0.0.1", port, timeout=5)
        known = set(subprocess.run(["ssh", "-Q", "kex"], capture_output=True, text=True).stdout.split())
        for c in S.CLIENTS.values():
            order = [k for k in c.kex if k in known]
            client = S.Client(c.key, c.label, tuple(order), c.hostkeys, c.source)
            predicted = info.negotiate(client)[0]
            self.assertEqual(self.client_kex(port, order), predicted, c.label)

    def test_local_client_settings(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        cfg = os.path.join(d, "config")
        with open(cfg, "w") as fh:
            fh.write(f"Host pinned.example\n  KexAlgorithms {MOZILLA_KEX}\n")
        code, out = L.run(["ssh", "-F", cfg, "-G", "pinned.example"])
        self.assertEqual(code, 0, out)
        kex = L.effective_config(out)["kexalgorithms"][0].split(",")
        self.assertEqual(L.kex_items(kex, "ssh")[0].level, "change")
        code, out = L.run(["ssh", "-V"])
        self.assertIsNotNone(L.openssh_version(out), out)


if __name__ == "__main__":
    unittest.main()
