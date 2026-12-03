import base64
import contextlib
import io
import os
import secrets
import shutil
import tempfile
import unittest

from pqlevel.__main__ import main
from tests.fake_ssh import FakeSSH
from tests.test_ssh import AZURE, GITHUB, GITLAB


def run(argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = main(argv)
    return code, out.getvalue()


class SSHCommand(unittest.TestCase):
    def test_single_host_exit_codes(self):
        srv = FakeSSH(kex=GITLAB)
        try:
            code, out = run(["ssh", f"127.0.0.1:{srv.port}", "--timeout", "5"])
        finally:
            srv.close()
        self.assertEqual(code, 0, out)
        self.assertIn("post-quantum key exchange: mlkem768x25519-sha256", out)
        srv = FakeSSH(kex=AZURE, hostkeys=("rsa-sha2-512",))
        try:
            code, out = run(["ssh", f"127.0.0.1:{srv.port}", "--timeout", "5"])
        finally:
            srv.close()
        self.assertEqual(code, 2, out)
        self.assertIn("none offered", out)

    def test_file_csv_and_summary(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        servers = [FakeSSH(kex=GITHUB), FakeSSH(kex=GITLAB)]
        try:
            hosts = os.path.join(d, "hosts.txt")
            with open(hosts, "w") as fh:
                fh.write("# == Code hosting\n" + "".join(f"127.0.0.1:{s.port}  # test\n" for s in servers))
            csv_path = os.path.join(d, "out.csv")
            code, out = run(["ssh", "--file", hosts, "--csv", csv_path, "--timeout", "5"])
        finally:
            for s in servers:
                s.close()
        self.assertEqual(code, 0)
        self.assertIn("2 of 2 answered; post-quantum key exchange offered by 2", out)
        self.assertIn("OpenSSH 9.0 to 9.8 (Ubuntu 24.04 LTS: 9.6, Debian 12: 9.2): post-quantum with 1, classical with 1", out)
        with open(csv_path) as fh:
            header = fh.readline()
        self.assertIn("openssh-9.0_kex", header)

    def test_no_hosts(self):
        self.assertEqual(run(["ssh"])[0], 2)
        self.assertEqual(run(["certs"])[0], 2)


class LocalCommand(unittest.TestCase):
    def test_wireguard_without_psk_asks_for_a_change(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        conf = os.path.join(d, "wg0.conf")
        with open(conf, "w") as fh:
            fh.write(f"[Peer]\nPublicKey = {base64.b64encode(secrets.token_bytes(32)).decode()}\n")
        code, out = run(["local", "--no-system", "--ssh-dir", d, "--wg", conf])
        self.assertEqual(code, 1, out)
        self.assertIn("has no PresharedKey", out)
        self.assertIn("change(s) suggested", out)


if __name__ == "__main__":
    unittest.main()
