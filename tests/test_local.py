import base64
import os
import secrets
import shutil
import struct
import tempfile
import unittest

from pqlevel import local as L

FIX = os.path.join(os.path.dirname(__file__), "fixtures")


def ssh_string(b: bytes) -> bytes:
    return struct.pack("!I", len(b)) + b


def fake_mldsa_line() -> str:
    # The layout of the public key doesn't matter here: only the type name is read.
    blob = ssh_string(b"ssh-mldsa44-ed25519") + ssh_string(bytes(1312 + 32))
    return f"ssh-mldsa44-ed25519 {base64.b64encode(blob).decode()} test"


def wg_key() -> str:
    return base64.b64encode(secrets.token_bytes(32)).decode()


def tmpdir(case: unittest.TestCase) -> str:
    d = tempfile.mkdtemp()
    case.addCleanup(shutil.rmtree, d, True)
    return d


class Versions(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(L.openssh_version("OpenSSH_8.9p1 Ubuntu-3ubuntu0.18, OpenSSL 3.0.2 15 Mar 2022"), (8, 9))
        self.assertEqual(L.openssh_version("OpenSSH_for_Windows_9.5p1, LibreSSL 3.8.2"), (9, 5))
        self.assertEqual(L.openssh_version("OpenSSH_10.6p2, OpenSSL 3.5.4"), (10, 6))
        self.assertIsNone(L.openssh_version("Dropbear v2025.88"))

    def test_notes(self):
        def levels(v):
            return [i.level for i in L.version_notes(v)]
        self.assertEqual(levels((8, 9)), ["change", "info"])
        self.assertEqual(levels((9, 6)), ["change", "info"])
        self.assertEqual(levels((9, 9)), ["ok", "info"])
        self.assertEqual(levels((10, 2)), ["ok", "info"])
        self.assertEqual(levels((10, 5)), ["ok", "info"])
        self.assertEqual(levels((10, 6)), ["ok", "ok"])
        self.assertIn("GitLab", L.version_notes((9, 6))[0].text)


class ClientSettings(unittest.TestCase):
    def test_effective_config(self):
        conf = L.effective_config("user test\nkexalgorithms mlkem768x25519-sha256,curve25519-sha256\nport 22\n")
        self.assertEqual(conf["kexalgorithms"], ["mlkem768x25519-sha256,curve25519-sha256"])

    def test_kex_items(self):
        self.assertEqual(L.kex_items(["mlkem768x25519-sha256", "curve25519-sha256"], "x")[0].level, "ok")
        self.assertEqual(L.kex_items(["curve25519-sha256", "sntrup761x25519-sha512@openssh.com"], "x")[0].level,
                         "change")
        self.assertEqual(L.kex_items(["curve25519-sha256", "sntrup761x25519-sha512@openssh.com"], "x",
                                     side="server")[0].level, "ok")
        mozilla = ("curve25519-sha256@libssh.org,ecdh-sha2-nistp521,ecdh-sha2-nistp384,ecdh-sha2-nistp256,"
                   "diffie-hellman-group-exchange-sha256").split(",")
        item = L.kex_items(mozilla, "sshd")[0]
        self.assertEqual(item.level, "change")
        self.assertIn("no post-quantum method", item.text)
        self.assertEqual(L.kex_items(["ext-info-c", "mlkem768x25519-sha256"], "x")[0].level, "ok")


class ServerSettings(unittest.TestCase):
    def setUp(self):
        self.dir = tmpdir(self)

    def write(self, name, text):
        path = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(text)
        return path

    def test_include_comes_first_and_first_value_wins(self):
        self.write("sshd_config.d/10-hardening.conf", "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n")
        main = self.write("sshd_config", "Include sshd_config.d/*.conf\nKexAlgorithms mlkem768x25519-sha256\n")
        found = L.sshd_kex_setting(main)
        self.assertTrue(found[0].endswith("10-hardening.conf"))
        self.assertEqual(L.sshd_kex_items("sshd", found[1])[0].level, "change")

    def test_equals_sign_and_case(self):
        main = self.write("sshd_config", "# comment\nkexalgorithms=mlkem768x25519-sha256,curve25519-sha256\n")
        self.assertEqual(L.sshd_kex_setting(main)[1], "mlkem768x25519-sha256,curve25519-sha256")

    def test_match_block_stops_the_search(self):
        main = self.write("sshd_config", "Match User x\n  KexAlgorithms curve25519-sha256\n")
        self.assertIsNone(L.sshd_kex_setting(main))

    def test_prefixes(self):
        self.assertEqual(L.sshd_kex_items("s", "+diffie-hellman-group14-sha1")[0].level, "ok")
        self.assertEqual(L.sshd_kex_items("s", "-diffie-hellman-group14-sha256")[0].level, "ok")
        self.assertEqual(L.sshd_kex_items("s", "-mlkem768x25519-sha256")[0].level, "change")
        self.assertEqual(L.sshd_kex_items("s", "^curve25519-sha256")[0].level, "ok")
        self.assertEqual(L.sshd_kex_items("s", "curve25519-sha256,sntrup761x25519-sha512")[0].level, "ok")
        self.assertEqual(L.sshd_kex_items("s", "curve25519-sha256,ecdh-sha2-nistp256")[0].level, "change")

    def test_missing_file(self):
        self.assertIsNone(L.sshd_kex_setting(os.path.join(self.dir, "nope")))


class Keys(unittest.TestCase):
    def test_fixture_keys(self):
        keys = L.read_keys(os.path.join(FIX, "keys.pub"))
        labels = sorted(k.label for k in keys)
        self.assertEqual(labels, ["ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ssh-ed25519",
                                  "ssh-rsa (2048 bits)", "ssh-rsa (3072 bits)"])
        items = L.key_items(keys, "your key")
        by_type = {k.label: i.level for k, i in zip(keys, items)}
        self.assertEqual(by_type["ssh-ed25519"], "change")
        self.assertEqual(by_type["ecdsa-sha2-nistp256"], "change")
        self.assertEqual(by_type["ecdsa-sha2-nistp384"], "ok")
        self.assertEqual(by_type["ssh-rsa (2048 bits)"], "change")
        self.assertEqual(by_type["ssh-rsa (3072 bits)"], "ok")
        self.assertFalse(any("test" in i.text for i in items), "comments must never be printed")

    def test_authorized_keys_with_options_and_pq(self):
        with open(os.path.join(FIX, "keys.pub")) as fh:
            ed = [ln for ln in fh.read().splitlines() if ln.startswith("ssh-ed25519")][0]
        d = tmpdir(self)
        path = os.path.join(d, "authorized_keys")
        with open(path, "w") as fh:
            fh.write(f'from="10.0.0.0/8",no-pty {ed}\n# a comment\n\n{fake_mldsa_line()}\nnot a key line\n')
        keys = L.read_keys(path)
        self.assertEqual([k.type for k in keys], ["ssh-ed25519", "ssh-mldsa44-ed25519"])
        self.assertEqual([k.line for k in keys], [1, 4])
        self.assertEqual(L.key_items(keys, "k")[1].level, "ok")

    def test_rsa_bits_on_bad_input(self):
        self.assertEqual(L.rsa_bits("not base64!"), 0)
        self.assertEqual(L.rsa_bits(base64.b64encode(ssh_string(b"ssh-ed25519")).decode()), 0)


class WireGuard(unittest.TestCase):
    def conf(self, text):
        d = tmpdir(self)
        path = os.path.join(d, "wg0.conf")
        with open(path, "w") as fh:
            fh.write(text)
        return path

    def test_peers(self):
        psk = wg_key()
        path = self.conf(f"""[Interface]
PrivateKey = {wg_key()}
Address = 10.8.0.1/24

[Peer]
# office
PublicKey = {wg_key()}
PresharedKey = {psk}
AllowedIPs = 10.8.0.2/32

[Peer]
PublicKey = {wg_key()}
Endpoint = vpn.example.in:51820
AllowedIPs = 0.0.0.0/0

[Peer]
PublicKey = {wg_key()}
PresharedKey = {psk}
AllowedIPs = 10.8.0.4/32

[Peer]
PublicKey = {wg_key()}
PresharedKey = not-a-key
""")
        cfg = L.parse_wireguard(path)
        self.assertEqual(len(cfg.peers), 4)
        items = L.wireguard_items(cfg)
        levels = [i.level for i in items]
        self.assertEqual(levels, ["ok", "change", "ok", "change", "info"])
        self.assertIn("vpn.example.in:51820", items[1].text)
        text = "\n".join(i.text for i in items)
        self.assertNotIn(psk, text)
        self.assertNotIn(cfg.peers[0].public_key, text)  # only the first 8 characters are shown

    def test_runtime_psk(self):
        path = self.conf(f"""[Interface]
PrivateKey = {wg_key()}
PostUp = wg set %i peer {wg_key()} preshared-key /run/pq/psk

[Peer]
PublicKey = {wg_key()}
""")
        items = L.wireguard_items(L.parse_wireguard(path))
        self.assertEqual(items[0].level, "info")

    def test_all_zero_psk_is_not_a_key(self):
        path = self.conf(f"[Peer]\nPublicKey = {wg_key()}\nPresharedKey = {base64.b64encode(bytes(32)).decode()}\n")
        self.assertEqual(L.wireguard_items(L.parse_wireguard(path))[0].level, "change")

    def test_check_with_explicit_paths(self):
        d = tmpdir(self)
        path = self.conf(f"[Peer]\nPublicKey = {wg_key()}\n")
        rep = L.check(ssh_host="localhost", ssh_dir=d, wg_paths=[path, os.path.join(d, "missing.conf")],
                      system=False)
        self.assertTrue(any("no PresharedKey" in i.text for i in rep.items))
        self.assertTrue(any("can't read" in i.text for i in rep.items))
        self.assertGreaterEqual(rep.changes, 1)


if __name__ == "__main__":
    unittest.main()
