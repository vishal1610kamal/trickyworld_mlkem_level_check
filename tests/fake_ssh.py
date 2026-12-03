"""A stand-in SSH server for the tests: sends a version line and a KEXINIT, the way a real server starts."""
from __future__ import annotations

import os
import socket
import struct
import threading

from pqlevel.ssh import KEXINIT, NAME_LISTS, packet


def kexinit_payload(kex, hostkeys, **other) -> bytes:
    lists = {"kex": ",".join(kex), "hostkey": ",".join(hostkeys),
             "enc_c2s": "aes256-gcm@openssh.com", "enc_s2c": "aes256-gcm@openssh.com",
             "mac_c2s": "hmac-sha2-256-etm@openssh.com", "mac_s2c": "hmac-sha2-256-etm@openssh.com",
             "comp_c2s": "none", "comp_s2c": "none", "lang_c2s": "", "lang_s2c": ""}
    lists.update(other)
    body = bytes([KEXINIT]) + os.urandom(16)
    for name in NAME_LISTS:
        s = lists[name].encode()
        body += struct.pack("!I", len(s)) + s
    return body + b"\x00" + b"\x00\x00\x00\x00"


class FakeSSH:
    """Serves `connections` clients. mode: "eager" sends KEXINIT at once, "lazy" waits for the client's KEXINIT,
    "silent" never sends one, "http" isn't SSH at all, "huge" announces an impossible packet length."""

    def __init__(self, kex=("curve25519-sha256",), hostkeys=("ssh-ed25519",), banner=b"SSH-2.0-OpenSSH_10.6",
                 pre_lines=(), mode="eager", connections=1):
        self.kex, self.hostkeys, self.banner, self.pre_lines, self.mode = kex, hostkeys, banner, pre_lines, mode
        self.received: list[bytes] = []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(connections)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, args=(connections,), daemon=True)
        self.thread.start()

    def _serve(self, n):
        for _ in range(n):
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(5)
                try:
                    self._one(conn)
                except OSError:
                    pass

    def _one(self, conn):
        if self.mode == "http":
            conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            return
        for ln in self.pre_lines:
            conn.sendall(ln + b"\r\n")
        conn.sendall(self.banner + b"\r\n")
        data = b""
        while b"\n" not in data:
            chunk = conn.recv(4096)
            if not chunk:
                return
            data += chunk
        self.received.append(data.split(b"\n")[0])
        if self.mode == "huge":
            conn.sendall(struct.pack("!IB", 10_000_000, 4))
            return
        if self.mode == "lazy":
            rest = data.split(b"\n", 1)[1]
            while len(rest) < 5:
                chunk = conn.recv(65536)
                if not chunk:
                    return
                rest += chunk
            self.received.append(rest[:6])
        if self.mode == "silent":  # read whatever the client sends, never answer, until it gives up
            while conn.recv(65536):
                pass
            return
        conn.sendall(packet(kexinit_payload(self.kex, self.hostkeys)))
        try:
            conn.recv(1)
        except OSError:
            pass

    def close(self):
        self.sock.close()
