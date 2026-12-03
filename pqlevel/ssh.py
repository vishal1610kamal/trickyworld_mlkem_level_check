"""What an SSH server offers before any key exchange: its version line and its KEXINIT algorithm lists.

An SSH server sends both in the clear as soon as a client connects (RFC 4253 sections 4.2 and 7.1). This module
reads them and closes the connection. Nothing is authenticated, no key is exchanged, no login is tried. It is
what `ssh -vv` prints in its first lines, and what tools like ssh-audit and nmap's ssh2-enum-algos read.

In SSH the CLIENT's order decides: the key exchange used is "the first algorithm on the client's name-list that is
also on the server's name-list" (RFC 4253 section 7.1). So the same server can give one laptop a post-quantum
hybrid and another plain X25519. `negotiate()` replays the default lists of four OpenSSH generations, copied from
myproposal.h at the release tags named in CLIENTS.
"""
from __future__ import annotations

import os
import socket
import struct
import time
from dataclasses import dataclass, field

KEXINIT = 20
NAME_LISTS = ("kex", "hostkey", "enc_c2s", "enc_s2c", "mac_c2s", "mac_s2c", "comp_c2s", "comp_s2c",
              "lang_c2s", "lang_s2c")
MAX_PACKET = 35000  # RFC 4253 section 6.1: implementations must handle 35000-byte packets; KEXINIT is far smaller

# Key exchange methods that combine a post-quantum KEM with X25519 or a NIST curve.
PQ_KEX = {
    "mlkem768x25519-sha256": "ML-KEM-768 + X25519 (OpenSSH 9.9+, default from 10.0)",
    "mlkem768nistp256-sha256": "ML-KEM-768 + P-256",
    "mlkem1024nistp384-sha384": "ML-KEM-1024 + P-384",
    "sntrup761x25519-sha512": "Streamlined NTRU Prime + X25519 (OpenSSH 9.9+ name)",
    "sntrup761x25519-sha512@openssh.com": "Streamlined NTRU Prime + X25519 (OpenSSH 8.5+, default 9.0 to 9.9)",
}
OLD_PQ_KEX = {"sntrup4591761x25519-sha512@tinyssh.org"}  # superseded by sntrup761 in 2021
CURVE256_KEX = {"curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256"}
PSEUDO = ("ext-info-", "kex-strict-", "kex-guess")

PQ_HOSTKEYS = {"ssh-mldsa44-ed25519", "ssh-mldsa44-ed25519-cert", "ssh-mldsa44-ed25519@openssh.com",
               "ssh-mldsa44-ed25519-cert-v01@openssh.com"}
CURVE256_HOSTKEYS = {"ssh-ed25519", "ecdsa-sha2-nistp256", "sk-ssh-ed25519@openssh.com",
                     "sk-ecdsa-sha2-nistp256@openssh.com", "webauthn-sk-ecdsa-sha2-nistp256@openssh.com",
                     "ssh-ed25519-cert-v01@openssh.com", "ecdsa-sha2-nistp256-cert-v01@openssh.com"}
LEGACY_HOSTKEYS = {"ssh-dss": "DSA", "ssh-rsa": "RSA with SHA-1 signatures"}


@dataclass(frozen=True)
class Client:
    key: str
    label: str
    kex: tuple[str, ...]
    hostkeys: tuple[str, ...]
    source: str


def _split(s: str) -> tuple[str, ...]:
    return tuple(x for x in s.split(",") if x)


_PK_9 = _split("ssh-ed25519-cert-v01@openssh.com,ecdsa-sha2-nistp256-cert-v01@openssh.com,"
               "ecdsa-sha2-nistp384-cert-v01@openssh.com,ecdsa-sha2-nistp521-cert-v01@openssh.com,"
               "sk-ssh-ed25519-cert-v01@openssh.com,sk-ecdsa-sha2-nistp256-cert-v01@openssh.com,"
               "rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com,ssh-ed25519,"
               "ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,sk-ssh-ed25519@openssh.com,"
               "sk-ecdsa-sha2-nistp256@openssh.com,rsa-sha2-512,rsa-sha2-256")
_PK_106 = _split("ssh-ed25519-cert-v01@openssh.com,ecdsa-sha2-nistp256-cert-v01@openssh.com,"
                 "ecdsa-sha2-nistp384-cert-v01@openssh.com,ecdsa-sha2-nistp521-cert-v01@openssh.com,"
                 "sk-ssh-ed25519-cert-v01@openssh.com,sk-ecdsa-sha2-nistp256-cert-v01@openssh.com,"
                 "webauthn-sk-ecdsa-sha2-nistp256-cert-v01@openssh.com,rsa-sha2-512-cert-v01@openssh.com,"
                 "rsa-sha2-256-cert-v01@openssh.com,ssh-mldsa44-ed25519-cert,ssh-ed25519,ecdsa-sha2-nistp256,"
                 "ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,sk-ssh-ed25519@openssh.com,"
                 "sk-ecdsa-sha2-nistp256@openssh.com,webauthn-sk-ecdsa-sha2-nistp256@openssh.com,rsa-sha2-512,"
                 "rsa-sha2-256,ssh-mldsa44-ed25519")
_DH = ("diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512",
       "diffie-hellman-group14-sha256")
_ECDH = ("curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384",
         "ecdh-sha2-nistp521")

CLIENTS = {
    "openssh-8.9": Client(
        "openssh-8.9", "OpenSSH 8.9 (Ubuntu 22.04 LTS)",
        _ECDH + ("sntrup761x25519-sha512@openssh.com",) + _DH, _PK_9,
        "openssh-portable V_8_9_P1 myproposal.h KEX_CLIENT_KEX"),
    "openssh-9.0": Client(
        "openssh-9.0", "OpenSSH 9.0 to 9.8 (Ubuntu 24.04 LTS: 9.6, Debian 12: 9.2)",
        ("sntrup761x25519-sha512@openssh.com",) + _ECDH + _DH, _PK_9,
        "openssh-portable V_9_0_P1 and V_9_6_P1 myproposal.h KEX_CLIENT_KEX"),
    "openssh-9.9": Client(
        "openssh-9.9", "OpenSSH 9.9",
        ("sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com", "mlkem768x25519-sha256") + _ECDH + _DH,
        _PK_9, "openssh-portable V_9_9_P1 myproposal.h KEX_CLIENT_KEX"),
    "openssh-10": Client(
        "openssh-10", "OpenSSH 10.0 to 10.6 (Debian 13: 10.0, Ubuntu 26.04 LTS: 10.2)",
        ("mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com") + _ECDH + _DH,
        _PK_106, "openssh-portable V_10_0_P1 to V_10_6_P2 myproposal.h KEX_CLIENT_KEX, KEX_DEFAULT_PK_ALG (10.6)"),
}


class SSHError(Exception):
    pass


@dataclass
class ServerInfo:
    host: str
    port: int
    banner: str = ""
    lists: dict[str, tuple[str, ...]] = field(default_factory=dict)
    error: str = ""
    sent_kexinit: bool = False

    @property
    def kex(self) -> tuple[str, ...]:
        return tuple(k for k in self.lists.get("kex", ()) if not k.startswith(PSEUDO))

    @property
    def hostkeys(self) -> tuple[str, ...]:
        return self.lists.get("hostkey", ())

    def pq_kex(self) -> list[str]:
        return [k for k in self.kex if k in PQ_KEX]

    def pq_hostkeys(self) -> list[str]:
        return [k for k in self.hostkeys if k in PQ_HOSTKEYS]

    def negotiate(self, client: Client) -> tuple[str, str]:
        """(key exchange, host key algorithm) this client would end up with on a first connection, i.e. with no
        known_hosts entry. A known_hosts entry moves that host's key types to the front of the client's list."""
        kex = next((k for k in client.kex if k in self.kex), "")
        hk = next((k for k in client.hostkeys if k in self.hostkeys), "")
        return kex, hk

    def verdict(self) -> str:
        if self.error:
            return "no answer"
        if self.pq_kex():
            return "post-quantum key exchange offered"
        if any(k in OLD_PQ_KEX for k in self.kex):
            return "only a superseded post-quantum method"
        return "classical key exchange only"

    def row(self) -> dict:
        row = {"host": self.host, "port": self.port, "banner": self.banner, "verdict": self.verdict(),
               "pq_kex": " ".join(self.pq_kex()), "pq_hostkeys": " ".join(self.pq_hostkeys()),
               "kex": ",".join(self.kex), "hostkeys": ",".join(self.hostkeys), "error": self.error}
        for c in CLIENTS.values():
            kex, hk = self.negotiate(c) if not self.error else ("", "")
            row[f"{c.key}_kex"] = kex
            row[f"{c.key}_hostkey"] = hk
        return row


def _name_list(buf: bytes, off: int) -> tuple[tuple[str, ...], int]:
    if off + 4 > len(buf):
        raise SSHError("KEXINIT ends inside a name-list length")
    n = struct.unpack("!I", buf[off:off + 4])[0]
    if off + 4 + n > len(buf):
        raise SSHError("KEXINIT ends inside a name-list")
    return _split(buf[off + 4:off + 4 + n].decode("ascii", "replace")), off + 4 + n


def parse_kexinit(payload: bytes) -> dict[str, tuple[str, ...]]:
    """SSH_MSG_KEXINIT: byte 20, 16-byte cookie, ten name-lists, boolean, uint32 (RFC 4253 section 7.1)."""
    if not payload or payload[0] != KEXINIT:
        raise SSHError(f"expected KEXINIT (20), got message {payload[0] if payload else 'nothing'}")
    off, out = 17, {}
    for name in NAME_LISTS:
        out[name], off = _name_list(payload, off)
    return out


def packet(payload: bytes, block: int = 8) -> bytes:
    """An unencrypted binary packet (RFC 4253 section 6): at least 4 bytes of padding, total a multiple of 8."""
    pad = block - (5 + len(payload)) % block
    if pad < 4:
        pad += block
    return struct.pack("!IB", 1 + len(payload) + pad, pad) + payload + os.urandom(pad)


def kexinit(client: Client = CLIENTS["openssh-10"]) -> bytes:
    lists = [",".join(client.kex + ("ext-info-c",)), ",".join(client.hostkeys),
             "aes256-gcm@openssh.com,chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com,chacha20-poly1305@openssh.com",
             "hmac-sha2-256-etm@openssh.com", "hmac-sha2-256-etm@openssh.com", "none", "none", "", ""]
    body = bytes([KEXINIT]) + os.urandom(16)
    for s in lists:
        body += struct.pack("!I", len(s)) + s.encode()
    return packet(body + b"\x00" + b"\x00\x00\x00\x00")


class _Reader:
    def __init__(self, sock: socket.socket, deadline: float):
        self.sock, self.deadline, self.buf = sock, deadline, b""

    def _more(self, wait: float | None = None) -> None:
        left = self.deadline - time.monotonic() if wait is None else wait
        if left <= 0:
            raise socket.timeout("timed out")
        self.sock.settimeout(left)
        data = self.sock.recv(65536)
        if not data:
            raise SSHError("connection closed by the server")
        self.buf += data

    def line(self) -> bytes:
        while b"\n" not in self.buf:
            if len(self.buf) > 8192:
                raise SSHError("no line end in the first 8 KB")
            self._more()
        ln, _, self.buf = self.buf.partition(b"\n")
        return ln.rstrip(b"\r")

    def packet(self, wait: float | None = None) -> bytes:
        while len(self.buf) < 5:
            self._more(wait)
        length, pad = struct.unpack("!IB", self.buf[:5])
        if length > MAX_PACKET or pad >= length:
            raise SSHError(f"implausible packet length {length}")
        while len(self.buf) < 4 + length:
            self._more(wait)
        payload = self.buf[5:4 + length - pad]
        self.buf = self.buf[4 + length:]
        return payload


def fetch(host: str, port: int = 22, timeout: float = 10.0, wait_for_server: float = 3.0,
          ident: bytes = b"SSH-2.0-pqlevel") -> ServerInfo:
    """Connect, read the version line and the server's KEXINIT, then close. If the server hasn't sent its KEXINIT
    `wait_for_server` seconds after our version line, send ours (as RFC 4253 allows both sides to start) and wait
    again."""
    info = ServerInfo(host, port)
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            r = _Reader(sock, time.monotonic() + timeout)
            first = b""
            for _ in range(50):  # RFC 4253 4.2: other lines may come before the version line
                try:
                    ln = r.line()
                except SSHError:
                    if first:
                        raise SSHError(f"not an SSH server (it sent {first[:40]!r})") from None
                    raise
                if ln.startswith(b"SSH-"):
                    info.banner = ln.decode("utf-8", "replace")
                    break
                first = first or ln
            else:
                raise SSHError(f"no SSH version line (it sent {first[:40]!r})")
            if not (info.banner.startswith("SSH-2.0-") or info.banner.startswith("SSH-1.99-")):
                raise SSHError(f"not SSH 2: {info.banner}")
            sock.sendall(ident + b"\r\n")
            try:
                payload = r.packet(wait=wait_for_server)
            except socket.timeout:
                sock.sendall(kexinit())
                info.sent_kexinit = True
                payload = r.packet()
            info.lists = parse_kexinit(payload)
    except (OSError, SSHError) as exc:
        info.error = str(exc) or type(exc).__name__
    return info


def software(banner: str) -> str:
    """'SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20' -> 'OpenSSH_9.6p1 Ubuntu-3ubuntu13.20'"""
    return banner.split("-", 2)[2] if banner.count("-") >= 2 else banner


def report_lines(info: ServerInfo) -> list[str]:
    out = [f"{info.host}:{info.port}"]
    if info.error:
        return out + [f"  no answer: {info.error}"]
    out.append(f"  server says: {software(info.banner)}")
    pq = info.pq_kex()
    out.append(f"  post-quantum key exchange: {', '.join(pq) if pq else 'none offered'}")
    c256 = [k for k in info.kex if k in CURVE256_KEX]
    if c256:
        out.append(f"  256-bit curve key exchange also offered: {', '.join(c256)}")
    hk = info.hostkeys
    out.append(f"  host keys: {', '.join(hk) if hk else 'none listed'}")
    if info.pq_hostkeys():
        out.append(f"  post-quantum host key: {', '.join(info.pq_hostkeys())}")
    else:
        out.append("  post-quantum host key: none (ssh-mldsa44-ed25519 needs OpenSSH 10.6 on the server)")
    legacy = [f"{k} ({LEGACY_HOSTKEYS[k]})" for k in hk if k in LEGACY_HOSTKEYS]
    if legacy:
        out.append(f"  legacy host key types still offered: {', '.join(legacy)}")
    for c in CLIENTS.values():
        kex, hkey = info.negotiate(c)
        tag = "post-quantum" if kex in PQ_KEX else "CLASSICAL" if kex else "no common method"
        out.append(f"  {c.label:<62} gets {kex or '-'} [{tag}], host key {hkey or '-'}")
    if info.sent_kexinit:
        out.append("  (the server waited for the client's KEXINIT; one was sent)")
    return out
