"""One TLS 1.3 ClientHello out, the server's first handshake message back, then the connection is closed.

Python's ssl module can't offer ML-KEM groups unless it is linked against OpenSSL 3.5 or newer, and even then
it can't send an empty key_share, so the hello is built by hand (RFC 8446 section 4.1.2). No handshake is ever
completed and no application data is sent.
"""
from __future__ import annotations

import secrets
import socket
import struct
import time
from dataclasses import dataclass

TLS13_SUITES = (0x1301, 0x1302, 0x1303)
# ECDHE suites let a TLS 1.2-only server answer instead of failing, so "no TLS 1.3" shows up as such.
ECDHE_SUITES = (0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8)
SIG_ALGS = (0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601)
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")  # RFC 8446 4.1.3
ALERTS = {
    0: "close_notify", 10: "unexpected_message", 40: "handshake_failure", 47: "illegal_parameter", 50: "decode_error",
    70: "protocol_version", 71: "insufficient_security", 80: "internal_error", 109: "missing_extension",
    112: "unrecognized_name", 120: "no_application_protocol",
}


def _u8(b: bytes) -> bytes:
    return struct.pack("!B", len(b)) + b


def _u16(b: bytes) -> bytes:
    return struct.pack("!H", len(b)) + b


def _ext(kind: int, body: bytes) -> bytes:
    return struct.pack("!H", kind) + _u16(body)


def is_ip(host: str) -> bool:
    for fam in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(fam, host)
            return True
        except OSError:
            pass
    return False


def client_hello(host: str, groups, shares=(), *, alpn=(b"h2", b"http/1.1"), rand=secrets.token_bytes) -> bytes:
    """A complete ClientHello record offering TLS 1.3 (and 1.2), the given supported_groups in order, and
    key shares as (group, key_exchange) pairs. An empty `shares` asks the server to pick a group itself:
    RFC 8446 section 4.2.8 lets a client send an empty client_shares vector "in order to request group
    selection from the server, at the cost of an additional round trip"."""
    exts = b""
    if host and not is_ip(host):
        exts += _ext(0, _u16(b"\x00" + _u16(host.encode("idna"))))
    exts += _ext(23, b"")  # extended_master_secret
    exts += _ext(0xFF01, b"\x00")  # renegotiation_info
    exts += _ext(10, _u16(b"".join(struct.pack("!H", g) for g in groups)))
    exts += _ext(11, _u8(b"\x00"))  # ec_point_formats: uncompressed
    exts += _ext(13, _u16(b"".join(struct.pack("!H", s) for s in SIG_ALGS)))
    if alpn:
        exts += _ext(16, _u16(b"".join(_u8(p) for p in alpn)))
    exts += _ext(43, _u8(struct.pack("!HH", 0x0304, 0x0303)))  # supported_versions
    exts += _ext(45, _u8(b"\x01"))  # psk_key_exchange_modes: psk_dhe_ke
    exts += _ext(51, _u16(b"".join(struct.pack("!H", g) + _u16(k) for g, k in shares)))  # key_share
    body = (struct.pack("!H", 0x0303) + rand(32) + _u8(rand(32))
            + _u16(b"".join(struct.pack("!H", s) for s in TLS13_SUITES + ECDHE_SUITES))
            + _u8(b"\x00") + _u16(exts))
    hs = struct.pack("!B", 1) + len(body).to_bytes(3, "big") + body
    # Hellos with ML-KEM shares exceed one record's comfortable size only past 16 KB; split if ever needed.
    out = b""
    for i in range(0, len(hs), 16384):
        chunk = hs[i:i + 16384]
        out += struct.pack("!BHH", 22, 0x0301, len(chunk)) + chunk
    return out


@dataclass
class Answer:
    """The server's first reply. kind: server_hello, hello_retry, alert, closed or error."""
    kind: str
    version: int = 0
    cipher: int = 0
    group: int = 0
    share_len: int = 0
    alert: str = ""
    error: str = ""
    ms: float = 0.0

    @property
    def tls13(self) -> bool:
        return self.kind == "hello_retry" or (self.kind == "server_hello" and self.version == 0x0304)

    def describe(self) -> str:
        from .groups import name
        if self.kind == "hello_retry":
            return f"HelloRetryRequest for {name(self.group)}"
        if self.kind == "server_hello":
            if self.version == 0x0304:
                return f"ServerHello with {name(self.group)} ({self.share_len}-byte share)"
            return f"ServerHello, TLS version 0x{self.version:04x}"
        if self.kind == "alert":
            return f"alert {self.alert}"
        return self.error or self.kind


def parse_server_hello(body: bytes) -> Answer:
    legacy = struct.unpack("!H", body[0:2])[0]
    rnd = body[2:34]
    i = 34
    i += 1 + body[i]  # legacy_session_id_echo
    cipher = struct.unpack("!H", body[i:i + 2])[0]
    i += 3  # cipher suite, legacy_compression_method
    ans = Answer("hello_retry" if rnd == HRR_RANDOM else "server_hello", version=legacy, cipher=cipher)
    if i + 2 <= len(body):
        end = i + 2 + struct.unpack("!H", body[i:i + 2])[0]
        i += 2
        while i + 4 <= end:
            kind, n = struct.unpack("!HH", body[i:i + 4])
            data = body[i + 4:i + 4 + n]
            if kind == 43 and n == 2:
                ans.version = struct.unpack("!H", data)[0]
            elif kind == 51 and n >= 2:
                ans.group = struct.unpack("!H", data[:2])[0]
                if n >= 4 and ans.kind == "server_hello":
                    ans.share_len = struct.unpack("!H", data[2:4])[0]
            i += 4 + n
    return ans


def _recv_exact(sock: socket.socket, n: int, deadline: float, buf: bytearray) -> bool:
    while len(buf) < n:
        left = deadline - time.monotonic()
        if left <= 0:
            raise socket.timeout("timed out")
        sock.settimeout(left)
        chunk = sock.recv(65536)
        if not chunk:
            return False
        buf += chunk
    return True


def first_message(sock: socket.socket, deadline: float) -> Answer:
    """Read records until the first handshake message (normally ServerHello) or an alert."""
    buf, hs = bytearray(), bytearray()
    while True:
        if len(hs) >= 4:
            n = int.from_bytes(hs[1:4], "big")
            if len(hs) >= 4 + n:
                if hs[0] != 2:
                    return Answer("error", error=f"expected ServerHello, got handshake type {hs[0]}")
                return parse_server_hello(bytes(hs[4:4 + n]))
        if not _recv_exact(sock, 5, deadline, buf):
            return Answer("closed", error="connection closed")
        rtype, _, length = struct.unpack("!BHH", bytes(buf[:5]))
        if length > 18432 or not _recv_exact(sock, 5 + length, deadline, buf):
            return Answer("closed", error="connection closed mid-record")
        payload = bytes(buf[5:5 + length])
        del buf[:5 + length]
        if rtype == 21 and len(payload) >= 2:
            return Answer("alert", alert=ALERTS.get(payload[1], f"alert {payload[1]}"))
        if rtype == 22:
            hs += payload
        elif rtype != 20:  # 20 = change_cipher_spec, sent by some servers for middlebox compatibility
            return Answer("error", error=f"unexpected record type {rtype}")


def exchange(host: str, port: int, hello: bytes, timeout: float = 10.0) -> Answer:
    start = time.monotonic()
    deadline = start + timeout
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.sendall(hello)
            ans = first_message(sock, deadline)
    except (OSError, socket.timeout) as exc:
        ans = Answer("error", error=str(exc) or exc.__class__.__name__)
    ans.ms = (time.monotonic() - start) * 1000
    return ans
