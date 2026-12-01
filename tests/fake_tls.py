"""A stand-in TLS server for the tests: it parses each ClientHello and answers with a scripted first flight."""
from __future__ import annotations

import os
import socket
import struct
import threading

from pqlevel import groups as G
from pqlevel.hello import HRR_RANDOM


def parse_client_hello(data: bytes) -> dict:
    """Join the handshake records, then read the ClientHello's suites and extensions."""
    hs, i = b"", 0
    while i < len(data):
        rtype, _, length = struct.unpack("!BHH", data[i:i + 5])
        assert rtype == 22, f"record type {rtype}"
        hs += data[i + 5:i + 5 + length]
        i += 5 + length
    assert hs[0] == 1, "not a ClientHello"
    body = hs[4:4 + int.from_bytes(hs[1:4], "big")]
    i = 2 + 32
    sid = body[i + 1:i + 1 + body[i]]
    i += 1 + body[i]
    n = struct.unpack("!H", body[i:i + 2])[0]
    suites = [struct.unpack("!H", body[i + 2 + k:i + 4 + k])[0] for k in range(0, n, 2)]
    i += 2 + n
    i += 1 + body[i]
    exts, end = {}, i + 2 + struct.unpack("!H", body[i:i + 2])[0]
    i += 2
    order = []
    while i < end:
        kind, m = struct.unpack("!HH", body[i:i + 4])
        exts[kind] = body[i + 4:i + 4 + m]
        order.append(kind)
        i += 4 + m
    out = {"session_id": sid, "suites": suites, "extensions": exts, "order": order, "groups": [], "shares": {}}
    if 0 in exts:
        out["sni"] = exts[0][5:].decode()
    if 10 in exts:
        g = exts[10][2:]
        out["groups"] = [struct.unpack("!H", g[k:k + 2])[0] for k in range(0, len(g), 2)]
    if 51 in exts:
        ks, k = exts[51][2:], 0
        while k < len(ks):
            grp, m = struct.unpack("!HH", ks[k:k + 4])
            out["shares"][grp] = ks[k + 4:k + 4 + m]
            k += 4 + m
    if 43 in exts:
        v = exts[43][1:]
        out["versions"] = [struct.unpack("!H", v[k:k + 2])[0] for k in range(0, len(v), 2)]
    return out


def record(rtype: int, payload: bytes) -> bytes:
    return struct.pack("!BHH", rtype, 0x0303, len(payload)) + payload


def handshake(mtype: int, body: bytes) -> bytes:
    return bytes([mtype]) + len(body).to_bytes(3, "big") + body


def server_hello(*, group: int | None, share_len: int | None = None, hrr: bool = False,
                 version: int | None = 0x0304, cipher: int = 0x1301, session_id: bytes = b"") -> bytes:
    exts = b""
    if version:
        exts += struct.pack("!HHH", 43, 2, version)
    if group is not None:
        if hrr:
            data = struct.pack("!H", group)
        else:
            n = G.BY_CODE[group].server_share if share_len is None else share_len
            data = struct.pack("!HH", group, n) + os.urandom(n)
        exts += struct.pack("!HH", 51, len(data)) + data
    body = (struct.pack("!H", 0x0303) + (HRR_RANDOM if hrr else os.urandom(32)) + bytes([len(session_id)])
            + session_id + struct.pack("!HB", cipher, 0) + struct.pack("!H", len(exts)) + exts)
    return record(22, handshake(2, body))


def alert(code: int) -> bytes:
    return record(21, bytes([2, code]))


def tls13_server(supported, *, server_order=None, tuples=None, silent=False):
    """A respond() function that picks a group the way real TLS 1.3 servers do.

    supported     groups the server knows.
    server_order  if given, the server's own preference wins: the first of its groups the client offered,
                  preferring one the client sent a share for only among equals (Go-like when combined with
                  share_first=True is not needed here).
    tuples        OpenSSL 3.5 style: a list of sets; the first set with anything in common wins, a key share
                  in it gives a ServerHello, otherwise a HelloRetryRequest; client order decides inside a set.
    Otherwise: client preference, but a group with a key share beats one without (a common default).
    silent        say nothing when nothing is in common, instead of sending an alert.
    """
    def respond(h):
        offered = [g for g in h["groups"] if g in supported]
        if not offered:
            return b"" if silent else alert(40)
        shares = h["shares"]
        if tuples:
            for tup in tuples:
                with_share = [g for g in shares if g in tup and g in offered]
                if with_share:
                    return server_hello(group=with_share[0])
                inside = [g for g in offered if g in tup]
                if inside:
                    return server_hello(group=inside[0], hrr=True)
            return alert(40)
        if server_order:
            pick = next(g for g in server_order if g in offered)
        else:
            with_share = [g for g in offered if g in shares]
            pick = with_share[0] if with_share else offered[0]
        return server_hello(group=pick) if pick in shares else server_hello(group=pick, hrr=True)
    return respond


class FakeServer:
    """Answers each connection with respond(parsed_client_hello) -> bytes to send, None to close at once, or
    b"" to say nothing and wait for the client to give up (as some load balancers do)."""

    def __init__(self, respond):
        self.respond = respond
        self.hellos: list[dict] = []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _read_hello(self, conn) -> bytes:
        data = b""
        while True:
            # read whole records until the handshake message is complete
            i, hs = 0, b""
            while i + 5 <= len(data):
                length = struct.unpack("!H", data[i + 3:i + 5])[0]
                if i + 5 + length > len(data):
                    break
                hs += data[i + 5:i + 5 + length]
                i += 5 + length
            if len(hs) >= 4 and len(hs) >= 4 + int.from_bytes(hs[1:4], "big"):
                return data[:i]
            chunk = conn.recv(65536)
            if not chunk:
                return data
            data += chunk

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(5)
                try:
                    hello = parse_client_hello(self._read_hello(conn))
                    self.hellos.append(hello)
                    out = self.respond(hello)
                    if out:
                        conn.sendall(out)
                    elif out == b"":
                        conn.recv(1)  # until the client closes or 5 seconds pass
                except (OSError, AssertionError, struct.error, IndexError):
                    pass

    def close(self):
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()
