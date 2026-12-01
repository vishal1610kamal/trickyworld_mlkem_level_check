"""Per-host checks. Every check is one ClientHello and the server's first reply; nothing more is sent.

support   Offer one group with an empty key_share. A TLS 1.3 server that supports the group answers with a
          HelloRetryRequest naming it (RFC 8446 section 4.1.4); one that doesn't has no group in common and
          answers with an alert. No key is sent at all. Some load balancers say nothing for 11 to 16 seconds
          and then close; for those (and for resets) the group is offered again next to secp384r1. Naming
          secp384r1 then counts as "no" only if the same server picks X25519MLKEM768 over secp384r1 in
          either order, so a mere taste for classical groups can't pass for missing support.
baseline  The same with x25519, P-256 and P-384: shows the server speaks TLS 1.3 and answers an empty
          key_share the way the RFC says. If it doesn't, `support` answers can't be read for that host.
prefer    Offer two groups, neither with a key share, in both orders: shows whether the server has a
          preference of its own or follows the client's order.
client    Replay a real client's supported_groups and key shares (see profiles.py) with real public keys,
          and read the group the server picks, from its ServerHello or HelloRetryRequest.
confirm   Offer one group with a real key share: a ServerHello carrying that group and a share of the size
          RFC 10024 gives proves the server ran the key exchange, not just named the group.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from . import groups as G
from .hello import Answer, client_hello, exchange
from .profiles import PROFILES

CLASSICAL = (G.X25519, G.SECP256R1, G.SECP384R1)
# Answers that mean "nothing in common". close_notify is what one bank's load balancer sends instead of an error.
NO_GROUP_ALERTS = {"handshake_failure", "insufficient_security", "illegal_parameter", "missing_extension",
                   "decode_error", "protocol_version", "close_notify"}


@dataclass
class Support:
    group: int
    state: str  # "yes", "no", "unknown"
    detail: str


class Calibration:
    """Whether a server ranks a post-quantum group above secp384r1, asked at most once per host."""

    def __init__(self, host: str, port: int, timeout: float):
        self.host, self.port, self.timeout, self._answer = host, port, timeout, None

    def __call__(self) -> bool:
        if self._answer is None:
            picks = [exchange(self.host, self.port, client_hello(self.host, order), self.timeout)
                     for order in ((G.X25519MLKEM768, G.SECP384R1), (G.SECP384R1, G.X25519MLKEM768))]
            self._answer = all(a.tls13 and a.group == G.X25519MLKEM768 for a in picks)
        return self._answer


def paired(host: str, port: int, group: int, timeout: float, calibration: Calibration) -> Support:
    ans = exchange(host, port, client_hello(host, (group, G.SECP384R1)), timeout)
    if ans.tls13 and ans.group == group:
        return Support(group, "yes", f"{ans.describe()} (offered next to secp384r1)")
    if ans.tls13 and ans.group == G.SECP384R1:
        if calibration():
            return Support(group, "no", "picked secp384r1 over it, though it picks X25519MLKEM768 over secp384r1")
        return Support(group, "unknown", "picked secp384r1 over it; the server may just prefer secp384r1")
    return Support(group, "unknown", ans.describe())


def support(host: str, port: int, group: int, timeout: float = 10.0,
            calibration: Calibration | None = None) -> Support:
    ans = exchange(host, port, client_hello(host, (group,)), timeout)
    if ans.kind == "hello_retry" and ans.group == group:
        return Support(group, "yes", ans.describe())
    if ans.kind == "server_hello" and ans.version == 0x0304 and ans.group == group:
        return Support(group, "yes", ans.describe())  # a server that ignored the empty key_share
    if ans.kind == "server_hello":
        return Support(group, "no", f"{ans.describe()} (no TLS 1.3 with this group)")
    if ans.kind == "alert" and ans.alert in NO_GROUP_ALERTS:
        return Support(group, "no", ans.describe())
    if ans.kind == "closed":
        return Support(group, "no", "closed the connection without an answer")
    if group == G.SECP384R1:
        return Support(group, "unknown", ans.describe())
    second = paired(host, port, group, timeout, calibration or Calibration(host, port, timeout))
    if second.state == "unknown":
        second.detail = f"{ans.describe()}; then {second.detail}"
    else:
        second.detail = f"{ans.describe()} when offered alone; {second.detail}"
    return second


def baseline(host: str, port: int, timeout: float = 10.0) -> Answer:
    return exchange(host, port, client_hello(host, CLASSICAL), timeout)


@dataclass
class Preference:
    first: int
    second: int
    picks: tuple[int, int]  # group picked when `first` is listed first, then when `second` is
    verdict: str


def prefer(host: str, port: int, a: int, b: int, timeout: float = 10.0) -> Preference:
    one = exchange(host, port, client_hello(host, (a, b)), timeout)
    two = exchange(host, port, client_hello(host, (b, a)), timeout)
    picks = tuple(x.group if x.kind in ("hello_retry", "server_hello") and x.tls13 else 0 for x in (one, two))
    if picks == (a, a):
        verdict = f"prefers {G.name(a)} whatever the client's order"
    elif picks == (b, b):
        verdict = f"prefers {G.name(b)} whatever the client's order"
    elif picks == (a, b):
        verdict = "follows the client's order"
    elif 0 in picks:
        verdict = "no usable answer"
    else:
        verdict = "inconsistent answers"
    return Preference(a, b, picks, verdict)  # type: ignore[arg-type]


@dataclass
class ClientResult:
    profile: str
    answer: Answer
    group: int  # the group the client ends up with (after a HelloRetryRequest, the one it asked for)

    @property
    def level(self) -> str:
        return G.level(self.group) if self.group else "no answer"


def client(host: str, port: int, profile: str, timeout: float = 10.0) -> ClientResult:
    p = PROFILES[profile]
    hello = client_hello(host, p.groups, [(g, G.key_share(g)) for g in p.shares])
    ans = exchange(host, port, hello, timeout)
    group = ans.group if ans.tls13 else 0
    return ClientResult(profile, ans, group)


def confirm(host: str, port: int, group: int, timeout: float = 10.0) -> Support:
    ans = exchange(host, port, client_hello(host, (group,), [(group, G.key_share(group))]), timeout)
    want = G.BY_CODE[group].server_share
    if ans.kind == "server_hello" and ans.version == 0x0304 and ans.group == group:
        if ans.share_len == want:
            return Support(group, "yes", ans.describe())
        return Support(group, "unknown", f"{ans.describe()}, expected {want} bytes")
    if ans.kind == "alert" and ans.alert in NO_GROUP_ALERTS or ans.kind == "closed":
        return Support(group, "no", ans.describe())
    return Support(group, "unknown", ans.describe())


@dataclass
class HostReport:
    host: str
    port: int = 443
    tls13: bool | None = None
    baseline: str = ""
    support: dict[int, Support] = field(default_factory=dict)
    preference: Preference | None = None
    clients: dict[str, ClientResult] = field(default_factory=dict)
    confirmed: dict[int, Support] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    def has(self, group: int) -> bool | None:
        s = self.support.get(group)
        c = self.confirmed.get(group)
        if c and c.state != "unknown":
            return c.state == "yes"
        return None if s is None or s.state == "unknown" else s.state == "yes"

    @property
    def best(self) -> str:
        """The strongest ML-KEM level this server accepts from a client that offers it."""
        if self.has(G.SECP384R1MLKEM1024):
            return "ML-KEM-1024 hybrid"
        if self.has(G.MLKEM1024):
            return "ML-KEM-1024 alone"
        if self.has(G.X25519MLKEM768) or self.has(G.SECP256R1MLKEM768):
            return "ML-KEM-768 hybrid"
        if self.has(G.MLKEM768):
            return "ML-KEM-768 alone"
        if self.has(G.KYBER_DRAFT):
            return "Kyber draft only"
        if self.tls13 is False:
            return "no TLS 1.3"
        if self.tls13:
            return "classical only"
        return "no answer"

    def row(self) -> dict:
        out = {"host": self.host, "port": self.port, "tls13": self.tls13, "best": self.best,
               "baseline": self.baseline}
        for code in G.SCAN:
            s = self.support.get(code)
            out[G.name(code)] = s.state if s else ""
        for code, s in self.confirmed.items():
            out[f"confirm_{G.name(code)}"] = s.state
        if self.preference:
            out["preference"] = self.preference.verdict
        for key, r in self.clients.items():
            out[f"client_{key}"] = G.name(r.group) if r.group else r.answer.describe()
        out["errors"] = "; ".join(self.errors)
        return out


def scan(host: str, port: int = 443, *, timeout: float = 10.0, delay: float = 0.2,
         scan_groups=G.SCAN, profiles=("chrome", "chrome-cnsa2", "firefox-mlkem1024", "go126"),
         do_confirm: bool = True) -> HostReport:
    rep = HostReport(host, port)
    base = baseline(host, port, timeout)
    rep.baseline = base.describe()
    if base.kind == "hello_retry":
        rep.tls13 = True
    elif base.kind == "server_hello":
        rep.tls13 = base.version == 0x0304
    elif base.kind == "error":
        rep.errors.append(f"baseline: {base.error}")
        return rep
    else:
        rep.tls13 = None
    empty_shares_ok = base.kind == "hello_retry"
    calibration = Calibration(host, port, timeout)
    for code in scan_groups:
        time.sleep(delay)
        rep.support[code] = support(host, port, code, timeout, calibration)
    if do_confirm:
        # A real key share for the two groups that matter most, and for any group whose empty-share answer
        # can't be trusted on this host.
        want = {G.SECP384R1MLKEM1024, G.X25519MLKEM768}
        if not empty_shares_ok:
            want |= {c for c in scan_groups if c in G.SHAREABLE}
        for code in sorted(want):
            time.sleep(delay)
            rep.confirmed[code] = confirm(host, port, code, timeout)
    if rep.has(G.SECP384R1MLKEM1024) and rep.has(G.X25519MLKEM768):
        time.sleep(delay)
        rep.preference = prefer(host, port, G.SECP384R1MLKEM1024, G.X25519MLKEM768, timeout)
    for key in profiles:
        time.sleep(delay)
        rep.clients[key] = client(host, port, key, timeout)
    return rep
