"""Which signature algorithms a server's certificate chain relies on.

One ordinary TLS handshake with Python's ssl module, the way a browser would start one, then the connection is
closed without sending a request. Verification is switched off on purpose so that broken chains can still be
read; nothing here says whether a chain is trusted.

Python 3.13 and newer return the whole chain the server sent (SSLSocket.get_unverified_chain); older versions
return the server's own certificate only.
"""
from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass, field

from . import der


@dataclass
class ChainReport:
    host: str
    port: int
    tls_version: str = ""
    cipher: str = ""
    certs: list[der.Cert] = field(default_factory=list)
    chain_complete: bool = False  # False when only the leaf could be read
    error: str = ""

    @property
    def leaf(self) -> der.Cert | None:
        return self.certs[0] if self.certs else None

    def weakest(self) -> str:
        """The rating of the weakest key a client has to trust in the chain the server sent. Roots are usually not
        sent, so they are not included."""
        order = ["256-bit curve", "other curve", "EdDSA", "RSA under 3072", "other", "stopgap", "post-quantum"]
        ratings = [der.rating(c.key)[0] for c in self.certs]
        return min(ratings, key=order.index) if ratings else ""

    def row(self) -> dict:
        leaf = self.leaf
        inter = self.certs[1:]
        return {
            "host": self.host, "port": self.port, "tls": self.tls_version, "cipher": self.cipher,
            "leaf_key": leaf.key.label if leaf else "", "leaf_rating": der.rating(leaf.key)[0] if leaf else "",
            "leaf_signed_with": leaf.signature if leaf else "", "issuer": leaf.issuer_cn if leaf else "",
            "issuer_org": leaf.issuer_o if leaf else "",
            "intermediates": "; ".join(f"{c.subject_cn} [{c.key.label}]" for c in inter if not c.self_signed),
            "chain_complete": self.chain_complete, "weakest_sent": self.weakest(), "error": self.error,
        }


def context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    return ctx


def fetch(host: str, port: int = 443, timeout: float = 10.0) -> ChainReport:
    rep = ChainReport(host, port)
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            sni = None if _is_ip(host) else host
            with context().wrap_socket(raw, server_hostname=sni) as tls:
                rep.tls_version = tls.version() or ""
                rep.cipher = (tls.cipher() or ("",))[0]
                if hasattr(tls, "get_unverified_chain"):
                    chain = tls.get_unverified_chain() or []
                    blobs = [c if isinstance(c, bytes) else c.public_bytes(ssl.ENCODING_DER) for c in chain]
                    rep.chain_complete = True
                else:
                    leaf = tls.getpeercert(binary_form=True)
                    blobs = [leaf] if leaf else []
        for b in blobs:
            rep.certs.append(der.parse(b))
    except (OSError, ssl.SSLError, der.DERError) as exc:
        rep.error = str(exc) or type(exc).__name__
    return rep


def _is_ip(host: str) -> bool:
    for fam in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(fam, host)
            return True
        except OSError:
            pass
    return False


def report_lines(rep: ChainReport) -> list[str]:
    out = [f"{rep.host}:{rep.port}"]
    if rep.error:
        return out + [f"  no answer: {rep.error}"]
    out.append(f"  {rep.tls_version}, {rep.cipher}")
    for i, c in enumerate(rep.certs):
        role = "server" if i == 0 else ("root (sent)" if c.self_signed else "intermediate")
        verdict, why = der.rating(c.key)
        name = c.subject_cn or c.subject_o or "(no name)"
        out.append(f"  {role:<12} {name[:48]:<48} {c.key.label:<16} {verdict} ({why})")
        out.append(f"  {'':<12} signed with {c.signature} by {c.issuer_cn or c.issuer_o}")
    if not rep.chain_complete:
        out.append("  (only the server's own certificate was read: Python 3.13+ reads the whole chain)")
    return out
