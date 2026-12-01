"""The TLS 1.3 key-exchange groups ("named groups") this tool asks about, with their IANA code points,
the ML-KEM parameter set inside each, and the key-share sizes RFC 10024 and FIPS 203 give.

IANA's TLS Supported Groups registry marks only X25519MLKEM768 as Recommended (Y). SecP256r1MLKEM768 and
SecP384r1MLKEM1024 are in RFC 10024 (August 2026) with Recommended N; MLKEM512/768/1024 come from
draft-ietf-tls-mlkem, which is in the RFC Editor queue.
"""
from __future__ import annotations

import secrets
from dataclasses import dataclass

from . import curves, mlkem


@dataclass(frozen=True)
class Group:
    code: int
    name: str
    kind: str  # "hybrid", "mlkem" (ML-KEM alone), "ecdh", "obsolete"
    mlkem: int  # ML-KEM parameter set inside the group: 512, 768, 1024, or 0
    client_share: int  # bytes in the client's key_exchange value
    server_share: int  # bytes in the server's

    @property
    def category(self) -> int:
        """NIST post-quantum security category of the ML-KEM part (FIPS 203): 1, 3 or 5; 0 if none."""
        return {512: 1, 768: 3, 1024: 5}.get(self.mlkem, 0)

    @property
    def post_quantum(self) -> bool:
        return self.kind in ("hybrid", "mlkem", "obsolete")


_ALL = [
    Group(0x11EC, "X25519MLKEM768", "hybrid", 768, 1216, 1120),
    Group(0x11EB, "SecP256r1MLKEM768", "hybrid", 768, 1249, 1153),
    Group(0x11ED, "SecP384r1MLKEM1024", "hybrid", 1024, 1665, 1665),
    Group(0x0200, "MLKEM512", "mlkem", 512, 800, 768),
    Group(0x0201, "MLKEM768", "mlkem", 768, 1184, 1088),
    Group(0x0202, "MLKEM1024", "mlkem", 1024, 1568, 1568),
    Group(0x6399, "X25519Kyber768Draft00", "obsolete", 768, 1216, 1120),
    Group(0x001D, "x25519", "ecdh", 0, 32, 32),
    Group(0x001E, "x448", "ecdh", 0, 56, 56),
    Group(0x0017, "secp256r1", "ecdh", 0, 65, 65),
    Group(0x0018, "secp384r1", "ecdh", 0, 97, 97),
    Group(0x0019, "secp521r1", "ecdh", 0, 133, 133),
    Group(0x0100, "ffdhe2048", "ecdh", 0, 256, 256),
    Group(0x0101, "ffdhe3072", "ecdh", 0, 384, 384),
    Group(0x0102, "ffdhe4096", "ecdh", 0, 512, 512),
]
BY_CODE = {g.code: g for g in _ALL}
BY_NAME = {g.name.lower(): g for g in _ALL}

X25519MLKEM768, SECP256R1MLKEM768, SECP384R1MLKEM1024 = 0x11EC, 0x11EB, 0x11ED
MLKEM512, MLKEM768, MLKEM1024, KYBER_DRAFT = 0x0200, 0x0201, 0x0202, 0x6399
X25519, X448, SECP256R1, SECP384R1, SECP521R1 = 0x001D, 0x001E, 0x0017, 0x0018, 0x0019

# The groups a support scan asks about one at a time, strongest ML-KEM level first.
SCAN = (SECP384R1MLKEM1024, MLKEM1024, X25519MLKEM768, SECP256R1MLKEM768, MLKEM768, MLKEM512, KYBER_DRAFT)

# Groups this tool can build a real key share for.
SHAREABLE = {X25519MLKEM768, SECP256R1MLKEM768, SECP384R1MLKEM1024, MLKEM512, MLKEM768, MLKEM1024,
             X25519, SECP256R1, SECP384R1}


def name(code: int) -> str:
    g = BY_CODE.get(code)
    return g.name if g else f"0x{code:04x}"


def lookup(text: str) -> int:
    """A group code from its IANA name (any case) or a 0x-prefixed number."""
    t = text.strip()
    if t.lower().startswith("0x"):
        return int(t, 16)
    g = BY_NAME.get(t.lower())
    if not g:
        raise KeyError(f"unknown group {text!r}; known: {', '.join(x.name for x in _ALL)}")
    return g.code


def level(code: int) -> str:
    """Short wording for what a negotiated group gives a recorded session against a future quantum computer."""
    g = BY_CODE.get(code)
    if g is None:
        return "unknown group"
    if g.kind == "hybrid":
        return f"ML-KEM-{g.mlkem} hybrid"
    if g.kind == "mlkem":
        return f"ML-KEM-{g.mlkem} alone"
    if g.kind == "obsolete":
        return "pre-standard Kyber draft"
    return "classical only"


def key_share(code: int, rand=secrets.token_bytes) -> bytes:
    """A valid client key_exchange value for the group, in RFC 10024's order: ML-KEM first for
    X25519MLKEM768 (its historical exception), the elliptic-curve point first for the SecP hybrids."""
    if code == X25519MLKEM768:
        return mlkem.encapsulation_key(768, rand) + curves.x25519_public_key(rand)
    if code == SECP256R1MLKEM768:
        return curves.public_key(curves.P256, rand) + mlkem.encapsulation_key(768, rand)
    if code == SECP384R1MLKEM1024:
        return curves.public_key(curves.P384, rand) + mlkem.encapsulation_key(1024, rand)
    if code in (MLKEM512, MLKEM768, MLKEM1024):
        return mlkem.encapsulation_key(BY_CODE[code].mlkem, rand)
    if code == X25519:
        return curves.x25519_public_key(rand)
    if code == SECP256R1:
        return curves.public_key(curves.P256, rand)
    if code == SECP384R1:
        return curves.public_key(curves.P384, rand)
    raise ValueError(f"no key share builder for {name(code)}")
