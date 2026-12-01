"""Public keys for the key shares a probe sends: X25519 (RFC 7748) and the NIST curves P-256 and P-384
(uncompressed points, as TLS 1.3 and RFC 10024 encode them).

The keys have to be real. Servers check that an elliptic-curve point lies on its curve and answer
illegal_parameter when it doesn't, which a probe would misread as "this group isn't supported".
The arithmetic is plain, variable-time Python: fine for throwaway probe keys, not for anything secret.
"""
from __future__ import annotations

import secrets
from dataclasses import dataclass

X25519_P = 2**255 - 19


def x25519(scalar: bytes, u: bytes) -> bytes:
    """X25519 as RFC 7748 section 5 defines it: clamp the scalar, run the Montgomery ladder on u."""
    k = bytearray(scalar)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    n, p = int.from_bytes(k, "little"), X25519_P
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for bit in range(254, -1, -1):
        kt = (n >> bit) & 1
        swap ^= kt
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        a, b = (x2 + z2) % p, (x2 - z2) % p
        aa, bb = a * a % p, b * b % p
        e = (aa - bb) % p
        c, d = (x3 + z3) % p, (x3 - z3) % p
        da, cb = d * a % p, c * b % p
        x3, z3 = (da + cb) ** 2 % p, x1 * (da - cb) ** 2 % p
        x2, z2 = aa * bb % p, e * (aa + 121665 * e) % p
    if swap:
        x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, p - 2, p) % p).to_bytes(32, "little")


def x25519_public_key(rand=secrets.token_bytes) -> bytes:
    """A random scalar times the base point u = 9."""
    return x25519(rand(32), (9).to_bytes(32, "little"))


@dataclass(frozen=True)
class Curve:
    """A short Weierstrass curve y^2 = x^3 - 3x + b over GF(p), as both NIST curves here are."""
    name: str
    p: int
    b: int
    gx: int
    gy: int
    n: int
    size: int  # bytes per coordinate

    def on_curve(self, x: int, y: int) -> bool:
        return 0 <= x < self.p and 0 <= y < self.p and (y * y - (x ** 3 - 3 * x + self.b)) % self.p == 0


P256 = Curve(
    "secp256r1",
    p=2**256 - 2**224 + 2**192 + 2**96 - 1,
    b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    gx=0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    gy=0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    size=32,
)

P384 = Curve(
    "secp384r1",
    p=2**384 - 2**128 - 2**96 + 2**32 - 1,
    b=0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
    gx=0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
    gy=0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
    n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
    size=48,
)


def _double(c: Curve, pt):
    """Jacobian doubling for a = -3."""
    x, y, z = pt
    if z == 0 or y == 0:
        return (1, 1, 0)
    p = c.p
    zz = z * z % p
    m = 3 * (x - zz) * (x + zz) % p
    yy = y * y % p
    s = 4 * x * yy % p
    x3 = (m * m - 2 * s) % p
    y3 = (m * (s - x3) - 8 * yy * yy) % p
    z3 = 2 * y * z % p
    return (x3, y3, z3)


def _add(c: Curve, a, b):
    """Jacobian addition; falls back to doubling when both inputs are the same point."""
    if a[2] == 0:
        return b
    if b[2] == 0:
        return a
    p = c.p
    x1, y1, z1 = a
    x2, y2, z2 = b
    z1z1, z2z2 = z1 * z1 % p, z2 * z2 % p
    u1, u2 = x1 * z2z2 % p, x2 * z1z1 % p
    s1, s2 = y1 * z2 * z2z2 % p, y2 * z1 * z1z1 % p
    h, r = (u2 - u1) % p, (s2 - s1) % p
    if h == 0:
        return _double(c, a) if r == 0 else (1, 1, 0)
    hh = h * h % p
    hhh = h * hh % p
    v = u1 * hh % p
    x3 = (r * r - hhh - 2 * v) % p
    y3 = (r * (v - x3) - s1 * hhh) % p
    z3 = h * z1 * z2 % p
    return (x3, y3, z3)


def multiply(c: Curve, k: int, x: int | None = None, y: int | None = None) -> tuple[int, int] | None:
    """k times (x, y), or times the generator; None for the point at infinity."""
    point = (c.gx if x is None else x, c.gy if y is None else y, 1)
    acc = (1, 1, 0)
    for bit in bin(k % c.n)[2:]:
        acc = _double(c, acc)
        if bit == "1":
            acc = _add(c, acc, point)
    if acc[2] == 0:
        return None
    zinv = pow(acc[2], c.p - 2, c.p)
    zinv2 = zinv * zinv % c.p
    return acc[0] * zinv2 % c.p, acc[1] * zinv2 * zinv % c.p


def encode_point(c: Curve, x: int, y: int) -> bytes:
    """SEC 1 uncompressed form: 0x04, then X, then Y."""
    return b"\x04" + x.to_bytes(c.size, "big") + y.to_bytes(c.size, "big")


def decode_point(c: Curve, data: bytes) -> tuple[int, int]:
    if len(data) != 1 + 2 * c.size or data[0] != 4:
        raise ValueError(f"not an uncompressed {c.name} point")
    x, y = int.from_bytes(data[1:1 + c.size], "big"), int.from_bytes(data[1 + c.size:], "big")
    if not c.on_curve(x, y):
        raise ValueError(f"point is not on {c.name}")
    return x, y


def public_key(c: Curve, rand=secrets.token_bytes) -> bytes:
    """A random scalar in [1, n-1] times the generator, encoded uncompressed."""
    while True:
        k = int.from_bytes(rand(c.size), "big")
        if 1 <= k < c.n:
            break
    pt = multiply(c, k)
    assert pt is not None
    return encode_point(c, *pt)
