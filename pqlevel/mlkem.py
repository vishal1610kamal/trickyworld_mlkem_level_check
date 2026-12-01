"""ML-KEM encapsulation keys in the FIPS 203 wire format, for key shares that a real server will accept.

An ML-KEM encapsulation key is 256*k coefficients modulo q = 3329, packed 12 bits each (ByteEncode_12),
followed by a 32-byte seed. FIPS 203 section 7.2 makes the receiver check that every coefficient is below q,
and RFC 10024 section 4.2 makes TLS servers run that check and abort with illegal_parameter when it fails.
Random bytes fail it almost always, so the probe draws each coefficient below q.

Nobody holds a decapsulation key for these: the probe stops at the server's first reply and never
derives a shared secret. Sizes are those of FIPS 203, Table 3.
"""
from __future__ import annotations

import secrets

Q = 3329
RANK = {512: 2, 768: 3, 1024: 4}  # the module rank k of ML-KEM-512/768/1024 (FIPS 203, Table 2)
EK_LEN = {level: 384 * k + 32 for level, k in RANK.items()}  # 800, 1184, 1568
CT_LEN = {512: 768, 768: 1088, 1024: 1568}


def encode12(coeffs: list[int]) -> bytes:
    """ByteEncode_12: two 12-bit values into three bytes, little-endian bit order."""
    out = bytearray()
    for a, b in zip(coeffs[0::2], coeffs[1::2]):
        out += bytes((a & 0xFF, (a >> 8) | ((b & 0x0F) << 4), b >> 4))
    return bytes(out)


def decode12(data: bytes) -> list[int]:
    """ByteDecode_12 without the reduction mod q, so out-of-range values stay visible."""
    vals = []
    for i in range(0, len(data) - len(data) % 3, 3):
        x, y, z = data[i], data[i + 1], data[i + 2]
        vals += [x | ((y & 0x0F) << 8), (y >> 4) | (z << 4)]
    return vals


def encapsulation_key(level: int, rand=secrets.token_bytes) -> bytes:
    """A well-formed ML-KEM-512/768/1024 encapsulation key: coefficients drawn below q by rejection
    sampling (the same 12-bit rule ML-KEM's own SampleNTT uses), then a 32-byte seed."""
    if level not in RANK:
        raise ValueError(f"ML-KEM-{level} is not a FIPS 203 parameter set")
    need = 256 * RANK[level]
    coeffs: list[int] = []
    while len(coeffs) < need:
        block = rand(192)
        for i in range(0, 192, 3):
            d1 = block[i] | ((block[i + 1] & 0x0F) << 8)
            d2 = (block[i + 1] >> 4) | (block[i + 2] << 4)
            for d in (d1, d2):
                if d < Q and len(coeffs) < need:
                    coeffs.append(d)
    return encode12(coeffs) + rand(32)


def passes_modulus_check(ek: bytes, level: int) -> bool:
    """FIPS 203 section 7.2: the right length, and ByteEncode_12(ByteDecode_12(ek)) == ek for the
    polynomial part, which holds exactly when every coefficient is below q."""
    if level not in RANK or len(ek) != EK_LEN[level]:
        return False
    return all(c < Q for c in decode12(ek[:384 * RANK[level]]))
