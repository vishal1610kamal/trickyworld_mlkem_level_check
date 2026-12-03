"""Just enough DER to read an X.509 certificate's key type and size, its signature algorithm and two names.

No signature is checked: the point is to see which algorithms a server's chain relies on, not to validate it.
"""
from __future__ import annotations

from dataclasses import dataclass

OIDS = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.2.840.10045.2.1": "EC",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}
# SLH-DSA (FIPS 205) uses 2.16.840.1.101.3.4.3.20 to .31.
OIDS.update({f"2.16.840.1.101.3.4.3.{n}": "SLH-DSA" for n in range(20, 32)})

CURVES = {
    "1.2.840.10045.3.1.7": ("P-256", 256),
    "1.3.132.0.34": ("P-384", 384),
    "1.3.132.0.35": ("P-521", 521),
    "1.3.132.0.10": ("secp256k1", 256),
    "1.3.36.3.3.2.8.1.1.7": ("brainpoolP256r1", 256),
    "1.3.36.3.3.2.8.1.1.11": ("brainpoolP384r1", 384),
    "1.3.36.3.3.2.8.1.1.13": ("brainpoolP512r1", 512),
}

SIG_ALGS = {
    "1.2.840.113549.1.1.5": "RSA with SHA-1",
    "1.2.840.113549.1.1.11": "RSA with SHA-256",
    "1.2.840.113549.1.1.12": "RSA with SHA-384",
    "1.2.840.113549.1.1.13": "RSA with SHA-512",
    "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.2.840.10045.4.3.2": "ECDSA with SHA-256",
    "1.2.840.10045.4.3.3": "ECDSA with SHA-384",
    "1.2.840.10045.4.3.4": "ECDSA with SHA-512",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}

CN_OID = "2.5.4.3"
O_OID = "2.5.4.10"


class DERError(ValueError):
    pass


def read(buf: bytes, off: int = 0) -> tuple[int, int, int, int]:
    """One TLV at `off`: (tag, start of value, end of value, offset after it). Definite lengths only (DER)."""
    if off + 2 > len(buf):
        raise DERError("truncated")
    tag = buf[off]
    if tag & 0x1F == 0x1F:
        raise DERError("multi-byte tags are not used in certificates")
    n = buf[off + 1]
    off += 2
    if n & 0x80:
        k = n & 0x7F
        if k == 0 or k > 4 or off + k > len(buf):
            raise DERError("bad length")
        n = int.from_bytes(buf[off:off + k], "big")
        off += k
    if off + n > len(buf):
        raise DERError("truncated value")
    return tag, off, off + n, off + n


def children(buf: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    out = []
    while start < end:
        tag, vs, ve, start = read(buf, start)
        out.append((tag, vs, ve))
    if start != end:
        raise DERError("children overrun their parent")
    return out


def oid(raw: bytes) -> str:
    if not raw:
        raise DERError("empty OID")
    first = raw[0]
    parts = [min(first // 40, 2), first - 40 * min(first // 40, 2)]
    val = 0
    for b in raw[1:]:
        val = (val << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(val)
            val = 0
    return ".".join(map(str, parts))


def _name(buf: bytes, vs: int, ve: int) -> dict[str, str]:
    """RDNSequence -> {oid: value} (last value wins, fine for CN and O)."""
    out = {}
    for _t, svs, sve in children(buf, vs, ve):          # SET
        for _t2, avs, ave in children(buf, svs, sve):    # SEQUENCE {type, value}
            parts = children(buf, avs, ave)
            if len(parts) == 2 and parts[0][0] == 0x06:
                key = oid(buf[parts[0][1]:parts[0][2]])
                out[key] = buf[parts[1][1]:parts[1][2]].decode("utf-8", "replace")
    return out


@dataclass
class KeyInfo:
    family: str          # RSA, EC, Ed25519, ML-DSA-44, ...
    bits: int            # RSA modulus size, curve size, or 0
    curve: str = ""      # for EC

    @property
    def label(self) -> str:
        if self.family == "EC":
            return f"ECDSA {self.curve}"
        if self.family in ("RSA", "RSA-PSS"):
            return f"{self.family}-{self.bits}"
        return self.family


@dataclass
class Cert:
    subject_cn: str
    subject_o: str
    issuer_cn: str
    issuer_o: str
    key: KeyInfo
    signature: str       # algorithm the issuer used to sign this certificate
    self_signed: bool


def spki(buf: bytes, vs: int, ve: int) -> KeyInfo:
    """SubjectPublicKeyInfo ::= SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING }"""
    alg, key = children(buf, vs, ve)
    algparts = children(buf, alg[1], alg[2])
    alg_oid = oid(buf[algparts[0][1]:algparts[0][2]])
    family = OIDS.get(alg_oid, alg_oid)
    if family == "EC":
        if len(algparts) < 2 or algparts[1][0] != 0x06:
            return KeyInfo("EC", 0, "explicit parameters")
        cname, cbits = CURVES.get(oid(buf[algparts[1][1]:algparts[1][2]]), (oid(buf[algparts[1][1]:algparts[1][2]]), 0))
        return KeyInfo("EC", cbits, cname)
    if family in ("RSA", "RSA-PSS"):
        bits_raw = buf[key[1] + 1:key[2]]  # skip the BIT STRING's unused-bits byte
        _t, mvs, mve, _ = read(bits_raw, 0)
        mod_t, mod_vs, mod_ve = children(bits_raw, mvs, mve)[0]
        modulus = bits_raw[mod_vs:mod_ve].lstrip(b"\x00")
        return KeyInfo(family, int.from_bytes(modulus, "big").bit_length())
    if family == "Ed25519":
        return KeyInfo(family, 256)
    if family == "Ed448":
        return KeyInfo(family, 448)
    return KeyInfo(family, 0)


def parse(der: bytes) -> Cert:
    """Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }"""
    _t, vs, ve, _ = read(der, 0)
    tbs, sigalg, _sig = children(der, vs, ve)
    sig_first = children(der, sigalg[1], sigalg[2])[0]
    sig_oid = oid(der[sig_first[1]:sig_first[2]])
    fields = children(der, tbs[1], tbs[2])
    if fields and fields[0][0] == 0xA0:  # [0] version
        fields = fields[1:]
    # serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo, ...
    issuer = _name(der, fields[2][1], fields[2][2])
    subject = _name(der, fields[4][1], fields[4][2])
    key = spki(der, fields[5][1], fields[5][2])
    raw_issuer = der[fields[2][1]:fields[2][2]]
    raw_subject = der[fields[4][1]:fields[4][2]]
    return Cert(subject.get(CN_OID, ""), subject.get(O_OID, ""), issuer.get(CN_OID, ""), issuer.get(O_OID, ""),
                key, SIG_ALGS.get(sig_oid, sig_oid), raw_issuer == raw_subject)


def rating(key: KeyInfo) -> tuple[str, str]:
    """(short verdict, why) for a public key, after the NSA's 2 December 2026 advisory.

    The advisory asks operators to inventory "elliptic curves other than P-384 or P-521" and EdDSA, and says
    roots should be RSA 3K or P-384 ("2K may be required for legacy support"). It names no algorithm as broken;
    reading it as a warning about 256-bit curves is Filippo Valsorda's interpretation, not the NSA's words."""
    f = key.family
    if f.startswith("ML-DSA") or f == "SLH-DSA":
        return "post-quantum", "a NIST post-quantum signature"
    if f == "EC" and key.curve in ("P-384", "P-521"):
        return "stopgap", "P-384/P-521 are the curves the advisory still allows"
    if f == "Ed25519" or (f == "EC" and key.bits == 256):
        return "256-bit curve", "a 256-bit curve the advisory asks you to inventory"
    if f == "EC":
        return "other curve", "an elliptic curve other than P-384 or P-521"
    if f == "Ed448":
        return "EdDSA", "EdDSA is on the advisory's inventory list"
    if f in ("RSA", "RSA-PSS"):
        if key.bits >= 3072:
            return "stopgap", "RSA 3072 or more, the size the advisory asks for"
        return "RSA under 3072", "the advisory allows 2K only for legacy support"
    return "other", f
