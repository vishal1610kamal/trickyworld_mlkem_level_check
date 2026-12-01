"""What real TLS clients put in supported_groups and key_share, taken from each project's own source or docs
(checked 1 December 2026). Replaying the list with real key shares shows which group a server would give that
client. Only the groups and shares are copied; other extensions (GREASE, ALPS, ECH and so on) are not, and
servers don't choose a key-exchange group by them.
"""
from __future__ import annotations

from dataclasses import dataclass

from .groups import (MLKEM1024, SECP256R1, SECP256R1MLKEM768, SECP384R1, SECP384R1MLKEM1024, SECP521R1, X448,
                     X25519, X25519MLKEM768)


@dataclass(frozen=True)
class Profile:
    key: str
    label: str
    groups: tuple[int, ...]
    shares: tuple[int, ...]
    source: str
    default: bool  # what ships switched on, as opposed to a setting someone has to change

    def __post_init__(self):
        assert set(self.shares) <= set(self.groups), self.key


PROFILES = {p.key: p for p in [
    Profile("chrome", "Chrome 131-159, Edge, Brave, Opera (default)",
            (X25519MLKEM768, X25519, SECP256R1, SECP384R1), (X25519MLKEM768, X25519),
            "chromium net/ssl/ssl_config_service.cc kDefaultSSLSupportedGroups", True),
    Profile("chrome-cnsa2", "Chrome 146+ with policy PreferSlowKexAlgorithms = cnsa2",
            (MLKEM1024, X25519MLKEM768, SECP384R1, SECP256R1, X25519), (X25519MLKEM768, X25519),
            "chromium services/network/ssl_config_type_converter.cc, SSLNamedGroupsPreset::kCnsa2", False),
    Profile("firefox", "Firefox 132-161 (default)",
            (X25519MLKEM768, X25519, SECP256R1, SECP384R1, SECP521R1), (X25519MLKEM768, X25519, SECP256R1),
            "firefox security/manager/ssl/nsNSSIOLayer.cpp (additional_shares = 2)", True),
    Profile("firefox-mlkem1024", "Firefox 154+ with security.tls.enable_mlkem1024 = true",
            (X25519MLKEM768, X25519, SECP256R1, SECP384R1, SECP521R1, MLKEM1024),
            (X25519MLKEM768, X25519, SECP256R1),
            "firefox nsNSSIOLayer.cpp; pref and policy CNSA2KeyAgreementEnabled (bug 2052296)", False),
    Profile("go126", "Go 1.26-1.27 crypto/tls client (default)",
            (X25519MLKEM768, SECP256R1MLKEM768, SECP384R1MLKEM1024, X25519, SECP256R1, SECP384R1, SECP521R1),
            (X25519MLKEM768, X25519),
            "go src/crypto/tls/defaults.go defaultCurvePreferences, handshake_client.go", True),
    Profile("openssl35", "OpenSSL 3.5-3.6 client (default)",
            (X25519MLKEM768, X25519, SECP256R1, X448, SECP384R1, SECP521R1, 0x0100, 0x0101),
            (X25519MLKEM768, X25519),
            "openssl ssl/t1_lib.c TLS_DEFAULT_GROUP_LIST (3.5.9, 3.6.5)", True),
    Profile("java27", "Java 27 javax.net.ssl client (default)",
            (X25519MLKEM768, X25519, SECP256R1, SECP384R1, SECP521R1, X448, 0x0100, 0x0101, 0x0102),
            (X25519MLKEM768, X25519),
            "JEP 527, Post-Quantum Hybrid Key Exchange for TLS 1.3 (JDK 27)", True),
    Profile("max1024", "A client you control, set to prefer ML-KEM-1024 hybrids",
            (SECP384R1MLKEM1024, X25519MLKEM768, X25519, SECP256R1, SECP384R1),
            (SECP384R1MLKEM1024, X25519MLKEM768),
            "this tool's recommended client order (see `pqlevel config client`)", False),
]}

BROWSERS = ("chrome", "chrome-cnsa2", "firefox", "firefox-mlkem1024")
