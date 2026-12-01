"""Settings that make a server or client use ML-KEM-1024 when the other side offers it.

The OpenSSL group string uses the tuple syntax of OpenSSL 3.5 (SSL_CTX_set1_groups_list): groups split by "/"
form tuples, and a TLS 1.3 server picks from the first tuple the client has anything in common with, asking for a
new key share (HelloRetryRequest) if the client didn't send one for it. So a client that offers ML-KEM-1024
gets it, and one that doesn't still gets X25519MLKEM768 without an extra round trip.
"""
from __future__ import annotations

# Two variants of the server string. "hybrid" keeps every post-quantum choice a hybrid (CIRG encourages hybrids);
# "cnsa2" also accepts ML-KEM-1024 on its own, which is what Chrome's and Firefox's CNSA 2.0 settings offer.
OPENSSL_SERVER = {
    "hybrid": "SecP384r1MLKEM1024/X25519MLKEM768:SecP256r1MLKEM768/X25519:secp256r1:secp384r1",
    "cnsa2": "SecP384r1MLKEM1024:MLKEM1024/X25519MLKEM768:SecP256r1MLKEM768/X25519:secp256r1:secp384r1",
}
# A client you control: key shares (*) for both hybrids, so a server without ML-KEM-1024 needs no retry.
OPENSSL_CLIENT = "*SecP384r1MLKEM1024:*X25519MLKEM768:X25519:secp256r1:secp384r1"

TARGETS = {}


def _target(name):
    def wrap(fn):
        TARGETS[name] = fn
        return fn
    return wrap


@_target("nginx")
def nginx(variant: str) -> str:
    return f"""# nginx built with OpenSSL 3.5 or newer (check: nginx -V). In the server {{}} block:
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ecdh_curve {OPENSSL_SERVER[variant]};"""


@_target("apache")
def apache(variant: str) -> str:
    return f"""# Apache httpd with mod_ssl linked against OpenSSL 3.5 or newer. In the <VirtualHost *:443> block:
SSLOpenSSLConfCmd Groups {OPENSSL_SERVER[variant]}"""


@_target("node")
def node(variant: str) -> str:
    return f"""// Node.js whose bundled OpenSSL is 3.5 or newer (check: node -p process.versions.openssl)
const server = tls.createServer({{
  key, cert,
  ecdhCurve: '{OPENSSL_SERVER[variant]}',
}});"""


@_target("go")
def go(variant: str) -> str:
    extra = ", tls.MLKEM1024" if variant == "cnsa2" else ""
    note = " (1.27 adds MLKEM1024)" if extra else ""
    return f"""// Go servers: 1.26 and later accept SecP384r1MLKEM1024 by default; nothing to set{note}.
// A Go server picks X25519MLKEM768 whenever the client sent a key share for it, so it uses
// ML-KEM-1024 only with clients that offer nothing weaker.
// Go clients ignore the ORDER of CurvePreferences and send a key share for the first group of Go's fixed
// order that is enabled, which is X25519MLKEM768 while it is enabled. To make a client you control use
// the ML-KEM-1024 hybrid with your own servers, enable only that:
cfg := &tls.Config{{
    MinVersion:       tls.VersionTLS13,
    CurvePreferences: []tls.CurveID{{tls.SecP384r1MLKEM1024{extra}}},
}}"""


@_target("java")
def java(variant: str) -> str:
    return """# Java 27 (JEP 527): SecP384r1MLKEM1024 is supported but not enabled by default.
java -Djdk.tls.namedGroups=SecP384r1MLKEM1024,X25519MLKEM768,x25519,secp256r1,secp384r1 ...
# or per connection: sslParameters.setNamedGroups(new String[] {"SecP384r1MLKEM1024", "X25519MLKEM768", "x25519"});"""


@_target("client")
def client(variant: str) -> str:
    return f"""# Clients built on OpenSSL 3.5+, talking to servers you control:
openssl s_client -groups '{OPENSSL_CLIENT}' -connect example.com:443
curl --curves '{OPENSSL_CLIENT}' https://example.com/
# The two '*' send key shares for both hybrids (about 2.9 KB), so a server without ML-KEM-1024
# still answers with X25519MLKEM768 instead of a retry or a classical group. Add MLKEM1024 after
# SecP384r1MLKEM1024 only if a CNSA 2.0 rule needs ML-KEM-1024 even without a hybrid."""


@_target("chrome")
def chrome(variant: str) -> str:
    return """# Chrome 146+, policy PreferSlowKexAlgorithms = "cnsa2": offers MLKEM1024 first, without a key share.
# Linux: /etc/opt/chrome/policies/managed/pq.json
{ "PreferSlowKexAlgorithms": "cnsa2" }
# Windows: HKLM\\Software\\Policies\\Google\\Chrome  PreferSlowKexAlgorithms (REG_SZ) = cnsa2
# Check it took: chrome://policy. Google's own description: not required for security, and slower."""


@_target("firefox")
def firefox(variant: str) -> str:
    return """# Firefox 154+ (HTTP/3 from 157): adds MLKEM1024 at the END of its list, without a key share.
about:config  ->  security.tls.enable_mlkem1024 = true
# or enterprise policy (policies.json): { "policies": { "CNSA2KeyAgreementEnabled": true } }"""


def lines(target: str, variant: str = "hybrid") -> list[str]:
    if target not in TARGETS:
        raise KeyError(f"unknown target {target!r}; one of: {', '.join(TARGETS)}")
    if variant not in OPENSSL_SERVER:
        raise KeyError(f"unknown variant {variant!r}; one of: {', '.join(OPENSSL_SERVER)}")
    return TARGETS[target](variant).splitlines()
