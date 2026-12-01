# mlkem-level-check: which ML-KEM level does a server really give you?

On 30 November 2026 Anthropic published four papers on lattice cryptography. The main one is a quantum algorithm
for the module-lattice problems behind ML-KEM and ML-DSA, the new post-quantum standards. It is far too slow to
matter for the parameter sets in use, but its cost grows much more slowly with the ring size than anyone expected,
and very fast with the module rank. The Cryptography Incident Review Group (CIRG), 21 cryptographers who were
briefed on 16 November, answered with advice: keep moving to post-quantum encryption, and "choose the highest
security level each application can support".

For TLS that means ML-KEM-1024 (rank 4) instead of ML-KEM-768 (rank 3). This tool checks whether that advice can
be followed today: which post-quantum groups a server accepts, which one it prefers, and which group real
browsers and libraries would end up with.

| Command | What it does |
|---|---|
| `scan` | For each host: does it accept SecP384r1MLKEM1024, MLKEM1024, X25519MLKEM768, SecP256r1MLKEM768, MLKEM768, MLKEM512 and the obsolete Kyber draft; which ML-KEM hybrid it prefers; and which group Chrome, Chrome with its CNSA 2.0 policy, Firefox with its ML-KEM-1024 setting and Go would get. |
| `clients` | Replays the group lists of eight real clients (see `profiles`) against one server. |
| `config` | Settings that make nginx, Apache, Node, Go, Java, curl, Chrome or Firefox use ML-KEM-1024 when the other side offers it. |
| `cost` | How the bounds in Anthropic's paper grow from ML-KEM-512 to ML-KEM-1024. |
| `profiles` | The client profiles and the source file each was copied from. |

Python 3.10 or newer, standard library only. This is the code behind the TrickyWorld article
[Anthropic Encryption Attack: Is ML-KEM Safe?](https://www.trickyworld.in/computer-tricks/cyber-security/anthropic-encryption-attack-ml-kem/).

## Run it

```
git clone https://github.com/vishal1610kamal/trickyworld_mlkem_level_check
cd trickyworld_mlkem_level_check

python3 -m pqlevel scan www.example.com                 # one server
python3 -m pqlevel scan --file results/hosts-2026-12-01.txt --csv out.csv --json out.json
python3 -m pqlevel clients www.example.com              # what eight real clients would get
python3 -m pqlevel config nginx                         # or apache, node, go, java, client, chrome, firefox
python3 -m pqlevel config nginx --variant cnsa2         # also accept ML-KEM-1024 on its own
python3 -m pqlevel cost
```

`scan` exit codes for a single host: `0` the server accepts an ML-KEM-1024 group, `1` ML-KEM-768 at best,
`2` no post-quantum group, `3` no usable answer. A host file may contain `# == Section` lines; the summary then
counts each section on its own.

## What it sends

Every check is one TLS 1.3 ClientHello and the server's first reply; no handshake is completed and no
application data is sent.

- **Support** checks offer a single group with an *empty* key share, which RFC 8446 (section 4.2.8) allows "in
  order to request group selection from the server". A server that supports the group answers with a
  HelloRetryRequest naming it; one that doesn't answers with an alert. No key is sent at all.
- Some load balancers say nothing for 11 to 16 seconds when there is no group in common, then send
  `close_notify`. For those the group is offered again next to secp384r1: naming secp384r1 counts as "no" only if
  the same server picks X25519MLKEM768 over secp384r1 in either order.
- **Confirm** checks send a real key share (a P-384 or X25519 public key plus a well-formed ML-KEM encapsulation
  key whose coefficients pass FIPS 203's modulus check) and expect a ServerHello with the share size RFC 10024
  gives: 1,665 bytes for SecP384r1MLKEM1024, 1,120 for X25519MLKEM768. Nobody holds the matching private keys,
  so no session key is ever derived.
- **Client** checks replay a real client's `supported_groups` order and key shares. Other extensions (GREASE,
  ECH and so on) are not copied; servers don't pick a key-exchange group by them.

About 15 connections per host, 0.25 seconds apart by default.

## What it found on 1 December 2026

Scan of 89 sites between 06:07 and 06:10 UTC from India (`results/`): 63 Indian bank, government, UPI and payment
sites and 26 global ones. 84 answered; the counts below are out of the hosts that answered.

| Group | Indian banks (23) | Government (20) | UPI and payments (15) | Global (26) |
|---|---|---|---|---|
| X25519MLKEM768 | 14 | 11 | 10 | 23 |
| SecP256r1MLKEM768 | 2 | 3 | 6 | 5 |
| **SecP384r1MLKEM1024** | **2** | 0 | 0 | 0 |
| **MLKEM1024** | 0 | 0 | 0 | **2** |
| X25519Kyber768Draft00 (obsolete) | 6 | 0 | 3 | 7 |
| No TLS 1.3 at all | 1 | 3 | 3 | 0 |

- Only **Canara Bank** (`www.canarabank.com`) and **Indian Overseas Bank** (`www.iob.in`) accept the
  SecP384r1MLKEM1024 hybrid. Both prefer X25519MLKEM768 whatever the client's order, so every client that offers
  ML-KEM-768 too, including one that sends an ML-KEM-1024 key share first, still gets ML-KEM-768.
- Only **Google** (`www.google.com`, `pay.google.com`) accepts ML-KEM-1024 on its own (MLKEM1024). It gives it to
  Chrome with the CNSA 2.0 policy, after one extra round trip, but not to Firefox with its setting on: Firefox lists
  ML-KEM-1024 last, and Google follows the client's order.
- **No default browser would get ML-KEM-1024 from any of the 84 sites.** Chrome with `PreferSlowKexAlgorithms = cnsa2`
  got it from 2 (both Google); Firefox with `security.tls.enable_mlkem1024` from none.
- 23 of the 58 Indian sites that answered offered no post-quantum key exchange: 16 run TLS 1.3 with classical
  groups only (among them SBI, Bank of Baroda, UIDAI, EPFO, CERT-In and SEBI) and 7 are still on TLS 1.2.
- The 36 hosts this scan shares with the 27 November scan of
  [crypto-claim-check](https://github.com/vishal1610kamal/trickyworld_crypto_claim_check) gave the same
  X25519MLKEM768 answers both times.

Results change; run it again before quoting them.

## Tested against real TLS stacks

`tests/test_real_stacks.py` starts local servers and checks both the probe and the recommended settings.
On 1 December 2026, with OpenSSL 3.5.7 (bundled in Node.js 22.23.2) and Go 1.26.10:

| Server | Chrome | Chrome, CNSA 2.0 policy | Firefox, ML-KEM-1024 on | Go 1.26 client | OpenSSL 3.5 client |
|---|---|---|---|---|---|
| OpenSSL 3.5 defaults | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 |
| OpenSSL, `config nginx` string | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | **SecP384r1MLKEM1024** (one retry) | X25519MLKEM768 |
| OpenSSL, `--variant cnsa2` string | X25519MLKEM768 | **MLKEM1024** (one retry) | **MLKEM1024** (one retry) | **SecP384r1MLKEM1024** (one retry) | X25519MLKEM768 |
| Go 1.26 defaults | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 |

A Go 1.26 client limited to `SecP384r1MLKEM1024` gets it from a Go server, and fails against an OpenSSL server
left at its defaults. OpenSSL accepted the probe's real SecP384r1MLKEM1024, SecP256r1MLKEM768, X25519MLKEM768 and
MLKEM1024 key shares.

## Where the client profiles come from

| Profile | Source (checked 1 December 2026) |
|---|---|
| Chrome 131-159 | chromium `net/ssl/ssl_config_service.cc`, `kDefaultSSLSupportedGroups` |
| Chrome 146+, CNSA 2.0 | chromium `services/network/ssl_config_type_converter.cc`, preset `kCnsa2`, set by the `PreferSlowKexAlgorithms` policy |
| Firefox 132-161 | firefox `security/manager/ssl/nsNSSIOLayer.cpp` |
| Firefox 154+, ML-KEM-1024 | the same file, pref `security.tls.enable_mlkem1024` or policy `CNSA2KeyAgreementEnabled` |
| Go 1.26-1.27 | go `src/crypto/tls/defaults.go` and `handshake_client.go` |
| OpenSSL 3.5-3.6 | openssl `ssl/t1_lib.c`, `TLS_DEFAULT_GROUP_LIST` |
| Java 27 | JEP 527 |

Apple documents only X25519MLKEM768 for iOS 26, macOS Tahoe 26 and later, and no setting for ML-KEM-1024.

## Limits

- A scan sees the server that answers on port 443: often a CDN or load balancer, not the bank's own servers, and
  only from where the scan runs.
- Profiles copy groups and key shares, not whole ClientHellos.
- The secp384r1 fallback assumes a server that ranks one hybrid above secp384r1 ranks every hybrid it supports
  above it.
- `cost` is arithmetic on bounds from the paper's proofs, not an attack estimate. CIRG's estimate is that even
  2^1000 quantum operations would be far below the attack's cost for ML-KEM-512.

## Tests

```
python3 -m unittest discover -s tests -t .
PQLEVEL_LIVE=1 python3 -m unittest tests.test_live     # two checks against public sites
```

52 tests (2 of them live, off by default) passed on Python 3.10.12, 3.11.14, 3.12.12 and 3.13.11. The
real-stack tests skip themselves without Node.js on OpenSSL 3.5+ (`PQLEVEL_NODE`) or Go 1.26+ (`PQLEVEL_GO`).
Elliptic-curve test vectors were computed with OpenSSL 3.5.7; X25519 vectors are RFC 7748's.

## License

MIT. See [LICENSE](LICENSE).
