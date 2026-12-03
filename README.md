# mlkem-level-check (pqlevel): post-quantum checks for TLS, SSH and WireGuard

`pqlevel` shows what post-quantum protection a server really gives you, and what your own machine uses.
Python 3.10 or newer, standard library only.

- **1.0, 1 December 2026**, for the TrickyWorld article
  [Anthropic Encryption Attack: Is ML-KEM Safe?](https://www.trickyworld.in/computer-tricks/cyber-security/anthropic-encryption-attack-ml-kem/):
  which ML-KEM groups a TLS server accepts, and which one each browser ends up with.
- **1.1, 3 December 2026**, for
  [NSA Post-Quantum Advisory: Fix SSH and TLS Now](https://www.trickyworld.in/computer-tricks/cyber-security/nsa-post-quantum-advisory-fix-ssh-tls/):
  what an SSH server offers before anyone logs in, which keys a server's certificate chain uses, and a
  checklist for your own OpenSSH settings, SSH keys and WireGuard configs.

| Command | What it does |
|---|---|
| `scan` | For each host: does it accept SecP384r1MLKEM1024, MLKEM1024, X25519MLKEM768, SecP256r1MLKEM768, MLKEM768, MLKEM512 and the obsolete Kyber draft; which ML-KEM hybrid it prefers; and which group Chrome, Chrome with its CNSA 2.0 policy, Firefox with its ML-KEM-1024 setting and Go would get. |
| `clients` | Replays the group lists of eight real clients (see `profiles`) against one server. |
| `ssh` | Reads an SSH server's version line and algorithm lists, which it sends before any login, and works out which key exchange four generations of OpenSSH clients get from it. |
| `certs` | Reads a TLS server's certificate chain and rates each key: post-quantum, stopgap (RSA 3072 or more, P-384, P-521), RSA under 3072, or a 256-bit curve. |
| `local` | Checks the machine it runs on: OpenSSH version, client and server key exchange settings, SSH key files, and WireGuard configs without a preshared key. Read-only. |
| `config` | Settings that make nginx, Apache, Node, Go, Java, curl, Chrome or Firefox use ML-KEM-1024 when the other side offers it. |
| `cost` | How the bounds in Anthropic's paper grow from ML-KEM-512 to ML-KEM-1024. |
| `profiles` | The TLS client profiles and the source file each was copied from. |

## Why 1.1: the NSA advisory of 2 December 2026

On 2 December 2026 the NSA told owners, operators and vendors of US national security systems to "immediately
accelerate" their move to post-quantum cryptography, after "Frontier SI companies" disclosed "recent discoveries
that impact the security of some cryptographic systems currently in use". Its technical advisory asks operators to
record where they use "elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA, deprecated
Diffie-Hellman groups, pairing-based cryptography", allows hybrid key exchange "according to IETF RFC 10024", and
asks for "RSA 3K or P-384" roots, with RSA 2048 only for legacy support (all as quoted by
[Filippo Valsorda](https://words.filippo.io/nsa-advisory/)). A joint statement from ONCD, NSA and CISA says the
disclosed advances "do not present an immediate and widespread threat".

Valsorda reads the list as a sign that the 256-bit curves behind most TLS and SSH connections (P-256, X25519,
Ed25519) are weaker than thought. That is his reading, not the NSA's words: the NSA names no broken algorithm, and
its CNSA 1.0 rules already required P-384 or RSA 3072 ([RFC 9151](https://www.rfc-editor.org/rfc/rfc9151)). Either way the fixes are the same: post-quantum hybrid
key exchange now, and an inventory of where 256-bit curves sign things. 1.1 adds the checks for that.

## Run it

```
git clone https://github.com/vishal1610kamal/trickyworld_mlkem_level_check
cd trickyworld_mlkem_level_check

python3 -m pqlevel scan www.example.com                 # one server
python3 -m pqlevel scan --file results/hosts-2026-12-01.txt --csv out.csv --json out.json
python3 -m pqlevel clients www.example.com              # what eight real clients would get
python3 -m pqlevel ssh github.com gitlab.com            # SSH servers, port 22 unless you write host:port
python3 -m pqlevel certs www.example.com                # certificate chain (Python 3.13+ reads all of it)
python3 -m pqlevel local                                # this machine; run with sudo to read /etc/wireguard
python3 -m pqlevel local --no-system --wg ~/wg0.conf    # only your own files and one WireGuard config
python3 -m pqlevel config nginx                         # or apache, node, go, java, client, chrome, firefox
python3 -m pqlevel config nginx --variant cnsa2         # also accept ML-KEM-1024 on its own
python3 -m pqlevel cost
```

`scan` exit codes for a single host: `0` the server accepts an ML-KEM-1024 group, `1` ML-KEM-768 at best,
`2` no post-quantum group, `3` no usable answer. `ssh`: `0` post-quantum key exchange offered, `2` none, `3` no
answer. `certs`: `0` no 256-bit curve or EdDSA key in the chain the server sent, `2` there is one, `3` no answer.
`local`: `1` if it suggests a change. A host file may contain `# == Section` lines; the summary then counts each
section on its own.

## What `ssh`, `certs` and `local` do

- **`ssh`** opens one TCP connection, reads the server's version line and its `SSH_MSG_KEXINIT` (RFC 4253 sections
  4.2 and 7.1), which every SSH server sends in the clear before any key exchange, and closes. It sends its own
  version line, plus its own KEXINIT only if a server waits for one. No key is exchanged and no login is tried:
  it is the first part of what `ssh -vv` prints.
- In SSH **the client's order decides**: the method used is "the first algorithm on the client's name-list that is
  also on the server's name-list" (RFC 4253 section 7.1). So `ssh` replays the default lists of four OpenSSH
  generations, copied from `myproposal.h` at tags `V_8_9_P1`, `V_9_0_P1` and `V_9_6_P1`, `V_9_9_P1`, and `V_10_0_P1`
  to `V_10_6_P2`. A test drives the real `ssh` client with each list and checks the prediction.
- **`certs`** makes one ordinary TLS handshake with Python's `ssl` module and closes without sending a request.
  Verification is off on purpose, so broken chains can still be read; the output says nothing about trust. Python
  3.13 and newer return the whole chain the server sent; older versions only the server's own certificate.
- **`local`** runs `ssh -V` and `ssh -G <host>` (which prints settings and makes no connection) and reads
  `~/.ssh/*.pub`, `~/.ssh/authorized_keys`, `/etc/ssh/sshd_config` with the files it includes,
  `/etc/ssh/ssh_host_*_key.pub` and `/etc/wireguard/*.conf`. It never prints a private key, a preshared key or a
  key comment, and shows only the first 8 characters of a WireGuard peer's public key.

## What it found on 3 December 2026

All from India. The files are in `results/`.

### TLS key exchange: the same 89 sites as on 1 December

`scan`, 05:14 to 05:19 UTC. 86 of the 89 sites answered, among them 60 of the 63 Indian ones (two more than on
1 December). What Chrome's default settings get:

| Chrome gets | Banks (24) | Government (21) | UPI and payments (15) | Global (26) |
|---|---|---|---|---|
| X25519MLKEM768 (post-quantum hybrid) | 14 | 11 | 10 | 23 |
| X25519 only | 7 | 7 | 2 | 3 |
| P-256 only | 2 | 0 | 0 | 0 |
| TLS 1.2, no post-quantum option at all | 1 | 3 | 3 | 0 |

- **35 of the 60 Indian sites** give Chrome a post-quantum hybrid. **25 don't**: 18 on TLS 1.3 with classical
  groups only and 7 still on TLS 1.2.
- **No site changed between 1 and 3 December.** The two that answered this time but not on 1 December
  (`www.pnbindia.in`, `unifiedportal-mem.epfindia.gov.in`) offer X25519 only.

### Certificates: the same sites

`certs` with Python 3.13, 05:33 UTC. The key in each server's own certificate:

| Server key | Banks (24) | Government (21) | UPI and payments (15) | Global (26) |
|---|---|---|---|---|
| RSA-2048 | 19 | 15 | 13 | 12 |
| ECDSA P-256 | 5 | 6 | 2 | 14 |
| RSA 3072 or more, or P-384 | 0 | 0 | 0 | 0 |

- **None of the 60 Indian sites** uses RSA 3072 or P-384, the sizes the advisory asks for. 47 use RSA-2048, which
  it allows for legacy support, and 13 use P-256.
- Two Indian chains also pass through a P-256 intermediate: `www.idfcfirstbank.com` (Sectigo Public Server
  Authentication CA EV E36) and `www.aubank.in` (Google Trust Services WE1).
- Chrome has said it has no immediate plan to accept post-quantum X.509 certificates and plans Merkle Tree
  Certificates from 2027, so a public website can't switch its certificate to ML-DSA on its own today.

### SSH: 15 code-hosting endpoints

`ssh --file results/ssh-hosts-2026-12-03.txt`, 05:33 UTC. 14 answered (`hf.co` on port 22 did not).

| Endpoint | Post-quantum key exchange offered | OpenSSH 9.0 to 9.8 gets | OpenSSH 10.x gets |
|---|---|---|---|
| github.com, ssh.github.com:443 | ML-KEM-768 and sntrup761 hybrids | sntrup761x25519 | mlkem768x25519 |
| gitlab.com, altssh.gitlab.com:443 | ML-KEM-768 hybrid only | **curve25519 (classical)** | mlkem768x25519 |
| bitbucket.org, altssh.bitbucket.org:443 | ML-KEM-768 hybrid only | **curve25519 (classical)** | mlkem768x25519 |
| ssh.dev.azure.com, vs-ssh.visualstudio.com | **none** (finite-field Diffie-Hellman, RSA host keys) | DH group exchange | DH group exchange |
| git-codecommit.ap-south-1.amazonaws.com | **none** (finite-field Diffie-Hellman, RSA host keys) | DH group exchange | DH group exchange |
| codeberg.org, git.sr.ht, aur.archlinux.org | ML-KEM-768 and sntrup761 hybrids | sntrup761x25519 | mlkem768x25519 |
| gitea.com, git.launchpad.net | ML-KEM-768 hybrid only | **curve25519 (classical)** | mlkem768x25519 |

- 11 of the 14 offer post-quantum key exchange; OpenSSH 10.x gets it from all 11.
- An OpenSSH 9.0 to 9.8 client (Ubuntu 24.04 LTS ships 9.6, Debian 12 ships 9.2) gets it from only 5, because its
  one post-quantum method, sntrup761x25519, isn't offered by GitLab, Bitbucket, Gitea or Launchpad. A real
  OpenSSH client given 9.x's default order chose curve25519-sha256 with gitlab.com and bitbucket.org.
- An OpenSSH 8.9 client (Ubuntu 22.04 LTS) lists X25519 first and gets a classical exchange from all 14.
- Only `aur.archlinux.org` (OpenSSH 10.6) offers an `ssh-mldsa44-ed25519` host key. OpenSSH 10.6 lists that type
  last, so a first connection still verifies the server with Ed25519 unless you change `HostKeyAlgorithms`.

Results change; run it again before quoting them.

## What `scan` sends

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
- `ssh` sees the methods a server offers, not the size of its RSA host key, which is only sent during the key
  exchange. Client profiles are OpenSSH's defaults: a distribution's crypto policy or your own `ssh_config` can
  change them, which `local` shows.
- `certs` rates the keys in the chain the server sends. Roots are usually not sent, and a browser may build a
  different path to a different root.
- `local` reads `sshd_config` for the first `KexAlgorithms` line; `sudo sshd -T` prints what the server really uses.

## Tests

```
python3 -m unittest discover -s tests -t .
PQLEVEL_LIVE=1 python3 -m unittest tests.test_live     # four checks against public servers
```

102 tests (4 of them live, off by default) passed on Python 3.10.12, 3.11.14, 3.12.12 and 3.13.11 on
3 December 2026, the live ones included. The real-stack TLS tests skip themselves without Node.js on OpenSSL 3.5+
(`PQLEVEL_NODE`) or Go 1.26+ (`PQLEVEL_GO`). The real-stack SSH tests start a throwaway OpenSSH server as the
current user on 127.0.0.1 (`PQLEVEL_SSHD` points to another `sshd`) and skip themselves without `sshd`, `ssh` and
`ssh-keygen`; they ran against OpenSSH 8.9. Elliptic-curve test vectors were computed with OpenSSL 3.5.7; X25519
vectors are RFC 7748's. The certificates in `tests/fixtures` are throwaway self-signed test certificates; no private
key is stored.

## License

MIT. See [LICENSE](LICENSE).
