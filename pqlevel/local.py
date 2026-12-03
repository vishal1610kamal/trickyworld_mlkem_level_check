"""Checks on the machine it runs on: the OpenSSH client and server settings, SSH key files and WireGuard configs.

Read-only. It runs `ssh -V` and `ssh -G <host>` (which print settings and make no connection), reads files, and
never prints a private key, a preshared key or a key comment.
"""
from __future__ import annotations

import base64
import glob
import hashlib
import os
import re
import shutil
import struct
import subprocess
from dataclasses import dataclass, field

from . import ssh as S

PQ_KEY_TYPES = {"ssh-mldsa44-ed25519", "ssh-mldsa44-ed25519@openssh.com"}
CURVE256_KEY_TYPES = {"ssh-ed25519", "ecdsa-sha2-nistp256", "sk-ssh-ed25519@openssh.com",
                      "sk-ecdsa-sha2-nistp256@openssh.com", "webauthn-sk-ecdsa-sha2-nistp256@openssh.com"}
KEY_TYPE_RE = re.compile(r"^(ssh-[a-z0-9@.\-]+|ecdsa-sha2-[a-z0-9]+|sk-[a-z0-9@.\-]+|webauthn-[a-z0-9@.\-]+)$")


@dataclass
class Item:
    level: str   # "ok", "change", "info"
    text: str


@dataclass
class Report:
    items: list[Item] = field(default_factory=list)

    def add(self, level: str, text: str) -> None:
        self.items.append(Item(level, text))

    def lines(self) -> list[str]:
        mark = {"ok": "OK    ", "change": "CHANGE", "info": "INFO  "}
        return [f"{mark[i.level]} {i.text}" for i in self.items]

    @property
    def changes(self) -> int:
        return sum(1 for i in self.items if i.level == "change")


# ---- OpenSSH version and settings -------------------------------------------------------------------------------

def openssh_version(text: str) -> tuple[int, int] | None:
    """'OpenSSH_8.9p1 Ubuntu-3ubuntu0.18, OpenSSL 3.0.2' or 'OpenSSH_for_Windows_9.5p1, LibreSSL 3.8.2' -> (8, 9)."""
    m = re.search(r"OpenSSH_(?:for_Windows_)?(\d+)\.(\d+)", text)
    return (int(m.group(1)), int(m.group(2))) if m else None


def version_notes(v: tuple[int, int]) -> list[Item]:
    out = []
    if v >= (10, 0):
        out.append(Item("ok", f"OpenSSH {v[0]}.{v[1]} uses mlkem768x25519-sha256 by default"))
    elif v >= (9, 9):
        out.append(Item("ok", f"OpenSSH {v[0]}.{v[1]} prefers sntrup761x25519 and also has mlkem768x25519-sha256"))
    elif v >= (9, 0):
        out.append(Item("change", f"OpenSSH {v[0]}.{v[1]}'s only post-quantum method is sntrup761x25519: servers "
                                  "without it (GitLab and Bitbucket among them) get plain X25519. 9.9+ adds ML-KEM"))
    elif v >= (8, 5):
        out.append(Item("change", f"OpenSSH {v[0]}.{v[1]} tries X25519 before its post-quantum method, so its "
                                  "connections are classical. Update to 9.9 or later"))
    else:
        out.append(Item("change", f"OpenSSH {v[0]}.{v[1]} has no post-quantum key exchange. Update to 9.9 or later"))
    if v >= (10, 6):
        out.append(Item("ok", "ssh-keygen can make ssh-mldsa44-ed25519 keys (post-quantum hybrid signatures)"))
    elif v >= (10, 4):
        out.append(Item("info", f"OpenSSH {v[0]}.{v[1]} has only the experimental ML-DSA key type; keys made with "
                                "it must be regenerated on 10.6"))
    else:
        out.append(Item("info", "post-quantum SSH keys (ssh-mldsa44-ed25519) need OpenSSH 10.6 or later"))
    return out


def run(cmd: list[str], timeout: float = 10.0) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, str(exc)


def effective_config(text: str) -> dict[str, list[str]]:
    """`ssh -G` output: 'keyword value' per line -> {keyword: [values]}"""
    out: dict[str, list[str]] = {}
    for ln in text.splitlines():
        k, _, v = ln.strip().partition(" ")
        if k:
            out.setdefault(k.lower(), []).append(v.strip())
    return out


def kex_items(kex: list[str], where: str, side: str = "client") -> list[Item]:
    """In SSH the client's order decides (RFC 4253 section 7.1). A client must list a post-quantum method first;
    a server only has to offer one."""
    real = [k for k in kex if k and not k.startswith(S.PSEUDO)]
    pq = [k for k in real if k in S.PQ_KEX]
    if not pq:
        return [Item("change", f"{where}: KexAlgorithms has no post-quantum method ({','.join(real[:4])}...). "
                               "Put mlkem768x25519-sha256 first, or remove the KexAlgorithms line")]
    if side == "client" and real[0] not in S.PQ_KEX:
        return [Item("change", f"{where}: {real[0]} comes before {pq[0]}, so this client uses {real[0]} with "
                               "every server that has it")]
    if side == "server":
        return [Item("ok", f"{where}: offers {pq[0]}")]
    return [Item("ok", f"{where}: {real[0]} comes first")]


def sshd_kex_setting(path: str, base: str | None = None, _depth: int = 0) -> tuple[str, str] | None:
    """First KexAlgorithms line in sshd_config and the files it Includes (first value wins), as (file, value).
    Relative Include paths are read from the main file's folder, which for the default config is /etc/ssh, where
    sshd_config(5) says they live."""
    if _depth > 8:
        return None
    base = base or os.path.dirname(os.path.abspath(path))
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return None
    for ln in lines:
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        parts = re.split(r"[\s=]+", s, maxsplit=1)
        key, val = parts[0].lower(), (parts[1].strip() if len(parts) > 1 else "")
        if key == "match":
            break  # KexAlgorithms is not allowed in Match blocks
        if key == "include":
            for pattern in val.split():
                pat = pattern if os.path.isabs(pattern) else os.path.join(base, pattern)
                for inc in sorted(glob.glob(pat)):
                    found = sshd_kex_setting(inc, base, _depth + 1)
                    if found:
                        return found
        elif key == "kexalgorithms":
            return path, val
    return None


def sshd_kex_items(where: str, value: str) -> list[Item]:
    """KexAlgorithms may replace the default list, or start with + (append), - (remove) or ^ (put first)."""
    names = [n for n in value[1:].split(",") if n] if value[:1] in "+-^" else value.split(",")
    if value.startswith("+"):
        return [Item("ok", f"{where}: KexAlgorithms only adds to the defaults ({value})")]
    if value.startswith("-"):
        removed = [n for n in names if n in S.PQ_KEX or n.startswith(("mlkem", "sntrup"))]
        if removed:
            return [Item("change", f"{where}: KexAlgorithms removes post-quantum methods ({','.join(removed)})")]
        return [Item("ok", f"{where}: KexAlgorithms only removes classical methods ({value})")]
    if value.startswith("^"):
        return [Item("ok", f"{where}: KexAlgorithms only reorders the defaults ({value}); the client's order "
                           "decides anyway")]
    return kex_items(names, where, side="server")


# ---- SSH key files ------------------------------------------------------------------------------------------------

@dataclass
class KeyLine:
    path: str
    line: int
    type: str
    bits: int = 0

    @property
    def label(self) -> str:
        return f"{self.type} ({self.bits} bits)" if self.bits else self.type


def _ssh_string(blob: bytes, off: int) -> tuple[bytes, int]:
    n = struct.unpack("!I", blob[off:off + 4])[0]
    return blob[off + 4:off + 4 + n], off + 4 + n


def rsa_bits(b64: str) -> int:
    try:
        blob = base64.b64decode(b64, validate=True)
        name, off = _ssh_string(blob, 0)
        if name != b"ssh-rsa":
            return 0
        _e, off = _ssh_string(blob, off)
        n, _ = _ssh_string(blob, off)
        return int.from_bytes(n.lstrip(b"\x00"), "big").bit_length()
    except (ValueError, struct.error):
        return 0


def parse_key_line(text: str) -> tuple[str, str] | None:
    """A public key line, with or without authorized_keys options in front -> (type, base64 blob)."""
    toks = text.strip().split()
    for i, t in enumerate(toks):
        if KEY_TYPE_RE.match(t) and i + 1 < len(toks):
            return t, toks[i + 1]
    return None


def read_keys(path: str) -> list[KeyLine]:
    out = []
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return out
    for n, ln in enumerate(lines, 1):
        if not ln.strip() or ln.lstrip().startswith("#"):
            continue
        got = parse_key_line(ln)
        if not got:
            continue
        typ, blob = got
        base_type = typ.replace("-cert-v01@openssh.com", "").replace("-cert", "")
        out.append(KeyLine(path, n, typ, rsa_bits(blob) if base_type == "ssh-rsa" else 0))
    return out


def key_items(keys: list[KeyLine], what: str) -> list[Item]:
    out = []
    for k in keys:
        base = k.type.replace("-cert-v01@openssh.com", "").replace("-cert", "")
        where = f"{what} {os.path.basename(k.path)}:{k.line}"
        if base in PQ_KEY_TYPES:
            level = "info" if base.endswith("@openssh.com") else "ok"
            note = " (experimental 10.4/10.5 format: regenerate on 10.6)" if level == "info" else ""
            out.append(Item(level, f"{where}: {k.label}, post-quantum hybrid{note}"))
        elif base in CURVE256_KEY_TYPES:
            out.append(Item("change", f"{where}: {k.label} is a 256-bit curve key; plan a ssh-mldsa44-ed25519 "
                                      "key (OpenSSH 10.6) or RSA 3072+ as a stopgap"))
        elif base == "ssh-rsa":
            if k.bits and k.bits < 3072:
                out.append(Item("change", f"{where}: RSA {k.bits} bits; the NSA advisory asks for 3072 or more"))
            else:
                out.append(Item("ok", f"{where}: {k.label}, an acceptable stopgap"))
        elif base in ("ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"):
            out.append(Item("ok", f"{where}: {k.label}, an acceptable stopgap"))
        elif base == "ssh-dss":
            out.append(Item("change", f"{where}: DSA keys are obsolete and disabled in current OpenSSH"))
        else:
            out.append(Item("info", f"{where}: {k.label}"))
    return out


# ---- WireGuard ----------------------------------------------------------------------------------------------------

@dataclass
class Peer:
    public_key: str = ""
    endpoint: str = ""
    has_psk: bool = False
    psk_valid: bool = False
    psk_digest: str = ""


@dataclass
class WGConfig:
    path: str
    peers: list[Peer] = field(default_factory=list)
    runtime_psk: bool = False  # a PostUp/PreUp line sets preshared keys (e.g. a post-quantum key exchange daemon)


def parse_wireguard(path: str) -> WGConfig:
    cfg = WGConfig(path)
    section = ""
    with open(path, encoding="utf-8", errors="replace") as fh:
        for ln in fh:
            s = ln.split("#", 1)[0].strip()
            if not s:
                continue
            if s.startswith("[") and s.endswith("]"):
                section = s[1:-1].strip().lower()
                if section == "peer":
                    cfg.peers.append(Peer())
                continue
            key, _, val = s.partition("=")
            key, val = key.strip().lower(), val.strip()
            if section == "interface" and key in ("postup", "preup") and "preshared-key" in val:
                cfg.runtime_psk = True
            if section != "peer" or not cfg.peers:
                continue
            p = cfg.peers[-1]
            if key == "publickey":
                p.public_key = val
            elif key == "endpoint":
                p.endpoint = val
            elif key == "presharedkey":
                p.has_psk = True
                try:
                    raw = base64.b64decode(val, validate=True)
                    p.psk_valid = len(raw) == 32 and raw != bytes(32)
                    p.psk_digest = hashlib.sha256(raw).hexdigest()[:12]
                except ValueError:
                    p.psk_valid = False
    return cfg


def wireguard_items(cfg: WGConfig) -> list[Item]:
    out = []
    name = os.path.basename(cfg.path)
    if not cfg.peers:
        return [Item("info", f"{name}: no [Peer] sections")]
    for p in cfg.peers:
        who = f"peer {p.public_key[:8]}..." + (f" ({p.endpoint})" if p.endpoint else "")
        if not p.has_psk:
            level = "info" if cfg.runtime_psk else "change"
            extra = " (a PostUp/PreUp line sets keys at runtime: check `wg show`)" if cfg.runtime_psk else ""
            out.append(Item(level, f"{name}: {who} has no PresharedKey{extra}. Add one from `wg genpsk` to both "
                                   "ends, shared over a separate secure channel"))
        elif not p.psk_valid:
            out.append(Item("change", f"{name}: {who} has a PresharedKey that is not 32 random bytes in base64"))
        else:
            out.append(Item("ok", f"{name}: {who} has a PresharedKey"))
    digests = [p.psk_digest for p in cfg.peers if p.psk_digest]
    if len(digests) > 1 and len(set(digests)) < len(digests):
        out.append(Item("info", f"{name}: some peers share the same PresharedKey; one per peer limits the damage "
                                "if a device is lost"))
    return out


# ---- the whole local check ----------------------------------------------------------------------------------------

def check(ssh_host: str = "localhost", ssh_dir: str = "~/.ssh", sshd_config: str = "/etc/ssh/sshd_config",
          wg_paths: list[str] | None = None, system: bool = True) -> Report:
    rep = Report()
    if shutil.which("ssh"):
        _code, out = run(["ssh", "-V"])
        v = openssh_version(out)
        if v:
            rep.items += version_notes(v)
        else:
            rep.add("info", f"ssh -V: {out.strip()[:80]}")
        code, out = run(["ssh", "-G", ssh_host])
        if code == 0:
            conf = effective_config(out)
            rep.items += kex_items(",".join(conf.get("kexalgorithms", [""])).split(","),
                                   f"ssh client settings for {ssh_host}")
            warn = (conf.get("warnweakcrypto") or [""])[0].lower()
            if warn == "no" or "no-pq-kex" in warn:
                rep.add("change", "WarnWeakCrypto hides the warning about connections without post-quantum "
                                  "key exchange")
    else:
        rep.add("info", "no ssh client found")
    d = os.path.expanduser(ssh_dir)
    keys = []
    for f in sorted(glob.glob(os.path.join(d, "*.pub"))):
        keys += read_keys(f)
    rep.items += key_items(keys, "your key")
    rep.items += key_items(read_keys(os.path.join(d, "authorized_keys")), "key allowed to log in here,")
    if system:
        found = sshd_kex_setting(sshd_config)
        if found:
            rep.items += sshd_kex_items(f"sshd ({found[0]})", found[1])
        elif os.path.exists(sshd_config):
            rep.add("ok", "sshd_config sets no KexAlgorithms, so the server uses its version's defaults")
        host_keys = []
        for f in sorted(glob.glob(os.path.join(os.path.dirname(sshd_config), "ssh_host_*_key.pub"))):
            host_keys += read_keys(f)
        if host_keys and not any(k.type in PQ_KEY_TYPES for k in host_keys):
            rep.add("info", "no ssh-mldsa44-ed25519 host key yet (needs OpenSSH 10.6 on the server)")
        # Host keys can only move once server and clients run 10.6, so they are reported, not flagged.
        rep.items += [Item("info" if i.level == "change" else i.level, i.text)
                      for i in key_items(host_keys, "host key")]
    paths = wg_paths if wg_paths is not None else (sorted(glob.glob("/etc/wireguard/*.conf")) if system else [])
    for p in paths:
        try:
            rep.items += wireguard_items(parse_wireguard(p))
        except OSError as exc:
            rep.add("info", f"{p}: can't read ({exc.strerror}); run as root to check WireGuard configs")
    return rep
