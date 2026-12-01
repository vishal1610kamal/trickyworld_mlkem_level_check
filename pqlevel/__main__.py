"""python3 -m pqlevel {scan,clients,config,cost,profiles} ..."""
from __future__ import annotations

import argparse
import csv
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor

from . import __version__, config, cost, probe
from . import groups as G
from .profiles import BROWSERS, PROFILES


def _parse_host(h: str) -> tuple[str, int]:
    h = h.removeprefix("https://").split("/")[0]
    host, sep, port = h.rpartition(":")
    if sep and port.isdigit() and h.count(":") == 1:
        return host, int(port)
    return h, 443


def _hosts(a: argparse.Namespace) -> tuple[list[tuple[str, int]], dict[str, str]]:
    """Hosts from the command line and --file. A line "# == Name" in the file starts a section; the summary
    then counts each section on its own."""
    out = [_parse_host(h) for h in a.hosts]
    sections: dict[str, str] = {}
    if getattr(a, "file", None):
        current = ""
        with open(a.file, encoding="utf-8") as fh:
            for ln in fh:
                if ln.startswith("# =="):
                    current = ln[4:].strip()
                    continue
                name = ln.split("#")[0].strip()
                if name:
                    hp = _parse_host(name)
                    out.append(hp)
                    if current:
                        sections[f"{hp[0]}:{hp[1]}"] = current
    return out, sections


def _print_report(rep: probe.HostReport) -> None:
    print(f"{rep.host}:{rep.port}")
    print(f"  TLS 1.3 check: {rep.baseline}")
    for code, s in rep.support.items():
        mark = {"yes": "accepts", "no": "refuses", "unknown": "unclear"}[s.state]
        print(f"  {G.name(code):<22} {mark:<8} ({s.detail})")
    for code, s in rep.confirmed.items():
        print(f"  real key share, {G.name(code):<20} {s.state:<7} ({s.detail})")
    if rep.preference:
        print(f"  offered both ML-KEM-1024 and -768 hybrids without shares: {rep.preference.verdict}")
    for key, r in rep.clients.items():
        how = "after a HelloRetryRequest" if r.answer.kind == "hello_retry" else ""
        print(f"  {PROFILES[key].label:<58} gets {G.name(r.group) if r.group else r.answer.describe()} {how}".rstrip())
    print(f"  strongest level on offer: {rep.best}")
    for e in rep.errors:
        print(f"  error: {e}")


def cmd_scan(a: argparse.Namespace) -> int:
    hosts, sections = _hosts(a)
    if not hosts:
        print("give at least one host, or --file")
        return 2
    profiles = tuple(a.clients.split(",")) if a.clients else ("chrome", "chrome-cnsa2", "firefox-mlkem1024", "go126")
    for p in profiles:
        if p not in PROFILES:
            print(f"unknown client profile {p!r}; see `python3 -m pqlevel profiles`")
            return 2
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    def one(hp):
        return probe.scan(hp[0], hp[1], timeout=a.timeout, delay=a.delay, profiles=profiles,
                          do_confirm=not a.no_confirm)

    with ThreadPoolExecutor(max_workers=max(1, a.workers)) as pool:
        reports = list(pool.map(one, hosts))
    print(f"# pqlevel {__version__} scan started {started}, {len(hosts)} host(s)")
    for rep in reports:
        _print_report(rep)
    if a.csv:
        rows = [r.row() for r in reports]
        keys = list(dict.fromkeys(k for r in rows for k in r))
        with open(a.csv, "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=keys)
            w.writeheader()
            w.writerows(rows)
    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            json.dump({"started": started, "version": __version__, "hosts": [r.row() for r in reports]}, fh, indent=1)
    if len(reports) > 1:
        print()
        print("\n".join(summary(reports)))
        for name in dict.fromkeys(sections.values()):
            part = [r for r in reports if sections.get(f"{r.host}:{r.port}") == name]
            print()
            print("\n".join(summary(part, name)))
    best = reports[0].best if len(reports) == 1 else ""
    if len(reports) > 1:
        return 0
    if best.startswith("ML-KEM-1024"):
        return 0
    if best.startswith("ML-KEM-768"):
        return 1
    return 3 if best == "no answer" else 2


def summary(reports: list[probe.HostReport], title: str = "") -> list[str]:
    answered = [r for r in reports if r.tls13 is not None or r.support]
    n = len(answered)
    out = [f"{title + ': ' if title else ''}{n} host(s) answered (of {len(reports)}); "
           f"TLS 1.3 on {sum(1 for r in answered if r.tls13)}"]
    for code in G.SCAN:
        yes = sum(1 for r in answered if r.has(code))
        out.append(f"  {G.name(code):<22} {yes:>3} of {n}")
    for key in [k for k in BROWSERS if any(k in r.clients for r in answered)] + \
               [k for k in PROFILES if k not in BROWSERS and any(k in r.clients for r in answered)]:
        got = [r.clients[key].group for r in answered if key in r.clients]
        k1024 = sum(1 for g in got if g and G.BY_CODE.get(g) and G.BY_CODE[g].mlkem == 1024)
        k768 = sum(1 for g in got if g and G.BY_CODE.get(g) and G.BY_CODE[g].mlkem == 768)
        out.append(f"  {PROFILES[key].label}: ML-KEM-1024 from {k1024}, ML-KEM-768 from {k768}, "
                   f"neither from {len(got) - k1024 - k768}")
    return out


def cmd_clients(a: argparse.Namespace) -> int:
    hosts, _ = _hosts(a)
    keys = a.only.split(",") if a.only else list(PROFILES)
    for host, port in hosts:
        print(f"{host}:{port}")
        for key in keys:
            r = probe.client(host, port, key, a.timeout)
            how = " (after a HelloRetryRequest)" if r.answer.kind == "hello_retry" else ""
            got = f"{G.name(r.group)}: {r.level}{how}" if r.group else r.answer.describe()
            print(f"  {PROFILES[key].label:<58} {got}")
            time.sleep(a.delay)
    return 0


def cmd_config(a: argparse.Namespace) -> int:
    try:
        print("\n".join(config.lines(a.target, a.variant)))
    except KeyError as exc:
        print(exc.args[0])
        return 2
    return 0


def cmd_cost(a: argparse.Namespace) -> int:
    print("\n".join(cost.lines()))
    return 0


def cmd_profiles(a: argparse.Namespace) -> int:
    for p in PROFILES.values():
        print(f"{p.key:<18} {p.label}")
        print(f"{'':<18} groups: {', '.join(G.name(g) for g in p.groups)}")
        print(f"{'':<18} key shares: {', '.join(G.name(g) for g in p.shares)}")
        print(f"{'':<18} source: {p.source}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python3 -m pqlevel", description=__doc__)
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="which ML-KEM groups a server accepts, and what browsers would get")
    s.add_argument("hosts", nargs="*")
    s.add_argument("--file", help="one host per line, # comments allowed")
    s.add_argument("--clients", help="comma-separated client profiles to replay (default: four)")
    s.add_argument("--no-confirm", action="store_true", help="skip the real-key-share checks")
    s.add_argument("--timeout", type=float, default=10.0)
    s.add_argument("--delay", type=float, default=0.2, help="seconds between connections to one host")
    s.add_argument("--workers", type=int, default=4, help="hosts checked at once")
    s.add_argument("--csv")
    s.add_argument("--json")
    s.set_defaults(fn=cmd_scan)

    c = sub.add_parser("clients", help="replay real clients' group lists against a server")
    c.add_argument("hosts", nargs="+")
    c.add_argument("--only", help="comma-separated profile keys")
    c.add_argument("--timeout", type=float, default=10.0)
    c.add_argument("--delay", type=float, default=0.2)
    c.set_defaults(fn=cmd_clients)

    g = sub.add_parser("config", help="settings that make a server or client use ML-KEM-1024")
    g.add_argument("target", choices=sorted(config.TARGETS))
    g.add_argument("--variant", default="hybrid", choices=sorted(config.OPENSSL_SERVER))
    g.set_defaults(fn=cmd_config)

    k = sub.add_parser("cost", help="how the paper's bounds grow from ML-KEM-512 to ML-KEM-1024")
    k.set_defaults(fn=cmd_cost)

    p = sub.add_parser("profiles", help="list the client profiles and their sources")
    p.set_defaults(fn=cmd_profiles)

    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
