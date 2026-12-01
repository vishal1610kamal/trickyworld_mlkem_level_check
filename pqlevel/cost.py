"""How the cost of Anthropic's 30 November 2026 quantum algorithm grows with ML-KEM's security level.

Everything here is arithmetic on bounds printed in, or formalized with, paper 1 of
github.com/anthropics/formal-math/tree/main/lattices ("Galactic quasi-polynomial quantum algorithms for
integral and module lattices"). These are bounds from the proofs, not attack estimates. The Cryptography
Incident Review Group, which did estimate the cost, wrote that even 2^1000 quantum operations would be "far below
its cost" for ML-KEM-512, the smallest parameter set.

ML-KEM fixes the ring degree n = 256 and raises security by raising the module rank k (FIPS 203, Table 2):
k = 2, 3, 4 for ML-KEM-512, 768, 1024. The algorithm's speed-up is in n; its cost grows very fast in k.
"""
from __future__ import annotations

from dataclasses import dataclass

N = 256  # ML-KEM's ring degree
LOG2_N = 8


@dataclass(frozen=True)
class Row:
    name: str
    k: int  # module rank of the parameter set; ML-KEM's matrix A is k x k
    filtration_rank: int  # rank of the module lattice whose canonical filtration is computed: d + m + 1 = 2k + 1
    sampler_rank_log2: int  # log2 of the lower bound n^(52 r^2) for the rank over Z of some sampling instances
    lean_exponent_over_c: int  # the Lean statement's time bound is 2^(c * rank^8 * (log2 n)^2); this is rank^8 * 64


def row(name: str, k: int) -> Row:
    r = 2 * k + 1  # paper 1, section 9.6: "for ML-KEM-512, with n = 256 and d = m = 2 ... rank d + m + 1 = 5"
    return Row(name, k, r, LOG2_N * 52 * r * r, k ** 8 * LOG2_N ** 2)


ROWS = [row("ML-KEM-512", 2), row("ML-KEM-768", 3), row("ML-KEM-1024", 4)]

# The rank over Z that a single sampling call works on, for ML-KEM-512, as paper 1 prints it (2^10400).
PAPER_ML_KEM_512_SAMPLER_LOG2 = 10400
ATOMS_IN_OBSERVABLE_UNIVERSE_LOG2 = 266  # about 10^80


def lines() -> list[str]:
    out = [
        "Anthropic paper 1 bounds, applied to ML-KEM's parameter sets (n = 256):",
        "",
        f"  {'parameter set':<12} {'rank k':>6} {'lattice rank':>12} {'sampler works on rank >':>24} "
        f"{'Lean time bound':>22}",
    ]
    for r in ROWS:
        out.append(f"  {r.name:<12} {r.k:>6} {r.filtration_rank:>12} {'2^' + format(r.sampler_rank_log2, ','):>24} "
                   f"{'2^(' + format(r.lean_exponent_over_c, ',') + ' c) steps':>22}")
    a, c = ROWS[0], ROWS[-1]
    out += [
        "",
        "  The sampler column applies Remark 23.9 (rank > n^(52 r^2)) to rank r = 2k + 1; paper 1 prints the",
        f"  ML-KEM-512 value itself: 2^{PAPER_ML_KEM_512_SAMPLER_LOG2:,}. For scale, the observable universe has about",
        f"  2^{ATOMS_IN_OBSERVABLE_UNIVERSE_LOG2} atoms.",
        "  The Lean column is the ModuleLWETheorem time bound, 2^(c * rank^8 * (log2 n)^2) for a fixed but",
        f"  unstated constant c; going from rank {a.k} to rank {c.k} multiplies its exponent by "
        f"{c.lean_exponent_over_c // a.lean_exponent_over_c}. That statement",
        "  covers moduli from 11 * rank * noise^2 * n up, above ML-KEM's q = 3329, so read the column as how the",
        "  bound scales with rank, not as a statement about ML-KEM itself.",
        "  These are upper bounds from proofs, not cost estimates. CIRG's estimate: even 2^1000 quantum operations",
        "  would be far below the cost for ML-KEM-512 and ML-DSA-44.",
    ]
    return out
