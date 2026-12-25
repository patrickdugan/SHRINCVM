"""KoalaBear prime field and Quintic Trinomial extension arithmetic for WHIR.

Matches pinned upstream `Client-Side-Proving/Plonky3@458ef546` and
`ethereum/spartan-whir@14d6da42`:
- Base field: KoalaBear `P = 2^31 - 2^24 + 1 = 2,130,706,433` (two-adicity = 24, generator = 3).
- Extension field: `F_{p^5} = F_p[X] / (X^5 + X^2 - 1)` (degree 5, ~154.943 bits).
- Multilinear extension utilities, radix-2 NTT/DFT, and sparse R1CS matrix evaluation.

Zero third-party dependencies (Python 3.11+ stdlib only).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

KOALABEAR_P: int = 2_130_706_433  # 2^31 - 2^24 + 1 = 0x7F000001
KOALABEAR_TWO_ADICITY: int = 24
KOALABEAR_GENERATOR: int = 3
EXTENSION_DEGREE: int = 5

# Precomputed inverses in KoalaBear
INV_2: int = (KOALABEAR_P + 1) // 2
INV_6: int = pow(6, KOALABEAR_P - 2, KOALABEAR_P)


def fe_is_canonical(x: int) -> bool:
    return 0 <= x < KOALABEAR_P


def fe_add(a: int, b: int) -> int:
    s = a + b
    return s - KOALABEAR_P if s >= KOALABEAR_P else s


def fe_sub(a: int, b: int) -> int:
    d = a - b
    return d + KOALABEAR_P if d < 0 else d


def fe_neg(a: int) -> int:
    return 0 if a == 0 else KOALABEAR_P - a


def fe_mul(a: int, b: int) -> int:
    return (a * b) % KOALABEAR_P


def fe_inv(a: int) -> int:
    if a % KOALABEAR_P == 0:
        raise ZeroDivisionError("cannot invert zero in KoalaBear")
    return pow(a, KOALABEAR_P - 2, KOALABEAR_P)


def two_adic_generator(log_size: int) -> int:
    """Return Plonky3's canonical primitive `2^log_size`-th root of unity in KoalaBear."""
    if not (0 <= log_size <= KOALABEAR_TWO_ADICITY):
        raise ValueError(f"log_size {log_size} exceeds KoalaBear two-adicity {KOALABEAR_TWO_ADICITY}")
    return pow(KOALABEAR_GENERATOR, (KOALABEAR_P - 1) >> log_size, KOALABEAR_P)


# ---------------------------------------------------------------------------
# Quintic Trinomial Extension: F_{p^5} = F_p[X] / (X^5 + X^2 - 1)
# Reduction identities:
#   X^5 = 1 - X^2
#   X^6 = X - X^3
#   X^7 = X^2 - X^4
#   X^8 = X^3 - X^5 = -1 + X^2 + X^3
# ---------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class Quintic:
    """Element of `F_p[X] / (X^5 + X^2 - 1)` with canonical KoalaBear coordinates."""

    c: tuple[int, int, int, int, int]

    @staticmethod
    def zero() -> Quintic:
        return Q_ZERO

    @staticmethod
    def one() -> Quintic:
        return Q_ONE

    @staticmethod
    def from_base(v: int) -> Quintic:
        return Quintic((v % KOALABEAR_P, 0, 0, 0, 0))

    @staticmethod
    def from_coords(coords: Sequence[int]) -> Quintic:
        if len(coords) != 5:
            raise ValueError(f"expected 5 coordinates, got {len(coords)}")
        return Quintic(tuple(int(x) % KOALABEAR_P for x in coords))  # type: ignore[arg-type]

    def is_canonical(self) -> bool:
        return all(0 <= x < KOALABEAR_P for x in self.c)

    def __add__(self, other: Quintic) -> Quintic:
        p = KOALABEAR_P
        a, b = self.c, other.c
        return Quintic((
            (a[0] + b[0]) % p,
            (a[1] + b[1]) % p,
            (a[2] + b[2]) % p,
            (a[3] + b[3]) % p,
            (a[4] + b[4]) % p,
        ))

    def __sub__(self, other: Quintic) -> Quintic:
        p = KOALABEAR_P
        a, b = self.c, other.c
        return Quintic((
            (a[0] - b[0]) % p,
            (a[1] - b[1]) % p,
            (a[2] - b[2]) % p,
            (a[3] - b[3]) % p,
            (a[4] - b[4]) % p,
        ))

    def __neg__(self) -> Quintic:
        p = KOALABEAR_P
        a = self.c
        return Quintic((
            (p - a[0]) if a[0] else 0,
            (p - a[1]) if a[1] else 0,
            (p - a[2]) if a[2] else 0,
            (p - a[3]) if a[3] else 0,
            (p - a[4]) if a[4] else 0,
        ))

    def mul_base(self, s: int) -> Quintic:
        p = KOALABEAR_P
        a = self.c
        s %= p
        return Quintic((
            (a[0] * s) % p,
            (a[1] * s) % p,
            (a[2] * s) % p,
            (a[3] * s) % p,
            (a[4] * s) % p,
        ))

    def double(self) -> Quintic:
        p = KOALABEAR_P
        a = self.c
        return Quintic((
            (a[0] << 1) % p,
            (a[1] << 1) % p,
            (a[2] << 1) % p,
            (a[3] << 1) % p,
            (a[4] << 1) % p,
        ))

    def __mul__(self, other: Quintic) -> Quintic:
        p = KOALABEAR_P
        a0, a1, a2, a3, a4 = self.c
        b0, b1, b2, b3, b4 = other.c
        c0 = a0 * b0
        c1 = a0 * b1 + a1 * b0
        c2 = a0 * b2 + a1 * b1 + a2 * b0
        c3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0
        c4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0
        c5 = a1 * b4 + a2 * b3 + a3 * b2 + a4 * b1
        c6 = a2 * b4 + a3 * b3 + a4 * b2
        c7 = a3 * b4 + a4 * b3
        c8 = a4 * b4
        return Quintic((
            (c0 + c5 - c8) % p,
            (c1 + c6) % p,
            (c2 - c5 + c7 + c8) % p,
            (c3 - c6 + c8) % p,
            (c4 - c7) % p,
        ))

    def square(self) -> Quintic:
        return self * self

    def pow(self, exp: int) -> Quintic:
        if exp < 0:
            return self.inv().pow(-exp)
        res = Q_ONE
        base = self
        e = exp
        while e:
            if e & 1:
                res = res * base
            base = base * base
            e >>= 1
        return res

    def inv(self) -> Quintic:
        """Multiplicative inverse in `F_p[X] / (X^5 + X^2 - 1)` via polynomial extended GCD."""
        if self == Q_ZERO:
            raise ZeroDivisionError("cannot invert zero in Quintic")
        p = KOALABEAR_P
        # Modulus m(X) = -1 + 0*X + 1*X^2 + 0*X^3 + 0*X^4 + 1*X^5
        r0 = [p - 1, 0, 1, 0, 0, 1]
        r1 = list(self.c)
        while len(r1) > 1 and r1[-1] == 0:
            r1.pop()
        t0 = [0]
        t1 = [1]

        def _trim(poly: list[int]) -> list[int]:
            while len(poly) > 1 and poly[-1] == 0:
                poly.pop()
            return poly

        def _divmod(num: list[int], den: list[int]) -> tuple[list[int], list[int]]:
            rem = list(num)
            d_deg = len(den) - 1
            inv_lc = fe_inv(den[-1])
            q = [0] * max(1, len(rem) - d_deg)
            while len(rem) - 1 >= d_deg and not (len(rem) == 1 and rem[0] == 0):
                shift = len(rem) - 1 - d_deg
                coeff = (rem[-1] * inv_lc) % p
                q[shift] = coeff
                for i in range(len(den)):
                    rem[shift + i] = (rem[shift + i] - coeff * den[i]) % p
                _trim(rem)
            return _trim(q), _trim(rem)

        def _poly_mul(x: list[int], y: list[int]) -> list[int]:
            out = [0] * (len(x) + len(y) - 1)
            for i, xv in enumerate(x):
                if xv:
                    for j, yv in enumerate(y):
                        out[i + j] = (out[i + j] + xv * yv) % p
            return _trim(out)

        def _poly_sub(x: list[int], y: list[int]) -> list[int]:
            n = max(len(x), len(y))
            out = [0] * n
            for i in range(n):
                xv = x[i] if i < len(x) else 0
                yv = y[i] if i < len(y) else 0
                out[i] = (xv - yv) % p
            return _trim(out)

        while not (len(r1) == 1 and r1[0] == 0):
            q, rem = _divmod(r0, r1)
            r0, r1 = r1, rem
            t0, t1 = t1, _poly_sub(t0, _poly_mul(q, t1))

        assert len(r0) == 1 and r0[0] != 0
        scale = fe_inv(r0[0])
        coords = [(t0[i] * scale) % p if i < len(t0) else 0 for i in range(5)]
        return Quintic(tuple(coords))  # type: ignore[arg-type]

    def to_list(self) -> list[int]:
        return list(self.c)


Q_ZERO = Quintic((0, 0, 0, 0, 0))
Q_ONE = Quintic((1, 0, 0, 0, 0))


# ---------------------------------------------------------------------------
# Multilinear, Sumcheck, Sparse Matrix, and Radix-2 NTT Helpers
# ---------------------------------------------------------------------------

def expand_from_univariate(z: Quintic, n: int) -> list[Quintic]:
    """Compute `Point::expand_from_univariate(z, n) = [z^(2^(n-1)), ..., z^2, z]`."""
    res = [Q_ZERO] * n
    cur = z
    for i in range(n - 1, -1, -1):
        res[i] = cur
        if i > 0:
            cur = cur.square()
    return res


def eq_point_eval(a: Sequence[Quintic], b: Sequence[Quintic]) -> Quintic:
    """Compute `eq(a, b) = prod_i (1 + 2*a_i*b_i - a_i - b_i)`."""
    if len(a) != len(b):
        raise ValueError("eq_point_eval length mismatch")
    acc = Q_ONE
    for i, (x, y) in enumerate(zip(a, b)):
        xy = x * y
        factor = xy.double() - x - y + Q_ONE
        acc = factor if i == 0 else acc * factor
    return acc


def eval_select(var: int, point: Sequence[Quintic]) -> Quintic:
    """Compute `Point::eval_select(var, point) = prod_{r in reversed(point)} (r * (var^(2^k) - 1) + 1)`."""
    cur = var % KOALABEAR_P
    acc = Q_ONE
    for idx, r in enumerate(reversed(point)):
        vm1 = fe_sub(cur, 1)
        term = r.mul_base(vm1) + Q_ONE
        acc = term if idx == 0 else acc * term
        if idx + 1 < len(point):
            cur = fe_mul(cur, cur)
    return acc


def eq_evals_from_point(point: Sequence[Quintic]) -> list[Quintic]:
    """Compute `EqPolynomial::evals_from_point(point)` of length `2^n` (MSB = `point[0]`)."""
    evals = [Q_ONE]
    for r_i in reversed(point):
        lo: list[Quintic] = []
        hi: list[Quintic] = []
        for v in evals:
            v_hi = r_i if len(evals) == 1 else v * r_i
            lo.append(v - v_hi)
            hi.append(v_hi)
        evals = lo + hi
    return evals


def eval_mle_table(evals: Sequence[Quintic], point: Sequence[Quintic]) -> Quintic:
    """Evaluate a multilinear evaluation table (length `2^k`, MSB = `point[0]`) at `point`."""
    if len(evals) != (1 << len(point)):
        raise ValueError(f"MLE table length {len(evals)} != 2^{len(point)}")
    layer = list(evals)
    for r_i in point:
        half = len(layer) // 2
        layer = [layer[i] + r_i * (layer[i + half] - layer[i]) for i in range(half)]
    return layer[0]


def eval_mle_table_base(evals: Sequence[int], point: Sequence[Quintic]) -> Quintic:
    """Evaluate a KoalaBear base-field MLE table at quintic `point`."""
    if len(evals) != (1 << len(point)):
        raise ValueError(f"base MLE table length {len(evals)} != 2^{len(point)}")
    if not point:
        return Quintic.from_base(evals[0])
    half = len(evals) // 2
    r0 = point[0]
    p = KOALABEAR_P
    layer: list[Quintic] = []
    for i in range(half):
        diff = (evals[i + half] - evals[i]) % p
        prod = r0.mul_base(diff)
        c = prod.c
        layer.append(Quintic(((c[0] + evals[i]) % p, c[1], c[2], c[3], c[4])))
    return eval_mle_table(layer, point[1:])


def combine_evals_with_gamma(evals: Sequence[Quintic], gamma: Quintic, first_power: int) -> Quintic:
    """Compute `sum_{i=0..m-1} gamma^(first_power + i) * evals[i]` via Horner's rule."""
    if not evals:
        return Q_ZERO
    acc = evals[-1]
    for e in reversed(evals[:-1]):
        acc = acc * gamma + e
    for _ in range(first_power):
        acc = acc * gamma
    return acc


def horner_eval_base(coeffs: Sequence[Quintic], z: int) -> Quintic:
    """Evaluate polynomial `sum_j coeffs[j] * z^j` at KoalaBear base element `z`."""
    if not coeffs:
        return Q_ZERO
    acc = coeffs[-1]
    for c in reversed(coeffs[:-1]):
        acc = acc.mul_base(z) + c
    return acc


def spartan_sumcheck_eval(claim: Quintic, h: Sequence[Quintic], x: Quintic) -> Quintic:
    """Evaluate compact Spartan sumcheck polynomial from `[h(0), h(2)]` (deg 2) or `[h(0), h(2), h(3)]` (deg 3).

    Matches `sumcheck.rs::spartan` (`h(1) = claim - h(0)`).
    """
    if len(h) not in (2, 3):
        raise ValueError(f"expected 2 or 3 Spartan evals, got {len(h)}")
    h1 = claim - h[0]
    d1 = h1 - h[0]
    h21 = h[1] - h1
    d2 = h21 - d1
    xm1 = x - Q_ONE
    f2 = x * xm1
    v = h[0] + d1 * x + (d2 * f2).mul_base(INV_2)
    if len(h) == 3:
        h32 = h[2] - h[1]
        d3 = (h32 - h21) - d2
        xm2 = x - Quintic.from_base(2)
        f3 = f2 * xm2
        v = v + (d3 * f3).mul_base(INV_6)
    return v


def whir_sumcheck_eval(claim: Quintic, h0: Quintic, hinf: Quintic, x: Quintic) -> Quintic:
    """Evaluate WHIR quadratic sumcheck polynomial from `(h(0), h(inf))` given `h(0) + h(1) = claim`.

    Matches `sumcheck.rs::whir`:
      h(1) = claim - h(0)
      c1 = h(1) - h(0) - h(inf)
      h(x) = h(inf)*x^2 + c1*x + h(0)
    """
    h1 = claim - h0
    lin = h1 - h0 - hinf
    return (hinf * x + lin) * x + h0


def evaluate_public_half(num_vars: int, public_inputs: Sequence[int], point: Sequence[Quintic]) -> Quintic:
    """Evaluate Spartan public-input half `[1, pub_0, ..., pub_{k-1}, 0, ...]` at `point`."""
    expected_len = num_vars.bit_length() - 1
    assert (1 << expected_len) == num_vars and len(point) == expected_len
    active_len = 1 << (len(public_inputs)).bit_length()
    if active_len < len(public_inputs) + 1:
        active_len <<= 1
    active_vars = active_len.bit_length() - 1
    fixed_zero_vars = len(point) - active_vars

    fixed_zero_weight = Q_ONE
    for idx, r in enumerate(point[:fixed_zero_vars]):
        omr = Q_ONE - r
        fixed_zero_weight = omr if idx == 0 else fixed_zero_weight * omr

    eq_active = eq_evals_from_point(point[fixed_zero_vars:])
    acc = eq_active[0]
    for i, pi in enumerate(public_inputs):
        acc = acc + eq_active[i + 1].mul_base(pi)

    return acc if fixed_zero_vars == 0 else fixed_zero_weight * acc


def eval_sparse_matrix(
    entries: Sequence[tuple[int, int, int]],
    t_x: Sequence[Quintic],
    t_y: Sequence[Quintic],
) -> Quintic:
    """Evaluate sparse R1CS matrix `sum_{(r, c, v)} v * t_x[r] * t_y[c]`."""
    total = Q_ZERO
    for row, col, val in entries:
        total = total + (t_x[row] * t_y[col]).mul_base(val)
    return total


def ntt_base(coeffs: Sequence[int], domain_size: int) -> list[int]:
    """Radix-2 Cooley-Tukey NTT of KoalaBear coefficients over canonical domain of size `domain_size`."""
    if domain_size <= 0 or (domain_size & (domain_size - 1)) != 0:
        raise ValueError("domain_size must be a power of two")
    if len(coeffs) > domain_size:
        raise ValueError("coefficients exceed domain_size")
    log_n = domain_size.bit_length() - 1
    p = KOALABEAR_P
    a = [int(coeffs[i]) % p if i < len(coeffs) else 0 for i in range(domain_size)]
    # Bit-reversal permutation
    j = 0
    for i in range(1, domain_size):
        bit = domain_size >> 1
        while j & bit:
            j ^= bit
            bit >>= 1
        j ^= bit
        if i < j:
            a[i], a[j] = a[j], a[i]
    # Iterative butterflies
    length = 2
    step_log = 1
    while length <= domain_size:
        wlen = two_adic_generator(step_log)
        half = length >> 1
        for i in range(0, domain_size, length):
            w = 1
            for k in range(half):
                u = a[i + k]
                v = (a[i + k + half] * w) % p
                a[i + k] = (u + v) % p
                a[i + k + half] = (u - v) % p
                w = (w * wlen) % p
        length <<= 1
        step_log += 1
    assert step_log - 1 == log_n
    return a


def ntt_quintic(coeffs: Sequence[Quintic], domain_size: int) -> list[Quintic]:
    """Radix-2 NTT of Quintic extension coefficients over the base-field domain of size `domain_size`."""
    if domain_size <= 0 or (domain_size & (domain_size - 1)) != 0:
        raise ValueError("domain_size must be a power of two")
    if len(coeffs) > domain_size:
        raise ValueError("coefficients exceed domain_size")
    # Coordinate-wise base NTT (exact because evaluation points are in F_p!)
    coord_ntts = [
        ntt_base([c.c[coord] for c in coeffs], domain_size)
        for coord in range(5)
    ]
    return [
        Quintic((coord_ntts[0][i], coord_ntts[1][i], coord_ntts[2][i], coord_ntts[3][i], coord_ntts[4][i]))
        for i in range(domain_size)
    ]
