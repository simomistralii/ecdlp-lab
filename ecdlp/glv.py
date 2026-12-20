"""GLV: halve the doublings using an efficiently computable endomorphism.

Some curves carry a map that is almost free to apply. On a curve ``y^2 = x^3 + b``
over a field where ``p = 1 (mod 3)`` there is a cube root of unity ``beta`` in
F_p, and

    phi(x, y) = (beta * x, y)

sends a curve point to another curve point, because ``(beta*x)^3 = x^3``. On the
prime-order subgroup that map acts as multiplication by a scalar ``lambda`` with
``lambda^3 = 1 (mod n)``: one field multiplication does the work of a 256-bit
scalar multiplication.

Gallant, Lambert and Vanstone turned that into a speedup. Write the scalar as

    k = k1 + k2 * lambda  (mod n)

with ``k1`` and ``k2`` about half the bit length of ``k``, then compute

    k * P = k1 * P + k2 * phi(P)

with one shared doubling chain. Half the bits means half the doublings, so the
whole multiplication costs about 128 doublings on secp256k1 instead of 256.
The short ``(k1, k2)`` comes from a reduced basis of the lattice

    L = {(a, b) in Z^2 : a + b * lambda = 0 (mod n)}

which has determinant ``n``, so its short vectors have norm about sqrt(n) and
the rounded-off remainder is about sqrt(n) too. The basis here is computed from
``n`` and ``lambda`` by the extended Euclidean algorithm rather than hardcoded,
so it works for any curve with the endomorphism, not just secp256k1.

This is the speedup real secp256k1 implementations use, and it is the reason
Bitcoin's curve was chosen with ``a = 0``. It changes no security property:
``phi`` is public, and an attacker gets the same sqrt(n) speedup, which moves
secp256k1 from 2^128 to about 2^127.4 group operations. See docs/security.md.
"""

from __future__ import annotations

from dataclasses import dataclass

from .curve import Curve, Point
from .field import sqrt_mod
from .scalar_mul import (
    INFINITY,
    Jacobian,
    OpCounter,
    _counter,
    jac_add_affine,
    jac_double,
    odd_multiples,
    to_affine,
    wnaf_digits,
)


class NoEndomorphism(ValueError):
    """Raised when a curve has no efficiently computable endomorphism.

    A separate class so callers can tell "this curve cannot do GLV" apart from
    "you called this wrongly".
    """


@dataclass(frozen=True)
class Endomorphism:
    """The map ``phi(x, y) = (beta * x, y)``, which acts as ``lambda`` on <G>.

    ``basis`` is a short basis ``((a1, b1), (a2, b2))`` of the decomposition
    lattice, with ``a_i + b_i * lambda = 0 (mod n)``.
    """

    beta: int
    lam: int
    basis: tuple[tuple[int, int], tuple[int, int]]

    def apply(self, curve: Curve, point: Point) -> Point:
        """Return phi(point): one field multiplication, no group operation."""
        if point is None:
            return None
        return (point[0] * self.beta % curve.p, point[1])

    def decompose(self, k: int, n: int) -> tuple[int, int]:
        """Split k into (k1, k2) with k = k1 + k2 * lam (mod n), both short.

        Babai rounding against the short basis: solve ``(k, 0) = c1*v1 + c2*v2``
        over the rationals, round each coefficient, and keep the remainder. The
        basis determinant is ``+-n``, so the remainder has norm about sqrt(n).
        """
        (a1, b1), (a2, b2) = self.basis
        determinant = a1 * b2 - a2 * b1
        c1 = _round_div(b2 * k, determinant)
        c2 = _round_div(-b1 * k, determinant)
        k1 = k - c1 * a1 - c2 * a2
        k2 = -c1 * b1 - c2 * b2
        return k1, k2


def _round_div(numerator: int, denominator: int) -> int:
    """Nearest integer to numerator / denominator, for exact integer inputs."""
    if denominator < 0:
        numerator, denominator = -numerator, -denominator
    # Floor of (numerator + denominator/2) / denominator, done in integers.
    return (2 * numerator + denominator) // (2 * denominator)


def _cube_roots_of_unity(modulus: int) -> list[int]:
    """The two primitive cube roots of 1 modulo a prime, or [] if there are none.

    They are the roots of z^2 + z + 1, so z = (-1 +- sqrt(-3)) / 2. When -3 is
    not a square there is no such root, which is exactly the case
    ``modulus = 2 (mod 3)``.
    """
    root = sqrt_mod(-3 % modulus, modulus)
    if root is None:
        return []
    inv_two = pow(2, -1, modulus)
    candidates = {(-1 + root) * inv_two % modulus, (-1 - root) * inv_two % modulus}
    return sorted(z for z in candidates if z != 1 and pow(z, 3, modulus) == 1)


def _norm(vector: tuple[int, int]) -> int:
    return vector[0] * vector[0] + vector[1] * vector[1]


def _short_basis(n: int, lam: int) -> tuple[tuple[int, int], tuple[int, int]]:
    """A reduced basis of {(a, b) : a + b * lam = 0 mod n}.

    Two consecutive rows of the extended Euclidean algorithm on ``(n, lam)``
    already span the lattice and have determinant ``+-n``; Gauss reduction then
    makes them as short as a two-dimensional basis can be, which is what bounds
    the decomposition remainder at about sqrt(n).
    """
    # Rows are (remainder, cofactor t) with remainder = t * lam (mod n), so the
    # lattice vector of a row is (remainder, -t).
    old_r, r = n, lam
    old_t, t = 0, 1
    target = n.bit_length() // 2 + 1
    while r != 0 and r.bit_length() > target:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_t, t = t, old_t - quotient * t
    if r == 0:
        raise NoEndomorphism("the lattice reduction degenerated; lambda is not usable")
    v1 = (r, -t)
    v2 = (old_r, -old_t)
    # Gauss (Lagrange) reduction: the two-dimensional case of LLL, and exact.
    while True:
        if _norm(v2) < _norm(v1):
            v1, v2 = v2, v1
        dot = v1[0] * v2[0] + v1[1] * v2[1]
        mu = _round_div(dot, _norm(v1))
        if mu == 0:
            break
        v2 = (v2[0] - mu * v1[0], v2[1] - mu * v1[1])
    if (v1[0] * v2[1] - v2[0] * v1[1]) % n != 0:
        raise NoEndomorphism("the reduced basis does not span the decomposition lattice")
    return v1, v2


def endomorphism(curve: Curve) -> Endomorphism:
    """Find the GLV endomorphism of a curve, or raise :class:`NoEndomorphism`.

    Requires ``a = 0`` (so ``x -> beta*x`` preserves the curve equation), a cube
    root of unity in F_p, a known subgroup order ``n`` with a cube root of unity
    modulo ``n``, and a generator to pin ``beta`` to the matching ``lambda``.
    """
    if curve.a % curve.p != 0:
        raise NoEndomorphism("the beta endomorphism needs a curve with a = 0")
    if curve.n is None or curve.g is None:
        raise NoEndomorphism("GLV needs a curve with a known subgroup order and generator")
    betas = _cube_roots_of_unity(curve.p)
    if not betas:
        raise NoEndomorphism(f"F_p has no cube root of unity: p = {curve.p % 3} (mod 3)")
    lambdas = _cube_roots_of_unity(curve.n)
    if not lambdas:
        raise NoEndomorphism("the subgroup order has no cube root of unity")
    generator = curve.g
    for lam in lambdas:
        scaled = curve.mul(lam, generator, method="double-and-add")
        for beta in betas:
            if scaled == (generator[0] * beta % curve.p, generator[1]):
                return Endomorphism(beta, lam, _short_basis(curve.n, lam))
    raise NoEndomorphism("no (beta, lambda) pair acts the same way on the generator")


_CACHE: dict[Curve, Endomorphism] = {}


def get_endomorphism(curve: Curve) -> Endomorphism:
    """:func:`endomorphism`, memoised: the search costs one scalar multiplication."""
    cached = _CACHE.get(curve)
    if cached is None:
        cached = endomorphism(curve)
        _CACHE[curve] = cached
    return cached


def glv_mul(
    curve: Curve,
    k: int,
    point: Point,
    width: int = 5,
    counter: OpCounter | None = None,
) -> Point:
    """Return k * point by the GLV method: half the doublings of a plain wNAF.

    The two half-length scalars share one doubling chain (interleaved wNAF), so
    the doubling count is set by the longer half, not by k.
    """
    count = _counter(counter)
    if point is None or k == 0:
        return None
    endo = get_endomorphism(curve)
    order = curve.n
    assert order is not None  # endomorphism() already refused a curve without one
    k1, k2 = endo.decompose(k % order, order)

    mapped = endo.apply(curve, point)
    assert mapped is not None

    base1, digits1 = _prepare(curve, point, k1, width)
    base2, digits2 = _prepare(curve, mapped, k2, width)
    if base1 is None or base2 is None:
        # One half is zero; fall back to the single-scalar path for the other.
        from .scalar_mul import wnaf_mul

        if base1 is None and base2 is None:
            return None
        if base2 is None:
            return wnaf_mul(curve, k1, point, width=width, counter=counter)
        return wnaf_mul(curve, k2, mapped, width=width, counter=counter)

    table1 = odd_multiples(curve, base1, 1 << (width - 2))
    table2 = odd_multiples(curve, base2, 1 << (width - 2))

    result: Jacobian = INFINITY
    for index in range(max(len(digits1), len(digits2)) - 1, -1, -1):
        result = jac_double(curve, result)
        count.doubles += 1
        for digits, table in ((digits1, table1), (digits2, table2)):
            if index >= len(digits):
                continue
            digit = digits[index]
            if not digit:
                continue
            multiple = table[(abs(digit) - 1) // 2]
            if multiple is None:
                continue
            if digit < 0:
                multiple = (multiple[0], (-multiple[1]) % curve.p)
            result = jac_add_affine(curve, result, multiple)
            count.adds += 1
    return to_affine(curve, result)


def _prepare(
    curve: Curve, point: Point, scalar: int, width: int
) -> tuple[tuple[int, int] | None, list[int]]:
    """Fold a possibly negative half-scalar into (base point, wNAF digits)."""
    if scalar == 0 or point is None:
        return None, []
    base = point
    if scalar < 0:
        base = (point[0], (-point[1]) % curve.p)
        scalar = -scalar
    return base, wnaf_digits(scalar, width)


def supports_glv(curve: Curve) -> bool:
    """True when :func:`glv_mul` works on this curve."""
    try:
        get_endomorphism(curve)
    except NoEndomorphism:
        return False
    return True
