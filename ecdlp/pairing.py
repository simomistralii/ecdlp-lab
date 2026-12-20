"""Bilinear pairings on supersingular curves, in F_p^2.

A pairing is a map

    e: E[q] x E[q] -> mu_q  subset of  F_(p^k)*

that is bilinear: ``e(aP, bQ) = e(P, Q)^(ab)``. Bilinearity is what makes it
useful and what makes it dangerous. Useful, because it is the engine behind
identity-based encryption, BLS signatures and most zero-knowledge proof
systems. Dangerous, because it carries a discrete logarithm from the curve into
a finite field, where index calculus works and the curve group's sqrt(n)
barrier does not apply. That is the MOV reduction, in :mod:`ecdlp.attacks`.

The toy curves in :mod:`ecdlp.curves` are built as ``y^2 = x^3 + b`` over a
prime with ``p = 2 (mod 3)``. Such curves are supersingular with exactly
``p + 1`` points and **embedding degree 2**: the q-torsion is defined over
F_p^2, the smallest extension where a pairing exists. This module builds that
field, the distortion map that makes the pairing non-degenerate on a single
cyclic subgroup, and Miller's algorithm for the reduced Tate pairing.

Representation: ``F_p^2 = F_p[u] / (u^2 + 3)``, so ``u`` is a square root of
-3. That polynomial is irreducible exactly when -3 is not a square modulo p,
which by quadratic reciprocity is exactly ``p = 2 (mod 3)`` - the same
condition that makes the curve supersingular. In this field

    beta = (-1 + u) / 2

is a primitive cube root of unity, so ``phi(x, y) = (beta * x, y)`` maps a
point of ``E(F_p)`` to a point of ``E(F_p^2)`` outside the base-field subgroup.
That map is the distortion map, and it is why a pairing of a point with itself
is not forced to be 1.

Nothing here is constant time and nothing here is fast: the point is to make
the reduction measurable. See docs/security.md.
"""

from __future__ import annotations

from .curve import Curve, Point
from .field import inv_mod, isqrt

# An element of F_p^2 is (c0, c1), meaning c0 + c1*u with u^2 = -3.
Fp2 = tuple[int, int]

_NON_RESIDUE = -3  # u^2 = -3


class NoPairing(ValueError):
    """Raised when a curve does not support the pairing built here."""


class FieldOpCounter:
    """Counts multiplications in F_p^2.

    Attack costs elsewhere in this package are counted in *group* operations on
    the curve. A pairing-based attack does its work in a field instead, so its
    operations are counted separately and must not be compared with curve
    operation counts one for one: a multiplication in F_p^2 is three
    multiplications in F_p and no inversion, while a curve addition in affine
    coordinates needs an inversion, which costs far more.
    """

    __slots__ = ("mults",)

    def __init__(self) -> None:
        self.mults = 0

    @property
    def total(self) -> int:
        return self.mults

    def as_dict(self) -> dict:
        return {"field_mults": self.mults, "total": self.mults}


def _bump(counter: FieldOpCounter | None, amount: int = 1) -> None:
    if counter is not None:
        counter.mults += amount


# -- arithmetic in F_p^2 --------------------------------------------------


def fp2(value: int, p: int) -> Fp2:
    """Embed an element of F_p into F_p^2."""
    return (value % p, 0)


ONE: Fp2 = (1, 0)
ZERO: Fp2 = (0, 0)


def fp2_add(left: Fp2, right: Fp2, p: int) -> Fp2:
    return ((left[0] + right[0]) % p, (left[1] + right[1]) % p)


def fp2_sub(left: Fp2, right: Fp2, p: int) -> Fp2:
    return ((left[0] - right[0]) % p, (left[1] - right[1]) % p)


def fp2_neg(value: Fp2, p: int) -> Fp2:
    return ((-value[0]) % p, (-value[1]) % p)


def fp2_mul(left: Fp2, right: Fp2, p: int) -> Fp2:
    """(a0 + a1 u)(b0 + b1 u) = (a0 b0 - 3 a1 b1) + (a0 b1 + a1 b0) u."""
    a0, a1 = left
    b0, b1 = right
    return (
        (a0 * b0 + _NON_RESIDUE * a1 * b1) % p,
        (a0 * b1 + a1 * b0) % p,
    )


def fp2_sqr(value: Fp2, p: int) -> Fp2:
    a0, a1 = value
    return (
        (a0 * a0 + _NON_RESIDUE * a1 * a1) % p,
        (2 * a0 * a1) % p,
    )


def fp2_inv(value: Fp2, p: int) -> Fp2:
    """Invert via the conjugate: 1/z = conj(z) / norm(z), norm in F_p."""
    a0, a1 = value
    if a0 % p == 0 and a1 % p == 0:
        raise ZeroDivisionError("0 has no inverse in F_p^2")
    norm = (a0 * a0 - _NON_RESIDUE * a1 * a1) % p
    norm_inv = inv_mod(norm, p)
    return (a0 * norm_inv % p, (-a1) * norm_inv % p)


def fp2_pow(value: Fp2, exponent: int, p: int, counter: FieldOpCounter | None = None) -> Fp2:
    """Square-and-multiply in F_p^2."""
    if exponent < 0:
        return fp2_pow(fp2_inv(value, p), -exponent, p, counter)
    result = ONE
    base = value
    while exponent:
        if exponent & 1:
            result = fp2_mul(result, base, p)
            _bump(counter)
        base = fp2_sqr(base, p)
        _bump(counter)
        exponent >>= 1
    return result


def cube_root_of_unity(p: int) -> Fp2:
    """beta = (-1 + u) / 2, a primitive cube root of unity in F_p^2."""
    inv_two = inv_mod(2, p)
    return ((-1 * inv_two) % p, inv_two % p)


# -- the curve over F_p^2 -------------------------------------------------

# A point of E(F_p^2) is a pair of F_p^2 coordinates, or None for infinity.
Fp2Point = tuple[Fp2, Fp2] | None


def supports_pairing(curve: Curve) -> bool:
    """True when this curve is one of the supersingular curves handled here."""
    return curve.a % curve.p == 0 and curve.p % 3 == 2


def _require_pairing(curve: Curve) -> None:
    if curve.a % curve.p != 0:
        raise NoPairing("the pairing here is for curves y^2 = x^3 + b (a = 0)")
    if curve.p % 3 != 2:
        raise NoPairing(
            f"this construction needs a supersingular curve with p = 2 (mod 3); "
            f"p = {curve.p % 3} (mod 3). An ordinary curve has a large embedding "
            "degree, which is exactly why the MOV reduction does not threaten it."
        )


def distortion(curve: Curve, point: Point) -> Fp2Point:
    """phi(x, y) = (beta * x, y), a point of E(F_p^2) outside E(F_p).

    Since ``beta^3 = 1``, ``(beta*x)^3 + b = x^3 + b = y^2``, so the image is on
    the curve. The image is not a multiple of the input, which is what makes
    ``e(P, phi(P))`` non-trivial.
    """
    _require_pairing(curve)
    if point is None:
        return None
    beta = cube_root_of_unity(curve.p)
    return (fp2_mul(beta, fp2(point[0], curve.p), curve.p), fp2(point[1], curve.p))


def fp2_is_on_curve(curve: Curve, point: Fp2Point) -> bool:
    """Check the curve equation over F_p^2."""
    if point is None:
        return True
    x, y = point
    p = curve.p
    left = fp2_sqr(y, p)
    right = fp2_add(
        fp2_mul(fp2_sqr(x, p), x, p),
        fp2_add(fp2_mul(fp2(curve.a, p), x, p), fp2(curve.b, p), p),
        p,
    )
    return left == right


def fp2_add_points(curve: Curve, left: Fp2Point, right: Fp2Point) -> Fp2Point:
    """The affine group law over F_p^2, used to check bilinearity in tests."""
    if left is None:
        return right
    if right is None:
        return left
    p = curve.p
    x1, y1 = left
    x2, y2 = right
    if x1 == x2:
        if fp2_add(y1, y2, p) == ZERO:
            return None
        numerator = fp2_add(
            fp2_mul(fp2(3, p), fp2_sqr(x1, p), p),
            fp2(curve.a, p),
            p,
        )
        slope = fp2_mul(numerator, fp2_inv(fp2_mul(fp2(2, p), y1, p), p), p)
    else:
        slope = fp2_mul(fp2_sub(y2, y1, p), fp2_inv(fp2_sub(x2, x1, p), p), p)
    x3 = fp2_sub(fp2_sub(fp2_sqr(slope, p), x1, p), x2, p)
    y3 = fp2_sub(fp2_mul(slope, fp2_sub(x1, x3, p), p), y1, p)
    return (x3, y3)


def fp2_mul_point(curve: Curve, k: int, point: Fp2Point) -> Fp2Point:
    """Scalar multiplication over F_p^2, by the binary method."""
    if point is None or k == 0:
        return None
    if k < 0:
        point = (point[0], fp2_neg(point[1], curve.p))
        k = -k
    result: Fp2Point = None
    for bit in bin(k)[2:]:
        result = fp2_add_points(curve, result, result)
        if bit == "1":
            result = fp2_add_points(curve, result, point)
    return result


# -- Miller's algorithm ---------------------------------------------------


def _line(
    curve: Curve,
    first: tuple[int, int],
    second: tuple[int, int] | None,
    at: tuple[Fp2, Fp2],
) -> tuple[Fp2, Fp2]:
    """(numerator, denominator) of the line through two points of E(F_p), at ``at``.

    ``second`` is None for the tangent at ``first``. The numerator is the line
    itself; the denominator is the vertical line through the sum, which is 1
    when the sum is infinity.
    """
    p = curve.p
    x_at, y_at = at
    x1, y1 = first
    if second is None:
        if y1 % p == 0:
            # The tangent at a 2-torsion point is vertical.
            return (fp2_sub(x_at, fp2(x1, p), p), ONE)
        slope = (3 * x1 * x1 + curve.a) * inv_mod(2 * y1, p) % p
        x3 = (slope * slope - 2 * x1) % p
    else:
        x2, y2 = second
        if x1 == x2:
            if (y1 + y2) % p == 0:
                # Vertical line: numerator only, the sum is infinity.
                return (fp2_sub(x_at, fp2(x1, p), p), ONE)
            return _line(curve, first, None, at)
        slope = (y2 - y1) * inv_mod((x2 - x1) % p, p) % p
        x3 = (slope * slope - x1 - x2) % p
    numerator = fp2_sub(
        fp2_sub(y_at, fp2(y1, p), p),
        fp2_mul(fp2(slope, p), fp2_sub(x_at, fp2(x1, p), p), p),
        p,
    )
    denominator = fp2_sub(x_at, fp2(x3, p), p)
    return (numerator, denominator)


def miller(
    curve: Curve,
    point: Point,
    at: tuple[Fp2, Fp2],
    order: int,
    counter: FieldOpCounter | None = None,
) -> Fp2:
    """Evaluate the Miller function ``f_{order, point}`` at ``at``.

    The function has divisor ``order*(P) - (order*P) - (order-1)*(O)``, and it
    is built in ``log2(order)`` steps by the same double-and-add pattern as
    scalar multiplication, multiplying in the line through each intermediate
    point. Numerator and denominator are accumulated separately so the whole
    loop needs one inversion instead of one per step.
    """
    if point is None:
        raise NoPairing("the Miller function needs a finite point")
    p = curve.p
    num: Fp2 = ONE
    den: Fp2 = ONE
    current: Point = point
    for bit in bin(order)[3:]:
        line_num, line_den = _line(curve, _finite(current), None, at)
        num = fp2_mul(fp2_sqr(num, p), line_num, p)
        den = fp2_mul(fp2_sqr(den, p), line_den, p)
        _bump(counter, 4)
        current = curve.double(current)
        if bit == "1":
            line_num, line_den = _line(curve, _finite(current), point, at)
            num = fp2_mul(num, line_num, p)
            den = fp2_mul(den, line_den, p)
            _bump(counter, 2)
            current = curve.add(current, point)
    if den == ZERO:
        raise NoPairing("the Miller loop hit a zero denominator: the points are not independent")
    return fp2_mul(num, fp2_inv(den, p), p)


def _finite(point: Point) -> tuple[int, int]:
    if point is None:
        raise NoPairing("the Miller loop reached infinity before the last step")
    return point


def tate_pairing(
    curve: Curve,
    point: Point,
    other: Fp2Point,
    order: int,
    counter: FieldOpCounter | None = None,
) -> Fp2:
    """The reduced Tate pairing ``t(point, other)``, a value in mu_order.

    ``point`` is a point of ``E(F_p)`` of order ``order``; ``other`` is a point
    of ``E(F_p^2)``. The Miller value is raised to ``(p^2 - 1) / order``, which
    collapses it into the subgroup of exact order ``order`` and makes the result
    independent of the choices inside the loop.
    """
    _require_pairing(curve)
    if other is None or point is None:
        return ONE
    if (curve.p**2 - 1) % order != 0:
        raise NoPairing(f"order {order} does not divide p^2 - 1: embedding degree is not 2")
    value = miller(curve, point, other, order, counter)
    exponent = (curve.p**2 - 1) // order
    return fp2_pow(value, exponent, curve.p, counter)


def modified_tate_pairing(
    curve: Curve,
    point: Point,
    other: Point,
    order: int,
    counter: FieldOpCounter | None = None,
) -> Fp2:
    """``t(point, phi(other))``: a pairing of two points of the *same* subgroup.

    The plain Tate pairing of a subgroup with itself is degenerate; composing
    one argument with the distortion map fixes that, which is what makes
    ``e(P, P) != 1`` and lets the MOV reduction work with a single base point.
    """
    return tate_pairing(curve, point, distortion(curve, other), order, counter)


def field_dlog(
    base: Fp2,
    target: Fp2,
    order: int,
    p: int,
    counter: FieldOpCounter | None = None,
    max_ops: int | None = None,
) -> int | None:
    """Discrete logarithm in the order-``order`` subgroup of F_p^2*, by BSGS.

    About ``2 * sqrt(order)`` field multiplications and ``sqrt(order)`` memory.
    The point of the MOV reduction is that the *field* also admits index
    calculus, which is sub-exponential and has no analogue on the curve; this
    lab only implements the generic method, so what it measures is the change
    of operation cost, not the change of asymptotics. See docs/security.md.
    """
    m = isqrt(order - 1) + 1
    if max_ops is not None and 2 * m > max_ops:
        raise ValueError(f"the field discrete logarithm needs about {2 * m} multiplications")
    table: dict[Fp2, int] = {}
    running: Fp2 = ONE
    for j in range(m):
        if running not in table:
            table[running] = j
        running = fp2_mul(running, base, p)
        _bump(counter)
    giant = fp2_inv(fp2_pow(base, m, p, counter), p)
    candidate = target
    for i in range(m + 1):
        match = table.get(candidate)
        if match is not None:
            return (i * m + match) % order
        candidate = fp2_mul(candidate, giant, p)
        _bump(counter)
    return None
