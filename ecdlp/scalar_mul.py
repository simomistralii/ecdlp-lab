"""Scalar multiplication: four algorithms, one result.

Every algorithm works in Jacobian coordinates internally, where x = X/Z^2 and
y = Y/Z^3, so a whole multiplication costs one modular inversion at the end
instead of one per group operation. The public functions take and return
affine points (or None for infinity), the same representation as ``Curve``.

Operation counters count the group operations each algorithm asks for in its
main loop: one "double" per doubling, one "add" per added term. They are
deterministic, so they can be compared across machines; wall-clock timings
cannot.
"""

from __future__ import annotations

from collections.abc import Sequence

from .curve import Curve, Point
from .field import inv_mod

Jacobian = tuple[int, int, int]

INFINITY: Jacobian = (0, 1, 0)


class OpCounter:
    """Counts group operations, not field multiplications."""

    __slots__ = ("adds", "doubles")

    def __init__(self) -> None:
        self.doubles = 0
        self.adds = 0

    @property
    def total(self) -> int:
        return self.doubles + self.adds

    def as_dict(self) -> dict:
        return {"doubles": self.doubles, "adds": self.adds, "total": self.total}


def _counter(counter: OpCounter | None) -> OpCounter:
    return counter if counter is not None else OpCounter()


def jac_double(curve: Curve, point: Jacobian) -> Jacobian:
    """Double a Jacobian point (dbl-2007-bl, general a)."""
    x, y, z = point
    if z == 0 or y == 0:
        return INFINITY
    p = curve.p
    xx = x * x % p
    yy = y * y % p
    yyyy = yy * yy % p
    zz = z * z % p
    s = 2 * ((x + yy) * (x + yy) - xx - yyyy) % p
    m = (3 * xx + curve.a * zz * zz) % p
    t = (m * m - 2 * s) % p
    y3 = (m * (s - t) - 8 * yyyy) % p
    z3 = ((y + z) * (y + z) - yy - zz) % p
    return (t, y3, z3)


def jac_add(curve: Curve, left: Jacobian, right: Jacobian) -> Jacobian:
    """Add two Jacobian points (add-2007-bl)."""
    if left[2] == 0:
        return right
    if right[2] == 0:
        return left
    p = curve.p
    x1, y1, z1 = left
    x2, y2, z2 = right
    z1z1 = z1 * z1 % p
    z2z2 = z2 * z2 % p
    u1 = x1 * z2z2 % p
    u2 = x2 * z1z1 % p
    s1 = y1 * z2 * z2z2 % p
    s2 = y2 * z1 * z1z1 % p
    if u1 == u2:
        if s1 != s2:
            return INFINITY
        return jac_double(curve, left)
    h = (u2 - u1) % p
    r = (s2 - s1) % p
    hh = h * h % p
    hhh = h * hh % p
    v = u1 * hh % p
    x3 = (r * r - hhh - 2 * v) % p
    y3 = (r * (v - x3) - s1 * hhh) % p
    z3 = z1 * z2 * h % p
    return (x3, y3, z3)


def jac_add_affine(curve: Curve, left: Jacobian, right: tuple[int, int]) -> Jacobian:
    """Add an affine point to a Jacobian one (madd-2007-bl)."""
    if left[2] == 0:
        return (right[0], right[1], 1)
    p = curve.p
    x1, y1, z1 = left
    z1z1 = z1 * z1 % p
    u2 = right[0] * z1z1 % p
    s2 = right[1] * z1 * z1z1 % p
    h = (u2 - x1) % p
    r = (s2 - y1) % p
    if h == 0:
        if r == 0:
            return jac_double(curve, left)
        return INFINITY
    hh = h * h % p
    hhh = h * hh % p
    v = x1 * hh % p
    x3 = (r * r - hhh - 2 * v) % p
    y3 = (r * (v - x3) - y1 * hhh) % p
    z3 = z1 * h % p
    return (x3, y3, z3)


def to_affine(curve: Curve, point: Jacobian) -> Point:
    """Convert a Jacobian point to affine, with a single inversion."""
    if point[2] == 0:
        return None
    p = curve.p
    z_inv = inv_mod(point[2], p)
    z_inv2 = z_inv * z_inv % p
    return (point[0] * z_inv2 % p, point[1] * z_inv2 * z_inv % p)


def batch_to_affine(curve: Curve, points: Sequence[Jacobian | None]) -> list[Point]:
    """Convert many Jacobian points with one inversion (Montgomery's trick)."""
    p = curve.p
    zs = [0 if pt is None else pt[2] % p for pt in points]
    prefix = [1] * (len(zs) + 1)
    for i, z in enumerate(zs):
        prefix[i + 1] = prefix[i] * (z if z else 1) % p
    inv = inv_mod(prefix[-1], p)
    out: list[Point] = [None] * len(points)
    for i in range(len(zs) - 1, -1, -1):
        z = zs[i]
        if z == 0:
            out[i] = None
            continue
        z_inv = inv * prefix[i] % p
        inv = inv * z % p
        z_inv2 = z_inv * z_inv % p
        item = points[i]
        if item is None:
            out[i] = None
            continue
        out[i] = (item[0] * z_inv2 % p, item[1] * z_inv2 * z_inv % p)
    return out


def double_and_add(curve: Curve, k: int, point: Point, counter: OpCounter | None = None) -> Point:
    """Left-to-right binary method: one doubling per bit, one add per set bit."""
    count = _counter(counter)
    if point is None or k == 0:
        return None
    if k < 0:
        point = (point[0], (-point[1]) % curve.p)
        k = -k
    result = INFINITY
    for bit in bin(k)[2:]:
        result = jac_double(curve, result)
        count.doubles += 1
        if bit == "1":
            result = jac_add_affine(curve, result, point)
            count.adds += 1
    return to_affine(curve, result)


def montgomery_ladder(
    curve: Curve, k: int, point: Point, counter: OpCounter | None = None
) -> Point:
    """Montgomery ladder: one doubling and one addition per bit, always.

    The operation sequence does not depend on the bits of k, which is why real
    implementations use it. That property is about control flow only: Python
    integers and dict lookups leak timing, so this is not a side-channel safe
    implementation. See docs/security.md.
    """
    count = _counter(counter)
    if point is None or k == 0:
        return None
    if k < 0:
        point = (point[0], (-point[1]) % curve.p)
        k = -k
    r0 = INFINITY
    r1: Jacobian = (point[0], point[1], 1)
    for bit in bin(k)[2:]:
        if bit == "0":
            r1 = jac_add(curve, r0, r1)
            r0 = jac_double(curve, r0)
        else:
            r0 = jac_add(curve, r0, r1)
            r1 = jac_double(curve, r1)
        count.doubles += 1
        count.adds += 1
    return to_affine(curve, r0)


def wnaf_digits(k: int, width: int = 5) -> list[int]:
    """Signed digit expansion of k, digits odd and below 2^(width-1) in size."""
    if k < 0:
        raise ValueError("wnaf_digits expects k >= 0")
    digits: list[int] = []
    modulus = 1 << width
    half = 1 << (width - 1)
    while k > 0:
        if k & 1:
            digit = k & (modulus - 1)
            if digit > half:
                digit -= modulus
            k -= digit
            digits.append(digit)
        else:
            digits.append(0)
        k >>= 1
    return digits


def odd_multiples(curve: Curve, point: tuple[int, int], count: int) -> list[Point]:
    """The first `count` odd multiples of point, in affine coordinates."""
    jacobian: list[Jacobian] = [(point[0], point[1], 1)]
    twice = jac_double(curve, jacobian[0])
    for _ in range(count - 1):
        jacobian.append(jac_add(curve, jacobian[-1], twice))
    return batch_to_affine(curve, jacobian)


def wnaf_mul(
    curve: Curve,
    k: int,
    point: Point,
    width: int = 5,
    counter: OpCounter | None = None,
    precomputed: list[Point] | None = None,
) -> Point:
    """Windowed NAF: fewer additions than the binary method, at a table cost.

    The table of odd multiples is built on every call unless `precomputed` is
    passed, so for a single multiplication the binary method is competitive;
    the table pays off when the same base is used repeatedly.
    """
    count = _counter(counter)
    if point is None or k == 0:
        return None
    if k < 0:
        point = (point[0], (-point[1]) % curve.p)
        k = -k
    table = (
        precomputed if precomputed is not None else odd_multiples(curve, point, 1 << (width - 2))
    )
    result = INFINITY
    for digit in reversed(wnaf_digits(k, width)):
        result = jac_double(curve, result)
        count.doubles += 1
        if digit:
            multiple = table[(abs(digit) - 1) // 2]
            if multiple is None:
                # This odd multiple is the identity (the base has small order),
                # so adding it changes nothing.
                continue
            if digit < 0:
                multiple = (multiple[0], (-multiple[1]) % curve.p)
            result = jac_add_affine(curve, result, multiple)
            count.adds += 1
    return to_affine(curve, result)


class FixedBaseTable:
    """Precomputed table for repeated multiplication of one base point.

    k * P is written in base 2^width, and the table stores d * 2^(width*i) * P
    for every digit d. A multiplication then costs one addition per non-zero
    digit and no doublings at all, which is why fixed-base tables are what real
    implementations use to multiply by the standard generator.
    """

    __slots__ = ("adds", "curve", "doubles", "point", "rows", "width")

    def __init__(self, curve: Curve, point: Point, width: int = 8) -> None:
        if point is None:
            raise ValueError("a fixed-base table needs a non-infinite point")
        if width < 2 or width > 16:
            raise ValueError("width must be between 2 and 16")
        self.curve = curve
        self.point = point
        self.width = width
        limit = curve.n if curve.n is not None else (1 << 256)
        digits = (limit.bit_length() + width - 1) // width
        rows: list[list[Point]] = []
        base: Jacobian = (point[0], point[1], 1)
        doubles = 0
        adds = 0
        for _ in range(digits):
            row: list[Jacobian | None] = [INFINITY]
            current = INFINITY
            for _ in range((1 << width) - 1):
                current = jac_add(curve, current, base)
                adds += 1
                row.append(current)
            rows.append(batch_to_affine(curve, row))
            for _ in range(width):
                base = jac_double(curve, base)
                doubles += 1
        self.rows = rows
        self.doubles = doubles
        self.adds = adds

    def __len__(self) -> int:
        return len(self.rows)

    def mul(self, k: int, counter: OpCounter | None = None) -> Point:
        count = _counter(counter)
        if k == 0:
            return None
        negate = k < 0
        if negate:
            k = -k
        result = INFINITY
        mask = (1 << self.width) - 1
        for row in self.rows:
            digit = k & mask
            k >>= self.width
            if digit:
                multiple = row[digit]
                if multiple is None:
                    # digit * 2^(width*i) * P is the identity, so it adds nothing.
                    continue
                result = jac_add_affine(self.curve, result, multiple)
                count.adds += 1
            if k == 0:
                break
        out = to_affine(self.curve, result)
        if negate and out is not None:
            out = (out[0], (-out[1]) % self.curve.p)
        return out


def naive_mul(curve: Curve, k: int, point: Point) -> Point:
    """Repeated addition, for tiny scalars and as a reference in tests."""
    if k < 0:
        point = curve.neg(point)
        k = -k
    result: Point = None
    for _ in range(k):
        result = curve.add(result, point)
    return result


def mul(
    curve: Curve,
    k: int,
    point: Point,
    method: str = "wnaf",
    table: FixedBaseTable | None = None,
    counter: OpCounter | None = None,
) -> Point:
    """Dispatch to one of the scalar multiplication algorithms."""
    if method == "double-and-add":
        return double_and_add(curve, k, point, counter)
    if method == "ladder":
        return montgomery_ladder(curve, k, point, counter)
    if method == "wnaf":
        return wnaf_mul(curve, k, point, counter=counter)
    if method == "glv":
        from .glv import glv_mul

        return glv_mul(curve, k, point, counter=counter)
    if method == "fixed-base":
        if table is None:
            raise ValueError("the fixed-base method needs a FixedBaseTable")
        return table.mul(k, counter)
    if method == "naive":
        return naive_mul(curve, k, point)
    raise ValueError(f"unknown scalar multiplication method: {method}")


METHODS = ("double-and-add", "ladder", "wnaf", "glv", "fixed-base")
