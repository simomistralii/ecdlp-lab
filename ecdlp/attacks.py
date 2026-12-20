"""Attacks on the elliptic curve discrete logarithm problem.

Given a base point P of known order n and a target Q = k * P, recover k. Every
algorithm here is a *generic* attack: it uses only the group operation, so it
works on any group of order n and its cost is set by n alone. That is why the
numbers scale as they do, and why a 256-bit curve is out of reach:

    baby-step giant-step, Pollard's rho, Pollard's kangaroo   ~ sqrt(n) group operations
    brute force                                              ~ n group operations
    Pohlig-Hellman                                           ~ sum over prime factors

For a 256-bit prime-order curve sqrt(n) is about 2^128 operations. This module
does not attempt that and does not claim to. See docs/security.md.

:func:`mov` is the exception: it is not generic. It uses a bilinear pairing to
move the problem off the curve and into a finite field, so it works only on the
curves that have a small embedding degree - the supersingular toy curves here,
and not secp256k1 or P-256. It is the demonstration that a curve can be the
right size and still be the wrong curve.

Every function returns an :class:`AttackResult`, and every recovered k is
checked by recomputing k * P before it is reported. A wrong answer is reported
as a failure, not as a result.
"""

from __future__ import annotations

import random
import time
from dataclasses import dataclass

from .curve import Curve, Point
from .field import factorize, inv_mod, isqrt


@dataclass
class AttackResult:
    """One attack run: what was tried, what it cost, and whether it checked out.

    ``op_kind`` says what ``ops`` counts. Every generic attack counts group
    operations on the curve. :func:`mov` works in a finite field instead and
    counts multiplications in F_p^2, which are much cheaper than a curve
    addition, so the two counts must not be compared one for one.
    """

    method: str
    k: int | None
    ops: int
    seconds: float
    order_bits: int
    verified: bool
    op_kind: str = "group"

    @property
    def op_label(self) -> str:
        return "group operations" if self.op_kind == "group" else "F_p^2 multiplications"

    def __str__(self) -> str:
        if self.k is None:
            return (
                f"{self.method}: no result after {self.ops} {self.op_label} ({self.seconds:.3f}s)"
            )
        status = "verified" if self.verified else "FAILED verification"
        return (
            f"{self.method}: k = {self.k} in {self.ops} {self.op_label} "
            f"({self.seconds:.3f}s, order {self.order_bits} bits, {status})"
        )


def _verify(
    curve: Curve,
    point: Point,
    target: Point,
    k: int | None,
    method: str,
    ops: int,
    seconds: float,
    order_bits: int,
    op_kind: str = "group",
) -> AttackResult:
    """Recompute k * P and only report k when it really is the answer."""
    if k is None:
        return AttackResult(method, None, ops, seconds, order_bits, False, op_kind)
    ok = curve.mul(k, point, method="double-and-add") == target
    return AttackResult(method, k if ok else None, ops, seconds, order_bits, ok, op_kind)


def brute_force(
    curve: Curve, point: Point, target: Point, n: int, max_ops: int = 1 << 22
) -> AttackResult:
    """Try k = 1, 2, 3, ... until the point matches. Cost: n additions."""
    start = time.perf_counter()
    if n > max_ops:
        raise ValueError(f"brute force would need up to {n} additions; raise max_ops to allow it")
    if target is None:
        return AttackResult("brute-force", 0, 0, time.perf_counter() - start, n.bit_length(), True)
    running: Point = None
    ops = 0
    for k in range(1, n):
        running = curve.add(running, point)
        ops += 1
        if running == target:
            return _verify(
                curve,
                point,
                target,
                k,
                "brute-force",
                ops,
                time.perf_counter() - start,
                n.bit_length(),
            )
    return AttackResult(
        "brute-force", None, ops, time.perf_counter() - start, n.bit_length(), False
    )


def bsgs(
    curve: Curve, point: Point, target: Point, n: int, max_ops: int | None = None
) -> AttackResult:
    """Baby-step giant-step: about 2 * sqrt(n) group operations and sqrt(n) memory."""
    start = time.perf_counter()
    m = isqrt(n - 1) + 1
    if max_ops is not None and 2 * m > max_ops:
        raise ValueError(f"baby-step giant-step needs about {2 * m} operations; raise max_ops")
    table: dict[Point, int] = {}
    running: Point = None
    for j in range(m):
        if running not in table:
            table[running] = j
        running = curve.add(running, point)
    giant = curve.mul(m, point, method="double-and-add")
    giant_neg = curve.neg(giant)
    candidate = target
    ops = m
    for i in range(m + 1):
        match = table.get(candidate)
        if match is not None:
            k = i * m + match
            if k < n:
                return _verify(
                    curve,
                    point,
                    target,
                    k,
                    "bsgs",
                    ops,
                    time.perf_counter() - start,
                    n.bit_length(),
                )
        candidate = curve.add(candidate, giant_neg)
        ops += 1
    return AttackResult("bsgs", None, ops, time.perf_counter() - start, n.bit_length(), False)


def _crt(residues: list[int], moduli: list[int]) -> int:
    """Chinese remainder theorem for pairwise coprime moduli."""
    total = 1
    for m in moduli:
        total *= m
    result = 0
    for residue, modulus in zip(residues, moduli):
        partial = total // modulus
        result += residue * partial * inv_mod(partial % modulus, modulus)
    return result % total


def _rho_advance(
    curve: Curve,
    steps: list[tuple[Point, int, int]],
    walk_size: int,
    n: int,
    state: tuple[Point, int, int],
) -> tuple[Point, int, int]:
    """One step of Pollard's rho walk: add a fixed point and track (a, b)."""
    here, a, b = state
    if here is None:
        return state
    jump, ja, jb = steps[here[0] % walk_size]
    return (curve.add(here, jump), (a + ja) % n, (b + jb) % n)


def pollard_rho(
    curve: Curve,
    point: Point,
    target: Point,
    n: int,
    seed: int = 0,
    max_ops: int = 1 << 22,
    restarts: int = 6,
    walk_size: int = 16,
) -> AttackResult:
    """Pollard's rho with Brent's cycle detection: about sqrt(n) operations, O(1) memory.

    The walk adds one of `walk_size` fixed points, each of the form a*P + b*Q, so
    every visited point carries its own (a, b). When two walks land on the same
    point, a*P + b*Q = a'*P + b'*Q gives k = (a - a') / (b' - b) mod n.
    """
    start = time.perf_counter()
    order_bits = n.bit_length()
    if target is None:
        return AttackResult("pollard-rho", 0, 0, time.perf_counter() - start, order_bits, True)
    rng = random.Random(seed)
    total_ops = 0
    for _ in range(restarts):
        steps: list[tuple[Point, int, int]] = []
        for _ in range(walk_size):
            a = rng.randrange(1, n)
            b = rng.randrange(1, n)
            walk_point = curve.add(
                curve.mul(a, point, method="wnaf"), curve.mul(b, target, method="wnaf")
            )
            if walk_point is None:
                continue
            steps.append((walk_point, a, b))
        if len(steps) < walk_size:
            continue
        a0 = rng.randrange(1, n)
        b0 = rng.randrange(1, n)
        current = curve.add(
            curve.mul(a0, point, method="wnaf"), curve.mul(b0, target, method="wnaf")
        )
        if current is None:
            continue

        tortoise: tuple[Point, int, int] = (current, a0, b0)
        hare = _rho_advance(curve, steps, walk_size, n, tortoise)
        power = 1
        lam = 1
        ops = 0
        while ops < max_ops:
            if hare[0] is not None and hare[0] == tortoise[0]:
                denominator = (hare[2] - tortoise[2]) % n
                if denominator:
                    k = (tortoise[1] - hare[1]) * inv_mod(denominator, n) % n
                    return _verify(
                        curve,
                        point,
                        target,
                        k,
                        "pollard-rho",
                        total_ops + ops,
                        time.perf_counter() - start,
                        order_bits,
                    )
                break
            if power == lam:
                tortoise = hare
                power *= 2
                lam = 0
            hare = _rho_advance(curve, steps, walk_size, n, hare)
            lam += 1
            ops += 1
        total_ops += ops
    return AttackResult(
        "pollard-rho", None, total_ops, time.perf_counter() - start, order_bits, False
    )


def kangaroo(
    curve: Curve,
    point: Point,
    target: Point,
    n: int,
    seed: int = 0,
    max_ops: int = 1 << 22,
    jump_count: int = 64,
) -> AttackResult:
    """Pollard's kangaroo: about 2 * sqrt(n) operations for a known interval.

    A tame kangaroo starts at a known multiple of P and a wild one at Q; both
    jump by a fixed set of sizes whose mean is about sqrt(n)/2, so the paths
    meet after roughly sqrt(n) jumps. This implementation keeps a table of
    visited points, which costs sqrt(n) memory; the memory-free variant uses
    distinguished points instead.
    """
    start = time.perf_counter()
    order_bits = n.bit_length()
    if target is None:
        return AttackResult("kangaroo", 0, 0, time.perf_counter() - start, order_bits, True)
    rng = random.Random(seed)
    middle = n // 2
    root = max(2, isqrt(n))
    pool = {rng.randrange(1, root + 1) for _ in range(jump_count)}
    pool.add(1)
    sizes = sorted(pool)
    jumps = [curve.mul(s, point, method="wnaf") for s in sizes]
    tame: Point = curve.mul(middle, point, method="double-and-add")
    wild: Point = target
    if tame is None or wild is None:
        return AttackResult("kangaroo", None, 0, time.perf_counter() - start, order_bits, False)
    tame_seen: dict[Point, int] = {tame: 0}
    wild_seen: dict[Point, int] = {wild: 0}
    tame_distance = 0
    wild_distance = 0
    ops = 0
    while ops < max_ops:
        index = tame[0] % len(sizes)
        tame = curve.add(tame, jumps[index])
        tame_distance += sizes[index]
        ops += 1
        if tame is None:
            break
        if tame in wild_seen:
            k = (middle + tame_distance - wild_seen[tame]) % n
            return _verify(
                curve, point, target, k, "kangaroo", ops, time.perf_counter() - start, order_bits
            )
        tame_seen[tame] = tame_distance
        index = wild[0] % len(sizes)
        wild = curve.add(wild, jumps[index])
        wild_distance += sizes[index]
        ops += 1
        if wild is None:
            break
        if wild in tame_seen:
            k = (middle + tame_seen[wild] - wild_distance) % n
            return _verify(
                curve, point, target, k, "kangaroo", ops, time.perf_counter() - start, order_bits
            )
        wild_seen[wild] = wild_distance
    return AttackResult("kangaroo", None, ops, time.perf_counter() - start, order_bits, False)


def _dlog_prime_order(curve: Curve, base: Point, target: Point, q: int) -> tuple[int | None, int]:
    """Discrete log in a subgroup of small prime order q, by baby-step giant-step."""
    m = isqrt(q - 1) + 1
    table: dict[Point, int] = {}
    running: Point = None
    for j in range(m):
        if running not in table:
            table[running] = j
        running = curve.add(running, base)
    giant_neg = curve.neg(curve.mul(m, base, method="double-and-add"))
    candidate = target
    ops = m
    for i in range(m + 1):
        match = table.get(candidate)
        if match is not None:
            return i * m + match, ops
        candidate = curve.add(candidate, giant_neg)
        ops += 1
    return None, ops


def pohlig_hellman(
    curve: Curve, point: Point, target: Point, n: int, factors: dict[int, int] | None = None
) -> AttackResult:
    """Pohlig-Hellman: solve one prime-power subgroup at a time, then CRT.

    Cost is set by the largest prime factor of n, not by n itself, so a curve
    whose order is a product of small primes falls apart however many bits it
    has. That is exactly why standard curves have prime order.
    """
    start = time.perf_counter()
    order_bits = n.bit_length()
    if factors is None:
        factors = factorize(n)
    residues: list[int] = []
    moduli: list[int] = []
    ops = 0
    for q in sorted(factors):
        e = factors[q]
        gamma = curve.mul(n // q, point, method="double-and-add")
        x = 0
        for j in range(e):
            shifted = curve.add(target, curve.neg(curve.mul(x, point, method="double-and-add")))
            h = curve.mul(n // (q ** (j + 1)), shifted, method="double-and-add")
            digit = 0
            step_ops = 0
            if h is not None:
                found, step_ops = _dlog_prime_order(curve, gamma, h, q)
                if found is None:
                    return AttackResult(
                        "pohlig-hellman",
                        None,
                        ops + step_ops,
                        time.perf_counter() - start,
                        order_bits,
                        False,
                    )
                digit = found
            ops += step_ops + 2
            x += digit * q**j
        residues.append(x)
        moduli.append(q**e)
    k = _crt(residues, moduli) % n
    return _verify(
        curve, point, target, k, "pohlig-hellman", ops, time.perf_counter() - start, order_bits
    )


def mov(
    curve: Curve, point: Point, target: Point, n: int, max_ops: int | None = None
) -> AttackResult:
    """MOV: carry the problem off the curve and into F_p^2 with a pairing.

    Menezes, Okamoto and Vanstone observed that a bilinear pairing turns a
    curve discrete logarithm into a field one. With ``e`` bilinear and
    ``Q = k*P``,

        e(P, Q) = e(P, k*P) = e(P, P)^k

    so recovering k from the two field elements ``e(P, P)`` and ``e(P, Q)``
    solves the original problem. Both are in the order-n subgroup of F_p^2*.

    The reduction is only useful when the embedding degree is small, because
    the pairing lives in F_p^k and that field gets astronomically large with k.
    Supersingular curves over a prime field have k = 2, which is the smallest
    it can be: the toy curves in this lab are exactly that case. secp256k1 and
    P-256 are ordinary, with an embedding degree of roughly the size of n
    itself, so for them the "reduced" problem lives in a field of about 2^65536
    elements and the reduction is worthless. That is not an accident; it is a
    requirement that standard curves are checked against.

    What this implementation then does in the field is baby-step giant-step,
    which is generic and costs sqrt(n) again. So the measured win here is a
    change of constant, not of exponent: a multiplication in F_p^2 is three
    multiplications in F_p and no inversion, while a curve addition in affine
    coordinates needs an inversion. The asymptotic break comes from index
    calculus in the field, which is sub-exponential and has no analogue on the
    curve; implementing it is out of scope, and docs/security.md says so.
    """
    from .pairing import (
        ONE,
        FieldOpCounter,
        NoPairing,
        field_dlog,
        modified_tate_pairing,
    )

    start = time.perf_counter()
    order_bits = n.bit_length()
    if target is None:
        return AttackResult("mov", 0, 0, time.perf_counter() - start, order_bits, True, "field")
    if point is None:
        return AttackResult("mov", None, 0, time.perf_counter() - start, order_bits, False, "field")
    counter = FieldOpCounter()
    try:
        base = modified_tate_pairing(curve, point, point, n, counter)
        image = modified_tate_pairing(curve, point, target, n, counter)
    except NoPairing as error:
        raise ValueError(f"the MOV reduction does not apply to this curve: {error}") from error
    if base == ONE:
        raise ValueError("the pairing is degenerate on this point: e(P, P) = 1")
    k = field_dlog(base, image, n, curve.p, counter, max_ops=max_ops)
    return _verify(
        curve,
        point,
        target,
        k,
        "mov",
        counter.mults,
        time.perf_counter() - start,
        order_bits,
        op_kind="field",
    )


def solve(
    curve: Curve,
    point: Point,
    target: Point,
    n: int | None = None,
    method: str = "auto",
    seed: int = 0,
    max_ops: int = 1 << 22,
) -> AttackResult:
    """Pick an attack that fits the order, or refuse with a reason.

    "auto" uses Pohlig-Hellman when the order is smooth, baby-step giant-step
    for orders up to 32 bits, and Pollard's rho above that. It refuses anything
    above 44 bits instead of starting a computation that cannot finish.

    "auto" never picks :func:`mov`, even on a curve where it applies: the point
    of the generic attacks is that they work anywhere, so the default should be
    one of them. Ask for "mov" by name to see the pairing reduction.
    """
    order = n if n is not None else curve.n
    if order is None:
        raise ValueError("pass the order n: this curve has none recorded")
    if method == "auto":
        factors: dict[int, int] | None = None
        try:
            factors = factorize(order)
        except ValueError:
            factors = None
        if factors is not None and max(factors) <= 1 << 20:
            return pohlig_hellman(curve, point, target, order, factors)
        if order <= 1 << 32:
            return bsgs(curve, point, target, order)
        if order.bit_length() <= 44:
            return pollard_rho(curve, point, target, order, seed=seed, max_ops=max_ops)
        raise ValueError(
            f"order is {order.bit_length()} bits: the best generic attack needs about "
            f"2^{order.bit_length() // 2} group operations, which this lab will not attempt"
        )
    if method == "brute-force":
        return brute_force(curve, point, target, order, max_ops=max_ops)
    if method == "bsgs":
        return bsgs(curve, point, target, order, max_ops=max_ops)
    if method == "pollard-rho":
        return pollard_rho(curve, point, target, order, seed=seed, max_ops=max_ops)
    if method == "kangaroo":
        return kangaroo(curve, point, target, order, seed=seed, max_ops=max_ops)
    if method == "pohlig-hellman":
        return pohlig_hellman(curve, point, target, order)
    if method == "mov":
        return mov(curve, point, target, order)
    raise ValueError(f"unknown attack {method!r}")
