"""Regenerate docs/benchmarks.md: scalar multiplication and attack costs.

Every number in that file comes from this script. Group operation counts are
deterministic; wall-clock times are not, so each timing is the median of a few
runs on this machine and will differ on yours.

    python benchmarks/bench.py            # the tables in docs/benchmarks.md
    python benchmarks/bench.py --quick    # a smaller subset, used by CI
"""

from __future__ import annotations

import argparse
import json
import platform
import random
import statistics
import sys
import time
from collections.abc import Sequence
from datetime import datetime, timezone
from functools import partial
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ecdlp.attacks import bsgs, kangaroo, mov, pohlig_hellman, pollard_rho
from ecdlp.chart import write_charts, write_hero
from ecdlp.curves import P256, SECP256K1, smooth_curve, toy_curve
from ecdlp.field import factorize, isqrt
from ecdlp.glv import get_endomorphism, supports_glv
from ecdlp.scalar_mul import FixedBaseTable, OpCounter

MARKER_START = "<!-- bench:start -->"
MARKER_END = "<!-- bench:end -->"


def _median_seconds(function, repeats: int) -> float:
    timings = []
    for _ in range(repeats):
        started = time.perf_counter()
        function()
        timings.append(time.perf_counter() - started)
    return statistics.median(timings)


def order_of(curve) -> int:
    """The curve order, asserted non-None: every benchmark curve has one."""
    assert curve.n is not None
    return curve.n


def generator_of(curve) -> tuple[int, int]:
    """The generator, asserted non-None."""
    assert curve.g is not None
    return curve.g


def scalar_multiplication_rows(repeats: int) -> list[tuple[str, str, int, float]]:
    """(curve, method, group operations, median seconds) for one multiplication."""
    rows = []
    rng = random.Random(2026)
    for curve in (SECP256K1, P256):
        order = order_of(curve)
        generator = generator_of(curve)
        label = str(curve.name)
        methods = ["double-and-add", "ladder", "wnaf"]
        if supports_glv(curve):
            # Warm the endomorphism cache: finding it costs one multiplication,
            # once per process, and it is not part of the per-call cost.
            get_endomorphism(curve)
            methods.append("glv")
        for method in methods:
            k = rng.randrange(1, order)
            counter = OpCounter()
            curve.mul(k, generator, method=method, counter=counter)
            seconds = _median_seconds(partial(curve.mul, k, generator, method=method), repeats)
            rows.append((label, method, counter.total, seconds))
        table = FixedBaseTable(curve, generator, width=8)
        k = rng.randrange(1, order)
        counter = OpCounter()
        table.mul(k, counter)
        seconds = _median_seconds(partial(table.mul, k), repeats)
        rows.append((label, "fixed-base (table w=8)", counter.total, seconds))
    return rows


def table_build_rows() -> list[tuple[str, int, int, float]]:
    """(curve, table entries, group operations to build, build seconds)."""
    rows = []
    for curve in (SECP256K1, P256):
        started = time.perf_counter()
        table = FixedBaseTable(curve, generator_of(curve), width=8)
        seconds = time.perf_counter() - started
        rows.append((str(curve.name), len(table) * 255, table.doubles + table.adds, seconds))
    return rows


def attack_rows(bits_list: Sequence[int], keys: int) -> list[tuple[int, str, int, float, int]]:
    """(order bits, attack, group operations, seconds, sqrt(n)) averaged over keys."""
    rows = []
    for bits in bits_list:
        curve = toy_curve(bits, seed=11)
        order = order_of(curve)
        generator = generator_of(curve)
        root = isqrt(order)
        for name in ("baby-step giant-step", "Pollard rho", "kangaroo"):
            operations = []
            timings = []
            for index in range(keys):
                k = random.Random(bits * 100 + index).randrange(1, order)
                target = curve.mul(k, generator)
                started = time.perf_counter()
                if name == "baby-step giant-step":
                    result = bsgs(curve, generator, target, order)
                elif name == "kangaroo":
                    result = kangaroo(curve, generator, target, order, seed=index)
                else:
                    result = pollard_rho(curve, generator, target, order, seed=index)
                timings.append(time.perf_counter() - started)
                if result.k != k:
                    raise SystemExit(f"{name} failed to recover a key at {bits} bits")
                operations.append(result.ops)
            rows.append(
                (bits, name, int(statistics.mean(operations)), statistics.mean(timings), root)
            )
    return rows


def pairing_rows(bits_list: Sequence[int], keys: int) -> list[tuple[int, int, float, int, float]]:
    """(order bits, bsgs ops, bsgs seconds, mov field mults, mov seconds).

    The two counts are not the same unit: baby-step giant-step counts group
    operations on the curve, MOV counts multiplications in F_p^2. The seconds
    are the comparable column.
    """
    rows = []
    for bits in bits_list:
        curve = toy_curve(bits, seed=11)
        order = order_of(curve)
        generator = generator_of(curve)
        generic_ops: list[int] = []
        generic_times: list[float] = []
        pairing_ops: list[int] = []
        pairing_times: list[float] = []
        for index in range(keys):
            k = random.Random(bits * 977 + index).randrange(1, order)
            target = curve.mul(k, generator)
            generic = bsgs(curve, generator, target, order)
            reduced = mov(curve, generator, target, order)
            if generic.k != k or reduced.k != k:
                raise SystemExit(f"the pairing comparison failed at {bits} bits")
            generic_ops.append(generic.ops)
            generic_times.append(generic.seconds)
            pairing_ops.append(reduced.ops)
            pairing_times.append(reduced.seconds)
        rows.append(
            (
                bits,
                int(statistics.mean(generic_ops)),
                statistics.mean(generic_times),
                int(statistics.mean(pairing_ops)),
                statistics.mean(pairing_times),
            )
        )
    return rows


def smooth_rows(bits_list: Sequence[int]) -> list[tuple[int, int, int, float]]:
    """(order bits, largest prime factor, group operations, seconds)."""
    rows = []
    for bits in bits_list:
        curve = smooth_curve(bits, seed=7)
        order = order_of(curve)
        generator = generator_of(curve)
        factors = factorize(order)
        largest = max(factors)
        k = 123456789 % order
        started = time.perf_counter()
        result = pohlig_hellman(curve, generator, curve.mul(k, generator), order)
        seconds = time.perf_counter() - started
        if result.k != k:
            raise SystemExit(f"Pohlig-Hellman failed on a smooth {bits}-bit order")
        rows.append((order.bit_length(), largest, result.ops, seconds))
    return rows


def collect_rows(quick: bool) -> dict:
    """Benchmark rows as plain data, before they are rendered as markdown."""
    repeats = 3 if quick else 7
    bits_list = [16, 20] if quick else [16, 20, 24, 28, 32]
    smooth_bits = [40, 60] if quick else [40, 60, 80, 100]
    keys = 2 if quick else 5
    return {
        "scalar_multiplication": [
            {"curve": c, "method": m, "operations": o, "seconds": sec}
            for c, m, o, sec in scalar_multiplication_rows(repeats)
        ],
        "table_builds": [
            {"curve": c, "entries": e, "operations": o, "seconds": sec}
            for c, e, o, sec in table_build_rows()
        ],
        "attacks": [
            {"order_bits": b, "attack": a, "operations": o, "seconds": sec, "sqrt_n": r}
            for b, a, o, sec, r in attack_rows(bits_list, keys)
        ],
        "pairings": [
            {
                "order_bits": b,
                "bsgs_operations": go,
                "bsgs_seconds": gs,
                "mov_field_mults": po,
                "mov_seconds": ps,
            }
            for b, go, gs, po, ps in pairing_rows(bits_list, keys)
        ],
        "smooth_orders": [
            {"order_bits": b, "largest_prime_factor": f, "operations": o, "seconds": sec}
            for b, f, o, sec in smooth_rows(smooth_bits)
        ],
        "repeats": repeats,
    }


def render(quick: bool, rows: dict | None = None) -> str:
    rows = collect_rows(quick) if rows is None else rows
    repeats = rows["repeats"]
    scalar = [
        (r["curve"], r["method"], r["operations"], r["seconds"])
        for r in rows["scalar_multiplication"]
    ]
    builds = [
        (r["curve"], r["entries"], r["operations"], r["seconds"]) for r in rows["table_builds"]
    ]
    attacks = [
        (r["order_bits"], r["attack"], r["operations"], r["seconds"], r["sqrt_n"])
        for r in rows["attacks"]
    ]
    pairings = [
        (
            r["order_bits"],
            r["bsgs_operations"],
            r["bsgs_seconds"],
            r["mov_field_mults"],
            r["mov_seconds"],
        )
        for r in rows["pairings"]
    ]
    smooth = [
        (r["order_bits"], r["largest_prime_factor"], r["operations"], r["seconds"])
        for r in rows["smooth_orders"]
    ]
    write_charts(attacks, ROOT / "docs" / "assets")
    write_hero(ROOT / "docs" / "assets")

    machine = f"{platform.platform()}, {platform.machine()}, Python {platform.python_version()}"
    lines: list[str] = []
    add = lines.append
    add("# Benchmarks")
    add("")
    add(
        f"Generated on {datetime.now(tz=timezone.utc).date().isoformat()} by `python benchmarks/bench.py`. "
        "This file is written by that script; do not edit it by hand."
    )
    add("")
    add(
        f"Machine: {machine}. Each timing is the median of {repeats} runs on this machine, "
        "measured with `time.perf_counter()`. Group operation counts are deterministic and "
        "compare across machines; the seconds will not."
    )
    add("")
    add("## Scalar multiplication")
    add("")
    add("| Curve | Method | Group operations | Median time | Multiplications per second |")
    add("| --- | --- | ---: | ---: | ---: |")
    for curve_name, method, operations, seconds in scalar:
        add(
            f"| {curve_name} | {method} | {operations} | {seconds * 1e6:.1f} us | {1 / seconds:,.0f} |"
        )
    add("")
    add(
        "The fixed-base row is the fair comparison for a signature or a key derivation, where "
        "the base point is fixed and the table is built once. Building that table is not free:"
    )
    add("")
    add("| Curve | Table entries | Group operations to build | Build time |")
    add("| --- | ---: | ---: | ---: |")
    for curve_name, entries, operations, seconds in builds:
        add(f"| {curve_name} | {entries:,} | {operations:,} | {seconds:.2f} s |")
    add("")
    add(
        "So the table pays for itself after roughly "
        f"{builds[0][3] / max(scalar[2][3], 1e-9):,.0f} multiplications with the same base point "
        "on secp256k1, and it is worth it whenever a program multiplies by the same generator "
        "many times. The `wnaf` row rebuilds its smaller table on every call, which is why it "
        "is not much faster than the binary method here."
    )
    add("")
    add("## Attacks, measured")
    add("")
    add("| Order bits | Attack | Group operations | Seconds | sqrt(n) for comparison |")
    add("| ---: | --- | ---: | ---: | ---: |")
    for bits, name, operations, seconds, root in attacks:
        add(f"| {bits} | {name} | {operations:,} | {seconds:.3f} | {root:,} |")
    add("")
    add(
        "The measured counts track sqrt(n) with a small constant, which is what the theory "
        "says: doubling the key size roughly doubles the attack cost in bits, and squares it "
        "in operations."
    )
    add("")
    add("## The same key, attacked through a pairing")
    add("")
    add(
        "The toy curves are supersingular, so they have an embedding degree of 2 and the MOV "
        "reduction applies: a bilinear pairing carries the problem into F_p^2, where this lab "
        "then runs baby-step giant-step on the field instead of the curve. The two operation "
        "columns are different units - curve group operations against F_p^2 multiplications - "
        "so the seconds are the column to compare."
    )
    add("")
    add(
        "| Order bits | Curve: group operations | Curve: seconds | Pairing: F_p^2 multiplications | Pairing: seconds | Speedup |"
    )
    add("| ---: | ---: | ---: | ---: | ---: | ---: |")
    for bits, generic_ops, generic_seconds, pairing_ops, pairing_seconds in pairings:
        speedup = generic_seconds / pairing_seconds if pairing_seconds else float("inf")
        add(
            f"| {bits} | {generic_ops:,} | {generic_seconds:.4f} | {pairing_ops:,} "
            f"| {pairing_seconds:.4f} | {speedup:.1f}x |"
        )
    add("")
    add(
        "The exponent does not change here, because the field step implemented is still a "
        "generic square-root method; what changes is the cost of one operation. The real break "
        "is index calculus in the field, which is sub-exponential and has no analogue on the "
        "curve, and which this lab does not implement. secp256k1 and P-256 are ordinary curves "
        "with an embedding degree about the size of n, so for them the reduced problem lives in "
        "a field far too large to write down, and the reduction is worthless. That property is "
        "checked when a standard curve is chosen."
    )
    add("")
    add("## Why 256 bits is out of reach")
    add("")
    add(
        "| Curve | Order bits | Best generic attack | Expected group operations | At 10^6 operations per second |"
    )
    add("| --- | ---: | --- | ---: | --- |")
    for named in (SECP256K1, P256):
        order = named.n
        assert order is not None
        bits = order.bit_length()
        operations = 1 << (bits // 2)
        seconds = operations / 1e6
        years = seconds / (60 * 60 * 24 * 365.25)
        add(
            f"| {named.name} | {bits} | Pollard's rho | about 2^{bits // 2} = {operations:.3e} "
            f"| {years:.3e} years |"
        )
    add("")
    add(
        'That is the honest answer to "can this break a real key": no. The table is arithmetic, '
        "not a measurement, and no amount of optimisation of a Python lab changes the exponent."
    )
    add("")
    add("## Smooth orders collapse regardless of size")
    add("")
    add("| Order bits | Largest prime factor | Group operations | Seconds |")
    add("| ---: | ---: | ---: | ---: |")
    for bits, largest, operations, seconds in smooth:
        add(f"| {bits} | {largest:,} | {operations:,} | {seconds:.3f} |")
    add("")
    add(
        "These curves are generated with a group order that is a product of small primes. "
        "Pohlig-Hellman solves them in time set by the largest prime factor, so a 100-bit "
        "smooth curve is easier than a 30-bit prime-order one. Standard curves use prime order "
        "for exactly this reason."
    )
    add("")
    return "\n".join(lines)


def main(quick: bool = False, json_output: bool = False) -> int:
    if json_output:
        print(json.dumps(collect_rows(quick)))
        return 0
    text = render(quick)
    target = ROOT / "docs" / "benchmarks.md"
    target.parent.mkdir(parents=True, exist_ok=True)
    existing = target.read_text() if target.exists() else ""
    if MARKER_START in existing and MARKER_END in existing:
        head, rest = existing.split(MARKER_START, 1)
        _, tail = rest.split(MARKER_END, 1)
        text = head + MARKER_START + "\n" + text + "\n" + MARKER_END + tail
    else:
        text = MARKER_START + "\n" + text + "\n" + MARKER_END + "\n"
    target.write_text(text)
    print(f"wrote {target.relative_to(ROOT)} ({len(text.splitlines())} lines)")
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Regenerate docs/benchmarks.md")
    parser.add_argument("--quick", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    raise SystemExit(main(quick=args.quick, json_output=args.json))
