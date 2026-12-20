"""Cross-check everything: scalar multiplication, curve parameters, attacks.

    python benchmarks/verify.py --instances 100

It exits non-zero if any method disagrees with another, a named curve fails a
structural check, a golden vector is wrong, an attack returns a key that does
not check out, or an encoding round trip breaks. CI runs it.
"""

from __future__ import annotations

import argparse
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ecdlp.attacks import bsgs, kangaroo, mov, pohlig_hellman, pollard_rho
from ecdlp.curves import P256, SECP256K1, smooth_curve, toy_curve
from ecdlp.encoding import decode, encode_compressed, encode_uncompressed
from ecdlp.field import is_prime
from ecdlp.glv import glv_mul, supports_glv
from ecdlp.pairing import (
    ONE,
    fp2_pow,
    modified_tate_pairing,
    supports_pairing,
)
from ecdlp.scalar_mul import FixedBaseTable, double_and_add, montgomery_ladder, wnaf_mul

GOLDEN = {
    "secp256k1": [
        (
            1,
            0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
            0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
        ),
        (
            2,
            0xC6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5,
            0x1AE168FEA63DC339A3C58419466CEAEEF7F632653266D0E1236431A950CFE52A,
        ),
        (
            3,
            0xF9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9,
            0x388F7B0F632DE8140FE337E62A37F3566500A99934C2231B6CB9FD7584B8E672,
        ),
    ],
    "P-256": [
        (
            1,
            0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
            0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
        ),
        (
            7,
            0x8E533B6FA0BF7B4625BB30667C01FB607EF9F8B8A80FEF5B300628703187B2A3,
            0x73EB1DBDE03318366D069F83A6F5900053C73633CB041B21C55E1A86C1F400B4,
        ),
    ],
}

failures: list[str] = []


def check(condition: bool, message: str) -> None:
    if not condition:
        failures.append(message)


def check_curves() -> None:
    for curve in (SECP256K1, P256):
        order = curve.n
        assert order is not None
        check(curve.is_on_curve(curve.g), f"{curve.name}: generator not on curve")
        check(is_prime(curve.p), f"{curve.name}: p is not prime")
        check(is_prime(order), f"{curve.name}: n is not prime")
        check(
            curve.mul(order, curve.g, method="double-and-add") is None,
            f"{curve.name}: n*G is not the identity",
        )
        name = curve.name
        assert name is not None
        for k, x, y in GOLDEN[name]:
            check(curve.mul(k, curve.g) == (x, y), f"{curve.name}: golden vector k={k} is wrong")


def check_methods(instances: int) -> None:
    rng = random.Random(20261218)
    curves = [SECP256K1, P256, toy_curve(18, seed=2), toy_curve(22, seed=3)]
    for curve in curves:
        order = curve.n
        generator = curve.g
        assert order is not None and generator is not None
        table = FixedBaseTable(curve, generator, width=5)
        scalars = [0, 1, 2, order - 1, order]
        scalars += [rng.randrange(1, order) for _ in range(instances)]
        for k in scalars:
            expected = double_and_add(curve, k, generator)
            check(
                montgomery_ladder(curve, k, generator) == expected,
                f"{curve.name}: ladder disagrees at k={k}",
            )
            check(
                wnaf_mul(curve, k, generator) == expected, f"{curve.name}: wnaf disagrees at k={k}"
            )
            check(table.mul(k) == expected, f"{curve.name}: fixed-base disagrees at k={k}")
            if supports_glv(curve):
                check(
                    glv_mul(curve, k, generator) == expected,
                    f"{curve.name}: glv disagrees at k={k}",
                )


def check_attacks(instances: int) -> None:
    rng = random.Random(424242)
    curve = toy_curve(18, seed=4)
    order = curve.n
    generator = curve.g
    assert order is not None and generator is not None
    for index in range(instances):
        k = rng.randrange(1, order)
        target = curve.mul(k, generator)
        results = (
            ("bsgs", bsgs(curve, generator, target, order)),
            ("pollard-rho", pollard_rho(curve, generator, target, order, seed=index)),
            ("kangaroo", kangaroo(curve, generator, target, order, seed=index)),
        )
        for name, result in results:
            check(result.k == k, f"{name} failed to recover k at instance {index}")
            check(result.verified or result.k is None, f"{name} returned an unverified key")
    # The same curve and the same kind of key, recovered through a pairing instead.
    for index in range(max(3, instances // 10)):
        k = rng.randrange(1, order)
        target = curve.mul(k, generator)
        result = mov(curve, generator, target, order)
        check(result.k == k, f"mov failed to recover k at instance {index}")
        check(result.op_kind == "field", "mov reported the wrong kind of operation")
    smooth = smooth_curve(56, seed=5)
    smooth_order = smooth.n
    smooth_generator = smooth.g
    assert smooth_order is not None and smooth_generator is not None
    k = rng.randrange(1, smooth_order)
    result = pohlig_hellman(smooth, smooth_generator, smooth.mul(k, smooth_generator), smooth_order)
    check(result.k == k, "pohlig-hellman failed on a smooth 56-bit order")
    check(result.ops < 5000, "pohlig-hellman cost more than the smooth order allows")


def check_pairing() -> None:
    """The pairing has to be bilinear and non-degenerate, or MOV proves nothing."""
    rng = random.Random(606)
    for bits in (16, 20):
        curve = toy_curve(bits, seed=11)
        order = curve.n
        generator = curve.g
        assert order is not None and generator is not None
        check(supports_pairing(curve), f"toy-{bits}: the pairing should apply")
        base = modified_tate_pairing(curve, generator, generator, order)
        check(base != ONE, f"toy-{bits}: the pairing is degenerate on the generator")
        check(
            fp2_pow(base, order, curve.p) == ONE,
            f"toy-{bits}: the pairing value is not in the order-n subgroup",
        )
        for _ in range(3):
            a = rng.randrange(1, order)
            b = rng.randrange(1, order)
            left = modified_tate_pairing(
                curve, curve.mul(a, generator), curve.mul(b, generator), order
            )
            check(
                left == fp2_pow(base, a * b % order, curve.p),
                f"toy-{bits}: the pairing is not bilinear at a={a}, b={b}",
            )
    for ordinary in (SECP256K1, P256):
        check(
            not supports_pairing(ordinary),
            f"{ordinary.name}: an ordinary curve must not claim a computable pairing",
        )


def check_encoding(instances: int) -> None:
    rng = random.Random(99)
    for curve in (SECP256K1, P256, toy_curve(16, seed=6)):
        for _ in range(min(instances, 10)):
            point = curve.mul(rng.randrange(1, curve.n), curve.g)
            check(
                decode(curve, encode_uncompressed(curve, point)) == point,
                f"{curve.name}: uncompressed round trip failed",
            )
            check(
                decode(curve, encode_compressed(curve, point)) == point,
                f"{curve.name}: compressed round trip failed",
            )


def check_cli() -> None:
    from ecdlp.cli import main as cli_main

    check(cli_main(["mul", "--curve", "secp256k1", "--k", "0x2", "--json"]) == 0, "cli: mul failed")
    check(
        cli_main(["mul", "--curve", "secp256k1", "--k", "0x2", "--method", "glv", "--json"]) == 0,
        "cli: glv mul failed",
    )
    check(
        cli_main(["attack", "--curve", "toy-16", "--k", "1234", "--json"]) == 0,
        "cli: attack failed",
    )
    check(
        cli_main(["attack", "--curve", "toy-16", "--k", "1234", "--method", "mov", "--json"]) == 0,
        "cli: mov attack failed",
    )
    check(cli_main(["pair", "--curve", "toy-16", "--json"]) == 0, "cli: pair failed")


def main(instances: int = 50) -> int:
    # Start clean, so a second run in the same process cannot report the first
    # run's failures, or pass because an earlier run left the list empty.
    failures.clear()
    print(f"verifying with {instances} instances per check")
    check_curves()
    check_methods(instances)
    check_attacks(max(3, instances // 10))
    check_pairing()
    check_encoding(instances)
    check_cli()
    if failures:
        print(f"FAILED with {len(failures)} problem(s):")
        for message in failures[:20]:
            print(f"  - {message}")
        return 1
    print(
        "all checks passed: curve parameters, golden vectors, five scalar multiplication "
        "algorithms, five attacks, pairing bilinearity, SEC 1 encoding, CLI"
    )
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Cross-check the lab")
    parser.add_argument("--instances", type=int, default=50)
    args = parser.parse_args()
    raise SystemExit(main(instances=args.instances))
