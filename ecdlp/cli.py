"""Command line interface: multiply a point, run an attack, or check the lab.

python -m ecdlp curves
python -m ecdlp mul --curve secp256k1 --k 0x1234 --method wnaf
python -m ecdlp attack --curve toy-24 --k 12345
python -m ecdlp bench --quick
python -m ecdlp verify --instances 20
"""

from __future__ import annotations

import argparse
import json
import random
import sys
import time

from .attacks import solve
from .curves import NAMED, get
from .encoding import encode_compressed, point_to_hex
from .scalar_mul import METHODS, FixedBaseTable, OpCounter


def _parse_int(text: str) -> int:
    return int(text, 0)


def _curve_from_args(name: str):
    try:
        return get(name)
    except (KeyError, ValueError) as error:
        raise SystemExit(f"error: {error}")


def cmd_curves(args: argparse.Namespace) -> int:
    if args.json:
        print(
            json.dumps(
                [
                    {
                        "name": name,
                        "field_bits": curve.p.bit_length(),
                        "order_bits": 0 if curve.n is None else curve.n.bit_length(),
                    }
                    for name, curve in sorted(NAMED.items())
                ]
            )
        )
        return 0
    for name, curve in sorted(NAMED.items()):
        order_bits = 0 if curve.n is None else curve.n.bit_length()
        print(f"{name:10s} p has {curve.p.bit_length():3d} bits, n has {order_bits:3d} bits")
    print("toy-N    a generated curve with a prime-order subgroup of N bits")
    print("smooth-N a generated curve whose group order is a product of small primes")
    return 0


def cmd_mul(args: argparse.Namespace) -> int:
    curve = _curve_from_args(args.curve)
    base = curve.g
    if args.point:
        base = (int(args.point[0], 0), int(args.point[1], 0))
        if not curve.is_on_curve(base):
            raise SystemExit("error: that point is not on the curve")
    if base is None:
        raise SystemExit("error: this curve has no generator; pass --point X Y")
    k = _parse_int(args.k)
    table = None
    if args.method == "fixed-base":
        table = FixedBaseTable(curve, base, width=args.width)
    counter = OpCounter()
    started = time.perf_counter()
    result = curve.mul(k, base, method=args.method, table=table, counter=counter)
    elapsed = time.perf_counter() - started
    if args.json:
        print(
            json.dumps(
                {
                    "curve": curve.name,
                    "method": args.method,
                    "k": k,
                    "x": None if result is None else result[0],
                    "y": None if result is None else result[1],
                    "ops": counter.as_dict(),
                    "seconds": elapsed,
                }
            )
        )
        return 0
    print(f"{curve.name}, method {args.method}")
    print(f"  k = {k}")
    print(f"  k*P = {point_to_hex(result)}")
    print(f"  group operations: {counter.doubles} doublings, {counter.adds} additions")
    print(f"  wall clock: {elapsed * 1000:.3f} ms")
    if args.compressed and result is not None:
        print(f"  compressed SEC 1: {encode_compressed(curve, result).hex()}")
    return 0


def cmd_attack(args: argparse.Namespace) -> int:
    curve = _curve_from_args(args.curve)
    if curve.g is None:
        raise SystemExit("error: this curve has no generator")
    n = curve.n
    if n is None:
        raise SystemExit("error: this curve has no known order, so no answer could be verified")
    rng = random.Random(args.seed)
    k = _parse_int(args.k) if args.k else rng.randrange(1, n)
    target = curve.mul(k, curve.g)
    result = solve(curve, curve.g, target, n, method=args.method, seed=args.seed)
    if args.json:
        print(
            json.dumps(
                {
                    "curve": curve.name,
                    "order_bits": result.order_bits,
                    "method": result.method,
                    "k": result.k,
                    "true_k": k,
                    "ops": result.ops,
                    "seconds": result.seconds,
                    "verified": result.verified,
                }
            )
        )
    else:
        print(f"{curve.name}: order {result.order_bits} bits, k = {k}")
        print(f"  {result}")
    return 0 if result.k == k else 1


def cmd_bench(args: argparse.Namespace) -> int:
    from benchmarks.bench import main as bench_main

    return bench_main(quick=args.quick, json_output=args.json)


def cmd_verify(args: argparse.Namespace) -> int:
    from benchmarks.verify import main as verify_main

    return verify_main(instances=args.instances, json_output=args.json)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ecdlp", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    curves = sub.add_parser("curves", help="list the named curves")
    curves.add_argument("--json", action="store_true")
    curves.set_defaults(func=cmd_curves)

    mul = sub.add_parser("mul", help="multiply a point by a scalar")
    mul.add_argument("--curve", default="secp256k1")
    mul.add_argument("--k", required=True, help="scalar, decimal or 0x-hex")
    mul.add_argument(
        "--point", nargs=2, metavar=("X", "Y"), help="base point (default: the generator)"
    )
    mul.add_argument("--method", default="wnaf", choices=list(METHODS))
    mul.add_argument("--width", type=int, default=8, help="window width for fixed-base tables")
    mul.add_argument(
        "--compressed", action="store_true", help="also print the SEC 1 compressed form"
    )
    mul.add_argument("--json", action="store_true")
    mul.set_defaults(func=cmd_mul)

    attack = sub.add_parser("attack", help="recover k from P and Q = k*P")
    attack.add_argument("--curve", default="toy-24")
    attack.add_argument("--k", help="the key to hide (default: random)")
    attack.add_argument(
        "--method",
        default="auto",
        choices=["auto", "brute-force", "bsgs", "pollard-rho", "kangaroo", "pohlig-hellman"],
    )
    attack.add_argument("--seed", type=int, default=0)
    attack.add_argument("--json", action="store_true")
    attack.set_defaults(func=cmd_attack)

    bench = sub.add_parser("bench", help="regenerate docs/benchmarks.md")
    bench.add_argument("--quick", action="store_true")
    bench.add_argument("--json", action="store_true")
    bench.set_defaults(func=cmd_bench)

    verify = sub.add_parser("verify", help="cross-check the algorithms and attacks")
    verify.add_argument("--instances", type=int, default=50)
    verify.add_argument("--json", action="store_true")
    verify.set_defaults(func=cmd_verify)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
