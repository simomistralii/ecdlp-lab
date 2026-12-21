"""Command line interface: multiply a point, run an attack, or check the lab.

python -m ecdlp curves
python -m ecdlp mul --curve secp256k1 --k 0x1234 --method wnaf
python -m ecdlp mul --curve secp256k1 --k 0x1234 --method glv
python -m ecdlp attack --curve toy-24 --k 12345
python -m ecdlp attack --curve toy-24 --method mov
python -m ecdlp pair --curve toy-20
python -m ecdlp estimate --curve secp256k1
python -m ecdlp estimate --p 101 --a 1 --b 32
python -m ecdlp bench --quick
python -m ecdlp verify --instances 20
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import random
import sys
import time
from pathlib import Path
from types import ModuleType

from .attacks import solve
from .curve import Curve
from .curves import NAMED, get
from .encoding import encode_compressed, point_to_hex
from .estimate import FINE, WEAK, estimate
from .field import is_prime
from .glv import NoEndomorphism
from .scalar_mul import METHODS, FixedBaseTable, OpCounter


def _parse_int(text: str) -> int:
    try:
        return int(text, 0)
    except ValueError:
        raise SystemExit(
            f"error: {text!r} is not an integer; write it in decimal or as 0x-hex"
        ) from None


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
        try:
            table = FixedBaseTable(curve, base, width=args.width)
        except ValueError as error:
            raise SystemExit(f"error: {error}") from error
    counter = OpCounter()
    started = time.perf_counter()
    try:
        result = curve.mul(k, base, method=args.method, table=table, counter=counter)
    except NoEndomorphism as error:
        raise SystemExit(f"error: {error}") from error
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
    # The key is only defined modulo the order of P, so a key given outside
    # [0, n) is the same key as its residue, and that residue is what an attack
    # can recover and what success is measured against.
    k = _parse_int(args.k) % n if args.k else rng.randrange(1, n)
    target = curve.mul(k, curve.g)
    try:
        result = solve(curve, curve.g, target, n, method=args.method, seed=args.seed)
    except ValueError as error:
        raise SystemExit(f"error: {error}") from error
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
                    "op_kind": result.op_kind,
                    "seconds": result.seconds,
                    "verified": result.verified,
                }
            )
        )
    else:
        print(f"{curve.name}: order {result.order_bits} bits, k = {k}")
        print(f"  {result}")
    return 0 if result.k == k else 1


def cmd_pair(args: argparse.Namespace) -> int:
    """Show that the pairing is bilinear, on a curve where one exists."""
    from .pairing import (
        FieldOpCounter,
        NoPairing,
        modified_tate_pairing,
        supports_pairing,
    )

    curve = _curve_from_args(args.curve)
    if not supports_pairing(curve):
        raise SystemExit(
            f"error: {curve.name} is an ordinary curve, so its embedding degree is huge "
            "and no pairing is computable. Try a toy-N curve."
        )
    if curve.g is None or curve.n is None:
        raise SystemExit("error: this curve has no generator or no known order")
    if not is_prime(curve.n):
        raise SystemExit(
            f"error: {curve.name} has a composite subgroup order, and the pairing here "
            "needs a prime one. Try a toy-N curve."
        )
    rng = random.Random(args.seed)
    a = _parse_int(args.a) if args.a else rng.randrange(1, curve.n)
    b = _parse_int(args.b) if args.b else rng.randrange(1, curve.n)
    counter = FieldOpCounter()
    try:
        base = modified_tate_pairing(curve, curve.g, curve.g, curve.n, counter)
        left = modified_tate_pairing(
            curve, curve.mul(a, curve.g), curve.mul(b, curve.g), curve.n, counter
        )
    except NoPairing as error:
        raise SystemExit(f"error: {error}") from error
    right = _pow_fp2(base, a * b % curve.n, curve.p)
    if args.json:
        print(
            json.dumps(
                {
                    "curve": curve.name,
                    "a": a,
                    "b": b,
                    "e_P_P": list(base),
                    "e_aP_bP": list(left),
                    "bilinear": left == right,
                    "field_mults": counter.mults,
                }
            )
        )
        return 0 if left == right else 1
    print(f"{curve.name}: pairing in F_p^2, subgroup order {curve.n.bit_length()} bits")
    print(f"  e(P, P)       = {base[0]} + {base[1]}u")
    print(f"  e({a}P, {b}P) = {left[0]} + {left[1]}u")
    print(f"  e(P, P)^(ab)  = {right[0]} + {right[1]}u")
    print(f"  bilinear: {'yes' if left == right else 'NO'}")
    print(f"  field multiplications: {counter.mults}")
    return 0 if left == right else 1


def _pow_fp2(value, exponent: int, p: int):
    from .pairing import fp2_pow

    return fp2_pow(value, exponent, p)


def _load_script(name: str) -> ModuleType:
    """Load benchmarks/<name>.py from the source checkout this package lives in.

    The scripts are not part of the installed package, and importing them as
    ``benchmarks.<name>`` only works when the current directory happens to be
    the repository root. Loading them by path works from any directory in a
    checkout or an editable install, and a wheel gets a clear message instead
    of a traceback.
    """
    root = Path(__file__).resolve().parents[1]
    path = root / "benchmarks" / f"{name}.py"
    # In a wheel install, root is site-packages, where an unrelated package
    # could own a "benchmarks" directory. Only run the script from a checkout.
    project = root / "pyproject.toml"
    is_checkout = project.is_file() and 'name = "ecdlp-lab"' in project.read_text()
    if not (is_checkout and path.is_file()):
        raise SystemExit(
            f"error: `ecdlp {name}` runs benchmarks/{name}.py, which ships with the "
            "source repository, not with the installed package. Clone "
            "https://github.com/simomistralii/ecdlp-lab and run it there."
        )
    spec = importlib.util.spec_from_file_location(f"_ecdlp_benchmarks_{name}", path)
    if spec is None or spec.loader is None:  # pragma: no cover - a .py file always has one
        raise SystemExit(f"error: could not load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def cmd_estimate(args: argparse.Namespace) -> int:
    """Report the cost of the best known attack on a curve, with the reasoning."""
    if args.all:
        seen: dict[str, Curve] = {}
        for curve in NAMED.values():
            seen.setdefault(curve.name or repr(curve), curve)
        results = [estimate(curve) for _, curve in sorted(seen.items())]
        if args.json:
            print(json.dumps([result.to_dict() for result in results]))
            return 0
        header = (
            f"{'curve':12s} {'p bits':>7s} {'n bits':>7s} {'q bits':>7s} {'security':>9s}  verdict"
        )
        print(header)
        for result in results:
            q_bits = "-" if result.subgroup_bits is None else str(result.subgroup_bits)
            security = "-" if result.security_bits is None else f"{result.security_bits:g}"
            print(
                f"{result.curve:12s} {result.p_bits:7d} {result.order_bits or 0:7d} "
                f"{q_bits:>7s} {security:>9s}  {result.verdict}"
            )
        print("\nrun `ecdlp estimate --curve NAME` for the arithmetic behind a row")
        return 0

    if args.p is not None:
        if args.curve:
            raise SystemExit("error: pass either --curve or --p, not both")
        if args.b is None:
            raise SystemExit("error: --p needs --b (the curve constant)")
        point = None
        if args.point:
            point = (int(args.point[0], 0), int(args.point[1], 0))
        try:
            curve = Curve(
                args.p,
                args.a,
                args.b,
                n=args.n,
                g=point,
                h=args.h,
                name=args.name,
            )
        except ValueError as error:
            raise SystemExit(f"error: {error}") from error
    else:
        curve = _curve_from_args(args.curve or "secp256k1")

    result = estimate(curve)
    if args.json:
        print(json.dumps(result.to_dict()))
    else:
        print(result.format())
    return 0 if result.verdict in (FINE, WEAK) else 1


def cmd_bench(args: argparse.Namespace) -> int:
    return int(_load_script("bench").main(quick=args.quick, json_output=args.json))


def cmd_verify(args: argparse.Namespace) -> int:
    if args.instances < 1:
        raise SystemExit("error: --instances must be at least 1")
    return int(_load_script("verify").main(instances=args.instances, json_output=args.json))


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
        choices=[
            "auto",
            "brute-force",
            "bsgs",
            "pollard-rho",
            "kangaroo",
            "pohlig-hellman",
            "mov",
        ],
    )
    attack.add_argument("--seed", type=int, default=0)
    attack.add_argument("--json", action="store_true")
    attack.set_defaults(func=cmd_attack)

    pair = sub.add_parser("pair", help="show that the pairing is bilinear")
    pair.add_argument("--curve", default="toy-20")
    pair.add_argument("--a", help="first scalar, decimal or 0x-hex")
    pair.add_argument("--b", help="second scalar, decimal or 0x-hex")
    pair.add_argument("--seed", type=int, default=0)
    pair.add_argument("--json", action="store_true")
    pair.set_defaults(func=cmd_pair)

    estimator = sub.add_parser(
        "estimate",
        help="report the cost of the best known attack on a curve",
        description=(
            "Report the cost of the best known attack on a curve, computed from its "
            "parameters, with the reasoning shown. Exit code 0 for a verdict of fine or "
            "weak, 1 for broken or unknown."
        ),
    )
    estimator.add_argument("--curve", default=None, help="named or generated curve")
    estimator.add_argument("--p", type=_parse_int, default=None, help="field prime")
    estimator.add_argument("--a", type=_parse_int, default=0, help="curve coefficient a")
    estimator.add_argument("--b", type=_parse_int, default=None, help="curve coefficient b")
    estimator.add_argument("--n", type=_parse_int, default=None, help="subgroup order n")
    estimator.add_argument("--h", type=_parse_int, default=None, help="cofactor h")
    estimator.add_argument("--name", default=None, help="label for a curve given as parameters")
    estimator.add_argument(
        "--point", nargs=2, metavar=("X", "Y"), help="generator, to check that n*G = O"
    )
    estimator.add_argument("--all", action="store_true", help="one row per named curve")
    estimator.add_argument("--json", action="store_true")
    estimator.set_defaults(func=cmd_estimate, curve=None)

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
