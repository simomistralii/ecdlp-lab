"""The two things that come from the shape of a curve, not from its size.

GLV halves the doublings on secp256k1 because that curve has an endomorphism.
MOV recovers a key through a bilinear pairing because the toy curves here are
supersingular. Both are properties of the curve, not of the key length, which
is why a curve can be exactly the right size and still be the wrong curve.

python examples/03_glv_and_pairings.py
"""

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ecdlp.attacks import bsgs, mov
from ecdlp.curves import P256, SECP256K1, toy_curve
from ecdlp.glv import get_endomorphism, supports_glv
from ecdlp.pairing import (
    ONE,
    distortion,
    fp2_pow,
    modified_tate_pairing,
    supports_pairing,
)
from ecdlp.scalar_mul import OpCounter

# --- GLV on secp256k1 ----------------------------------------------------

print("GLV: the endomorphism phi(x, y) = (beta*x, y)")
print(f"  secp256k1 has an endomorphism: {supports_glv(SECP256K1)}")
print(f"  P-256 has one:                 {supports_glv(P256)}  (a != 0)")

endo = get_endomorphism(SECP256K1)
order = SECP256K1.n
assert order is not None
generator = SECP256K1.g
assert generator is not None

print(f"  lambda^3 = 1 (mod n):          {pow(endo.lam, 3, order) == 1}")
print(f"  beta^3 = 1 (mod p):            {pow(endo.beta, 3, SECP256K1.p) == 1}")
mapped = endo.apply(SECP256K1, generator)
by_scalar = SECP256K1.mul(endo.lam, generator, method="double-and-add")
print(f"  phi(G) == lambda*G:            {mapped == by_scalar}")

k = 0x9F2B1C7D4E6A8B0C3D5E7F9012345678ABCDEF0123456789ABCDEF0123456789
k1, k2 = endo.decompose(k, order)
print()
print(f"  k  is {k.bit_length()} bits")
print(f"  k1 is {abs(k1).bit_length()} bits, k2 is {abs(k2).bit_length()} bits")
print(f"  k1 + k2*lambda == k (mod n):   {(k1 + k2 * endo.lam - k) % order == 0}")

print()
for method in ("double-and-add", "wnaf", "glv"):
    counter = OpCounter()
    started = time.perf_counter()
    point = SECP256K1.mul(k, generator, method=method, counter=counter)
    elapsed = time.perf_counter() - started
    assert point == SECP256K1.mul(k, generator, method="double-and-add")
    print(
        f"  {method:16s} {counter.doubles:4d} doublings + {counter.adds:3d} additions "
        f"= {counter.total:4d} operations, {elapsed * 1000:6.2f} ms"
    )
print("  Same point every time. GLV does the fewest doublings because it")
print("  multiplies by two half-length scalars at once.")

# --- a pairing on a supersingular toy curve ------------------------------

print()
print("Pairings: e(aP, bP) = e(P, P)^(ab)")
curve = toy_curve(20, seed=11)
toy_order = curve.n
toy_generator = curve.g
assert toy_order is not None and toy_generator is not None

print(f"  {curve.name}: p = {curve.p % 3} (mod 3), so it is supersingular")
print(f"  a computable pairing exists:   {supports_pairing(curve)}")
print(f"  secp256k1 has one:             {supports_pairing(SECP256K1)}  (ordinary)")

image = distortion(curve, toy_generator)
assert image is not None
print(f"  phi(P) leaves the base field:  {image[0][1] != 0}")

base = modified_tate_pairing(curve, toy_generator, toy_generator, toy_order)
print(f"  e(P, P) != 1:                  {base != ONE}")
print(f"  e(P, P)^n == 1:                {fp2_pow(base, toy_order, curve.p) == ONE}")

a, b = 1234, 5678
left = modified_tate_pairing(
    curve, curve.mul(a, toy_generator), curve.mul(b, toy_generator), toy_order
)
right = fp2_pow(base, a * b % toy_order, curve.p)
print(f"  e({a}P, {b}P) == e(P, P)^(ab): {left == right}")

# --- the same key, two ways ----------------------------------------------

print()
print("MOV: the same key, recovered on the curve and in the field")
# A published demo key: the whole point is to print it and then recover it
# twice. The toy order is a 20-bit prime, so reduce the key into [0, n) first.
toy_key = 876543 % toy_order
target = curve.mul(toy_key, toy_generator)

generic = bsgs(curve, toy_generator, target, toy_order)
reduced = mov(curve, toy_generator, target, toy_order)
print(f"  on the curve: {generic}")
print(f"  in the field: {reduced}")
print(f"  both found k = {toy_key}: {generic.k == reduced.k == toy_key}")
print()
print("  The operation counts are different units: group operations on the curve")
print("  against multiplications in F_p^2. The exponent is the same, because the")
print("  field step here is still baby-step giant-step. What the pairing buys is a")
print("  cheaper operation, not a shorter search. secp256k1 gets neither:")
try:
    mov(SECP256K1, generator, generator, order)
except ValueError as error:
    print(f"  {str(error).splitlines()[0]}")
