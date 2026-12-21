"""ecdlp-lab: a small, tested lab for elliptic curve scalar multiplication and ECDLP.

It computes k * P quickly, five ways, including the GLV endomorphism that real
secp256k1 implementations use, and it measures the attacks that recover k from
P and Q = k * P on curves small enough for the attack to finish. Those attacks
include the pairing-based MOV reduction, which works only on the deliberately
weak toy curves here and is refused on an ordinary curve.

It does not break real keys: no algorithm here gets near a 256-bit curve, and
the README says so.
"""

from .attacks import (
    AttackResult,
    brute_force,
    bsgs,
    kangaroo,
    mov,
    pohlig_hellman,
    pollard_rho,
    solve,
)
from .curve import Curve, Point
from .curves import NAMED, P256, SECP256K1, get, smooth_curve, tiny_curve, toy_curve
from .encoding import decode, encode_compressed, encode_uncompressed, format_point
from .estimate import Check, Estimate, estimate, estimate_params
from .field import inv_mod, is_prime, sqrt_mod
from .glv import Endomorphism, NoEndomorphism, endomorphism, glv_mul, supports_glv
from .pairing import (
    FieldOpCounter,
    NoPairing,
    distortion,
    field_dlog,
    modified_tate_pairing,
    supports_pairing,
    tate_pairing,
)
from .scalar_mul import (
    FixedBaseTable,
    OpCounter,
    double_and_add,
    montgomery_ladder,
    naive_mul,
    wnaf_mul,
)

__version__ = "0.4.0"

__all__ = [
    "NAMED",
    "P256",
    "SECP256K1",
    "AttackResult",
    "Check",
    "Curve",
    "Endomorphism",
    "Estimate",
    "FieldOpCounter",
    "FixedBaseTable",
    "NoEndomorphism",
    "NoPairing",
    "OpCounter",
    "Point",
    "brute_force",
    "bsgs",
    "decode",
    "distortion",
    "double_and_add",
    "encode_compressed",
    "encode_uncompressed",
    "endomorphism",
    "estimate",
    "estimate_params",
    "field_dlog",
    "format_point",
    "get",
    "glv_mul",
    "inv_mod",
    "is_prime",
    "kangaroo",
    "modified_tate_pairing",
    "montgomery_ladder",
    "mov",
    "naive_mul",
    "pohlig_hellman",
    "pollard_rho",
    "smooth_curve",
    "solve",
    "sqrt_mod",
    "supports_glv",
    "supports_pairing",
    "tate_pairing",
    "tiny_curve",
    "toy_curve",
    "wnaf_mul",
]
