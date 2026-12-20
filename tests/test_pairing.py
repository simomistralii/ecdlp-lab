"""Tests for the F_p^2 arithmetic, the Tate pairing and the MOV reduction.

A pairing is only a pairing if it is bilinear and non-degenerate, so those two
properties are checked directly rather than assumed from the fact that the MOV
attack happens to work.
"""

import random

import pytest

from ecdlp.attacks import bsgs, mov
from ecdlp.curves import P256, SECP256K1, toy_curve
from ecdlp.pairing import (
    ONE,
    FieldOpCounter,
    NoPairing,
    cube_root_of_unity,
    distortion,
    field_dlog,
    fp2,
    fp2_add_points,
    fp2_inv,
    fp2_is_on_curve,
    fp2_mul,
    fp2_mul_point,
    fp2_pow,
    fp2_sqr,
    modified_tate_pairing,
    supports_pairing,
    tate_pairing,
)


@pytest.fixture(scope="module")
def small():
    curve = toy_curve(16, seed=11)
    return curve, curve.n, curve.g


# -- field arithmetic -----------------------------------------------------


def test_fp2_multiplication_matches_polynomial_arithmetic():
    p = 101
    left, right = (3, 4), (5, 6)
    # (3 + 4u)(5 + 6u) = 15 + 38u + 24u^2, and u^2 = -3.
    assert fp2_mul(left, right, p) == ((15 - 72) % p, 38 % p)


def test_fp2_square_matches_multiplication():
    p = toy_curve(16, seed=11).p
    rng = random.Random(3)
    for _ in range(20):
        value = (rng.randrange(p), rng.randrange(p))
        assert fp2_sqr(value, p) == fp2_mul(value, value, p)


def test_fp2_inverse_round_trips():
    p = toy_curve(16, seed=11).p
    rng = random.Random(5)
    for _ in range(20):
        value = (rng.randrange(1, p), rng.randrange(p))
        assert fp2_mul(value, fp2_inv(value, p), p) == ONE


def test_fp2_zero_has_no_inverse():
    with pytest.raises(ZeroDivisionError):
        fp2_inv((0, 0), 101)


def test_fp2_power_matches_repeated_multiplication():
    p = 1021  # 1021 = 2 (mod 3), so u^2 = -3 is irreducible here too
    value = (7, 9)
    expected = ONE
    for _ in range(13):
        expected = fp2_mul(expected, value, p)
    assert fp2_pow(value, 13, p) == expected


def test_beta_is_a_primitive_cube_root_of_unity(small):
    curve, _, _ = small
    beta = cube_root_of_unity(curve.p)
    assert fp2_pow(beta, 3, curve.p) == ONE
    assert beta != ONE
    assert beta[1] != 0, "beta must leave the base field, or the pairing degenerates"


# -- the distortion map ---------------------------------------------------


def test_distortion_lands_on_the_curve_and_keeps_the_order(small):
    curve, order, generator = small
    image = distortion(curve, generator)
    assert fp2_is_on_curve(curve, image)
    assert fp2_mul_point(curve, order, image) is None
    assert image[0][1] != 0, "phi(P) must not stay in the base field"


def test_distortion_is_a_homomorphism(small):
    curve, order, generator = small
    k = random.Random(2).randrange(1, order)
    scaled = curve.mul(k, generator)
    assert distortion(curve, scaled) == fp2_mul_point(curve, k, distortion(curve, generator))


def test_distortion_of_infinity_is_infinity(small):
    curve, _, _ = small
    assert distortion(curve, None) is None


def test_fp2_group_law_matches_the_base_field_group_law(small):
    curve, _, generator = small
    lifted = (fp2(generator[0], curve.p), fp2(generator[1], curve.p))
    doubled = fp2_add_points(curve, lifted, lifted)
    expected = curve.double(generator)
    assert doubled == (fp2(expected[0], curve.p), fp2(expected[1], curve.p))


# -- the pairing ----------------------------------------------------------


def test_the_pairing_is_non_degenerate(small):
    curve, order, generator = small
    value = modified_tate_pairing(curve, generator, generator, order)
    assert value != ONE
    assert fp2_pow(value, order, curve.p) == ONE


def test_the_pairing_is_bilinear(small):
    curve, order, generator = small
    base = modified_tate_pairing(curve, generator, generator, order)
    rng = random.Random(23)
    for _ in range(5):
        a = rng.randrange(1, order)
        b = rng.randrange(1, order)
        left = modified_tate_pairing(curve, curve.mul(a, generator), curve.mul(b, generator), order)
        assert left == fp2_pow(base, a * b % order, curve.p)


def test_the_pairing_of_infinity_is_one(small):
    curve, order, generator = small
    assert tate_pairing(curve, generator, None, order) == ONE
    assert modified_tate_pairing(curve, None, generator, order) == ONE


def test_the_pairing_refuses_an_ordinary_curve():
    for curve in (SECP256K1, P256):
        assert not supports_pairing(curve)
        with pytest.raises(NoPairing):
            distortion(curve, curve.g)


def test_the_toy_curves_support_the_pairing(small):
    curve, _, _ = small
    assert supports_pairing(curve)


def test_the_pairing_counts_its_field_multiplications(small):
    curve, order, generator = small
    counter = FieldOpCounter()
    modified_tate_pairing(curve, generator, generator, order, counter)
    assert counter.mults > 0
    assert counter.as_dict()["field_mults"] == counter.mults


# -- the field discrete logarithm and MOV ---------------------------------


def test_field_dlog_finds_the_exponent(small):
    curve, order, generator = small
    base = modified_tate_pairing(curve, generator, generator, order)
    exponent = random.Random(31).randrange(1, order)
    target = fp2_pow(base, exponent, curve.p)
    assert field_dlog(base, target, order, curve.p) == exponent


def test_field_dlog_refuses_a_search_that_is_too_large(small):
    curve, order, generator = small
    base = modified_tate_pairing(curve, generator, generator, order)
    with pytest.raises(ValueError):
        field_dlog(base, base, order, curve.p, max_ops=4)


@pytest.mark.parametrize("bits", [16, 20])
def test_mov_recovers_the_key(bits):
    curve = toy_curve(bits, seed=11)
    k = random.Random(bits).randrange(1, curve.n)
    target = curve.mul(k, curve.g)
    result = mov(curve, curve.g, target, curve.n)
    assert result.k == k
    assert result.verified
    assert result.op_kind == "field"
    assert "F_p^2 multiplications" in str(result)


def test_mov_matches_baby_step_giant_step(small):
    """Two very different attacks, one answer."""
    curve, order, generator = small
    k = random.Random(41).randrange(1, order)
    target = curve.mul(k, generator)
    assert mov(curve, generator, target, order).k == bsgs(curve, generator, target, order).k == k


def test_mov_handles_the_identity_target(small):
    curve, order, generator = small
    result = mov(curve, generator, None, order)
    assert result.k == 0 and result.verified


def test_mov_refuses_an_ordinary_curve():
    with pytest.raises(ValueError, match="does not apply"):
        mov(SECP256K1, SECP256K1.g, SECP256K1.g, SECP256K1.n)


def test_solve_routes_to_mov_by_name(small):
    from ecdlp.attacks import solve

    curve, order, generator = small
    k = 4242
    result = solve(curve, generator, curve.mul(k, generator), order, method="mov")
    assert result.k == k and result.method == "mov"
