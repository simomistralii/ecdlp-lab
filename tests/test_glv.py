"""Tests for the GLV endomorphism.

The endomorphism has to be the real one (phi(P) = lambda*P for every point),
the decomposition has to be both correct and short, and the resulting scalar
multiplication has to agree with every other method while doing about half the
doublings.
"""

import random

import pytest

from ecdlp.curves import P256, SECP256K1, toy_curve
from ecdlp.field import isqrt
from ecdlp.glv import (
    NoEndomorphism,
    endomorphism,
    get_endomorphism,
    glv_mul,
    supports_glv,
)
from ecdlp.scalar_mul import OpCounter, double_and_add, wnaf_mul


@pytest.fixture(scope="module")
def endo():
    return get_endomorphism(SECP256K1)


def test_lambda_is_a_primitive_cube_root_of_unity(endo):
    assert pow(endo.lam, 3, SECP256K1.n) == 1
    assert endo.lam != 1


def test_beta_is_a_primitive_cube_root_of_unity(endo):
    assert pow(endo.beta, 3, SECP256K1.p) == 1
    assert endo.beta != 1


def test_phi_acts_as_multiplication_by_lambda(endo):
    rng = random.Random(7)
    for _ in range(5):
        point = SECP256K1.mul(rng.randrange(1, SECP256K1.n), SECP256K1.g)
        assert endo.apply(SECP256K1, point) == SECP256K1.mul(
            endo.lam, point, method="double-and-add"
        )


def test_phi_of_infinity_is_infinity(endo):
    assert endo.apply(SECP256K1, None) is None


def test_the_basis_spans_the_decomposition_lattice(endo):
    (a1, b1), (a2, b2) = endo.basis
    assert (a1 + b1 * endo.lam) % SECP256K1.n == 0
    assert (a2 + b2 * endo.lam) % SECP256K1.n == 0
    assert abs(a1 * b2 - a2 * b1) == SECP256K1.n


def test_decomposition_is_correct_and_short(endo):
    """k1 + k2*lambda must be k, and both halves must be about sqrt(n)."""
    rng = random.Random(11)
    bound = 2 * isqrt(SECP256K1.n)
    for _ in range(50):
        k = rng.randrange(1, SECP256K1.n)
        k1, k2 = endo.decompose(k, SECP256K1.n)
        assert (k1 + k2 * endo.lam - k) % SECP256K1.n == 0
        assert abs(k1) <= bound
        assert abs(k2) <= bound


def test_glv_agrees_with_the_other_methods():
    rng = random.Random(13)
    order = SECP256K1.n
    scalars = [1, 2, 3, order - 1, order, order + 1]
    scalars += [rng.randrange(1, order) for _ in range(12)]
    for k in scalars:
        expected = double_and_add(SECP256K1, k % order, SECP256K1.g)
        assert glv_mul(SECP256K1, k, SECP256K1.g) == expected
        assert SECP256K1.mul(k, SECP256K1.g, method="glv") == expected


def test_glv_handles_zero_and_infinity():
    assert glv_mul(SECP256K1, 0, SECP256K1.g) is None
    assert glv_mul(SECP256K1, 5, None) is None


def test_glv_works_on_a_point_that_is_not_the_generator():
    point = SECP256K1.mul(999_983, SECP256K1.g)
    k = 0xDEADBEEFCAFE1234
    assert glv_mul(SECP256K1, k, point) == double_and_add(SECP256K1, k, point)


def test_glv_halves_the_doublings():
    """The whole point of GLV: the doubling count follows half the key length."""
    k = random.Random(17).randrange(1, SECP256K1.n)
    glv_counter = OpCounter()
    glv_mul(SECP256K1, k, SECP256K1.g, counter=glv_counter)
    wnaf_counter = OpCounter()
    wnaf_mul(SECP256K1, k, SECP256K1.g, counter=wnaf_counter)
    assert glv_counter.doubles <= wnaf_counter.doubles // 2 + 2
    assert glv_counter.total < wnaf_counter.total


def test_curves_without_an_endomorphism_are_refused():
    # P-256 has a != 0, so x -> beta*x does not preserve the curve equation.
    with pytest.raises(NoEndomorphism):
        endomorphism(P256)
    assert not supports_glv(P256)
    # The toy curves have p = 2 (mod 3), so F_p holds no cube root of unity.
    small = toy_curve(16, seed=1)
    with pytest.raises(NoEndomorphism):
        endomorphism(small)
    assert not supports_glv(small)


def test_secp256k1_supports_glv():
    assert supports_glv(SECP256K1)
