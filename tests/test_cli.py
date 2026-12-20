"""Tests for the command line interface."""

import json

import pytest

from ecdlp.cli import main


def test_curves_command(capsys):
    assert main(["curves"]) == 0
    out = capsys.readouterr().out
    assert "secp256k1" in out and "toy-N" in out


def test_mul_command(capsys):
    assert main(["mul", "--curve", "secp256k1", "--k", "0x2"]) == 0
    out = capsys.readouterr().out
    assert "c6047f9441ed7d6d" in out
    assert "doublings" in out


def test_mul_command_json(capsys):
    assert main(["mul", "--curve", "P-256", "--k", "3", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["curve"] == "P-256"
    assert payload["ops"]["total"] > 0


def test_mul_rejects_a_point_off_the_curve():
    with pytest.raises(SystemExit):
        main(["mul", "--curve", "secp256k1", "--k", "2", "--point", "1", "2"])


def test_attack_command(capsys):
    assert main(["attack", "--curve", "toy-16", "--k", "4242"]) == 0
    out = capsys.readouterr().out
    assert "4242" in out and "verified" in out


def test_attack_refuses_a_256_bit_curve():
    """The refusal reaches the user as a message, not as a traceback."""
    with pytest.raises(SystemExit, match="will not attempt"):
        main(["attack", "--curve", "secp256k1", "--k", "1"])


def test_mul_with_glv(capsys):
    assert main(["mul", "--curve", "secp256k1", "--k", "0x1234", "--method", "glv"]) == 0
    assert "glv" in capsys.readouterr().out


def test_mul_with_glv_refuses_a_curve_without_an_endomorphism():
    with pytest.raises(SystemExit, match="a = 0"):
        main(["mul", "--curve", "P-256", "--k", "0x1234", "--method", "glv"])


def test_attack_with_mov(capsys):
    assert main(["attack", "--curve", "toy-16", "--k", "4242", "--method", "mov"]) == 0
    assert "mov" in capsys.readouterr().out


def test_attack_with_mov_refuses_an_ordinary_curve():
    with pytest.raises(SystemExit, match="does not apply"):
        main(["attack", "--curve", "secp256k1", "--k", "1", "--method", "mov"])


def test_pair_shows_bilinearity(capsys):
    assert main(["pair", "--curve", "toy-16", "--a", "3", "--b", "5"]) == 0
    assert "bilinear: yes" in capsys.readouterr().out


def test_pair_refuses_an_ordinary_curve():
    with pytest.raises(SystemExit, match="ordinary curve"):
        main(["pair", "--curve", "secp256k1"])
