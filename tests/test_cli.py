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


@pytest.mark.parametrize(
    "argv",
    [
        ["mul", "--k", "twelve"],
        ["attack", "--curve", "toy-16", "--k", "0xZZ"],
        ["pair", "--curve", "toy-16", "--b", "1.5"],
    ],
)
def test_a_scalar_that_is_not_an_integer_is_an_error_message(argv):
    with pytest.raises(SystemExit, match="is not an integer"):
        main(argv)


def test_fixed_base_width_out_of_range_is_an_error_message():
    with pytest.raises(SystemExit, match="width must be"):
        main(["mul", "--k", "5", "--method", "fixed-base", "--width", "1"])


def test_attack_reduces_a_key_modulo_the_order(capsys):
    from ecdlp.curves import get

    order = get("toy-16").n
    assert order is not None
    assert main(["attack", "--curve", "toy-16", "--k", str(order + 7), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["k"] == payload["true_k"] == 7


def test_pair_refuses_a_composite_order():
    with pytest.raises(SystemExit, match="composite subgroup order"):
        main(["pair", "--curve", "smooth-20"])


def test_verify_rejects_zero_instances():
    with pytest.raises(SystemExit, match="at least 1"):
        main(["verify", "--instances", "0"])


def test_verify_and_bench_explain_a_missing_checkout(monkeypatch):
    from ecdlp import cli

    monkeypatch.setattr(cli, "__file__", "/nonexistent/site-packages/ecdlp/cli.py")
    for argv in (["verify"], ["bench", "--quick"]):
        with pytest.raises(SystemExit, match="source repository"):
            main(argv)


def test_verify_runs_in_process(capsys):
    assert main(["verify", "--instances", "2"]) == 0
    assert "all checks passed" in capsys.readouterr().out


def test_curves_command_json(capsys):
    assert main(["curves", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    by_name = {row["name"]: row for row in payload}
    assert by_name["secp256k1"]["field_bits"] == 256
    assert by_name["secp256k1"]["order_bits"] == 256
    assert by_name["P-256"]["field_bits"] == 256


def test_verify_command_json(capsys):
    assert main(["verify", "--instances", "1", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload == {"ok": True, "failures": []}


def test_bench_command_json(capsys, monkeypatch):
    from benchmarks import bench

    monkeypatch.setattr(
        bench,
        "collect_rows",
        lambda quick: {
            "scalar_multiplication": [
                {"curve": "secp256k1", "method": "wnaf", "operations": 301, "seconds": 0.001}
            ],
            "table_builds": [],
            "attacks": [],
            "pairings": [],
            "smooth_orders": [],
            "repeats": 3,
        },
    )
    assert bench.main(quick=True, json_output=True) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["scalar_multiplication"][0]["method"] == "wnaf"
    assert payload["repeats"] == 3
