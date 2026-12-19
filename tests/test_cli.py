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
    with pytest.raises(ValueError):
        main(["attack", "--curve", "secp256k1", "--k", "1"])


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
    import benchmarks.bench as bench

    monkeypatch.setattr(
        bench,
        "collect_rows",
        lambda quick: {
            "scalar_multiplication": [
                {"curve": "secp256k1", "method": "wnaf", "operations": 301, "seconds": 0.001}
            ],
            "table_builds": [],
            "attacks": [],
            "smooth_orders": [],
            "repeats": 3,
        },
    )
    assert main(["bench", "--quick", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["scalar_multiplication"][0]["method"] == "wnaf"
    assert payload["repeats"] == 3
