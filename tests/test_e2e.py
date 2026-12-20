"""End-to-end tests: the workflows a user runs, from the shell, start to finish.

The rest of the suite calls functions. These run ``python -m ecdlp`` and the
``ecdlp`` console script as separate processes, from a directory outside the
repository, the way someone who installed the package would. They check what
a user sees: the exit code, the output, and that a mistake ends in a one-line
``error:`` message and never in a traceback.

They need the package to be importable without help from the current
directory, which ``pip install -e ".[dev]"`` (``make install``, and CI) does.
"""

from __future__ import annotations

import doctest
import hashlib
import importlib.util
import json
import os
import re
import runpy
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from ecdlp import P256, SECP256K1, OpCounter, decode, encode_compressed, get, mov
from ecdlp.scalar_mul import double_and_add

ROOT = Path(__file__).resolve().parents[1]
README = ROOT / "README.md"

# One fixed 256-bit scalar, the one the README's usage block uses.
K = 0x9F2B1C7D4E6A8B0C3D5E7F9012345678ABCDEF0123456789ABCDEF0123456789
TWO_G = (
    0xC6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5,
    0x1AE168FEA63DC339A3C58419466CEAEEF7F632653266D0E1236431A950CFE52A,
)


def _env(pythonpath: Path | None = None) -> dict[str, str]:
    env = {key: value for key, value in os.environ.items() if key != "PYTHONPATH"}
    if pythonpath is not None:
        env["PYTHONPATH"] = str(pythonpath)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


@pytest.fixture(scope="module")
def outside(tmp_path_factory) -> Path:
    """A working directory with no ecdlp-lab files in it."""
    directory = tmp_path_factory.mktemp("elsewhere")
    probe = subprocess.run(
        [sys.executable, "-c", "import ecdlp"],
        check=False,
        cwd=directory,
        env=_env(),
        capture_output=True,
        text=True,
    )
    if probe.returncode != 0:
        pytest.skip('ecdlp is not installed; run `pip install -e ".[dev]"` first')
    return directory


def ecdlp(
    *args: str, cwd: Path, pythonpath: Path | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "ecdlp", *args],
        check=False,
        cwd=cwd,
        env=_env(pythonpath),
        capture_output=True,
        text=True,
        timeout=120,
    )


def ecdlp_json(*args: str, cwd: Path) -> dict:
    result = ecdlp(*args, "--json", cwd=cwd)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


# Entry points ------------------------------------------------------------------


def test_python_dash_m_runs_from_any_directory(outside):
    result = ecdlp("curves", cwd=outside)
    assert result.returncode == 0, result.stderr
    assert "secp256k1" in result.stdout and "toy-N" in result.stdout


def test_console_script_matches_python_dash_m(outside):
    script = shutil.which("ecdlp", path=str(Path(sys.executable).parent))
    if script is None:
        pytest.skip("the ecdlp console script is not installed next to this interpreter")
    via_script = subprocess.run(
        [script, "mul", "--k", "0x2"],
        check=False,
        cwd=outside,
        env=_env(),
        capture_output=True,
        text=True,
    )
    via_module = ecdlp("mul", "--k", "0x2", cwd=outside)
    assert via_script.returncode == via_module.returncode == 0
    strip_timing = re.compile(r"wall clock: .*")
    assert strip_timing.sub("", via_script.stdout) == strip_timing.sub("", via_module.stdout)


def test_no_command_prints_usage_and_exits_2(outside):
    result = ecdlp(cwd=outside)
    assert result.returncode == 2
    assert "usage:" in result.stderr
    assert "Traceback" not in result.stderr


# Scalar multiplication: from the shell to a point you can check ------------------


def test_mul_reproduces_the_secp256k1_vector_and_its_encoding(outside):
    payload = ecdlp_json("mul", "--curve", "secp256k1", "--k", "0x2", cwd=outside)
    assert (payload["x"], payload["y"]) == TWO_G
    assert payload["ops"]["total"] == payload["ops"]["doubles"] + payload["ops"]["adds"]

    printed = ecdlp("mul", "--curve", "secp256k1", "--k", "2", "--compressed", cwd=outside)
    assert printed.returncode == 0, printed.stderr
    compressed = re.search(r"compressed SEC 1: ([0-9a-f]+)", printed.stdout)
    assert compressed is not None, printed.stdout
    encoded = bytes.fromhex(compressed.group(1))
    assert encoded == encode_compressed(SECP256K1, TWO_G)
    assert decode(SECP256K1, encoded) == TWO_G


@pytest.mark.parametrize(
    ("curve", "method"),
    [
        (SECP256K1, "double-and-add"),
        (SECP256K1, "ladder"),
        (SECP256K1, "wnaf"),
        (SECP256K1, "glv"),
        (SECP256K1, "fixed-base"),
        (P256, "double-and-add"),
        (P256, "ladder"),
        (P256, "wnaf"),
        (P256, "fixed-base"),
    ],
    ids=lambda value: value if isinstance(value, str) else value.name,
)
def test_every_method_agrees_from_the_shell(outside, curve, method):
    args = ["mul", "--curve", curve.name, "--k", hex(K), "--method", method]
    if method == "fixed-base":
        args += ["--width", "4"]
    payload = ecdlp_json(*args, cwd=outside)
    assert payload["method"] == method
    assert (payload["x"], payload["y"]) == double_and_add(curve, K, curve.g)


def test_mul_identity_and_negative_scalars(outside):
    zero = ecdlp_json("mul", "--k", "0", cwd=outside)
    assert zero["x"] is None and zero["y"] is None
    order = SECP256K1.n
    assert order is not None
    wrap = ecdlp_json("mul", "--k", str(order), cwd=outside)
    assert wrap["x"] is None
    minus = ecdlp_json("mul", "--k", "-5", cwd=outside)
    five = SECP256K1.mul(5, SECP256K1.g)
    assert five is not None
    assert (minus["x"], minus["y"]) == (five[0], SECP256K1.p - five[1])


def test_mul_with_an_explicit_base_point(outside):
    curve = get("toy-16")
    assert curve.g is not None
    x, y = curve.g
    payload = ecdlp_json(
        "mul", "--curve", "toy-16", "--k", "77", "--point", hex(x), str(y), cwd=outside
    )
    assert (payload["x"], payload["y"]) == curve.mul(77, curve.g)


# Attacks: hide a key, get it back, and check the answer ---------------------------


@pytest.mark.parametrize(
    ("curve", "method"),
    [
        ("toy-16", "auto"),
        ("toy-16", "brute-force"),
        ("toy-16", "bsgs"),
        ("toy-16", "pollard-rho"),
        ("toy-16", "kangaroo"),
        ("toy-16", "mov"),
        ("smooth-40", "pohlig-hellman"),
        ("smooth-40", "auto"),
    ],
)
def test_attack_recovers_a_chosen_key(outside, curve, method):
    payload = ecdlp_json("attack", "--curve", curve, "--k", "4242", "--method", method, cwd=outside)
    assert payload["k"] == payload["true_k"] == 4242
    assert payload["verified"] is True
    assert payload["ops"] > 0
    assert payload["op_kind"] == ("field" if method == "mov" else "group")


def test_attack_with_a_random_key_is_reproducible_by_seed(outside):
    first = ecdlp_json("attack", "--curve", "toy-20", "--seed", "7", cwd=outside)
    second = ecdlp_json("attack", "--curve", "toy-20", "--seed", "7", cwd=outside)
    assert first["true_k"] == second["true_k"]
    assert first["k"] == first["true_k"] and first["verified"]


def test_attack_with_a_key_larger_than_the_order_counts_as_success(outside):
    """k and k mod n are the same key: recovering the residue is a success."""
    curve = get("toy-16")
    assert curve.n is not None
    big = 1000 * curve.n + 4242
    result = ecdlp("attack", "--curve", "toy-16", "--k", str(big), "--json", cwd=outside)
    assert result.returncode == 0, result.stdout + result.stderr
    payload = json.loads(result.stdout)
    assert payload["true_k"] == payload["k"] == 4242


def test_pair_shows_bilinearity_end_to_end(outside):
    payload = ecdlp_json("pair", "--curve", "toy-20", "--a", "3", "--b", "0x10", cwd=outside)
    assert payload["a"] == 3 and payload["b"] == 16
    assert payload["bilinear"] is True
    assert payload["e_P_P"] != [1, 0]
    assert payload["field_mults"] > 0


# Failure paths: every mistake is one error line and a non-zero exit -----------------

BAD_INPUT = [
    (["mul", "--k", "notanumber"], "is not an integer"),
    (["mul", "--k", "0x"], "is not an integer"),
    (["attack", "--curve", "toy-16", "--k", "xyz"], "is not an integer"),
    (["pair", "--curve", "toy-16", "--a", "zz"], "is not an integer"),
    (["mul", "--k", "5", "--method", "fixed-base", "--width", "0"], "width must be"),
    (["mul", "--k", "5", "--method", "fixed-base", "--width", "99"], "width must be"),
    (["mul", "--curve", "nope", "--k", "2"], "unknown curve"),
    (["mul", "--curve", "toy-abc", "--k", "2"], "error:"),
    (["mul", "--curve", "toy-4", "--k", "2"], "at least"),
    (["mul", "--curve", "toy-16", "--k", "5", "--point", "1", "2"], "not on the curve"),
    (["mul", "--curve", "P-256", "--k", "5", "--method", "glv"], "a = 0"),
    (["mul", "--curve", "toy-16", "--k", "5", "--method", "glv"], "cube root"),
    (["attack", "--curve", "secp256k1", "--k", "1"], "will not attempt"),
    (["attack", "--curve", "toy-40", "--method", "brute-force"], "max_ops"),
    (["attack", "--curve", "secp256k1", "--k", "1", "--method", "mov"], "does not apply"),
    (["pair", "--curve", "secp256k1"], "ordinary curve"),
    (["pair", "--curve", "smooth-20"], "composite subgroup order"),
    (["verify", "--instances", "0"], "at least 1"),
]


@pytest.mark.parametrize(
    ("args", "message"), BAD_INPUT, ids=lambda v: " ".join(v) if isinstance(v, list) else None
)
def test_bad_input_ends_in_an_error_line_not_a_traceback(outside, args, message):
    result = ecdlp(*args, cwd=outside)
    assert result.returncode == 1, result.stdout
    assert "Traceback" not in result.stderr, result.stderr
    assert result.stderr.startswith("error:"), result.stderr
    assert message in result.stderr
    assert len(result.stderr.strip().splitlines()) <= 3


@pytest.mark.parametrize(
    "args",
    [
        ["mul"],
        ["mul", "--k", "1", "--method", "bogus"],
        ["attack", "--method", "index-calculus"],
        ["frobnicate"],
    ],
)
def test_argparse_rejections_exit_2_with_usage(outside, args):
    result = ecdlp(*args, cwd=outside)
    assert result.returncode == 2
    assert "usage:" in result.stderr and "Traceback" not in result.stderr


# The verifier and the benchmark generator, as a user runs them -----------------------


def test_verify_runs_from_outside_the_repository(outside):
    result = ecdlp("verify", "--instances", "3", cwd=outside)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "all checks passed" in result.stdout


def _snapshot(directory: Path) -> dict[str, str]:
    return {
        str(path.relative_to(directory)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(directory.rglob("*"))
        if path.is_file()
    }


def test_bench_regenerates_the_docs_of_the_checkout_it_belongs_to(tmp_path, outside):
    """Run `ecdlp bench --quick` on a copy, so the real docs/ are never touched."""
    checkout = tmp_path / "checkout"
    for part in ("ecdlp", "benchmarks", "docs"):
        shutil.copytree(ROOT / part, checkout / part, ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copy(ROOT / "pyproject.toml", checkout / "pyproject.toml")
    generated = checkout / "docs" / "benchmarks.md"
    generated.write_text(
        "# Benchmarks\n\nintro\n\n<!-- bench:start -->\nold\n<!-- bench:end -->\n\nfooter\n"
    )
    for chart in (checkout / "docs" / "assets").glob("*.svg"):
        chart.unlink()
    real_docs = _snapshot(ROOT / "docs")

    result = ecdlp("bench", "--quick", cwd=outside, pythonpath=checkout)

    assert result.returncode == 0, result.stdout + result.stderr
    assert "wrote docs/benchmarks.md" in result.stdout
    text = generated.read_text()
    assert text.startswith("# Benchmarks\n\nintro\n\n<!-- bench:start -->\n")
    assert text.endswith("<!-- bench:end -->\n\nfooter\n")
    assert "\nold\n" not in text and "secp256k1" in text
    for name in (
        "attack-cost-light.svg",
        "attack-cost-dark.svg",
        "hero-light.svg",
        "hero-dark.svg",
    ):
        chart = checkout / "docs" / "assets" / name
        assert chart.is_file() and chart.read_text().lstrip().startswith("<svg")
    assert _snapshot(ROOT / "docs") == real_docs, "bench wrote into the real repository"


@pytest.mark.parametrize("command", [["verify"], ["bench", "--quick"]])
def test_scripts_missing_from_an_installed_package_give_a_clear_error(tmp_path, outside, command):
    """A wheel ships ecdlp/ only. The commands that need benchmarks/ must say so."""
    wheel_like = tmp_path / "site"
    shutil.copytree(
        ROOT / "ecdlp", wheel_like / "ecdlp", ignore=shutil.ignore_patterns("__pycache__")
    )
    # Even with someone else's benchmarks/ beside it, nothing from it is run.
    (wheel_like / "benchmarks").mkdir()
    (wheel_like / "benchmarks" / f"{command[0]}.py").write_text("raise SystemExit('ran it')\n")
    result = ecdlp(*command, cwd=outside, pythonpath=wheel_like)
    assert result.returncode == 1
    assert "Traceback" not in result.stderr, result.stderr
    assert "source repository" in result.stderr


def _load_verify():
    spec = importlib.util.spec_from_file_location(
        "_verify_under_test", ROOT / "benchmarks" / "verify.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_verifier_fails_when_a_check_fails_and_recovers_after(monkeypatch, capsys):
    """A cross-check that cannot fail proves nothing, so make one fail on purpose."""
    verify = _load_verify()
    for name in ("check_methods", "check_attacks", "check_pairing", "check_encoding", "check_cli"):
        monkeypatch.setattr(verify, name, lambda *_: None)
    good = verify.GOLDEN["secp256k1"]
    monkeypatch.setitem(verify.GOLDEN, "secp256k1", [(1, 1, 2), *good])
    assert verify.main(instances=1) == 1
    out = capsys.readouterr().out
    assert "FAILED with 1 problem(s)" in out and "golden vector k=1" in out

    monkeypatch.setitem(verify.GOLDEN, "secp256k1", good)
    assert verify.main(instances=1) == 0, "the earlier failure leaked into this run"
    assert "all checks passed" in capsys.readouterr().out


# The documented examples -------------------------------------------------------------


def _fenced(language: str) -> list[str]:
    return re.findall(rf"```{language}\n(.*?)```", README.read_text(), flags=re.DOTALL)


def test_readme_doctest_snippets_hold():
    snippet = next(block for block in _fenced("python") if "supports_glv(SECP256K1)" in block)
    test = doctest.DocTestParser().get_doctest(snippet, {}, "README", str(README), 0)
    runner = doctest.DocTestRunner(optionflags=doctest.NORMALIZE_WHITESPACE)
    runner.run(test)
    assert runner.failures == 0 and runner.tries == 2


def test_readme_mov_refusal_is_what_the_library_says():
    block = next(block for block in _fenced("python") if "mov(SECP256K1" in block)
    documented = " ".join(block.split("ValueError: ", 1)[1].split()).removesuffix("...").strip()
    assert SECP256K1.g is not None and SECP256K1.n is not None
    with pytest.raises(ValueError) as error:
        mov(SECP256K1, SECP256K1.g, SECP256K1.g, SECP256K1.n)
    assert str(error.value).startswith(documented)


def test_readme_usage_block_runs_and_its_operation_counts_are_right(tmp_path, capsys):
    block = next(block for block in _fenced("python") if "FixedBaseTable(SECP256K1" in block)
    script = tmp_path / "readme_usage.py"
    script.write_text(block)
    runpy.run_path(str(script), run_name="__main__")
    out = capsys.readouterr().out
    assert out.count("verified") == 2 and "k = 987654" in out

    claimed = [int(n) for n in re.findall(r"# (?:Q = k \* P, )?(\d+) (?:group )?operations", block)]
    assert SECP256K1.g is not None
    measured = []
    for method in ("wnaf", "glv"):
        counter = OpCounter()
        SECP256K1.mul(K, SECP256K1.g, method=method, counter=counter)
        measured.append(counter.total)
    counter = OpCounter()
    from ecdlp import FixedBaseTable

    FixedBaseTable(SECP256K1, SECP256K1.g, width=8).mul(K, counter=counter)
    measured.append(counter.total)
    assert claimed == measured


def test_readme_command_line_block_runs(outside):
    block = next(block for block in _fenced("bash") if "python -m ecdlp curves" in block)
    commands = [line.split("#", 1)[0].split() for line in block.splitlines() if line.strip()]
    assert len(commands) >= 6
    for command in commands:
        assert command[:3] == ["python", "-m", "ecdlp"], command
        if command[3] == "bench":
            continue  # it rewrites docs/: covered on a copy above
        result = ecdlp(*command[3:], cwd=outside)
        assert result.returncode == 0, f"{' '.join(command)}\n{result.stdout}{result.stderr}"
        assert result.stdout.strip()
