# Contributing

Thanks for helping improve ecdlp-lab. Changes that make the arithmetic, the explanations, the tests or the benchmarks clearer and more correct are welcome.

## Run the checks

Use Python 3.10 or newer. Install the development tools, then run the same checks GitHub Actions runs:

```bash
pip install -e ".[dev]"      # or: make install
ruff check ecdlp tests benchmarks examples
ruff format --check ecdlp tests benchmarks examples
mypy ecdlp
pytest -q --cov=ecdlp --cov-report=term-missing
python benchmarks/verify.py --instances 50
python benchmarks/bench.py --quick
python -m build
python -m twine check dist/*
```

`make all` runs the lint, type, test and verifier steps in one command, and `make bench`
regenerates the benchmarks and the README charts. CI runs the same steps on Python 3.10,
3.11, 3.12 and 3.13, and adds CodeQL and a strict documentation build. The workflows are
in `.github/workflows/`. A devcontainer is included, so "Open in a codespace" gives a
working checkout with the tools installed.

To build the documentation site locally:

```bash
pip install -e ".[docs]"
mkdocs serve
```

## What a good change looks like

- **Correctness first.** Every public function has a test that would fail if it were wrong. New scalar multiplication methods must agree with `double_and_add` on random scalars for secp256k1, P-256 and a toy curve; `benchmarks/verify.py` enforces this.
- **Every attack must verify its answer.** Recompute k*P and compare. An attack that returns an unchecked key is a bug even if it is usually right.
- **Numbers, not adjectives.** If a change claims a speedup, include the group operation counts and the timings from `python benchmarks/bench.py`, and say what machine.
- **No overclaiming.** This lab does not break real keys and does not claim to. A change that suggests otherwise, or that reports a break without a verified key, will not be merged.
- **Generated files stay generated.** `docs/benchmarks.md` is written by `benchmarks/bench.py`; change the script, not the markdown.

## Report a bug

A useful issue has a clear problem statement, the command or snippet that reproduces it, what you expected, what happened, and your Python version and operating system. If two algorithms disagree, say which ones and include the curve and the scalar.

## Code style

Type annotations on public functions, short docstrings that say what the function does and what it costs, four-space indentation, Python 3.10 compatible. Ruff and mypy run in CI, and the pre-commit hooks in `.pre-commit-config.yaml` run them on each commit.

## Good first issues

The issue tracker labels them `good first issue`. They are scoped to one file and come
with the test that should pass when they are done: secp384r1 parameters, Edwards and
Montgomery curve forms, the SSSA attack on anomalous curves where #E = p, Frey-Ruck as
the Tate-pairing sibling of MOV, parallel Pollard rho with distinguished points, and a
notebook version of the examples.

Two that are done and can be read as worked examples: the GLV endomorphism in
`ecdlp/glv.py`, and the pairing and MOV reduction in `ecdlp/pairing.py`.

## License

By contributing, you agree that your contributions are licensed under the MIT License that covers this project. See [LICENSE](LICENSE).
