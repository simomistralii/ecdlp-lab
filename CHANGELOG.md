# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [semantic versioning](https://semver.org/).

## [0.4.0] - 2026-12-21

### Added

- `--json` output for `ecdlp curves`, `ecdlp bench` and `ecdlp verify`, so their results can be consumed by scripts instead of parsed from text. Contributed by @codewithshreyasshetty in #6.
- End-to-end tests (`tests/test_e2e.py`) that run `python -m ecdlp` and the `ecdlp` console script as separate processes from outside the repository: every multiplication method, every attack, the pairing, the verifier, the benchmark generator (on a copy, so the real `docs/` are never touched), every documented README example, and a table of bad inputs that must end in one `error:` line rather than a traceback. CI now also installs the built wheel in a clean environment and runs the CLI from it.

### Fixed

- `ecdlp verify` and `ecdlp bench` crashed with `ModuleNotFoundError` unless they were run from the repository root, and always in an installed wheel. They now load `benchmarks/` from the checkout the package lives in, from any directory, and say plainly that they need a clone when it is not there.
- A scalar that is not an integer (`--k twelve`) and a `--width` outside 2 to 16 ended in a traceback; both are now error messages.
- `ecdlp attack --k` with a key at or above the subgroup order reported a failure, exit code 1, after recovering the right key: the key is now taken modulo the order, which is the only key an attack can return.
- `ecdlp pair` on a `smooth-N` curve failed with an obscure Miller-loop message; it now says that the pairing needs a prime subgroup order.
- `benchmarks/verify.py` kept failures from an earlier `main()` call in the same process. It now starts each run clean.
- The README usage block said 301 and 168 group operations for its scalar; the counts for that scalar are 294 and 170, and a test now checks them.

## [0.3.0] - 2026-12-20

### Added

- `ecdlp estimate`: the cost of the best known attack on a curve, computed from its parameters, with the arithmetic shown instead of a bare number. Pohlig-Hellman reduction to the largest prime factor of the order, Pollard's rho and baby-step giant-step priced in that subgroup, a Hasse consistency check on the parameters, the anomalous case (`#E = p`, linear time), and the embedding degree that decides whether the MOV reduction applies.
- Verdicts `fine`, `weak`, `broken` and `unknown`, with the reasons printed and the caveat printed beside every number: this is the best known attack, not the best possible attack. Exit code 0 for `fine` and `weak`, 1 for `broken` and `unknown`.
- `unknown` is a real answer: a curve with no recorded order in a field too large to count here, an order that cannot be factored, or parameters that fail Hasse's bound comes back as unknown rather than as a number resting on a guess.
- `ecdlp.estimate` module: `estimate`, `estimate_params`, `count_points`, `factor_partial`, `embedding_degree`, `pollard_rho_ops`, and the `Estimate` and `Check` types.
- `ecdlp estimate --all`, one row per named curve.
- `docs/estimate.md`, the design note the command was built from, including what it deliberately does not model.

### Changed

- `benchmarks/verify.py` cross-checks the estimate against the known answers: 128 bits for secp256k1 and P-256, `broken` for the toy and smooth curves, `unknown` for a curve with no order, and the caveat present in both the report and its JSON form.

### Note

PyPI's 0.2.0 predates the GLV and pairing work in this file. 0.3.0 is the first release where the package and this changelog agree, and it is a superset of both.

## [0.2.0] - 2026-12-20

### Added

- **GLV endomorphism** (`ecdlp.glv`, method `"glv"`). On a curve with `a = 0` and a cube root of unity in the field, `phi(x, y) = (beta*x, y)` acts as multiplication by a scalar, so the key splits into two half-length halves that share one doubling chain. On secp256k1 that is 168 group operations against 301 for the windowed NAF. The lattice basis is computed from `n` and `lambda` by the extended Euclidean algorithm and exact Gauss reduction, not hardcoded, and curves without the endomorphism are refused with a reason.
- **Bilinear pairings** (`ecdlp.pairing`): arithmetic in `F_p^2 = F_p[u]/(u^2 + 3)`, the distortion map, Miller's algorithm with separate numerator and denominator accumulation, and the reduced Tate pairing on the supersingular toy curves. Tested for bilinearity and non-degeneracy directly.
- **The MOV reduction** (`ecdlp.attacks.mov`, attack `"mov"`): carries a curve discrete logarithm into `F_p^2` with a pairing and solves it there. About 4.5x faster than baby-step giant-step at 32 bits on the toy curves, with the limits of that claim documented: the field step is still generic, so the exponent does not change. Ordinary curves such as secp256k1 and P-256 are refused, because their embedding degree is about the size of `n`.
- `python -m ecdlp pair`, which shows that the pairing is bilinear on a curve where one exists.
- Generated SVG charts (`ecdlp.chart`): the README banner and the attack-cost chart, both written by `benchmarks/bench.py` in light and dark versions, so every picture in the repository comes from the same run as the tables.
- `AttackResult.op_kind`, which says whether `ops` counts curve group operations or field multiplications, so the two are never compared one for one.
- Repository infrastructure: `SECURITY.md`, `CITATION.cff`, a `Makefile` whose targets are exactly what CI runs, a devcontainer, Dependabot, a CodeQL workflow, a strict MkDocs documentation build, and a release workflow using PyPI trusted publishing.

### Changed

- `benchmarks/verify.py` now also cross-checks GLV against the other multiplication methods, runs the MOV reduction, and asserts that the pairing is bilinear and non-degenerate. The CLI checks cover the new commands.
- `docs/algorithms.md` and `docs/security.md` cover GLV and the pairing, including what the measured MOV speedup does and does not mean.
- The CLI now reports a refused attack or an unsupported multiplication method as a message rather than a traceback, which changes `python -m ecdlp attack --curve secp256k1` from raising `ValueError` to exiting with a reason.
- `benchmarks/bench.py` takes its date from `datetime.now(tz=timezone.utc)`, which current ruff requires.

## [0.1.0] - 2026-12-18

First release.

### Added

- Short Weierstrass curves over a prime field: affine group law, point validation, exact point order, SEC 1 compressed and uncompressed encoding.
- Four scalar multiplication methods: `double-and-add`, Montgomery `ladder`, windowed NAF, and a precomputed `fixed-base` table, all in Jacobian coordinates with operation counters.
- Named curves secp256k1 and P-256, with parameters checked against OpenSSL in the tests, plus generated toy curves with a known prime-order subgroup and generated smooth-order curves.
- Five attacks: brute force, baby-step giant-step, Pollard's rho with Brent's cycle detection, Pollard's kangaroo, and Pohlig-Hellman with CRT. Every recovered key is verified before it is reported.
- `python -m ecdlp` with `curves`, `mul`, `attack`, `bench` and `verify` commands.
- `benchmarks/bench.py`, which regenerates `docs/benchmarks.md`, and `benchmarks/verify.py`, a cross-check that CI runs.
- Docs: `docs/algorithms.md`, `docs/benchmarks.md`, `docs/security.md`.
- CI on Python 3.10 to 3.13 with ruff, mypy, pytest with coverage, the verifier, the benchmark and a package build.
