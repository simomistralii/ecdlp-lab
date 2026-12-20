# Security policy

## What this project is

`ecdlp-lab` is a teaching and measurement repository. It implements elliptic curve
arithmetic and the classical attacks on the elliptic curve discrete logarithm problem,
and it measures them on curves small enough for an attack to finish. It holds no
secrets, stores no keys and talks to no network.

**It is not a cryptography library and must not be used to handle a real private key.**
The code is not constant time: Python integers are variable width, `%` and `**` take
data-dependent time, and the dictionary lookups in the attacks and the baby-step tables
leak access patterns. [docs/security.md](docs/security.md) sets this out in full. For real
elliptic curve cryptography in Python, use [`cryptography`](https://cryptography.io/),
which wraps OpenSSL, or libsodium.

## Supported versions

The latest release on `main` is the supported version. There is no long-term support
branch.

| Version | Supported |
| --- | --- |
| 0.2.x | yes |
| < 0.2 | no |

## Reporting a vulnerability

Please use GitHub's private reporting: open the repository's **Security** tab and choose
**Report a vulnerability**. That opens a private advisory visible only to the maintainers.
Use it rather than a public issue for anything that should not be read by everyone before
it is fixed. If that button is not shown, email **iamsimoka@gmail.com** with the subject
`[security] ecdlp-lab`.

What to include:

- what the problem is, in one or two sentences;
- the version or commit;
- the shortest script that shows it;
- what you expected instead.

The goal is an acknowledgement within 7 days and an assessment within 30. Fixes land on `main`
and are noted in [CHANGELOG.md](CHANGELOG.md). The [shared security policy](https://github.com/simomistralii/.github/blob/main/SECURITY.md)
says how advisories and disclosure are handled.

## What counts, and what does not

In scope:

- a correctness bug in the group law, the field arithmetic, the pairing or an attack,
  above all one that makes a wrong answer look verified;
- a point-validation gap that accepts a point not on the curve or in the wrong subgroup;
- an attack that reports a key it has not checked;
- anything in this repository that executes code from untrusted input.

Out of scope:

- "this code is not constant time". It is documented as not constant time, and every
  timing side channel in pure Python arithmetic follows from that.
- "this code is slow". It is a pure-Python lab, roughly a thousand times slower than a
  compiled implementation, and that is stated in the README.
- the deliberately weak toy curves. The supersingular curves in `ecdlp.curves` and the
  smooth-order ones exist to be broken; that is the demonstration, not a vulnerability.

## Claims about real keys

If you believe something here recovers a 256-bit private key, you are welcome to report
it, but bring the numbers. The best known generic attack on secp256k1 needs about 2^128
group operations, nothing in this repository changes that exponent, and the burden is on
the claim.
