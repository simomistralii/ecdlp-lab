# What this lab does and does not say about security

## The claim, stated exactly

A curve whose subgroup has prime order n gives about log2(sqrt(n)) = (bits of n)/2 bits of security against the best generic attack. For secp256k1 and P-256, n has 256 bits, so the security level is about 128 bits. That is a statement about the *best known generic attack*, and it is what the arithmetic in [docs/benchmarks.md](benchmarks.md) shows.

This repository does not add anything to that number, and nothing in it recovers a 256-bit key. It measures the attacks at 16 to 32 bits, where they finish, and shows the cost doubling with every 2 bits of key size.

## The arithmetic

sqrt(2^256) = 2^128 = 3.4e38 group operations. At a million operations per second that is 1.1e25 years. At a billion operations per second on each of a million machines it is still 1.1e13 years, about a thousand times the age of the universe. No implementation trick changes the exponent, which is why the answer is no rather than "not yet with this code".

Pollard's rho parallelises well: a van Oorschot-Wiener parallel collision search gains about a factor of m from m machines, not m^2. That linear gain is already in the paragraph above and it does not help.

The GLV endomorphism in `ecdlp.glv` speeds up the *attacker* too, by the same square-root factor it gives the defender: a rho walk can be made to search equivalence classes under phi, which gains a factor of sqrt(3) on secp256k1. That moves 2^128 to about 2^127.2. It is a real effect, it is known, and it is why nobody chooses curve parameters by counting on constants.

## This code is not constant time

Real elliptic curve code has to hide the key from timing, cache and power measurements. This code does not try:

- Python integers have variable width, and `%`, `*` and `**` take data-dependent time.
- `bin(k)` and the loop over its digits leak the bit length of k.
- Dictionary lookups, used in the attacks and the baby-step tables, leak access patterns.
- The Montgomery ladder keeps the *sequence* of operations independent of k, which is the right shape, but the operations themselves are not constant time.

That is fine here, because the keys in this lab are deliberately tiny and public. It is not fine for anything that protects a real secret. If you need real elliptic curve cryptography in Python, use `cryptography`, which wraps OpenSSL, or libsodium; both have had far more scrutiny than a lab repo.

## What would actually break a real key

The mathematics is the part that holds. Real failures are almost always implementation failures, and they are worth knowing because they are what a security review looks for:

- **Low entropy in key generation.** A key derived from a weak random source is found by search, not by cryptanalysis. The most common real-world break.
- **Nonce reuse in ECDSA.** Signing two different messages with the same nonce reveals the private key with simple algebra: k = (z1 - z2)/(s1 - s2). No discrete log needed.
- **Weak curve parameters.** Smooth group order (Pohlig-Hellman, as the README demonstrates), anomalous curves (#E = p, which has a linear-time attack), or a low embedding degree (MOV, which this lab now implements on its supersingular toy curves). This is why you do not invent your own curve: a curve can be exactly the right size and still be the wrong curve, and the toy curves here are the demonstration. Standard curves are published with an embedding-degree check for this reason, and secp256k1 and P-256 pass it with an embedding degree of roughly the size of n.
- **Invalid curve and small-subgroup attacks.** An implementation that does not check a received point is on the curve, or does not clear the cofactor, can be pushed into a small subgroup. `ecdlp` validates points on construction and on decoding, and the toy curves record their cofactor, but nothing here implements a protocol that could be attacked this way.
- **Fault attacks.** Inducing an error during a multiplication and comparing correct and faulty outputs can reveal the key. Out of scope here.

## What the pairing code does and does not mean

`ecdlp.pairing` builds a working bilinear pairing and `ecdlp.attacks.mov` uses it to recover keys. Two limits are worth stating exactly:

- **It only applies to curves with a small embedding degree.** The toy curves here are supersingular with embedding degree 2, which is the easiest possible case and is deliberately chosen to make the reduction measurable. An ordinary curve such as secp256k1 or P-256 has an embedding degree of roughly the size of n, so the "reduced" problem lives in a field with about 2^65536 elements. `supports_pairing` returns False for both, and `mov` refuses them with a reason rather than running.
- **The field step implemented here is generic.** After the reduction, this lab solves the field discrete logarithm with baby-step giant-step, which is still sqrt(n). The measured gain is therefore a change of constant, a few times faster per operation, not a change of exponent. The real danger of a low embedding degree is index calculus in the field, which is sub-exponential; that is not implemented, so no number produced by this repository should be read as the cost of a real MOV attack.

## Reporting a security problem

This is a teaching repository with no secrets in it. If you find a correctness bug, open an issue. If you believe something here can recover a real private key, open an issue too, but bring the numbers: the claim would be extraordinary and the burden is on the claim. The repository's [security policy](https://github.com/simomistralii/ecdlp-lab/blob/main/SECURITY.md) has the reporting process and what counts as in scope.
