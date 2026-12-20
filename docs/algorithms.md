# How the algorithms work

## The curve and its group

A short Weierstrass curve over a prime field F_p is the set of points

    y^2 = x^3 + a*x + b  (mod p),  plus the point at infinity O

with 4a^3 + 27b^2 != 0 mod p, so the curve has no repeated root and is not singular. The points form an abelian group under the chord-and-tangent law:

- **Identity:** P + O = P.
- **Inverse:** -(x, y) = (x, -y), so P + (-P) = O.
- **Addition:** for P != ±Q, the line through P and Q meets the curve at a third point R, and P + Q = -R. The slope is (y2 - y1)/(x2 - x1).
- **Doubling:** the tangent at P does the same job, with slope (3x^2 + a)/(2y).

Every affine addition needs one modular inversion, which is the expensive part. `ecdlp.curve.Curve` keeps points affine because that is the clearest form to read and to test. Scalar multiplication switches to Jacobian coordinates (X, Y, Z) with x = X/Z^2 and y = Y/Z^3, where doubling and addition need no inversion at all and one inversion at the end converts back. That is why a 256-bit multiplication costs about 1.7 ms here instead of about 100 ms.

## Scalar multiplication

Five methods, all computing the same k * P:

**Double-and-add** reads the bits of k from the top. Each bit costs one doubling, each set bit one addition. For a 256-bit k that is 255 doublings and about 128 additions, roughly 384 group operations, which is what the benchmark measures (389 for the k it uses).

**Montgomery ladder** keeps two points, R0 = m*P and R1 = (m+1)*P, and for each bit does one addition and one doubling whichever the bit is:

    bit 0:  R1 = R0 + R1,  R0 = 2*R0
    bit 1:  R0 = R0 + R1,  R1 = 2*R1

The operation sequence is the same for every k, which is why real implementations use it against timing attacks. It costs 2 operations per bit instead of about 1.5, so it is slower: 510 operations here. **The control flow is data-independent; the timing is not.** Python integers and dict lookups leak, so this is not a side-channel-safe implementation, only a data-independent-shaped one.

**Windowed NAF (wnaf)** writes k in signed digits of odd magnitude below 2^(w-1), so fewer digits are non-zero (about 1/(w+1) instead of 1/2), and precomputes the odd multiples P, 3P, 5P, ... . With w = 5 the main loop drops to 301 operations here against 389 for the binary method. The catch is the precomputation, rebuilt on every call in this implementation, so a single multiplication gains little.

**GLV** uses an endomorphism of the curve to halve the number of bits. On `y^2 = x^3 + b` over a field with p = 1 (mod 3) there is a cube root of unity beta in F_p, and

    phi(x, y) = (beta*x, y)

is a point of the curve again, because (beta*x)^3 = x^3. On the prime-order subgroup that map acts as multiplication by a scalar lambda with lambda^3 = 1 (mod n): one field multiplication does the work of a full scalar multiplication. Gallant, Lambert and Vanstone turned that into a speedup by writing

    k = k1 + k2*lambda  (mod n),  with k1 and k2 about half as long as k

and computing k1*P + k2*phi(P) with one shared doubling chain. Half the bits means half the doublings: 128 doublings and about 45 additions on secp256k1, against 301 operations for the plain windowed NAF, which is the biggest win available without fixing the base point.

The short (k1, k2) comes from a reduced basis of the lattice

    L = {(a, b) in Z^2 : a + b*lambda = 0 (mod n)}

whose determinant is n, so its shortest vectors have norm about sqrt(n) and Babai rounding leaves a remainder of about sqrt(n) - that is, half the bits. `ecdlp.glv` computes that basis from n and lambda with the extended Euclidean algorithm followed by exact Gauss reduction, rather than hardcoding the published secp256k1 constants, so it works for any curve with the endomorphism. secp256k1 was chosen with a = 0 partly for this reason; P-256 has a != 0 and gets nothing.

**Fixed-base** is for the case that matters in practice: the base point is fixed, as it is when multiplying by the standard generator. It precomputes d * 2^(wi) * P for every digit d and block i, then a multiplication is one addition per non-zero digit and **no doublings at all**: 31 operations here, five times faster than the binary method. The table costs 0.08 s and 8,160 points and pays for itself after about 55 multiplications.

## The discrete logarithm problem

Given P of order n and Q = k*P, find k. No known algorithm beats about sqrt(n) group operations on a general curve. Every attack here is *generic*: it uses only the group operation, so it works in any group and its cost depends only on n.

**Brute force** tries k = 1, 2, 3, ... and costs up to n operations. The baseline, and the only attack that is trivially correct.

**Baby-step giant-step (BSGS)** writes k = i*m + j with m = ceil(sqrt(n)). It stores j*P for j < m in a table (baby steps), then walks Q - i*(m*P) for i < m (giant steps) until it hits the table. Cost: about 2*sqrt(n) operations and sqrt(n) memory.

**Pollard's rho** walks the group with a pseudo-random step function, keeping each visited point in the form a*P + b*Q. When two walks collide, a*P + b*Q = a'*P + b'*Q gives k = (a - a')/(b' - b) mod n. Brent's cycle detection finds the collision in O(1) memory in about sqrt(pi*n/2) steps; this implementation restarts with a new walk if a collision is degenerate.

**Pollard's kangaroo** is for a known interval, here [0, n). A tame kangaroo starts at a known multiple of P, a wild one at Q, and both jump by a fixed set of sizes whose mean is about sqrt(n)/2, so their paths cross after about 2*sqrt(n) jumps. This implementation keeps a table of visited points, which costs sqrt(n) memory; the memory-free variant uses distinguished points.

**Pohlig-Hellman** factors n into prime powers, solves the discrete log in each prime-power subgroup by BSGS, and combines the answers with the Chinese remainder theorem. Its cost is set by the *largest prime factor*, not by n. On a curve with a 100-bit smooth order it finishes in 198 group operations, which is the demonstration in the README.

## Pairings, and the one attack here that is not generic

A pairing is a map e: E[n] x E[n] -> mu_n inside F_(p^k)* that is bilinear:

    e(aP, bQ) = e(P, Q)^(a*b)

Bilinearity is why pairings carry modern cryptography - identity-based encryption, BLS signatures, most zero-knowledge proof systems - and it is also why a pairing is an attack. With Q = k*P,

    e(P, Q) = e(P, k*P) = e(P, P)^k

so a curve discrete logarithm becomes a discrete logarithm in a finite field. That is the **MOV reduction** (Menezes, Okamoto, Vanstone).

The reduction is only useful when the *embedding degree* k - the smallest k with n dividing p^k - 1 - is small, because the pairing lives in F_(p^k). A supersingular curve over a prime field has k = 2, the smallest possible. The toy curves here are built as `y^2 = x^3 + b` with p = 2 (mod 3), which is exactly that case, so they have a computable pairing and the reduction applies. secp256k1 and P-256 are ordinary, with an embedding degree of roughly the size of n itself: their "reduced" problem would live in a field of about 2^65536 elements, which is worse than the curve, so the reduction is worthless against them. Checking that is part of choosing a standard curve.

`ecdlp.pairing` builds the pieces:

- **The field.** F_p^2 = F_p[u]/(u^2 + 3). That polynomial is irreducible exactly when -3 is not a square mod p, which by quadratic reciprocity is exactly p = 2 (mod 3) - the same condition that makes the curve supersingular.
- **The distortion map.** beta = (-1 + u)/2 is a primitive cube root of unity in F_p^2, so phi(x, y) = (beta*x, y) sends a point of E(F_p) to a point of E(F_p^2) outside the base-field subgroup. Without it, pairing a cyclic subgroup with itself gives 1 every time and says nothing.
- **Miller's algorithm.** The function f_{n,P} with divisor n(P) - (nP) - (n-1)(O) is built in log2(n) steps by the same double-and-add pattern as scalar multiplication, multiplying in the line through each intermediate point. Numerator and denominator accumulate separately, so the whole loop costs one inversion.
- **The reduced Tate pairing.** The Miller value raised to (p^2 - 1)/n, which lands it in the subgroup of exact order n and makes it independent of the choices inside the loop.

What `ecdlp.attacks.mov` then does in the field is baby-step giant-step, which is generic and costs sqrt(n) all over again. So the measured win is a change of *constant*, not of exponent: a multiplication in F_p^2 is three multiplications in F_p and no inversion, while an affine curve addition needs an inversion, so the field step is several times cheaper per operation. The asymptotic break is index calculus in the field, which is sub-exponential and has no analogue on the curve; it is not implemented here, and [docs/security.md](security.md) says so plainly.

## Why the cost is sqrt(n)

Shoup's generic group bound says any algorithm that only uses the group operation needs Omega(sqrt(q)) operations to solve the discrete log in a group of prime order q. That is why the security exponent halves: a 256-bit curve gives about 128 bits of security, and 128 bits of work is out of reach. The measured tables are that bound with a small constant in front.

## What is not implemented

- Index calculus in F_p^2, which is what would make the MOV reduction an asymptotic break rather than a change of constant. The reduction itself is implemented; the sub-exponential field solver is not.
- Frey-Ruck (the Tate-pairing sibling of MOV), the SSSA/Smart attack on anomalous curves where #E = p, GHS for genus-2 curves, summation polynomials.
- Edwards and Montgomery curve forms, which have faster and more uniform addition formulas.
- GLV on curves other than the beta endomorphism family: no GLS, and no two-dimensional decomposition over an extension field.
- Parallel Pollard rho with distinguished points, which is how the attack is actually run at scale.
