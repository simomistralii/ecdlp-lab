<!-- bench:start -->
# Benchmarks

Generated on 2026-12-20 by `python benchmarks/bench.py`. This file is written by that script; do not edit it by hand.

Machine: Linux-6.18.44-fc-v3140-x86_64-with-glibc2.39, x86_64, Python 3.13.18. Each timing is the median of 7 runs on this machine, measured with `time.perf_counter()`. Group operation counts are deterministic and compare across machines; the seconds will not.

## Scalar multiplication

| Curve | Method | Group operations | Median time | Multiplications per second |
| --- | --- | ---: | ---: | ---: |
| secp256k1 | double-and-add | 389 | 2577.6 us | 388 |
| secp256k1 | ladder | 510 | 3961.7 us | 252 |
| secp256k1 | wnaf | 301 | 1561.6 us | 640 |
| secp256k1 | glv | 168 | 1141.3 us | 876 |
| secp256k1 | fixed-base (table w=8) | 32 | 191.0 us | 5,237 |
| P-256 | double-and-add | 372 | 2021.9 us | 495 |
| P-256 | ladder | 512 | 3332.0 us | 300 |
| P-256 | wnaf | 302 | 1736.6 us | 576 |
| P-256 | fixed-base (table w=8) | 32 | 190.0 us | 5,262 |

The fixed-base row is the fair comparison for a signature or a key derivation, where the base point is fixed and the table is built once. Building that table is not free:

| Curve | Table entries | Group operations to build | Build time |
| --- | ---: | ---: | ---: |
| secp256k1 | 8,160 | 8,416 | 0.09 s |
| P-256 | 8,160 | 8,416 | 0.09 s |

So the table pays for itself after roughly 59 multiplications with the same base point on secp256k1, and it is worth it whenever a program multiplies by the same generator many times. The `wnaf` row rebuilds its smaller table on every call, which is why it is not much faster than the binary method here.

## Attacks, measured

| Order bits | Attack | Group operations | Seconds | sqrt(n) for comparison |
| ---: | --- | ---: | ---: | ---: |
| 16 | baby-step giant-step | 279 | 0.001 | 200 |
| 16 | Pollard rho | 371 | 0.002 | 200 |
| 16 | kangaroo | 434 | 0.002 | 200 |
| 20 | baby-step giant-step | 1,232 | 0.002 | 786 |
| 20 | Pollard rho | 1,294 | 0.004 | 786 |
| 20 | kangaroo | 1,533 | 0.005 | 786 |
| 24 | baby-step giant-step | 3,769 | 0.009 | 2,977 |
| 24 | Pollard rho | 9,111 | 0.024 | 2,977 |
| 24 | kangaroo | 7,196 | 0.020 | 2,977 |
| 28 | baby-step giant-step | 24,356 | 0.074 | 15,814 |
| 28 | Pollard rho | 44,603 | 0.149 | 15,814 |
| 28 | kangaroo | 21,360 | 0.080 | 15,814 |
| 32 | baby-step giant-step | 88,383 | 0.319 | 53,140 |
| 32 | Pollard rho | 149,452 | 0.549 | 53,140 |
| 32 | kangaroo | 130,905 | 0.531 | 53,140 |

The measured counts track sqrt(n) with a small constant, which is what the theory says: doubling the key size roughly doubles the attack cost in bits, and squares it in operations.

## The same key, attacked through a pairing

The toy curves are supersingular, so they have an embedding degree of 2 and the MOV reduction applies: a bilinear pairing carries the problem into F_p^2, where this lab then runs baby-step giant-step on the field instead of the curve. The two operation columns are different units - curve group operations against F_p^2 multiplications - so the seconds are the column to compare.

| Order bits | Curve: group operations | Curve: seconds | Pairing: F_p^2 multiplications | Pairing: seconds | Speedup |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 16 | 314 | 0.0006 | 536 | 0.0005 | 1.3x |
| 20 | 1,189 | 0.0026 | 1,468 | 0.0009 | 2.8x |
| 24 | 4,580 | 0.0102 | 4,922 | 0.0024 | 4.3x |
| 28 | 26,919 | 0.0876 | 27,309 | 0.0215 | 4.1x |
| 32 | 74,340 | 0.2665 | 74,780 | 0.0585 | 4.6x |

The exponent does not change here, because the field step implemented is still a generic square-root method; what changes is the cost of one operation. The real break is index calculus in the field, which is sub-exponential and has no analogue on the curve, and which this lab does not implement. secp256k1 and P-256 are ordinary curves with an embedding degree about the size of n, so for them the reduced problem lives in a field far too large to write down, and the reduction is worthless. That property is checked when a standard curve is chosen.

## Why 256 bits is out of reach

| Curve | Order bits | Best generic attack | Expected group operations | At 10^6 operations per second |
| --- | ---: | --- | ---: | --- |
| secp256k1 | 256 | Pollard's rho | about 2^128 = 3.403e+38 | 1.078e+25 years |
| P-256 | 256 | Pollard's rho | about 2^128 = 3.403e+38 | 1.078e+25 years |

That is the honest answer to "can this break a real key": no. The table is arithmetic, not a measurement, and no amount of optimisation of a Python lab changes the exponent.

## Smooth orders collapse regardless of size

| Order bits | Largest prime factor | Group operations | Seconds |
| ---: | ---: | ---: | ---: |
| 40 | 13 | 72 | 0.003 |
| 60 | 13 | 112 | 0.006 |
| 79 | 13 | 157 | 0.011 |
| 100 | 13 | 198 | 0.024 |

These curves are generated with a group order that is a product of small primes. Pohlig-Hellman solves them in time set by the largest prime factor, so a 100-bit smooth curve is easier than a 30-bit prime-order one. Standard curves use prime order for exactly this reason.

<!-- bench:end -->
