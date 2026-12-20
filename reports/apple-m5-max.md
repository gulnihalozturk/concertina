# Concertina validation and benchmark report: Apple M5 Max

Date: 2026-12-17. Commit tested and measured:
`9af904a15b54ffacea8326d90c9dc05de22ed051`.

The benchmark compares Concertina with HCTR2, TET, HEH and Adiantum. All modes
use the AES instructions of the CPU. Each mode was measured twice, once with
dedicated or vector instructions for its hash and once with the hash in portable
C. The CPU has SHA-2 and SHA-3 instructions, so Concertina has both cases with
HMAC-SHA3-256 and with HMAC-SHA-256.

For 4096-byte messages with AES-256 and hash instructions, Concertina encrypts at
3.15 cycles per byte with HMAC-SHA-256 (1465 MB/s) and at 8.29 with
HMAC-SHA3-256 (556 MB/s). HCTR2, TET and HEH with PMULL need 0.79 to 1.21
cycles per byte. They are 2.6 to 4.0 times faster than Concertina with
HMAC-SHA-256 and 6.9 to 10.5 times faster than with HMAC-SHA3-256. With every
hash in portable C, Concertina needs 10.9 cycles per byte with HMAC-SHA3-256 and
the other three need 23.6 to 24.9, so Concertina takes 0.44 to 0.46 times as
long. All self-tests pass.

## Test machine

| Item | Value |
|---|---|
| CPU | Apple M5 Max, 18 cores: 6 "Super" and 12 "Performance" |
| Model | Mac Studio (Mac17,14), 64 GB memory |
| System | macOS 27.0.1 (26A434) |
| Compiler | Apple clang 21.0.0 (clang-2100.4.1.1) |
| Benchmark flags, all modes | `-O3 -mcpu=apple-m1 -fno-strict-aliasing -fwrapv` |
| Power | Mains power, low power mode off |
| Python | 3.15.2, `cryptography` 51.0.1 |

## Validation

| Check | Result |
|---|---|
| Self-tests (`make test`) | All passed, no compiler warnings |
| Self-tests, AddressSanitizer | All passed, no errors |
| Self-tests, UndefinedBehaviorSanitizer | All passed, no errors |
| `make kat` | Regenerated `src/kat_generated.h` is identical |

The self-tests cover AES, SHA-3, SHA-256 and HMAC, plus 96 POLYVAL, 180 XCTR,
700 HCTR2, 14 AES-XTS and 90 Concertina vectors. The Concertina vectors come
from the separate Python reference implementation.

### Distinguishers

`attacks/distinguishers.py` ran with 200 trials per variant. The table shows in
how many trials the relation held. HMAC-SHA3-256 and HMAC-SHA-256 gave the same
counts.

| Variant | Description | Variant | Concertina |
|---|---|---|---|
| V1 | no input hash | 200 / 200 | 0 / 200 |
| V2 | no output hash | 200 / 200 | 0 / 200 |
| V3 | seed from U only | 200 / 200 | 0 / 200 |
| V4 | seed from V only | 200 / 200 | 0 / 200 |
| V5 | three-round head | 200 / 200 | 0 / 200 |
| V6 | two-branch head | 200 / 200 | 0 / 200 |
| V6' | two-branch head, encrypted seed | 200 / 200 | 0 / 200 |

## What was measured

| Mode | Hash | Hardware case | Software case |
|---|---|---|---|
| Concertina | HMAC-SHA3-256 | SHA-3 instructions | portable C |
| Concertina | HMAC-SHA-256 | SHA-2 instructions | portable C |
| HCTR2 | POLYVAL | PMULL | portable C |
| TET | POLYVAL | PMULL | portable C |
| HEH | POLYVAL | PMULL | portable C |
| Adiantum (XChaCha12, AES-256) | NH + Poly1305 | NH with NEON | portable C |
| AES-XTS | none | one case | |

AES-XTS is a narrow-block mode and is included for reference only. Adiantum is
defined with AES-256, so it appears only in the AES-256 tables. No CPU
instruction exists for its hash, and "hardware" means NEON vector code there.
Its source has no AArch64 vector code for Poly1305, so that part is portable C in
both cases. XChaCha12 uses NEON in both cases.

Concertina is the code in `src`. The other modes are the implementations
published by these projects:

| Project | Modes | Commit |
|---|---|---|
| google/hctr2 | HCTR2, AES-XTS | `0b0b5375b7aa` |
| odysseia06/tet-heh | TET, HEH | `5ad74b653995` |
| google/adiantum | Adiantum | `4feeb5aada81` |

Their own benchmarks switch AES and the hash together. The patches in
`benchmark/modes/patches` give each of them a separate switch, and make
Adiantum use the AES instructions for its one AES call per message. On AArch64
they also correct the order of the two AES-XTS keys in google/hctr2 and save
registers that the assembly code overwrites. The algorithms are unchanged.
Concertina uses the AES code in `src/aes.c`, and the other programs link the AES
code from Linux. The assembly files are translated to the syntax of Apple's
assembler, with the same instructions.

Before the measurement, every program checked its test vectors:

| Program | Test vectors passed | Hardware and software hash give the same ciphertext |
|---|---|---|
| Concertina | 90 | 64 of 64 comparisons |
| HCTR2 and AES-XTS | 702 | 32 of 32 comparisons |
| TET and HEH | 770 | 64 of 64 comparisons |
| Adiantum | 180 | 16 of 16 comparisons |

An AddressSanitizer build passed the same checks on this Mac. A separate AArch64
build under QEMU counted function calls in the programs of the other modes. None
of them called the software AES block functions, and each case called only its
own version of the hash.

## Method

One timing program measures all modes, on one thread. Each value is the best of
25 timings. They are spread over five rounds in which the modes take turns, and
each timing processes 2 MiB. The tweak has 16 bytes (32 for Adiantum). Key setup
is timed separately.

macOS gives user programs no cycle counter, so cycles come from the elapsed time
and the measured core clock. A chain of dependent additions reads the clock
before and after every timing. If the two readings differ by more than 2%, the
timing is repeated. The median clock was 4.61, 4.61 and 4.61 GHz in the three runs.
macOS cannot pin a thread to a core. The program asks for the highest scheduling
class, so that it runs on a fast core.

The whole benchmark ran three times. The first run was chosen as the main
result before it started, and all tables show that run unless they say
otherwise.

## Cycles per byte

Encryption / decryption, lower is better.

AES-128:

| Mode | Hash | 32 B | 64 B | 256 B | 512 B | 1024 B | 4096 B |
|---|---|---|---|---|---|---|---|
| Concertina | SHA-3, hardware | 70.01 / 70.61 | 35.85 / 35.99 | 12.87 / 12.93 | 10.51 / 10.59 | 9.37 / 9.38 | 8.19 / 8.19 |
| Concertina | SHA-3, software | 90.52 / 91.98 | 45.73 / 46.12 | 17.05 / 17.03 | 13.45 / 13.62 | 12.41 / 12.43 | 10.79 / 10.79 |
| Concertina | SHA-256, hardware | 23.53 / 23.56 | 12.85 / 12.88 | 4.99 / 5.01 | 4.04 / 4.04 | 3.52 / 3.52 | 3.05 / 3.05 |
| Concertina | SHA-256, software | 87.25 / 87.27 | 44.84 / 44.84 | 25.95 / 25.97 | 22.81 / 22.86 | 21.26 / 21.26 | 20.08 / 20.06 |
| HCTR2 | POLYVAL, hardware | 3.36 / 3.35 | 1.99 / 2.00 | 1.13 / 1.13 | 0.89 / 0.89 | 0.79 / 0.79 | 0.71 / 0.71 |
| HCTR2 | POLYVAL, software | 21.45 / 21.53 | 23.28 / 23.30 | 24.39 / 24.37 | 24.63 / 24.62 | 24.77 / 24.76 | 24.86 / 24.86 |
| TET | POLYVAL, hardware | 4.67 / 3.46 | 2.48 / 1.88 | 1.22 / 1.00 | 1.20 / 1.06 | 1.12 / 1.05 | 1.13 / 1.11 |
| TET | POLYVAL, software | 46.48 / 32.93 | 36.84 / 30.00 | 29.51 / 27.71 | 28.28 / 27.42 | 27.75 / 27.33 | 27.36 / 27.26 |
| HEH | POLYVAL, hardware | 5.54 / 5.55 | 3.24 / 3.25 | 2.03 / 2.03 | 1.48 / 1.48 | 1.23 / 1.24 | 1.14 / 1.14 |
| HEH | POLYVAL, software | 14.43 / 14.33 | 20.09 / 20.10 | 24.46 / 24.49 | 25.35 / 25.34 | 25.80 / 25.83 | 26.21 / 26.19 |
| AES-XTS | none | 0.66 / 0.66 | 0.47 / 0.47 | 0.45 / 0.44 | 0.48 / 0.47 | 0.51 / 0.50 | 0.50 / 0.50 |

AES-256:

| Mode | Hash | 32 B | 64 B | 256 B | 512 B | 1024 B | 4096 B |
|---|---|---|---|---|---|---|---|
| Concertina | SHA-3, hardware | 71.92 / 71.91 | 36.73 / 36.97 | 13.16 / 13.16 | 10.80 / 10.81 | 9.51 / 9.51 | 8.29 / 8.28 |
| Concertina | SHA-3, software | 91.39 / 93.09 | 46.86 / 47.44 | 17.29 / 17.31 | 14.02 / 14.03 | 12.53 / 12.55 | 10.89 / 10.89 |
| Concertina | SHA-256, hardware | 25.17 / 25.23 | 13.84 / 13.89 | 5.26 / 5.26 | 4.24 / 4.27 | 3.66 / 3.66 | 3.15 / 3.15 |
| Concertina | SHA-256, software | 89.07 / 89.15 | 45.83 / 45.85 | 26.21 / 26.18 | 23.08 / 23.06 | 21.41 / 21.44 | 20.26 / 20.17 |
| HCTR2 | POLYVAL, hardware | 3.58 / 3.56 | 2.22 / 2.21 | 1.26 / 1.26 | 0.98 / 0.98 | 0.87 / 0.87 | 0.79 / 0.79 |
| HCTR2 | POLYVAL, software | 22.08 / 22.05 | 23.57 / 23.58 | 24.38 / 24.39 | 24.61 / 24.60 | 24.75 / 24.77 | 24.85 / 24.85 |
| TET | POLYVAL, hardware | 4.89 / 3.66 | 2.59 / 2.01 | 1.31 / 1.12 | 1.28 / 1.14 | 1.20 / 1.12 | 1.21 / 1.18 |
| TET | POLYVAL, software | 44.53 / 30.23 | 34.25 / 27.23 | 26.65 / 24.84 | 25.43 / 24.57 | 24.90 / 24.47 | 24.51 / 24.22 |
| HEH | POLYVAL, hardware | 5.85 / 5.86 | 3.44 / 3.45 | 2.15 / 2.14 | 1.56 / 1.58 | 1.32 / 1.33 | 1.21 / 1.21 |
| HEH | POLYVAL, software | 13.37 / 13.18 | 18.45 / 18.35 | 22.12 / 22.09 | 22.84 / 22.86 | 23.27 / 23.24 | 23.63 / 23.61 |
| Adiantum | NH + Poly1305, NEON | 32.11 / 31.04 | 16.33 / 15.42 | 4.37 / 4.17 | 2.93 / 2.90 | 2.28 / 2.25 | 1.60 / 1.60 |
| Adiantum | NH + Poly1305, software | 32.70 / 31.37 | 16.78 / 16.13 | 4.47 / 4.31 | 3.13 / 3.07 | 2.48 / 2.44 | 1.79 / 1.78 |
| AES-XTS | none | 0.78 / 0.78 | 0.64 / 0.64 | 0.56 / 0.54 | 0.56 / 0.53 | 0.56 / 0.52 | 0.53 / 0.52 |

## Concertina compared with each mode

Cycles of Concertina divided by the cycles of the other mode, for encryption. A
value of 2 means that Concertina takes twice as long, and a value below 1 means
that Concertina is faster. A hardware row compares the hardware cases of both
modes, and a software row the software cases. The AES-XTS row uses Concertina
with hash instructions.

Concertina with HMAC-SHA3-256, AES-128:

| Mode | Hash | 32 B | 64 B | 256 B | 512 B | 1024 B | 4096 B |
|---|---|---|---|---|---|---|---|
| HCTR2 | POLYVAL, hardware | 20.86 | 18.06 | 11.34 | 11.81 | 11.84 | 11.46 |
| HCTR2 | POLYVAL, software | 4.22 | 1.96 | 0.70 | 0.55 | 0.50 | 0.43 |
| TET | POLYVAL, hardware | 14.98 | 14.44 | 10.56 | 8.75 | 8.37 | 7.23 |
| TET | POLYVAL, software | 1.95 | 1.24 | 0.58 | 0.48 | 0.45 | 0.39 |
| HEH | POLYVAL, hardware | 12.64 | 11.08 | 6.33 | 7.12 | 7.61 | 7.17 |
| HEH | POLYVAL, software | 6.27 | 2.28 | 0.70 | 0.53 | 0.48 | 0.41 |
| AES-XTS | none | 106.67 | 76.90 | 28.78 | 21.78 | 18.23 | 16.45 |

Concertina with HMAC-SHA3-256, AES-256:

| Mode | Hash | 32 B | 64 B | 256 B | 512 B | 1024 B | 4096 B |
|---|---|---|---|---|---|---|---|
| HCTR2 | POLYVAL, hardware | 20.09 | 16.55 | 10.48 | 11.01 | 10.88 | 10.51 |
| HCTR2 | POLYVAL, software | 4.14 | 1.99 | 0.71 | 0.57 | 0.51 | 0.44 |
| TET | POLYVAL, hardware | 14.71 | 14.21 | 10.07 | 8.43 | 7.95 | 6.88 |
| TET | POLYVAL, software | 2.05 | 1.37 | 0.65 | 0.55 | 0.50 | 0.44 |
| HEH | POLYVAL, hardware | 12.30 | 10.67 | 6.13 | 6.92 | 7.19 | 6.87 |
| HEH | POLYVAL, software | 6.84 | 2.54 | 0.78 | 0.61 | 0.54 | 0.46 |
| Adiantum | NH + Poly1305, NEON | 2.24 | 2.25 | 3.01 | 3.68 | 4.17 | 5.17 |
| Adiantum | NH + Poly1305, software | 2.79 | 2.79 | 3.86 | 4.48 | 5.06 | 6.09 |
| AES-XTS | none | 92.06 | 57.28 | 23.59 | 19.38 | 16.96 | 15.75 |

Concertina with HMAC-SHA-256, AES-128:

| Mode | Hash | 32 B | 64 B | 256 B | 512 B | 1024 B | 4096 B |
|---|---|---|---|---|---|---|---|
| HCTR2 | POLYVAL, hardware | 7.01 | 6.47 | 4.40 | 4.54 | 4.45 | 4.27 |
| HCTR2 | POLYVAL, software | 4.07 | 1.93 | 1.06 | 0.93 | 0.86 | 0.81 |
| TET | POLYVAL, hardware | 5.03 | 5.17 | 4.10 | 3.36 | 3.15 | 2.69 |
| TET | POLYVAL, software | 1.88 | 1.22 | 0.88 | 0.81 | 0.77 | 0.73 |
| HEH | POLYVAL, hardware | 4.25 | 3.97 | 2.46 | 2.74 | 2.86 | 2.67 |
| HEH | POLYVAL, software | 6.05 | 2.23 | 1.06 | 0.90 | 0.82 | 0.77 |
| AES-XTS | none | 35.85 | 27.55 | 11.17 | 8.38 | 6.85 | 6.13 |

Concertina with HMAC-SHA-256, AES-256:

| Mode | Hash | 32 B | 64 B | 256 B | 512 B | 1024 B | 4096 B |
|---|---|---|---|---|---|---|---|
| HCTR2 | POLYVAL, hardware | 7.03 | 6.24 | 4.18 | 4.32 | 4.19 | 3.99 |
| HCTR2 | POLYVAL, software | 4.03 | 1.94 | 1.08 | 0.94 | 0.87 | 0.82 |
| TET | POLYVAL, hardware | 5.15 | 5.35 | 4.02 | 3.31 | 3.06 | 2.61 |
| TET | POLYVAL, software | 2.00 | 1.34 | 0.98 | 0.91 | 0.86 | 0.83 |
| HEH | POLYVAL, hardware | 4.31 | 4.02 | 2.45 | 2.71 | 2.77 | 2.61 |
| HEH | POLYVAL, software | 6.66 | 2.48 | 1.19 | 1.01 | 0.92 | 0.86 |
| Adiantum | NH + Poly1305, NEON | 0.78 | 0.85 | 1.20 | 1.44 | 1.61 | 1.96 |
| Adiantum | NH + Poly1305, software | 2.72 | 2.73 | 5.86 | 7.37 | 8.64 | 11.33 |
| AES-XTS | none | 32.22 | 21.59 | 9.42 | 7.60 | 6.52 | 5.98 |

## Throughput

MB/s, encryption / decryption, higher is better.

| Key | Mode | Hash | 32 B | 512 B | 4096 B |
|---|---|---|---|---|---|
| AES-128 | Concertina | SHA-3, hardware | 65.8 / 65.4 | 438.8 / 435.7 | 563.1 / 563.0 |
| AES-128 | Concertina | SHA-3, software | 51.0 / 50.1 | 342.9 / 338.6 | 427.3 / 427.4 |
| AES-128 | Concertina | SHA-256, hardware | 196.0 / 195.8 | 1141.8 / 1142.2 | 1512.1 / 1511.6 |
| AES-128 | Concertina | SHA-256, software | 52.9 / 52.9 | 202.2 / 201.8 | 229.8 / 229.8 |
| AES-128 | HCTR2 | POLYVAL, hardware | 1373.8 / 1376.9 | 5178.7 / 5162.7 | 6449.5 / 6451.9 |
| AES-128 | HCTR2 | POLYVAL, software | 215.0 / 214.2 | 187.3 / 187.4 | 185.5 / 185.5 |
| AES-128 | TET | POLYVAL, hardware | 986.7 / 1333.4 | 3830.1 / 4340.0 | 4069.5 / 4166.5 |
| AES-128 | TET | POLYVAL, software | 99.2 / 139.7 | 163.1 / 168.2 | 168.6 / 169.2 |
| AES-128 | HEH | POLYVAL, hardware | 832.7 / 830.8 | 3122.7 / 3110.5 | 4038.2 / 4050.5 |
| AES-128 | HEH | POLYVAL, software | 319.8 / 322.1 | 182.0 / 182.0 | 176.0 / 176.1 |
| AES-128 | AES-XTS | none | 7022.2 / 7022.2 | 9561.5 / 9882.5 | 9264.1 / 9257.3 |
| AES-256 | Concertina | SHA-3, hardware | 64.1 / 64.1 | 426.9 / 427.0 | 556.4 / 556.9 |
| AES-256 | Concertina | SHA-3, software | 50.5 / 49.5 | 329.0 / 328.6 | 423.5 / 423.7 |
| AES-256 | Concertina | SHA-256, hardware | 183.2 / 182.9 | 1088.9 / 1079.8 | 1464.7 / 1466.5 |
| AES-256 | Concertina | SHA-256, software | 51.8 / 51.7 | 199.8 / 200.1 | 227.9 / 228.8 |
| AES-256 | HCTR2 | POLYVAL, hardware | 1288.1 / 1293.3 | 4699.9 / 4701.7 | 5841.0 / 5860.7 |
| AES-256 | HCTR2 | POLYVAL, software | 208.9 / 209.1 | 187.4 / 187.4 | 185.6 / 185.5 |
| AES-256 | TET | POLYVAL, hardware | 943.3 / 1260.5 | 3597.2 / 4032.7 | 3824.3 / 3907.1 |
| AES-256 | TET | POLYVAL, software | 103.6 / 152.6 | 181.5 / 187.8 | 188.2 / 189.3 |
| AES-256 | HEH | POLYVAL, hardware | 789.1 / 787.5 | 2955.8 / 2917.1 | 3817.9 / 3793.7 |
| AES-256 | HEH | POLYVAL, software | 345.0 / 350.1 | 201.9 / 201.8 | 195.2 / 195.4 |
| AES-256 | Adiantum | NH + Poly1305, NEON | 143.6 / 148.6 | 1571.6 / 1591.3 | 2877.2 / 2885.3 |
| AES-256 | Adiantum | NH + Poly1305, software | 140.9 / 147.1 | 1472.1 / 1502.3 | 2577.0 / 2588.8 |
| AES-256 | AES-XTS | none | 5899.7 / 5898.6 | 8279.6 / 8744.2 | 8756.4 / 8850.3 |

## Key setup

Microseconds. TET derives keys that depend on the message length, so its cost
grows with the message. The other modes do not depend on it.

| Mode | Hash | AES-128 | AES-256 |
|---|---|---|---|
| Concertina | SHA-3, hardware | 1.99 | 2.05 |
| Concertina | SHA-3, software | 2.62 | 2.66 |
| Concertina | SHA-256, hardware | 0.64 | 0.70 |
| Concertina | SHA-256, software | 2.46 | 2.52 |
| HCTR2 | POLYVAL, hardware | 0.08 | 0.10 |
| HCTR2 | POLYVAL, software | 0.12 | 0.15 |
| TET, 32 B | POLYVAL, hardware | 2.24 | 2.29 |
| TET, 4096 B | POLYVAL, hardware | 7.52 | 7.57 |
| TET, 32 B | POLYVAL, software | 12.50 | 13.79 |
| TET, 4096 B | POLYVAL, software | 41.42 | 38.17 |
| HEH | POLYVAL, hardware | 0.05 | 0.08 |
| HEH | POLYVAL, software | 0.06 | 0.08 |
| Adiantum | NH + Poly1305, NEON |  | 0.76 |
| Adiantum | NH + Poly1305, software |  | 0.77 |
| AES-XTS | none | 0.12 | 0.17 |

Concertina derives six working keys with HMAC and expands five AES keys.

## Reading the results

When every hash runs in software, Concertina with HMAC-SHA3-256 is faster than
HCTR2, TET and HEH from 256 bytes on. It needs 22% to 42% fewer cycles at 256
bytes and 54% to 61% fewer at 4096 bytes. At 32 and 64 bytes it is slower, by a
factor of 1.9 to 6.8 at 32 bytes.

With hash instructions the POLYVAL modes are ahead at every length. At 4096 bytes
they are 2.6 to 4.3 times faster than Concertina with HMAC-SHA-256 and 6.9 to
11.5 times faster than with HMAC-SHA3-256.

The instructions change which hash suits Concertina. In hardware HMAC-SHA-256 is
the faster choice at every length, by a factor of 2.5 to 3.0. In
software it is slightly faster at 32 and 64 bytes, and HMAC-SHA3-256 is faster
from 256 bytes on. At 4096 bytes with AES-256, the SHA-2 instructions make
Concertina 6.4 times faster and the SHA-3 instructions 1.3 times.

Adiantum is faster than Concertina with HMAC-SHA3-256 in both cases and at every
length. With the SHA-2 instructions Concertina is faster than Adiantum at 32 and
64 bytes (0.78 and 0.85 times the cycles of Adiantum with NEON) and slower from
256 bytes on, by a factor of 1.96 at 4096 bytes.

Short messages are expensive because each call computes two HMACs. With AES-256
and hash instructions, a 32-byte message costs about 810 cycles with HMAC-SHA-256
and 2,300 with HMAC-SHA3-256.

## Repeatability

Lowest and highest cycles per byte over the three runs, for encryption:

| Key | Mode | Hash | 32 B | 512 B | 4096 B |
|---|---|---|---|---|---|
| AES-128 | Concertina | SHA-3, hardware | 69.96 - 70.23 | 10.51 - 10.51 | 8.19 - 8.19 |
| AES-128 | Concertina | SHA-3, software | 90.52 - 91.18 | 13.45 - 13.58 | 10.78 - 10.81 |
| AES-128 | Concertina | SHA-256, hardware | 23.46 - 23.53 | 4.04 - 4.04 | 3.05 - 3.05 |
| AES-128 | Concertina | SHA-256, software | 87.24 - 87.26 | 22.81 - 22.88 | 20.08 - 20.14 |
| AES-128 | HCTR2 | POLYVAL, hardware | 3.36 - 3.37 | 0.89 - 0.89 | 0.71 - 0.72 |
| AES-128 | HCTR2 | POLYVAL, software | 21.45 - 21.52 | 24.62 - 24.63 | 24.86 - 24.87 |
| AES-128 | TET | POLYVAL, hardware | 4.67 - 4.68 | 1.20 - 1.20 | 1.13 - 1.13 |
| AES-128 | TET | POLYVAL, software | 46.46 - 46.48 | 28.28 - 28.29 | 27.36 - 27.37 |
| AES-128 | HEH | POLYVAL, hardware | 5.53 - 5.54 | 1.48 - 1.48 | 1.14 - 1.14 |
| AES-128 | HEH | POLYVAL, software | 14.39 - 14.43 | 25.31 - 25.35 | 26.20 - 26.21 |
| AES-128 | AES-XTS | none | 0.66 - 0.66 | 0.48 - 0.48 | 0.50 - 0.50 |
| AES-256 | Concertina | SHA-3, hardware | 71.84 - 72.09 | 10.69 - 10.80 | 8.28 - 8.29 |
| AES-256 | Concertina | SHA-3, software | 91.39 - 92.64 | 13.83 - 14.10 | 10.89 - 10.91 |
| AES-256 | Concertina | SHA-256, hardware | 25.17 - 25.18 | 4.24 - 4.26 | 3.14 - 3.15 |
| AES-256 | Concertina | SHA-256, software | 89.07 - 89.12 | 23.04 - 23.08 | 20.17 - 20.26 |
| AES-256 | HCTR2 | POLYVAL, hardware | 3.57 - 3.60 | 0.98 - 0.98 | 0.79 - 0.79 |
| AES-256 | HCTR2 | POLYVAL, software | 22.02 - 22.08 | 24.61 - 24.62 | 24.85 - 24.86 |
| AES-256 | TET | POLYVAL, hardware | 4.89 - 4.89 | 1.27 - 1.28 | 1.21 - 1.21 |
| AES-256 | TET | POLYVAL, software | 44.53 - 44.53 | 25.43 - 25.45 | 24.50 - 24.51 |
| AES-256 | HEH | POLYVAL, hardware | 5.85 - 5.88 | 1.56 - 1.56 | 1.21 - 1.21 |
| AES-256 | HEH | POLYVAL, software | 13.34 - 13.37 | 22.84 - 22.85 | 23.61 - 23.63 |
| AES-256 | Adiantum | NH + Poly1305, NEON | 31.77 - 32.11 | 2.93 - 2.93 | 1.60 - 1.60 |
| AES-256 | Adiantum | NH + Poly1305, software | 32.70 - 32.74 | 3.13 - 3.14 | 1.79 - 1.79 |
| AES-256 | AES-XTS | none | 0.78 - 0.78 | 0.56 - 0.56 | 0.53 - 0.53 |

Over all 288 encryption and decryption values, the typical difference between
the lowest and highest run was 0.2%. The largest was 2.5% (encryption of 64
bytes with AES-256, HMAC-SHA3-256 in software).

An earlier series from the same day was replaced. Its code for Adiantum did not
save one register, which made the recorded times of that mode zero. The cycle
counts of that series differ from this one by 0.2% in the median.

## Limits of these results

- They describe these implementations, this compiler and this CPU.
- The projects did not tune their portable hash code to the same degree, and this
  matters for the software case. The separate HCTR2 that `make bench` uses has a
  faster portable POLYVAL: 7.3 instead of 24.9 cycles per byte at 4096 bytes
  with AES-128, measured on this Mac. Concertina with a software hash is slower
  than that HCTR2 at every length, and so is Concertina with HMAC-SHA3-256 and
  the SHA-3 instructions. With HMAC-SHA-256 and the SHA-2 instructions,
  Concertina is ahead of it from 256 bytes on.
- Clang may vectorize portable C on its own, with the same flags for every mode.
- Concertina and the other modes use different AES code. Since hashing takes most
  of the time in Concertina, this matters little for its results.
- The compiler was told to target the Apple M1. Tuning for a newer CPU could
  change the results.
- Best-of-25 shows the least disturbed timing, not typical latency.
- The self-tests check the output of the code, not its side-channel behavior.

## Reproducing this report

On a Mac with Apple silicon, from the root of this repository. The benchmark:

```sh
xcode-select --install
python3 benchmark/compare_modes.py
```

The script downloads the other projects, applies the patches, runs the checks
and then measures. The README describes it. The raw values of all three runs,
the build environment and LaTeX versions of the cycles-per-byte tables are in
`reports/apple-m5-max-data`.

The validation:

```sh
python3 -m venv venv && . venv/bin/activate
pip install cryptography

make test
make clean
CFLAGS="-g -fsanitize=address" LDFLAGS="-fsanitize=address" make test
make clean
CFLAGS="-g -fsanitize=undefined" LDFLAGS="-fsanitize=undefined" make test

python3 attacks/distinguishers.py
python3 attacks/distinguishers.py --hash sha256
make kat && git diff --exit-code src/kat_generated.h
```
