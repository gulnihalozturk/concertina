# Concertina — implementation, benchmark and verification scripts

This repository accompanies the paper *Concertina: A Birthday-Bound Secure
Tweakable Variable-Length Wide-Block Mode* by Gülnihal Öztürk, Onur Koçak and
Oğuz Yayla.

Concertina is a tweakable wide-block mode (hash-encrypt-hash) whose two-block
head is a four-round Feistel network. Encryption and decryption use only the
forward direction of the block cipher, and no finite field multiplication is
required. The instantiation uses AES, HMAC-SHA3-256 (or HMAC-SHA-256) and the
NIST SP 800-108 key derivation.

| Paper | Files |
|-------|-------|
| Sect. 2, specification | `src/scheme.c` (C), `python/scheme_ref.py` (independent reference) |
| Sect. 2.2, design minimality (Table 2) | `attacks/distinguishers.py` |
| Sect. 4, performance (Table 3) | `src/bench.c`, measurement in `results/apple-m4/` |
| Appendix A, microcontrollers (nRF52840, nRF52832) | separate repository: [concertina-nrf52](https://github.com/gulnihalozturk/concertina-nrf52) |

## 1. Verify the distinguishers of Table 2

Requires Python 3 and the `cryptography` package.

```sh
pip install cryptography
python3 attacks/distinguishers.py            # HMAC-SHA3-256, 200 trials
python3 attacks/distinguishers.py --hash sha256
```

For each simplified variant V1–V6 (and V6 with an encrypted counter seed),
the distinguisher is run against the variant and against the full
construction. Expected output: the relation holds in every trial for the
variant and in no trial for Concertina. The script first checks that its
implementation of the full construction agrees with the reference
implementation.

## 2. Run the benchmark (Apple silicon or AArch64 Linux)

Requires a C compiler (on macOS: `xcode-select --install`).

```sh
make test       # self-tests
make bench      # self-tests + benchmark -> results/results.csv, results/table.tex
```

On an x86-64 Linux machine, the self-tests can be run under QEMU (the
benchmark figures would be meaningless there):

```sh
sudo apt-get install gcc-aarch64-linux-gnu libc6-dev-arm64-cross qemu-user
make CC=aarch64-linux-gnu-gcc
qemu-aarch64 -cpu max -L /usr/aarch64-linux-gnu ./concertina-bench --selftest
```

Options: `./concertina-bench --sizes=32,64,256,512,1024,4096 --ntries=15
--target-bytes=2097152 --keybits=128|256 --freq-ghz=X --outdir=results
--no-portable --selftest`

All modes (Concertina, HCTR2 and AES-XTS as a narrow-block reference) share
one AES implementation based on the ARMv8 Cryptographic Extension, so that
the measured differences come from the modes themselves. The "portable" rows
keep the AES instructions but compute POLYVAL, Keccak or SHA-256 without
dedicated instructions.

Apple silicon does not expose a cycle counter to user programs; cycles per
byte are computed from wall-clock time and the core frequency, measured
before and after the run with a chain of dependent single-cycle additions
(a warning is printed if the frequency changes by more than 3%). Each value is
the best of `--ntries` runs. On macOS, the benchmark requests the highest QoS
class so that it runs on a performance core.

### x86-64 Linux

The same source also builds natively on x86-64 processors with AES-NI and
PCLMULQDQ. The Makefile selects the flags from the compiler's target, so the
commands are the same:

```sh
make test       # self-tests
make bench      # self-tests + benchmark
```

On x86-64, AES uses AES-NI and POLYVAL uses PCLMULQDQ. There is no backend for
the x86 SHA instructions, so SHA-3 and SHA-256 always run as portable C, and the
"portable Keccak" and "portable SHA-256" rows measure the same code as the
normal Concertina rows.

### Comparison with other wide-block modes

`benchmark/compare_modes.py` compares Concertina with HCTR2, TET, HEH, Adiantum
and AES-XTS. Every mode uses the AES instructions of the CPU. Only the hash
changes between the variants of a mode:

| Mode | Hash | Hardware variant, x86-64 | Hardware variant, AArch64 | Software variant |
|---|---|---|---|---|
| Concertina | HMAC-SHA3-256 | no backend | SHA-3 instructions | portable C |
| Concertina | HMAC-SHA-256 | no backend | SHA-2 instructions | portable C |
| HCTR2, TET, HEH | POLYVAL | PCLMULQDQ | PMULL | portable C |
| Adiantum (XChaCha12, AES-256) | NH + Poly1305 | NH with AVX2 | NH with NEON | portable C |
| AES-XTS, narrow-block reference | none | | | |

Both Adiantum variants use the AVX2 or NEON XChaCha12 code. Its source has no
vector code for Poly1305 on these architectures, so that part is portable C in
both variants.

Run it on a Mac with Apple silicon:

```sh
xcode-select --install
python3 benchmark/compare_modes.py
```

or on Linux, also inside WSL:

```sh
sudo apt install build-essential git
python3 benchmark/compare_modes.py
```

An x86-64 CPU needs AES-NI, PCLMULQDQ and AVX2. An AArch64 CPU needs the AES,
PMULL, SHA-2 and SHA-3 instructions. The script checks this first.

The script downloads fixed commits of google/hctr2, odysseia06/tet-heh and
google/adiantum into `build/modes/` and applies the patches from
`benchmark/modes/patches/`. The patches give AES and the hash separate switches
and make Adiantum use the AES instructions for its single AES call. All modes
are compiled with the same flags and measured by the same program, after their
test vectors have passed. Concertina runs with the code in `src/`, including its
AES code in `src/aes.c`; the other modes use the AES code from Linux.

On AArch64 the patches also correct two mistakes in the upstream code:

- google/hctr2 passes the two AES-XTS keys in the wrong order, and its assembly
  code overwrites the tweak. With the correction the IEEE 1619 vectors pass.
- The assembly code for POLYVAL, XCTR, XTS, XChaCha and NH comes from the Linux
  kernel and overwrites the registers v8 to v15, whose lower halves belong to
  the caller in user space. The calling functions now save them, and
  the self-test checks it.

On macOS, `benchmark/macho_asm.py` translates the upstream assembly files for
Apple's assembler. The instructions stay the same.

Each value is the best of 25 timings in five rounds, with the modes taking
turns. The core clock is measured before and after every timing, and the timing
is repeated if the two readings differ by more than 2%. The raw values, the
Markdown and LaTeX tables and a description of the environment are written to
`benchmark/results/modes-<timestamp>/`. `--test-only` stops after the test
vectors. `--runs`, `--rounds`, `--trials` and `--cc` change the number of
complete runs, the rounds, the timings per round and the compiler.

The code was tested and measured on these machines. Each report stands on its own
and names the commit it used:

| Machine | Validation and comparison |
|---|---|
| Intel Core i7-10750H, Linux (WSL 2) | [`reports/i7-10750h.md`](reports/i7-10750h.md) |
| Apple M5 Max, macOS | [`reports/apple-m5-max.md`](reports/apple-m5-max.md) |

The Intel CPU has no SHA-2 or SHA-3 instructions, so that report has only the
software case for Concertina.

The AArch64 test vectors pass on an Apple M5 Max, and under QEMU with GCC and
Clang. The benchmark has not been run on an AArch64 Linux machine.

`make bench` remains the benchmark of the paper. It uses the HCTR2 and AES-XTS
code of this repository, so its HCTR2 figures differ from those of this
comparison. The timing program, the patches and the adapters of the other modes
are the same as in the
[Animagus repository](https://github.com/gulnihalozturk/animagus).

## 3. Validation

Before benchmarking, every component is checked:

* AES: FIPS 197, Appendix C;
* SHA-3, SHA-256 and HMAC: known answers from Python's `hashlib`/`hmac`, all
  message split points, and the SHA-3-instruction Keccak-f against the
  portable one on random states;
* POLYVAL (96), XCTR (180) and HCTR2 (700) vectors from the official HCTR2
  repository, for both POLYVAL backends;
* AES-XTS: known answers from Python `cryptography`;
* Concertina: 90 known answers from `python/scheme_ref.py` (both hash
  functions, AES-128/192/256, lengths from 32 to 1000 bytes, also in place).

`make kat` regenerates `src/kat_generated.h` from the reference implementation.

## Encoding

The implementation is byte-oriented. The two-bit role codes of the paper
(`10`, `01`, `00`) are encoded as the octets `0x02`, `0x01`, `0x00`, each
directly followed by the 16-byte tweak:

    X_P = H(Pbar || 0x02 || T),   X_C = H(Cbar || 0x01 || T)

Counter block `i` is `E(S xor <i>_128)` with a big-endian counter starting at
0. The working keys are `K_u = MSB_k(H_KM(<1>_32 || "concertina/u" || 0x00 ||
<k>_32))` for `u` in `{1, 2, 3, 4, ctr, hash}`.

## Files

* `src/aes.c` – AES key schedule, counter mode and XCTR
* `src/simd_x86.h` – x86-64 versions of the basic 128-bit vector operations
* `src/polyval.c`, `src/hctr2.c` – POLYVAL (PMULL and constant-time portable) and HCTR2
* `src/keccak.c`, `src/keccak_round.inc` – Keccak-f[1600] (SHA-3 instructions
  and portable), SHA3-256, HMAC-SHA3-256; the round function is generated by
  `tools/gen_keccak_round.py`
* `src/sha256.c` – SHA-256 (SHA-2 instructions and portable), HMAC-SHA-256
* `src/scheme.c` – Concertina, including key derivation
* `src/xts.c` – AES-XTS reference
* `src/selftest.c`, `src/kat_generated.h` – self-tests and known answers
* `src/bench.c` – benchmark driver with CSV and LaTeX output
* `python/scheme_ref.py` – independent reference implementation, KAT generator
* `attacks/distinguishers.py` – distinguishers of Table 2
* `benchmark/compare_modes.py`, `benchmark/modes/` – comparison with HCTR2, TET, HEH and Adiantum
* `results/apple-m4/table.tex` – the measurement reported in the paper
* `reports/i7-10750h.md` – validation and measurements on an Intel Core i7-10750H
* `reports/apple-m5-max.md` – validation and measurements on an Apple M5 Max

## Authors

* Gülnihal Öztürk — Institute of Applied Mathematics, Middle East Technical University, Ankara, Türkiye · gulnihal.ozturk_01@metu.edu.tr · ORCID [0000-0002-8738-4128](https://orcid.org/0000-0002-8738-4128)
* Onur Koçak — TÜBİTAK BİLGEM UEAKE, Kocaeli, Türkiye · onur.kocak@tubitak.gov.tr · ORCID [0000-0001-5744-4727](https://orcid.org/0000-0001-5744-4727)
* Oğuz Yayla — Institute of Applied Mathematics, Middle East Technical University, Ankara, Türkiye · oguz@metu.edu.tr · ORCID [0000-0001-8945-2780](https://orcid.org/0000-0001-8945-2780)

## Licence

MIT, see `LICENSE`. The test vectors in `src/testvecs/` come from the HCTR2
reference repository (MIT, Google LLC).
