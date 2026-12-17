#!/usr/bin/env python3
"""Compare Concertina with other wide-block modes, all using AES instructions.

The hash is the only thing that changes between the variants of a mode: it
runs either on dedicated CPU instructions ("hardware") or as portable C
("software"). Concertina is measured with HMAC-SHA3-256 and with HMAC-SHA-256.

The script downloads fixed upstream commits, applies the patches in
benchmark/modes/patches, builds every mode with the same flags and the same
timing program, checks the published test vectors, and then measures.

Requires git, GCC or Clang, and one of

- x86-64 Linux with AES-NI, PCLMULQDQ and AVX2;
- AArch64 Linux with the AES, PMULL, SHA-2 and SHA-3 instructions;
- macOS on Apple silicon.

Run it from anywhere:

    python3 benchmark/compare_modes.py
"""

import argparse
import datetime
import json
import os
import pathlib
import platform
import shutil
import re
import statistics
import subprocess
import sys
import time

import macho_asm

ROOT = pathlib.Path(__file__).resolve().parent.parent
MODES = ROOT / "benchmark" / "modes"
BUILD = ROOT / "build" / "modes"
RESULTS = ROOT / "benchmark" / "results"

UPSTREAMS = {
    "hctr2": ("https://github.com/google/hctr2",
              "0b0b5375b7aa866c6dfc55cd3f11bb07d2b7aa46"),
    "tet-heh": ("https://github.com/odysseia06/tet-heh",
                "5ad74b65399539f4a80fda6263a371ee7cb2d651"),
    "adiantum": ("https://github.com/google/adiantum",
                 "4feeb5aada81dc2f319996acd4ac95a2a07c99a4"),
}

MACOS = sys.platform == "darwin"
# macOS says arm64 where Linux says aarch64.
ARCH = platform.machine().replace("arm64", "aarch64")
ARCH_CFLAGS = {
    "x86_64": ["-march=x86-64-v3", "-maes", "-mpclmul"],
    "aarch64": ["-mcpu=apple-m1"] if MACOS else
               ["-march=armv8.2-a+crypto+sha3"],
}
CFLAGS = (["-std=gnu11", "-O3"] + ARCH_CFLAGS.get(ARCH, []) +
          ["-fno-strict-aliasing", "-fwrapv"])
# The sources mix signed and unsigned pointers.
WARNING_CFLAGS = ["-Wno-pointer-sign"]
REQUIRED_CPU_FLAGS = {
    "x86_64": ("aes", "pclmulqdq", "avx2", "bmi2"),
    "aarch64": ("aes", "pmull", "sha2", "sha3"),
}
# The same features under the names that sysctl uses on macOS.
MACOS_FEATURES = {"aes": "FEAT_AES", "pmull": "FEAT_PMULL",
                  "sha2": "FEAT_SHA256", "sha3": "FEAT_SHA3"}
AES_NAME = {"x86_64": "AES-NI", "aarch64": "the ARMv8 AES instructions"}

KEY_BITS = (128, 256)
SIZES = (32, 64, 256, 512, 1024, 4096)
# Every value is the best of ROUNDS * TRIALS timings. The rounds are spread
# over the time needed for one message size, so that a short disturbance does
# not hit all timings of one mode.
ROUNDS = 5
TRIALS = 5
TRIAL_BYTES = 2 * 1024 * 1024
# A program gives up when the core clock keeps changing. It is then started
# again after a pause, because other load usually causes this.
UNSTABLE_CLOCK = "core clock is too unstable"
MAX_STARTS = 10
PAUSE_SECONDS = 15

# AES code from Linux, linked into every program except Concertina, which has
# its own AES code in src/aes.c. hctr2 and tet-heh ship an identical copy of
# these files; adiantum has none.
AES_SOURCE = {
    "x86_64": BUILD / "src/hctr2/third_party/linux-kernel/x86_64/"
                      "aesni-intel_asm.S",
    "aarch64": BUILD / "src/hctr2/third_party/linux-kernel/aarch64/aes-ce.S",
}
AES_INCLUDE = BUILD / "src/hctr2/benchmark/src"
# program: (directory of the checkout, sources, include directories).
# Sources starting with "@" come from this repository.
PROGRAMS = {
    "concertina": (None, [
        "@benchmark/modes/concertina_mode.c",
        "@src/scheme.c", "@src/aes.c", "@src/keccak.c", "@src/sha256.c",
    ], ["@src"]),
    "hctr2-xts": ("hctr2", [
        "@benchmark/modes/hctr2_xts_modes.c",
        "benchmark/src/aes.c", "benchmark/src/polyval.c",
        "benchmark/src/xctr.c",
        "third_party/linux-kernel/aes_ti.c",
        "third_party/linux-kernel/gf128.c",
        "test_vectors/converted/cstruct/hctr2_testvecs.c",
    ], ["benchmark/src", "third_party/linux-kernel",
        "test_vectors/converted/cstruct"]),
    "tet-heh": ("tet-heh", [
        "@benchmark/modes/tet_heh_modes.c",
        "benchmark/src/aes.c", "benchmark/src/polyval.c",
        "third_party/linux-kernel/aes_ti.c",
        "third_party/linux-kernel/gf128.c",
        "test_vectors/converted/cstruct/tet_testvecs.c",
        "test_vectors/converted/cstruct/heh_testvecs.c",
    ], ["benchmark/src", "third_party/linux-kernel",
        "test_vectors/converted/cstruct"]),
    "adiantum": ("adiantum", [
        "@benchmark/modes/adiantum_mode.c",
        "benchmark/src/aes.c", "benchmark/src/chacha.c",
        "benchmark/src/nh.c", "benchmark/src/poly1305.c",
        "third_party/linux-kernel/aes_ti.c",
    ], ["benchmark/src", "benchmark/testvectors",
        "third_party/linux-kernel"]),
}
# Further sources of each architecture.
ARCH_SOURCES = {
    "x86_64": {
        "hctr2-xts": ["benchmark/src/x86_64/polyval-clmulni_asm.S",
                      "third_party/linux-kernel/x86_64/"
                      "aes_ctrby8_avx-x86_64.S"],
        "tet-heh": ["benchmark/src/x86_64/polyval-clmulni_asm.S"],
        "adiantum": ["benchmark/src/x86_64/nh-avx2-x86_64.S",
                     "benchmark/src/x86_64/nh-sse2-x86_64.S",
                     "third_party/linux-kernel/x86_64/chacha-avx2-x86_64.S",
                     "third_party/linux-kernel/x86_64/chacha-ssse3-x86_64.S"],
    },
    "aarch64": {
        "hctr2-xts": ["benchmark/src/aarch64/polyval-ce-core.S"],
        "tet-heh": ["benchmark/src/aarch64/polyval-ce-core.S"],
        "adiantum": ["benchmark/src/aarch64/nh-neon-core.S",
                     "third_party/linux-kernel/aarch64/chacha-neon-core.S"],
    },
}



def table_rows(arch):
    """Order and names of the table rows."""
    arm = arch == "aarch64"
    polyval = "POLYVAL, " + ("PMULL" if arm else "PCLMULQDQ")
    nh = "NH (%s) + Poly1305" % ("NEON" if arm else "AVX2")
    rows = [
        (("concertina-sha3", "hardware"), "Concertina",
         "HMAC-SHA3-256, SHA-3 instructions"),
        (("concertina-sha3", "software"), "Concertina",
         "HMAC-SHA3-256, software"),
        (("concertina-sha256", "hardware"), "Concertina",
         "HMAC-SHA-256, SHA-2 instructions"),
        (("concertina-sha256", "software"), "Concertina",
         "HMAC-SHA-256, software"),
        (("hctr2", "hardware"), "HCTR2", polyval),
        (("hctr2", "software"), "HCTR2", "POLYVAL, software"),
        (("tet", "hardware"), "TET", polyval),
        (("tet", "software"), "TET", "POLYVAL, software"),
        (("heh", "hardware"), "HEH", polyval),
        (("heh", "software"), "HEH", "POLYVAL, software"),
        (("adiantum", "hardware"), "Adiantum", nh),
        (("adiantum", "software"), "Adiantum", "NH + Poly1305, software"),
        (("xts", "none"), "AES-XTS (narrow-block)", "none"),
    ]
    # The x86-64 build of Concertina has no hardware hash.
    return [row for row in rows if arm or not (
        row[0][0].startswith("concertina") and row[0][1] == "hardware")]


ROWS = table_rows(ARCH)


def bases():
    """The modes that the others are compared with."""
    return [(row, "%s with %s" % (name, hash_name))
            for row, name, hash_name in ROWS if name == "Concertina"]


def run(command, **kwargs):
    """Run a command and return its output; raise with stderr on failure."""
    result = subprocess.run([str(part) for part in command],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, check=False, **kwargs)
    if result.returncode != 0:
        raise SystemExit("error: %s failed (exit %d)\n%s%s" % (
            " ".join(str(part) for part in command), result.returncode,
            result.stdout, result.stderr))
    return result.stdout


def sysctl(name):
    """Value of a macOS system variable, or an empty string."""
    return subprocess.run(["sysctl", "-n", name], stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, text=True,
                          check=False).stdout.strip()


def cpu_info():
    """Return the CPU name and its feature flags."""
    if MACOS:
        flags = {name for name, feature in MACOS_FEATURES.items()
                 if sysctl("hw.optional.arm." + feature) == "1"}
        return sysctl("machdep.cpu.brand_string") or "unknown", flags
    name, flags = "unknown", set()
    model = pathlib.Path("/proc/device-tree/model")  # Arm boards
    if model.is_file():
        name = model.read_text().strip("\0\n ")
    for line in pathlib.Path("/proc/cpuinfo").read_text().splitlines():
        key, _, value = line.partition(":")
        if key.strip() == "model name" and name == "unknown":
            name = value.strip()
        elif key.strip() in ("flags", "Features") and not flags:
            flags = set(value.split())
    return name, flags


def check_host():
    """Stop early on a machine that cannot run the comparison."""
    if (sys.platform, ARCH) not in (("linux", "x86_64"), ("linux", "aarch64"),
                                    ("darwin", "aarch64")):
        raise SystemExit(
            "error: compare_modes.py needs Linux on x86-64 or AArch64, or "
            "macOS on Apple silicon (on Windows, run it inside WSL; on a Mac, "
            "use a native arm64 Python)")
    name, flags = cpu_info()
    missing = [flag for flag in REQUIRED_CPU_FLAGS[ARCH] if flag not in flags]
    if missing:
        raise SystemExit("error: this CPU lacks %s" % ", ".join(missing))
    return name, flags


def fetch(name):
    """Check out the fixed upstream commit and apply this repository's patch."""
    url, commit = UPSTREAMS[name]
    target = BUILD / "src" / name
    git = ["git", "-C", target, "-c", "core.autocrlf=false"]
    if not (target / ".git").is_dir():
        target.mkdir(parents=True, exist_ok=True)
        run(["git", "init", "-q", target])
    known = subprocess.run(
        [str(part) for part in git + ["cat-file", "-e", commit + "^{commit}"]],
        stderr=subprocess.DEVNULL, check=False)
    if known.returncode != 0:
        run(git + ["fetch", "-q", "--depth=1", url, commit])
    run(git + ["checkout", "-q", "--force", "--detach", commit])
    run(git + ["clean", "-fdqx"])
    run(git + ["apply", MODES / "patches" / (name + ".patch")])
    return target


def source_for(compiler, path, includes):
    """Return the file to compile. Assembly is translated for macOS first."""
    if path.suffix != ".S" or not MACOS:
        return path
    text = run([compiler] + CFLAGS + includes + ["-E", path])
    target = BUILD / "macos" / path.relative_to(ROOT).with_suffix(".s")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(macho_asm.translate(text))
    return target


def build(program, compiler):
    """Compile one program with the flags shared by all of them."""
    upstream, sources, includes = PROGRAMS[program]
    checkout = BUILD / "src" / upstream if upstream else ROOT

    def locate(path):
        return ROOT / path[1:] if path.startswith("@") else checkout / path

    output = BUILD / "bin" / program
    output.parent.mkdir(parents=True, exist_ok=True)
    config = BUILD / "config"
    config.mkdir(exist_ok=True)
    (config / "cbconfig.h").write_text(
        "#define KERNELISH 0\n#define SYMBOLS_HAVE_UNDERSCORE_PREFIX 0\n")
    aes = BUILD / "aes.o"
    aes_includes = ["-I" + str(AES_INCLUDE), "-I" + str(config)]
    run([compiler] + CFLAGS + aes_includes +
        ["-c", "-o", aes,
         source_for(compiler, AES_SOURCE[ARCH], aes_includes)])
    flags = CFLAGS + WARNING_CFLAGS
    if not upstream:
        flags += ["-Wall", "-Wextra"]
    include_flags = (["-I" + str(MODES), "-I" + str(config)] +
                     ["-I" + str(locate(path)) for path in includes])
    run([compiler] + flags + include_flags +
        ["-o", output, MODES / "mode_bench.c"] +
        ([aes] if upstream else []) +
        [locate(path) for path in sources] +
        [source_for(compiler, checkout / path, include_flags)
         for path in ARCH_SOURCES[ARCH].get(program, [])])
    return output


def parse(output):
    """Map (mode, key bits, operation, size) to (ns, cycles, GHz)."""
    values = {}
    for line in output.splitlines():
        fields = line.split(",")
        if fields[0] != "time" or len(fields) != 9:
            raise ValueError("unexpected output: %r" % line)
        mode, hash_kind, bits, operation, size = fields[1:6]
        key = ((mode, hash_kind), int(bits), operation, int(size))
        if key in values:
            raise ValueError("duplicate result: %s" % line)
        values[key] = tuple(float(field) for field in fields[6:])
        if min(values[key]) <= 0.0:
            raise ValueError("impossible timing: %s" % line)
    return values


def keep_best(best, new):
    """Merge a round into the best values so far. The fewest cycles and the
    shortest time may come from different rounds, as the clock varies."""
    for key, (ns, cycles, ghz) in new.items():
        if key in best:
            old_ns, old_cycles, old_ghz = best[key]
            if old_cycles <= cycles:
                cycles, ghz = old_cycles, old_ghz
            ns = min(ns, old_ns)
        best[key] = (ns, cycles, ghz)


def run_timing(command):
    """Run a timing program, again after a pause if the clock was unstable."""
    for start in range(1, MAX_STARTS + 1):
        try:
            return run(command)
        except SystemExit as error:
            if UNSTABLE_CLOCK not in str(error) or start == MAX_STARTS:
                raise
        print("the core clock is unstable, trying again in %d seconds"
              % PAUSE_SECONDS, flush=True)
        time.sleep(PAUSE_SECONDS)


def measure(binaries, sizes, rounds, trials, trial_bytes):
    """One complete run."""
    best = {}
    for bits in KEY_BITS:
        for size in sizes:
            for _ in range(rounds):
                for binary in binaries.values():
                    keep_best(best, parse(run_timing(
                        [binary, "measure", bits, size, trials,
                         trial_bytes])))
    return best


def clock(result):
    """Median core clock of the timings that were kept."""
    return statistics.median(ghz for _, _, ghz in result.values())


def rows_for(bits):
    """Adiantum is only defined with AES-256."""
    return [row for row in ROWS if bits == 256 or row[0][0] != "adiantum"]


def cpb(result, row, bits, operation, size):
    return result[(row, bits, operation, size)][1] / size


def megabytes(result, row, bits, operation, size):
    return size * 1000.0 / result[(row, bits, operation, size)][0]


def markdown_table(header, rows):
    lines = ["| " + " | ".join(header) + " |",
             "|" + "---|" * len(header)]
    return "\n".join(lines + ["| " + " | ".join(row) + " |" for row in rows])


def both(function, result, row, bits, size, digits):
    """Format encryption / decryption."""
    return " / ".join("%.*f" % (digits, function(result, row, bits, op, size))
                      for op in ("encrypt", "decrypt"))


def markdown(results, sizes):
    """All tables of the report, as Markdown. The first run is the main one."""
    main = results[0]
    head = ["Mode", "Hash"]
    size_head = ["%d B" % size for size in sizes]
    parts = ["Median core clock: %s GHz" % ", ".join(
        "run %d %.2f" % (number, clock(result))
        for number, result in enumerate(results, 1))]
    for bits in KEY_BITS:
        rows = rows_for(bits)
        parts += [
            "## AES-%d" % bits,
            "Cycles per byte, encryption / decryption:",
            markdown_table(head + size_head, [
                [name, hash_name] + [both(cpb, main, row, bits, size, 2)
                                     for size in sizes]
                for row, name, hash_name in rows]),
            "MB/s, encryption / decryption:",
            markdown_table(head + size_head, [
                [name, hash_name] + [both(megabytes, main, row, bits, size, 1)
                                     for size in sizes]
                for row, name, hash_name in rows]),
        ]
        for base, base_name in bases():
            parts += [
                "Cycles of %s divided by the cycles of each mode, "
                "encryption:" % base_name,
                markdown_table(head + size_head, [
                    [name, hash_name] + ["%.2f" % (
                        cpb(main, base, bits, "encrypt", size) /
                        cpb(main, row, bits, "encrypt", size))
                        for size in sizes]
                    for row, name, hash_name in rows if row != base]),
            ]
        parts += [
            "Key setup in microseconds, by message size:",
            markdown_table(head + size_head, [
                [name, hash_name] + ["%.2f" % (
                    main[(row, bits, "setkey", size)][0] / 1000.0)
                    for size in sizes]
                for row, name, hash_name in rows]),
            "Lowest and highest cycles per byte over %d run(s), encryption:"
            % len(results),
            markdown_table(head + size_head, [
                [name, hash_name] + ["%.2f - %.2f" % (min(values), max(values))
                                     for values in (
                    [cpb(result, row, bits, "encrypt", size)
                     for result in results] for size in sizes)]
                for row, name, hash_name in rows]),
        ]
    return "\n\n".join(parts) + "\n"


def short_name(text):
    """"Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz" -> "Intel Core i7-10750H"."""
    text = re.sub(r"\((?:R|TM)\)|\s+CPU\b|\s+@.*", "", text)
    return re.sub(r"\s+\(.*?\)(?=\s|$)", "", text).strip()


def latex(result, bits, sizes, cpu, compiler):
    """Booktabs table with cycles per byte for one key size."""
    lines = [
        "% Generated by benchmark/compare_modes.py",
        r"\begin{table}[t]", r"\centering",
        r"\caption{Cycles per byte with AES-%d on %s (%s). "
        r"All modes use %s.}" % (bits, short_name(cpu), short_name(compiler),
                                 AES_NAME[ARCH]),
        r"\label{tab:concertina-modes-%d}" % bits,
        r"\begin{tabular}{lll" + "r" * len(sizes) + "}", r"\toprule",
        "Mode & Hash & & " + " & ".join(str(size) for size in sizes) +
        r" \\", r"\midrule",
    ]
    for row, name, hash_name in rows_for(bits):
        for label, operation in (("Enc", "encrypt"), ("Dec", "decrypt")):
            first = (name, hash_name) if label == "Enc" else ("", "")
            lines.append(" & ".join(list(first) + [label] + [
                "%.2f" % cpb(result, row, bits, operation, size)
                for size in sizes]) + r" \\")
    return "\n".join(lines + [r"\bottomrule", r"\end{tabular}",
                              r"\end{table}", ""])


def csv(result):
    lines = ["mode,hash,key_bits,operation,message_bytes,ns_per_call,"
             "cycles_per_call,core_ghz"]
    for (row, bits, operation, size), values in result.items():
        lines.append("%s,%s,%d,%s,%d,%.3f,%.3f,%.4f" % (
            (row[0], row[1], bits, operation, size) + values))
    return "\n".join(lines) + "\n"


def repository_state():
    """Commit of this repository, and whether tracked files were changed."""
    try:
        commit = run(["git", "-C", ROOT, "rev-parse", "HEAD"]).strip()
        changed = run(["git", "-C", ROOT, "diff", "--ignore-cr-at-eol",
                       "--name-only", "HEAD"]).split()
    except SystemExit:
        return {"commit": None, "changed_files": None}
    return {"commit": commit, "changed_files": changed}


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Compare Concertina with HCTR2, TET, HEH, Adiantum and "
                    "AES-XTS, using AES instructions in every mode.")
    parser.add_argument("--runs", type=int, default=3,
                        help="complete runs; the first one fills the tables "
                             "(default %(default)s)")
    parser.add_argument("--rounds", type=int, default=ROUNDS,
                        help="passes over all modes per message size; the "
                             "best timing counts (default %(default)s)")
    parser.add_argument("--trials", type=int, default=TRIALS,
                        help="timings per value and round "
                             "(default %(default)s)")
    parser.add_argument("--cc", default=os.environ.get(
                            "CC", "cc" if MACOS else "gcc"),
                        help="compiler (default %(default)s)")
    parser.add_argument("--test-only", action="store_true",
                        help="build and check the test vectors, then stop")
    args = parser.parse_args(argv)
    if min(args.runs, args.rounds, args.trials) < 1:
        parser.error("--runs, --rounds and --trials must be at least 1")
    cpu, flags = check_host()
    for tool in ("git", args.cc):
        if shutil.which(tool) is None:
            raise SystemExit("error: %s is not installed" % tool)

    for name in UPSTREAMS:
        fetch(name)
    binaries = {}
    checks = {}
    for program in PROGRAMS:
        binaries[program] = build(program, args.cc)
        _, vectors, pairs = run([binaries[program], "selftest"]).split(",")
        checks[program] = {"test_vectors": int(vectors),
                           "hash_comparisons": int(pairs)}
        print("%-10s %4d test vectors passed, %3d hardware/software "
              "comparisons equal" % (program, int(vectors), int(pairs)))
    if args.test_only:
        return 0

    compiler = run([args.cc, "--version"]).splitlines()[0]
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    output = RESULTS / ("modes-" + stamp)
    output.mkdir(parents=True)
    results = []
    for number in range(1, args.runs + 1):
        print("run %d of %d ..." % (number, args.runs), flush=True)
        result = measure(binaries, SIZES, args.rounds, args.trials,
                         TRIAL_BYTES)
        results.append(result)
        (output / ("run%d.csv" % number)).write_text(csv(result))
        print("run %d: median core clock %.2f GHz" % (number, clock(result)))

    tables = markdown(results, SIZES)
    (output / "tables.md").write_text(tables)
    for bits in KEY_BITS:
        (output / ("table-aes%d.tex" % bits)).write_text(
            latex(results[0], bits, SIZES, cpu, compiler))
    (output / "environment.json").write_text(json.dumps({
        "concertina": repository_state(),
        "upstreams": {name: {"url": url, "commit": commit}
                      for name, (url, commit) in UPSTREAMS.items()},
        "cpu": cpu,
        "sha3_or_sha_instructions": sorted(
            flag for flag in flags if flag.startswith("sha")),
        "system": platform.system(),
        "kernel": platform.release(),
        "compiler": compiler,
        "cflags": CFLAGS,
        "rounds": args.rounds,
        "trials_per_round": args.trials,
        "bytes_per_trial": TRIAL_BYTES,
        "checks": checks,
        "median_core_clock_ghz": [round(clock(result), 4)
                                  for result in results],
    }, indent=2) + "\n")
    print("\n" + tables)
    print("Results are in %s" % output.relative_to(ROOT))
    return 0


if __name__ == "__main__":
    sys.exit(main())
