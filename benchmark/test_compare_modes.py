"""Tests for compare_modes.py that need neither a compiler nor a network."""

import pytest

import compare_modes


def make_result(ghz=4.0):
    """A complete result in which every call takes 1 ns per byte, except
    Concertina, which takes 10 (HMAC-SHA3-256) or 20 ns per byte."""
    slow = {base: 10.0 * number for number, (base, _)
            in enumerate(compare_modes.BASES, 1)}
    result = {}
    for bits in compare_modes.KEY_BITS:
        for row, _, _ in compare_modes.rows_for(bits):
            for size in compare_modes.SIZES:
                ns = size * slow.get(row, 1.0)
                for operation in ("setkey", "encrypt", "decrypt"):
                    result[(row, bits, operation, size)] = (ns, ns * ghz, ghz)
    return result


def test_parse_reads_all_fields():
    values = compare_modes.parse(
        "time,hctr2,software,256,encrypt,4096,36056.100,162252.450,4.5000\n")
    assert values == {(("hctr2", "software"), 256, "encrypt", 4096):
                      (36056.1, 162252.45, 4.5)}


def test_keep_best_takes_time_and_cycles_separately():
    best = {}
    compare_modes.keep_best(best, {"k": (100.0, 450.0, 4.5)})
    compare_modes.keep_best(best, {"k": (110.0, 440.0, 4.0)})
    assert best == {"k": (100.0, 440.0, 4.0)}
    compare_modes.keep_best(best, {"k": (200.0, 900.0, 4.5)})
    assert best == {"k": (100.0, 440.0, 4.0)}


@pytest.mark.parametrize("output", [
    "garbage\n",
    "time,hctr2,software,256,encrypt,4096\n",
    "time,a,none,128,encrypt,32,1.0,4.0,4.0\n"
    "time,a,none,128,encrypt,32,2.0,8.0,4.0\n",
])
def test_parse_rejects_unexpected_output(output):
    with pytest.raises(ValueError):
        compare_modes.parse(output)


def test_adiantum_is_only_listed_with_aes_256():
    names_128 = {row[0][0] for row in compare_modes.rows_for(128)}
    names_256 = {row[0][0] for row in compare_modes.rows_for(256)}
    assert names_256 - names_128 == {"adiantum"}


def test_units():
    result = make_result(ghz=4.0)
    row = ("hctr2", "hardware")
    # 1 ns per byte at 4 GHz is 4 cycles per byte and 1000 MB/s.
    assert compare_modes.cpb(result, row, 256, "encrypt", 512) == 4.0
    assert compare_modes.megabytes(result, row, 256, "encrypt", 512) == 1000.0


def test_markdown_tables_are_complete():
    text = compare_modes.markdown([make_result(), make_result(5.0)],
                                  compare_modes.SIZES)
    tables = 6 * len(compare_modes.KEY_BITS)
    assert text.count("|---|") >= tables
    assert "| Concertina | HMAC-SHA3-256, software | 40.00 / 40.00 |" in text
    assert "| Concertina | HMAC-SHA-256, software | 80.00 / 80.00 |" in text
    assert "| HCTR2 | POLYVAL, software | 4.00 / 4.00 |" in text
    assert "| HCTR2 | POLYVAL, software | 10.00 | 10.00 |" in text
    assert "| HCTR2 | POLYVAL, software | 20.00 | 20.00 |" in text
    assert "| Concertina | HMAC-SHA-256, software | 0.50 | 0.50 |" in text
    assert "run 1 4.00, run 2 5.00 GHz" in text


def test_markdown_fails_on_a_missing_result():
    result = make_result()
    del result[(("heh", "software"), 256, "decrypt", 64)]
    with pytest.raises(KeyError):
        compare_modes.markdown([result], compare_modes.SIZES)


def test_latex_has_two_lines_per_mode():
    text = compare_modes.latex(make_result(), 256, compare_modes.SIZES,
                               "Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz",
                               "gcc (Ubuntu 15.2.0-16ubuntu1) 15.2.0")
    assert text.count("& Enc &") == len(compare_modes.rows_for(256))
    assert text.count("& Dec &") == len(compare_modes.rows_for(256))
    assert "AES-256 on Intel Core i7-10750H (gcc 15.2.0)." in text


def test_every_upstream_has_a_patch_and_a_full_commit():
    for name, (_, commit) in compare_modes.UPSTREAMS.items():
        patch = compare_modes.MODES / "patches" / (name + ".patch")
        assert patch.read_bytes().startswith(b"diff --git ")
        assert b"\r\n" not in patch.read_bytes()
        assert len(commit) == 40
