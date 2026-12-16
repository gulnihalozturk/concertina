"""Tests for macho_asm.py."""

import macho_asm


def words(text):
    return [line.split() for line in macho_asm.translate(text).splitlines()]


def test_symbols_labels_and_separators():
    assert words("# 1 \"file.S\"\n"
                 ".globl crypt; crypt:\n"
                 "  bl local_function // comment ; here\n"
                 "  b.ne .Lloop /* two\n lines */\n"
                 ".Lloop:\n"
                 "  bl crypt\n"
                 "  bl crypt4x\n") == [
        [".globl", "_crypt"], ["_crypt:"], ["bl", "local_function"],
        ["b.ne", "Lloop"], ["Lloop:"], ["bl", "_crypt"], ["bl", "crypt4x"]]


def test_addresses_and_sections():
    assert words('.section ".rodata", "a"\n'
                 "adrp \\dst, \\sym\n"
                 "add \\dst, \\dst, :lo12:\\sym\n") == [
        [".section", "__TEXT,__const"],
        ["adrp", "\\dst,", "\\sym@PAGE"],
        ["add", "\\dst,", "\\dst,", "\\sym@PAGEOFF"]]


def test_macro_arguments_get_commas():
    assert words(".macro multiply X Y\n.endm\n"
                 "multiply v0 v1\nmultiply v0, v1\nadd x0, x0, x1\n")[2:] == [
        ["multiply", "v0,", "v1"], ["multiply", "v0,", "v1"],
        ["add", "x0,", "x0,", "x1"]]


def test_subsection_becomes_a_jump_and_previous_section_is_kept():
    assert words(".previous\nbcs 0f\n.subsection 1\n0: nop\n.previous\n"
                 "ret\n") == [
        [".previous"], ["bcs", "0f"], ["b", "Lskip_subsection\\@"],
        ["0:", "nop"], ["Lskip_subsection\\@:"], ["ret"]]
