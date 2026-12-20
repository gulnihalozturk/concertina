"""Translate the Linux AArch64 assembly for Apple's assembler.

The upstream projects ship their AArch64 code in the GNU dialect for ELF.
Apple's assembler uses Mach-O, where some things are written differently:

- ";" starts a comment, so every statement gets a line of its own;
- local labels start with "L" instead of ".L";
- C symbols start with an underscore;
- page addresses are written symbol@PAGE and symbol@PAGEOFF;
- read-only data is in the section __TEXT,__const;
- macro arguments need commas between them;
- .subsection does not exist. The only use is the rare carry case of AES-CTR,
  which no mode here calls; the code stays in place behind a jump.

The instructions themselves stay as they are.

As a program, it preprocesses one file with the given compiler command and
translates the result:

    python3 macho_asm.py INPUT.S OUTPUT.s cc -Iinclude
"""

import pathlib
import re
import subprocess
import sys

SKIP = "Lskip_subsection"


def split_statements(text):
    """Drop comments and line markers and put one statement on each line."""
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    for line in text.splitlines():
        if not line.startswith("#"):
            for statement in line.split("//")[0].split(";"):
                if statement.strip():
                    yield statement.rstrip()


def translate(text):
    """Take preprocessed GNU assembly and return it in Apple's dialect."""
    lines = list(split_statements(text))
    macros = {match.group(1) for match in
              (re.match(r"\s*\.macro\s+(\w+)", line) for line in lines)
              if match}
    in_subsection = False
    for number, line in enumerate(lines):
        words = line.split()
        if words[0] == ".subsection":
            line = "\tb\t%s\\@" % SKIP
            in_subsection = True
        elif words[0] == ".previous" and in_subsection:
            line = "%s\\@:" % SKIP
            in_subsection = False
        elif words[0] in macros and len(words) > 2 and "," not in line:
            line = "\t%s\t%s" % (words[0], ", ".join(words[1:]))
        lines[number] = line
    text = "\n".join(lines) + "\n"
    text = re.sub(r"\.L(?=\w)", "L", text)
    text = re.sub(r"\badrp(\s+\S+,\s*)(\S+)", r"adrp\1\2@PAGE", text)
    text = re.sub(r":lo12:(\S+)", r"\1@PAGEOFF", text)
    text = re.sub(r'\.section\s+"?\.rodata.*', ".section __TEXT,__const",
                  text)
    for name in set(re.findall(r"^\s*\.globl\s+(\w+)", text, re.M)):
        text = re.sub(r"(?<![\w.\\])%s\b" % name, "_" + name, text)
    return text


def main(argv):
    source, target, *compiler = argv
    result = subprocess.run(compiler + ["-E", source], stdout=subprocess.PIPE,
                            text=True, check=False)
    if result.returncode == 0:
        pathlib.Path(target).write_text(translate(result.stdout))
    return result.returncode


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
