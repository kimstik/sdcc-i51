#!/usr/bin/env python3
"""Run shared C51 REGPARMS leaves through SDCC small, non-reentrant, bank 0.

Usage: keil.py compiler [output-directory]
"""

from pathlib import Path
import sys

from sim import run


FIXTURES = Path(__file__).with_name("keil")
# Low byte first. Cx51 User's Guide: Parameter Passing in Registers, Function Return Values.
C51_ARGS = ((7, 6), (5, 4), (3, 2))
C51_RESULT = C51_ARGS[0]
DPTR = ("dpl", "dph")


def word_layout(name, count, registers=C51_ARGS):
    """Map unsigned int arguments from SDCC to C51 and the result back to SDCC."""
    if not 1 <= count <= len(registers):
        raise ValueError("expected one to three register arguments")
    native = [DPTR]
    for position in range(2, count + 1):
        slot = f"_{name}_PARM_{position}"
        native.append((slot, f"({slot} + 1)"))
    return list(zip(native, registers)), (C51_RESULT, DPTR)


def bridge(leaf, count, registers=C51_ARGS):
    name = f"keil_{leaf}"
    args, (result, dest) = word_layout(name, count, registers)
    # The leaves touch no other Rn and do not switch banks. PUSH/POP use physical addresses.
    saved = sorted(reg for _, pair in args for reg in pair)
    asm = [f"push 0x{reg:02x}" for reg in saved]
    for src, pair in args:
        asm.extend(f"mov r{reg},{byte}" for reg, byte in zip(pair, src))
    asm.append(f"lcall {name}_body")
    asm.extend(f"mov {byte},r{reg}" for byte, reg in zip(dest, result))
    asm.extend(f"pop 0x{reg:02x}" for reg in reversed(saved))
    asm.extend(("ret", f"{name}_body:"))
    body = (FIXTURES / f"{leaf}.inc").read_text(encoding="ascii")
    params = ", ".join(f"unsigned int x{i}" for i in range(count))
    unused = " ".join(f"x{i};" for i in range(count))
    code = "\n        ".join(asm)
    return f"""
unsigned int {name}({params}) __naked
{{
    {unused}
    __asm
        {code}
{body}    __endasm;
}}
"""


def main():
    compiler = str(Path(sys.argv[1]).resolve())
    out = Path(sys.argv[2] if len(sys.argv) > 2 else "tb/tmp/keil")
    caller = (FIXTURES / "caller.c").read_text(encoding="ascii")
    leaves = (("inc16", 1), ("sub16", 2), ("subxor16", 3))
    # Reverse one argument pair at a time. Only 0x0101 and 0x5a5a survive a byte swap.
    ok = True
    for swap, expected in ((0, [1] * 9), (2, [1] * 3 + [0, 1, 0] * 2), (3, [1] * 6 + [0, 0, 1])):
        layout = [pair[::-1] if i == swap else pair for i, pair in enumerate(C51_ARGS, 1)]
        source = "".join(bridge(leaf, count, layout) for leaf, count in leaves) + caller
        for mode, flags in (("default", ()), ("no-peep", ("--no-peep",))):
            name = f"{mode}-swapped{swap}" if swap else mode
            iram = run(compiler, out, name, source, flags)
            actual = [iram.get(0x30 + i) for i in range(len(expected))]
            print(f"{name}: {actual} (expected {expected})")
            ok &= actual == expected
    return not ok


if __name__ == "__main__":
    sys.exit(main())
