#!/usr/bin/env python3

"""Check mcs51 bit reads and writes in generated C and in uCsim."""

from pathlib import Path
import re
import sys

import sim

SOURCE = """
__xdata __at (0x8123) volatile unsigned char port;
__data __at (0x30) volatile unsigned char result;
__sbit __at (0xe1) acc_bit;
__sbit __at (0xf1) b_bit;
__sfr __at (0xf0) b_byte;
__bit selected;

void write_if_set(void) { if (port & 2) port = 4; }
void write_if_clear(void) { if (!(port & 2)) port = 4; }
void read_acc(void) { port = 2; selected = acc_bit; port = 2; }
void read_b(void) { port = 2; selected = acc_bit & b_bit; port = 2; }
void clear_acc(void) { port = 2; acc_bit = 0; port = 2; }
void clear_b(void) { port = 2; b_bit = 0; port = 2; }
void write_acc(void) { port = 2; acc_bit = selected; port = 2; }

void main(void)
{
    result = 0;
    port = 2;
    write_if_set();
    if (port != 4) return;
    port = 0;
    write_if_set();
    if (port != 0) return;
    write_if_clear();
    if (port != 4) return;
    port = 2;
    write_if_clear();
    if (port != 2) return;

    read_acc();
    if (!selected || port != 2) return;
    b_byte = 2;
    read_b();
    if (!selected || port != 2) return;
    clear_b();
    if (b_bit || port != 2) return;
    read_b();
    if (selected || port != 2) return;
    clear_acc();
    if (port != 2) return;
    write_acc();
    if (port != 2) return;
    result = 0x5a;
}
"""

# Match the bit instruction and count the loads of the same XDATA address.
CASES = (
    ("write_if_set", r"jnb\s+acc\.1,", 1),
    ("write_if_clear", r"jb\s+acc\.1,", 1),
    ("read_acc", r"mov\s+c,\s*_acc_bit\b", 1),
    ("read_b", r"anl\s+c,\s*_b_bit\b", 1),
    ("clear_acc", r"clr\s+_acc_bit\b", 2),
    ("clear_b", r"clr\s+_b_bit\b", 2),
    ("write_acc", r"mov\s+_acc_bit,\s*c\b", 2),
)


def main():
    compiler = str(Path(sys.argv[1]).resolve())
    out = Path(sys.argv[2] if len(sys.argv) > 2 else "tb/tmp/bit_effects").resolve()
    iram = sim.run(compiler, out, "bit_effects", SOURCE)
    asm = (out / "bit_effects.asm").read_text(encoding="utf-8")
    checks = [("uCsim result", iram.get(0x30) == 0x5a)]
    for name, instruction, expected in CASES:
        match = re.search(rf"^_{name}:\n(.*?)(?=^_\w+:|\Z)", asm, re.M | re.S)
        body = match[1] if match else ""
        loads = len(re.findall(r"^\s*mov\s+dptr,\s*#_port\s*$", body, re.M))
        checks.append((f"{name}: {loads} DPTR loads (expected {expected})",
                       bool(re.search(rf"^\s*{instruction}", body, re.M)) and loads == expected))
    iram = sim.run(compiler, out, "bit_effects_no_peep", SOURCE, ["--no-peep"])
    checks.append(("uCsim result (--no-peep)", iram.get(0x30) == 0x5a))
    # A label embedded in the bit name must not hide the branch target on the same line.
    raw = (out / "bit_effects_no_peep.asm").read_text(encoding="utf-8")
    label = re.search(r"^\s*jn?b\s+_selected,\s*(\d+\$)", raw, re.M)[1]
    source = SOURCE.replace("selected", "selected" + label)
    iram = sim.run(compiler, out, "bit_label", source, ["--fdollars-in-identifiers"])
    checks.append((f"branch target in _selected{label}", iram.get(0x30) == 0x5a))
    for name, passed in checks:
        print(f'{"PASS" if passed else "FAIL"} {name}')
    return not all(passed for _, passed in checks)


if __name__ == "__main__":
    sys.exit(main())
