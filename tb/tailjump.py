#!/usr/bin/env python3

# A jump out of the function, "ljmp _f" from "lcall _f; ret" or from a call of
# a noreturn function, reads what the call of f followed by the return reads.
# The probe "P1 = n" in each function is rewritten by the extra rule only if
# the register is unused after it; the extra rules run after the default
# rules have turned the call and the return into the jump.

import pathlib
import re
import subprocess
import sys

import sim

SOURCE = """
__sfr __at (0x90) P1;
__data __at (0x30) unsigned char result[8];
volatile unsigned char got0, got1, got2, got3;
void take_char(unsigned char s) { got0 = s; }
void take_long(unsigned long v) { got0 = v; got1 = v >> 8; got2 = v >> 16; got3 = v >> 24; }
_Noreturn void stop(unsigned char s) { got0 = s; for (;;); }
unsigned char keep_dpl(void) __naked { __asm
  ret
__endasm; }
void dead_r7(void) { P1 = 1; take_char(1); }
void dead_dph(void) { P1 = 2; take_char(2); }
unsigned char returned_dpl(void) { __asm
  mov dpl,#0x5a
__endasm; P1 = 3; return keep_dpl(); }
void noreturn_r7(void) { P1 = 4; stop(4); }
void asm_jump(void) { P1 = 5; __asm
  ljmp _take_char
__endasm; }
void live_long(unsigned char x) { take_long(0x00345600 | x | ((unsigned long)x << 24)); }
void main(void)
{
  dead_r7(); result[0] = got0;
  dead_dph(); result[1] = got0;
  result[2] = returned_dpl();
  live_long(0x81); result[3] = got0; result[4] = got1; result[5] = got2; result[6] = got3;
}
"""

EXPECTED = [1, 2, 0x5a, 0x81, 0x56, 0x34, 0x81]

# name, extra options, function, probe, register, whether the register is unused after the probe
CASES = [
    ('caller saved register', [], 'dead_r7', 1, 'r7', True),
    ('register not a parameter', [], 'dead_dph', 2, 'dph', True),
    # the naked callee keeps DPL, which then returns from returned_dpl
    ('return value', [], 'returned_dpl', 3, 'dpl', False),
    ('noreturn callee', [], 'noreturn_r7', 4, 'r7', True),
    # the target of a jump in inline assembler need not return to the caller
    ('inline assembler', [], 'asm_jump', 5, 'r7', False),
    # with --peep-asm a jump without iCode may come from inline assembler
    ('rule output with --peep-asm', ['--peep-asm'], 'dead_r7', 1, 'r7', False),
    # a banked call jumps to a helper, whose register use is not known
    ('banked call', ['--model-huge'], 'dead_r7', 1, 'r7', False),
]


def main():
    compiler = str(pathlib.Path(sys.argv[1]).resolve())
    out = pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else 'tb/tmp/tailjump')
    out.mkdir(parents=True, exist_ok=True)
    failed = 0
    for i, (name, options, function, probe, register, unused) in enumerate(CASES):
        cfile, deffile, asmfile = (out / f'case{i}.{ext}' for ext in ('c', 'def', 'asm'))
        cfile.write_text(SOURCE, encoding='utf-8')
        deffile.write_text(f"replace {{\n\tmov\t_P1,#0x{probe:02x}\n}} by {{\n\t; <unused {register}>\n\tmov\t_P1,#0xff\n}} if notUsed('{register}')\n", encoding='utf-8')
        subprocess.run([compiler, '-mmcs51', '--fverbose-asm', '--peep-file', str(deffile), *options, '-S', str(cfile), '-o', str(asmfile)], check=True)
        body = re.search(rf'^_{function}:\n(.*?)(?=^_\w+:|\Z)', asmfile.read_text(encoding='utf-8'), re.M | re.S)
        ok = body is not None and (f'<unused {register}>' in body[1]) == unused
        print(f'{"PASS" if ok else "FAIL"} {"FIRE" if unused else "KEEP"} {name}')
        failed += not ok
    # the stores of the parameters of take_long must stay
    iram = sim.run(compiler, out, 'run', SOURCE, [])
    result = [iram[0x30 + i] for i in range(len(EXPECTED))]
    ok = result == EXPECTED
    print(f'{"PASS" if ok else "FAIL"} run: {result} expected {EXPECTED}')
    failed += not ok
    print(f'{len(CASES) + 1 - failed}/{len(CASES) + 1} tail jump checks passed')
    return bool(failed)


if __name__ == '__main__':
    sys.exit(main())
