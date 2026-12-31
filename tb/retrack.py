#!/usr/bin/env python3

import pathlib
import re
import subprocess
import sys

import sim

SOURCE = """
void fail(unsigned char line);
void lifecycle(void) {
    static volatile unsigned _BitInt(15) value = 0x2a55;
    unsigned _BitInt(15) captured = value;
    unsigned _BitInt(15) mixed = (captured >> 8) | (captured << 14);
    if (mixed != 0x402a)
        fail(1);
}
"""

# A retrack rule with an empty replacement that deletes the last line of a
# function leaves no region to track.
EMPTY_SOURCE = """
unsigned char g;
void last(void) { g = 1; }
"""

EMPTY_RULE = 'replace retrack {\n\tret\n} by {\n}\n'

# A direct JZ and a loop back edge both reach zero after the replacement.
# Counting the removed JZ twice makes retrack assume A == 0 on the back edge.
TAIL_SOURCE = '''
__data __at (0x30) volatile unsigned char out;
volatile unsigned char x, y;
void foo(void) {
    if (!x) goto zero;
    if (!out) goto zero;
    for (;;);
zero: out = 0;
    if (--y) goto zero;
}
void main(void) {
    x = 0; out = 3; y = 2;
    foo();
}
'''

TAIL_RULE = '''replace tail {
    jz\t%1
%2:
    sjmp\t%2
%1:
} by {
%2:
    jnz\t%2
%1:
} if labelRefCount(%2 1), labelRefCountChange(%1 -1)
'''


def check_tail(compiler, out):
    rule = out / 'tail.def'
    rule.write_text(TAIL_RULE, encoding='utf-8')
    ram = sim.run(compiler, out, 'tail', TAIL_SOURCE, ['--peep-file', str(rule.resolve())])
    asm = (out / 'tail.asm').read_text(encoding='utf-8')
    return ram[0x30] == 0 and re.search(r'^(\d+\$):\s+jnz\s+\1$', asm, re.M) is not None


def check_overlap(compiler, out, restart):
    name = 'overlap_restart' if restart else 'overlap'
    rule = out / f'{name}.def'
    modifier = ' restart' if restart else ''
    rule.write_text('replace tail' + modifier + ' {\n\tnop\n\tnop\n} by {\n\tclr\tc\n}\n', encoding='utf-8')
    source = 'void foo(void) __naked { __asm\nnop\nnop\nnop\nnop\nret\n__endasm; }\n'
    asm = out / f'{name}.asm'
    subprocess.run([compiler, '-mmcs51', '--c1mode', '--no-peep', '--peep-asm', '--peep-file', str(rule), '-o', str(asm)],
                   input=source, text=True, check=True)
    prefix = r'clr\s+c' if restart else r'nop\s+nop'
    return re.search(rf'^\s*{prefix}\s+clr\s+c\s+ret\s*$', asm.read_text(encoding='utf-8'), re.M) is not None


def main():
    compiler = str(pathlib.Path(sys.argv[1]).resolve())
    out = pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else 'tb/tmp/retrack')
    out.mkdir(parents=True, exist_ok=True)
    source = out / 'retrack.c'
    asmfile = out / 'retrack.asm'
    source.write_text(SOURCE, encoding='utf-8')
    rules = pathlib.Path(__file__).resolve().parent.parent / 'peep_mcs51.def'
    subprocess.run([compiler, '-mmcs51', '--model-small', '--fverbose-asm', '--peep-file', str(rules), '-S', str(source), '-o', str(asmfile)], check=True)
    asm = asmfile.read_text(encoding='utf-8')
    before, marker, body = asm.partition('_lifecycle:')
    symbol = r'_lifecycle_value_\w+'
    checks = [
        ('function', bool(marker)),
        ('retrack exercised', '<rule 1013 ' in body),
        ('initializer low', re.search(rf'^\s*mov\s+{symbol},\s*#0x55\s*$', before, re.M) is not None),
        ('initializer high', re.search(rf'^\s*mov\s+\({symbol}\s*\+\s*1\),\s*#0x2a\s*$', before, re.M) is not None),
        ('no leaked register', re.search(rf'^\s*mov\s+\({symbol}\s*\+\s*1\),\s*r[0-7]\s*$', before, re.M) is None),
    ]
    (out / 'empty.c').write_text(EMPTY_SOURCE, encoding='utf-8')
    (out / 'empty.def').write_text(EMPTY_RULE, encoding='utf-8')
    run = subprocess.run([compiler, '-mmcs51', '--peep-file', str(out / 'empty.def'), '-S', str(out / 'empty.c'), '-o', str(out / 'empty.asm')])
    empty = (out / 'empty.asm').read_text(encoding='utf-8') if run.returncode == 0 else ''
    last = re.search(r'^_last:\n(.*?)^\t\.area', empty, re.M | re.S)
    checks.append(('empty replacement at the end', last is not None and '\tret' not in last[1]))
    checks.append(('tail counts a removed branch once', check_tail(compiler, out)))
    checks.append(('rightmost overlapping match', check_overlap(compiler, out, False)))
    checks.append(('tail restart', check_overlap(compiler, out, True)))
    for name, passed in checks:
        print(f'{"PASS" if passed else "FAIL"} {name}')
    print(f'{sum(passed for _, passed in checks)}/{len(checks)} retrack checks passed')
    return not all(passed for _, passed in checks)


if __name__ == '__main__':
    sys.exit(main())
