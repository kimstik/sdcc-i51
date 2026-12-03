#!/usr/bin/env python3

import pathlib
import re
import subprocess
import sys

SOURCE = """
unsigned int shift_byte(unsigned char x) { unsigned int y = (unsigned int)x << 3; return y + 1; }
unsigned int shift_full(unsigned int x) { unsigned int y = x << 3; return y + 1; }
unsigned int shift_signed(signed char x) { unsigned int y = (unsigned int)x << 3; return y + 1; }
unsigned int shift_two(unsigned char x) { unsigned int y = (unsigned int)x << 2; return y + 1; }
unsigned int shift_four(unsigned char x) { unsigned int y = (unsigned int)x << 4; return y + 1; }
unsigned long shift_wide(unsigned char x) { unsigned long y = (unsigned long)x << 3; return y + 1; }
unsigned int shift_bank(unsigned char x) __using(1) { unsigned int y = (unsigned int)x << 3; return y + 1; }
volatile unsigned char shift_input;
unsigned int shift_volatile(void) { unsigned int y = (unsigned int)shift_input << 3; return y + shift_input; }
"""


def main():
    compiler = str(pathlib.Path(sys.argv[1]).resolve())
    out = pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else 'tb/tmp/shift')
    out.mkdir(parents=True, exist_ok=True)
    source = out / 'shift.c'
    source.write_text(SOURCE, encoding='utf-8')
    checks = []
    for mode, options in [('default', []), ('no-middle-prop', ['--nogenconstprop'])]:
        asmfile = out / f'{mode}.asm'
        subprocess.run([compiler, '-mmcs51', '--model-small', *options, '-S', str(source), '-o', str(asmfile)], check=True)
        asm = asmfile.read_text(encoding='utf-8')
        for name in ['byte', 'full', 'signed', 'two', 'four', 'wide', 'bank', 'volatile']:
            match = re.search(rf'^_shift_{name}:\s*\n(.*?)(?=^_[A-Za-z_]\w*:|\Z)', asm, re.M | re.S)
            body = match[1] if match is not None else ''
            instructions = '\n'.join(line.strip() for line in body.splitlines() if line.strip() and not line.lstrip().startswith(';'))
            folded = re.search(r'mov\s+(r[0-7]),\s*a\nanl\s+a,\s*#0x07\nmov\s+(r[0-7]),\s*a\nxrl\s+a,\s*\1\nmov\s+\1,\s*a\nmov\s+a,\s*\2\b', instructions) is not None
            expected = name in ['byte', 'bank', 'volatile']
            checks.append((f'{mode} {name}: shift', match is not None and folded == expected))
            if name == 'volatile':
                reads = re.findall(r'^\s*mov\s+(?:a|r[0-7]),\s*_shift_input\s*$', body, re.M)
                checks.append((f'{mode} volatile: two reads', len(reads) == 2))
    for name, passed in checks:
        print(f'{"PASS" if passed else "FAIL"} {name}')
    print(f'{sum(passed for _, passed in checks)}/{len(checks)} shift checks passed')
    return not all(passed for _, passed in checks)


if __name__ == '__main__':
    sys.exit(main())
