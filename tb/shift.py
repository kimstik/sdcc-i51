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
unsigned int shift_narrow_long(unsigned long x) { return (unsigned int)(x >> 5); }
unsigned int shift_narrow_one(unsigned long x) { return (unsigned int)(x >> 1); }
// Reduced arithmetic from sigrok fx2lib/lib/serial.c:sio0_init (not its I/O).
unsigned int shift_narrow_serial(unsigned long x, unsigned int baud) { x /= baud; x += 1; x /= 2; return 0xffff - (unsigned int)x; }
unsigned long shift_narrow_serial_full(unsigned long x, unsigned int baud) { x /= baud; x += 1; x /= 2; return x; }
unsigned int shift_narrow_two(unsigned long x) { return (unsigned int)(x >> 2); }
unsigned char shift_narrow_byte(unsigned int x) { return (unsigned char)(x >> 3); }
unsigned char shift_narrow_byte_two(unsigned int x) { return (unsigned char)(x >> 2); }
unsigned char shift_narrow_four(unsigned int x) { return (unsigned char)(x >> 4); }
unsigned char shift_narrow_six(unsigned int x) { return (unsigned char)(x >> 6); }
unsigned char shift_narrow_seven(unsigned int x) { return (unsigned char)(x >> 7); }
int shift_narrow_signed(long x) { return (int)(x >> 5); }
unsigned int shift_narrow_bank(unsigned long x) __using(1) { return (unsigned int)(x >> 5); }
unsigned long shift_narrow_full(unsigned long x) { return x >> 5; }
unsigned long shift_narrow_multi(unsigned long x) { unsigned long y = x >> 5; return y + (unsigned int)y; }
unsigned int shift_narrow_eight(unsigned long x) { return (unsigned int)(x >> 8); }
unsigned int shift_narrow_variable(unsigned long x, unsigned char n) { return (unsigned int)(x >> n); }
unsigned char shift_narrow_bitint(unsigned _BitInt(9) x) { return (unsigned char)(x >> 3); }
_Bool shift_narrow_bool(unsigned long x) { return (_Bool)(x >> 5); }
volatile unsigned long shift_wide_input;
volatile unsigned long shift_wide_output;
unsigned int shift_narrow_volatile(void) { shift_wide_output = shift_wide_input >> 5; return (unsigned int)shift_wide_output; }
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
        subprocess.run([compiler, '-mmcs51', '--model-small', *options, '--fverbose-asm', '-S', str(source), '-o', str(asmfile)], check=True)
        asm = asmfile.read_text(encoding='utf-8')
        for name in ['byte', 'full', 'signed', 'two', 'four', 'wide', 'bank', 'volatile']:
            match = re.search(rf'^_shift_{name}:\s*\n(.*?)(?=^_[A-Za-z_]\w*:|\Z)', asm, re.M | re.S)
            body = match[1] if match is not None else ''
            instructions = '\n'.join(line.strip() for line in body.splitlines() if line.strip() and not line.lstrip().startswith(';'))
            folded = re.search(r'swap\s+a\nrr\s+a\nmov\s+(r[0-7]),\s*a\nanl\s+a,\s*#0x07\nmov\s+(r[0-7]),\s*a\nxrl\s+a,\s*\1\b', instructions) is not None
            expected = name in ['byte', 'bank', 'volatile']
            checks.append((f'{mode} {name}: shift', match is not None and folded == expected))
            if name == 'volatile':
                reads = re.findall(r'^\s*mov\s+(?:a|r[0-7]),\s*_shift_input\s*$', body, re.M)
                checks.append((f'{mode} volatile: two reads', len(reads) == 2))
        for name, expected in [('long', 2), ('one', 2), ('serial', 2), ('serial_full', 0), ('two', 2), ('byte', 1), ('byte_two', 0), ('four', 1), ('six', 1), ('seven', 1),
                               ('signed', 2), ('bank', 2), ('full', 0), ('multi', 0), ('bool', 0), ('volatile', 0), ('eight', 0), ('variable', 0), ('bitint', 0)]:
            match = re.search(rf'^_shift_narrow_{name}:\s*\n(.*?)(?=^_[A-Za-z_]\w*:|\Z)', asm, re.M | re.S)
            body = match[1] if match is not None else ''
            narrowed = re.search(r'genRightShiftNarrow \(\d+\), live (\d+)', body)
            checks.append((f'{mode} narrow {name}', match is not None and (int(narrowed[1]) if narrowed else 0) == expected))
            if name in ['one', 'two']:
                bits = re.findall(r'^\s*mov\s+c,acc\.(\d)', body, re.M)
                checks.append((f'{mode} narrow {name}: carry source', bits == (['0'] if name == 'one' else ['0', '1'])))
    for name, passed in checks:
        print(f'{"PASS" if passed else "FAIL"} {name}')
    print(f'{sum(passed for _, passed in checks)}/{len(checks)} shift checks passed')
    return not all(passed for _, passed in checks)


if __name__ == '__main__':
    sys.exit(main())
