#!/usr/bin/env python3

# The mcs51 runtime helpers of the library, compiled with --peep-asm, run in
# uCsim: a caller keeps r0 and dptr across __gptrget, __gptrgetc and __gptrput,
# and __divuint divides. Their inline assembler ends in "ret" and calls
# nothing, so a peephole rule that takes it for a C function return or reads
# an operand with its comment breaks them.
# Usage: helpers.py <sdcc> <library source tree> <include dir> [out]

import pathlib
import subprocess
import sys

import sim

HELPERS = ['_gptrget.c', '_gptrgetc.c', '_gptrput.c', '_divuint.c']

DIVISIONS = [(1000, 7), (65535, 257), (12345, 16), (0x1234, 0x1234), (0x8000, 3)]


def harness():
    lines = ['_B_5 = 0xf5', '_B_6 = 0xf6', '_B_7 = 0xf7']
    # read twice through a data space pointer: A, r0 and dph after each call, dpl after the second
    for helper, base in (('__gptrget', 0x30), ('__gptrgetc', 0x38)):
        lines += ['mov\tr0,#0x55', 'mov\tdptr,#0x0068', 'mov\tb,#0x40', f'lcall\t{helper}',
                  f'mov\t0x{base:02x},a', f'mov\t0x{base + 1:02x},r0', f'mov\t0x{base + 2:02x},dph', 'inc\tdptr', f'lcall\t{helper}',
                  f'mov\t0x{base + 3:02x},a', f'mov\t0x{base + 4:02x},r0', f'mov\t0x{base + 5:02x},dph', f'mov\t0x{base + 6:02x},dpl']
    # write twice through a data space pointer: r0 and dph after each call, dpl after the second, then the bytes
    lines += ['mov\tr0,#0x55', 'mov\tdptr,#0x006a', 'mov\tb,#0x40', 'mov\ta,#0x33', 'lcall\t__gptrput', 'mov\t0x40,r0', 'mov\t0x41,dph',
              'inc\tdptr', 'mov\ta,#0x44', 'lcall\t__gptrput', 'mov\t0x42,r0', 'mov\t0x43,dph', 'mov\t0x44,dpl', 'mov\t0x45,0x6a', 'mov\t0x46,0x6b']
    for i, (x, y) in enumerate(DIVISIONS):
        lines += [f'mov\tdptr,#0x{x:04x}', f'mov\t___divuint_PARM_2,#0x{y & 0xff:02x}', f'mov\t(___divuint_PARM_2 + 1),#0x{y >> 8:02x}',
                  'lcall\t___divuint', f'mov\t0x{0x48 + 2 * i:02x},dpl', f'mov\t0x{0x49 + 2 * i:02x},dph']
    return '__asm__ ("' + '\\n'.join(l.replace('\t', '\\t') for l in lines) + '");'


SOURCE = """
__data __at (0x30) unsigned char result[0x28];
__data __at (0x68) unsigned char cell[4];
// --xstack asks for the set-up of the external stack, which the helpers do not use
void init_xstack(void) __naked { __asm__ ("__sdcc_init_xstack::"); }
void main(void) { cell[0] = 0x11; cell[1] = 0x22; %s }
""" % harness()

EXPECTED = {0x30: [0x11, 0x55, 0x00, 0x22, 0x55, 0x00, 0x69], 0x38: [0x11, 0x55, 0x00, 0x22, 0x55, 0x00, 0x69],
            0x40: [0x55, 0x00, 0x55, 0x00, 0x6b, 0x33, 0x44], 0x48: [b for x, y in DIVISIONS for b in ((x // y) & 0xff, (x // y) >> 8)]}

MODES = {'pa': ['--peep-asm'], 'pax': ['--peep-asm', '--opt-code-size', '--stack-auto', '--xstack']}


def source(root, name):
    # the mcs51 version where the library has more than one
    found = sorted(root.rglob(name), key=lambda p: ('mcs51' not in str(p), str(p)))
    if not found:
        raise SystemExit(f'{name} not found in {root}')
    return found[0]


def main():
    compiler = str(pathlib.Path(sys.argv[1]).resolve())
    root, include = pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3])
    out = pathlib.Path(sys.argv[4] if len(sys.argv) > 4 else 'tb/tmp/helpers')
    failed = 0
    for mode, options in MODES.items():
        objects = []
        for name in HELPERS:
            src, rel = source(root, name), (out / mode / name).with_suffix('.rel')
            rel.parent.mkdir(parents=True, exist_ok=True)
            subprocess.run([compiler, '-mmcs51', *options, f'-I{include}', '-c', str(src), '-o', str(rel)], check=True)
            objects.append(str(rel.resolve()))
        iram = sim.run(compiler, out / mode, 'run', SOURCE, options + objects)
        for base, expected in EXPECTED.items():
            result = [iram[base + i] for i in range(len(expected))]
            ok = result == expected
            failed += not ok
            print(f'{"PASS" if ok else "FAIL"} {mode} 0x{base:02x}: {" ".join(f"{b:02x}" for b in result)} expected {" ".join(f"{b:02x}" for b in expected)}')
    total = len(MODES) * len(EXPECTED)
    print(f'{total - failed}/{total} helper checks passed')
    return bool(failed)


if __name__ == '__main__':
    sys.exit(main())
