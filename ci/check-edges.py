"""Check the actual regression source: runtime tests alone cannot detect a missed optimization."""
from pathlib import Path
import os
import subprocess


def bodies(asm):
    lines = [''.join(line.partition(';')[0].split()) for line in asm.splitlines()]
    code = [line for line in lines if line]
    start, middle, end = (code.index(label) for label in ('_foo:', '_bar:', '_testSwitchEdges:'))
    return code[start:middle], code[middle:end]


def check(before, after):
    foo, bar = before
    for body in before:
        i = body.index('lcall___divulong')
        j = body.index('jmp@a+dptr')
        if not (body[i+3:i+5] == ['movr6,b', 'movr7,a'] and i+5 < j and
                sum(line.startswith('ljmp') for line in body[j+2:j+6]) == 4):
            raise ValueError('expected high quotient bytes followed by a four-entry LJMP table')
    pos = foo.index('lcall___divulong') + 3
    if after != (foo[:pos] + foo[pos+2:], bar):
        raise ValueError('expected only MOV R6,B and MOV R7,A removed in foo; bar must not change')
    print('Only foo lost both high-byte copies; bar unchanged.')


if __name__ == '__main__':
    root = Path(os.environ['RUNNER_TEMP'])
    reg = root / 'patched/support/regression'
    results = []
    for variant in ('baseline', 'patched'):
        dest = root / 'dispatch' / variant
        dest.mkdir(parents=True)
        cc = root / (variant + '-install') / 'opt/sdcc/bin/sdcc'
        subprocess.run([cc, '-mmcs51', '--model-small', '-DNO_VARARGS', '-I' + str(reg / 'fwk/include'),
                        '-S', reg / 'tests/mcs51-switch-edges.c', '-o', 'edges.asm'], cwd=dest, check=True)
        results.append(bodies((dest / 'edges.asm').read_text()))
    check(*results)
