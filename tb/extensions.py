#!/usr/bin/env python3
"""Check the generated code in addition to the two SDCC regression tests."""
from pathlib import Path
import re
import subprocess
import sys

import sim

compiler, tree, dest = sys.argv[1:]
out = Path(dest).resolve()
out.mkdir(exist_ok=True, parents=True)
source = Path(tree).resolve()
flags = ['-I' + str(source / 'device/include')]
program = '''
volatile unsigned char sink;
void foo(unsigned char n) {
    _Bool p = n;
    sink = n;
    if (p) sink = 11;
}
volatile __data __at(0x30) unsigned char result[3];
void main(void) {
    foo(0); result[0] = sink;
    foo(1); result[1] = sink;
    foo(255); result[2] = sink;
}
'''
ram = sim.run(compiler, out, 'flag', program)
assert [ram[i] for i in range(0x30, 0x33)] == [0, 11, 11]
asm = (out / 'flag.asm').read_text()
assert not re.search(r'^_foo_p_\w+:', asm, re.M), 'unexpected _Bool spill'

# Reuse the upstream test verbatim. Only the test runner is unnecessary here.
(out / 'testfwk.h').write_text('#define ASSERT(expr) do { if (!(expr)) failures++; } while (0)\nvolatile unsigned char failures;\n')
test = source / 'support/regression/tests/mcs51-switch-edges.c'
subprocess.run([compiler, '-mmcs51', '-I' + str(out), *flags, '-S', str(test), '-o', str(out / 'switch.asm')], check=True)
asm = (out / 'switch.asm').read_text()
for name, live in [('foo', False), ('bar', True)]:
    body = asm.split('\n_' + name + ':', 1)[1].split('\n_', 1)[0]
    code = [''.join(line.split()) for line in body.splitlines() if not line.lstrip().startswith(';')]
    dispatch = code[code.index('lcall___divulong') + 1:code.index('jmp@a+dptr')]
    for move in ('movr6,b', 'movr7,a'):
        assert (move in dispatch) == live, (name, move, dispatch)
print('PASS: local flag, dead and live switch results')
