#!/usr/bin/env python3

# The register tracker pass after the rules drops a reload "mov a,rN" when A
# still holds rN; the rules then run once more and drop the "mov rN,a" this
# left dead. A copy still read after A changed must stay.

import pathlib
import re
import subprocess
import sys

import sim

SOURCE = """
__data __at (0x30) unsigned char result[8];
__xdata unsigned char p[8];
unsigned char foo(unsigned char s) { return s & 6; }
unsigned char dead_copy(unsigned char s)
{
  unsigned char r = foo(s);
  if (r) { p[6] = r; return 1; }
  r = foo(s >> 4);
  if (r) { p[6] = r; return 2; }
  return 0;
}
unsigned char live_copy(unsigned char s)
{
  unsigned char r = foo(s);
  if (r) { p[6] = r; p[5] = 0x11; p[7] = r; return 1; }
  return 0;
}
void main(void)
{
  result[0] = dead_copy(0x16); result[1] = p[6];
  result[2] = dead_copy(0x41); result[3] = p[6];
  result[4] = dead_copy(0x81); result[5] = p[6];
  result[6] = live_copy(0x04); result[7] = p[7];
}
"""

EXPECTED = [1, 6, 2, 4, 0, 4, 1, 4]

# name, function, copy, whether the copy must go
CASES = [
    ('dead copy', 'dead_copy', 'mov\tr7,a', True),
    ('copy read after a write of a', 'live_copy', 'mov\tr7,a', False),
]


def main():
    compiler = str(pathlib.Path(sys.argv[1]).resolve())
    out = pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else 'tb/tmp/deadcopy')
    out.mkdir(parents=True, exist_ok=True)
    failed = 0
    cfile, asmfile = out / 'deadcopy.c', out / 'deadcopy.asm'
    cfile.write_text(SOURCE, encoding='utf-8')
    subprocess.run([compiler, '-mmcs51', '-S', str(cfile), '-o', str(asmfile)], check=True)
    asm = asmfile.read_text(encoding='utf-8')
    for name, function, copy, dead in CASES:
        body = re.search(rf'^_{function}:\n(.*?)(?=^_\w+:|\Z)', asm, re.M | re.S)
        ok = body is not None and (copy in [l.split(';')[0].strip() for l in body[1].splitlines()]) != dead
        print(f'{"PASS" if ok else "FAIL"} {"FIRE" if dead else "KEEP"} {name}')
        failed += not ok
    iram = sim.run(compiler, out, 'run', SOURCE, [])
    result = [iram[0x30 + i] for i in range(len(EXPECTED))]
    ok = result == EXPECTED
    print(f'{"PASS" if ok else "FAIL"} run: {result} expected {EXPECTED}')
    failed += not ok
    print(f'{len(CASES) + 1 - failed}/{len(CASES) + 1} dead copy checks passed')
    return bool(failed)


if __name__ == '__main__':
    sys.exit(main())
