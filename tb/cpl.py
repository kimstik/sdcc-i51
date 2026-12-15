#!/usr/bin/env python3

# Rule 265 turns "mov b,c / cpl b" into "cpl c / mov b,c"; after a "cpl c"
# rule 262 removes the pair. Every byte is tested and the results are summed
# and counted, and compared with the values computed here.

import pathlib
import re
import subprocess
import sys

import sim

SOURCE = """
__data __at (0x30) unsigned int result[4];
unsigned char nonzero(unsigned char x) { return x != 0; }
unsigned char zero(unsigned char x) { return !x; }
void main(void)
{
  unsigned int i;
  result[0] = result[1] = result[2] = result[3] = 0;
  for (i = 0; i < 256; i++)
    {
      result[0] += nonzero(i) ? i : 0;
      result[1] += zero(i) ? 0 : i;
      result[2] += nonzero(i);
      result[3] += zero(i);
    }
}
"""

EXPECTED = [sum(v for v in range(256) if v), sum(v for v in range(256) if v), 255, 1]

# name, function, whether rule 262 fires
CASES = [
    ('cpl c pair left by 265', 'nonzero', True),
    ('single cpl c', 'zero', False),
]


def main():
    compiler = str(pathlib.Path(sys.argv[1]).resolve())
    out = pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else 'tb/tmp/cpl')
    out.mkdir(parents=True, exist_ok=True)
    failed = 0
    cfile, asmfile = out / 'cpl.c', out / 'cpl.asm'
    cfile.write_text(SOURCE, encoding='utf-8')
    subprocess.run([compiler, '-mmcs51', '--fverbose-asm', '-S', str(cfile), '-o', str(asmfile)], check=True)
    asm = asmfile.read_text(encoding='utf-8')
    for name, function, fires in CASES:
        body = re.search(rf'^_{function}:\n(.*?)(?=^_\w+:|\Z)', asm, re.M | re.S)
        ok = body is not None and ('Peephole 262' in body[1]) == fires
        print(f'{"PASS" if ok else "FAIL"} {"FIRE" if fires else "KEEP"} {name}')
        failed += not ok
    iram = sim.run(compiler, out, 'run', SOURCE, [])
    result = [iram[0x30 + 2 * i] | iram[0x31 + 2 * i] << 8 for i in range(len(EXPECTED))]
    ok = result == EXPECTED
    print(f'{"PASS" if ok else "FAIL"} run: {result} expected {EXPECTED}')
    failed += not ok
    print(f'{len(CASES) + 1 - failed}/{len(CASES) + 1} cpl checks passed')
    return bool(failed)


if __name__ == '__main__':
    sys.exit(main())
