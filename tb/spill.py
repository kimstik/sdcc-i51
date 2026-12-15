#!/usr/bin/env python3

# A store to a spill location that no line of its function reads is dead,
# even when a call or a jump follows it: no other code names the location.
# fire() leaves its boolean in a register and the carry stored to its spill
# bit before the call is never read; keep() reads both spill bits after the
# call, so both stores stay. Checked in the code and in the simulator.
# A spill location the final code does not name gets no storage.

import pathlib
import subprocess
import sys

import sim

SOURCE = """
__xdata unsigned char spill_step;
unsigned char p, q, n;
__data __at (0x30) unsigned char result[6];
unsigned char get(void) { return n++; }
unsigned char fire(void) { return (spill_step != 0) + get(); }
unsigned char keep(void) { return (_Bool)(p > q) ^ (_Bool)(get() > 3); }
void main(void)
{
  spill_step = 0; n = 7; result[0] = fire();
  spill_step = 9; n = 2; result[1] = fire();
  p = 5; q = 1; n = 3; result[2] = keep();
  p = 5; q = 1; n = 9; result[3] = keep();
  p = 1; q = 5; n = 9; result[4] = keep();
  p = 1; q = 5; n = 0; result[5] = keep();
}
"""

# (spill_step != 0) + n, then (p > q) ^ (n > 3)
EXPECTED = [0 + 7, 1 + 2, 1 ^ 0, 1 ^ 1, 0 ^ 1, 0 ^ 0]

# line, how often it must be left; a spill location no code names needs no storage
COUNTS = [('mov\t_fire_sloc0_1_0,c', 0), ('mov\t_keep_sloc0_1_0,c', 1), ('mov\t_keep_sloc1_1_0,c', 1),
          ('_fire_sloc0_1_0:', 0), ('_keep_sloc0_1_0:', 1), ('_keep_sloc1_1_0:', 1)]


def main():
    compiler = str(pathlib.Path(sys.argv[1]).resolve())
    out = pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else 'tb/tmp/spill')
    out.mkdir(parents=True, exist_ok=True)
    (out / 'spill.c').write_text(SOURCE, encoding='utf-8')
    subprocess.run([compiler, '-mmcs51', '-S', str(out / 'spill.c'), '-o', str(out / 'spill.asm')], check=True)
    lines = [l.split(';')[0].strip() for l in (out / 'spill.asm').read_text(encoding='utf-8').splitlines()]
    passed = 0
    for line, left in COUNTS:
        ok = lines.count(line) == left
        passed += ok
        print(f'{"PASS" if ok else "FAIL"} "{line}" {lines.count(line)} left, expected {left}')
    try:
        iram = sim.run(compiler, out, 'run', SOURCE, [])
        result = [iram[0x30 + i] for i in range(len(EXPECTED))]
    except subprocess.CalledProcessError:
        # a spill location still named but without storage does not link
        result = None
    ok = result == EXPECTED
    passed += ok
    print(f'{"PASS" if ok else "FAIL"} run {result} expected {EXPECTED}')
    total = len(COUNTS) + 1
    print(f'{passed}/{total} spill checks passed')
    return passed != total


if __name__ == '__main__':
    sys.exit(main())
