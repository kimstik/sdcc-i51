#!/usr/bin/env python3

# A bit test after a one-bit rotation of a dead A tests the neighbour bit
# before the rotation (rules 1039a-d). The rotation must stay when A is read
# on an edge. Every byte is tested and the results are summed, keyed by the
# byte, and compared with the sums computed here.

import pathlib
import re
import subprocess
import sys

import sim


def asm(*lines):
    return '__asm__ ("' + '\\n'.join(l.replace('\t', '\\t') for l in lines) + '");'


SOURCE = """
__data __at (0x30) unsigned int result[6];
unsigned char rr_jb(unsigned char x) { if (!((x >> 1) & 1)) return 1; return 2; }
unsigned char rr_jnb(unsigned char x) { if ((x >> 2) & 1) return 1; return 2; }
unsigned char rl_jnb(unsigned char x) { if ((unsigned char)((x << 1) | (x >> 7)) & 1) return 1; return 2; }
// the branch target reads the rotated A
unsigned char target_a(unsigned char x) __naked { (void)x; %s }
// the fall-through reads the rotated A
unsigned char fallthrough_a(unsigned char x) __naked { (void)x; %s }
// the branch target reads P; a rotation keeps the parity, so only the rule marker shows a wrong firing
unsigned char parity(unsigned char x) __naked { (void)x; %s }
void main(void)
{
  unsigned int i;
  for (i = 0; i < 6; i++)
    result[i] = 0;
  for (i = 0; i < 256; i++)
    {
      result[0] += rr_jb(i) ^ i;
      result[1] += rr_jnb(i) ^ i;
      result[2] += rl_jnb(i) ^ i;
      result[3] += target_a(i) ^ i;
      result[4] += fallthrough_a(i) ^ i;
      result[5] += parity(i) ^ i;
    }
}
""" % (asm('mov\ta,dpl', 'rr\ta', 'jb\tacc.0,00010$', 'mov\ta,#0x55', 'sjmp\t00011$', '00010$:', 'add\ta,#0x01', '00011$:', 'mov\tdpl,a', 'ret'),
       asm('mov\ta,dpl', 'rr\ta', 'jnb\tacc.0,00012$', 'add\ta,#0x01', 'sjmp\t00013$', '00012$:', 'mov\ta,#0xaa', '00013$:', 'mov\tdpl,a', 'ret'),
       asm('mov\ta,dpl', 'rl\ta', 'jb\tacc.0,00014$', 'mov\ta,#0x55', 'sjmp\t00015$', '00014$:', 'mov\tc,p', 'clr\ta', 'rlc\ta', '00015$:', 'mov\tdpl,a', 'ret'))


def ror(v):
    return (v >> 1 | v << 7) & 0xff


def rol(v):
    return (v << 1 | v >> 7) & 0xff


TESTS = [
    lambda v: 1 if not (v >> 1) & 1 else 2,
    lambda v: 1 if (v >> 2) & 1 else 2,
    lambda v: 1 if (v >> 7) & 1 else 2,
    lambda v: (ror(v) + 1) & 0xff if ror(v) & 1 else 0x55,
    lambda v: (ror(v) + 1) & 0xff if ror(v) & 1 else 0xaa,
    lambda v: bin(v).count('1') & 1 if rol(v) & 1 else 0x55,
]

EXPECTED = [sum(t(v) ^ v for v in range(256)) for t in TESTS]

# name, function, rule marker, whether it fires
CASES = [
    ('rr before jb acc.0', 'rr_jb', '<rule 1039a ', True),
    ('rr before jnb acc.0', 'rr_jnb', '<rule 1039b ', True),
    ('rl before jnb acc.0', 'rl_jnb', '<rule 1039d ', True),
    ('target reads A', 'target_a', '<rule 1039', False),
    ('fall-through reads A', 'fallthrough_a', '<rule 1039', False),
    ('target reads P', 'parity', '<rule 1039', False),
]

# rules see inline assembler only with --peep-asm
OPTIONS = ['--peep-asm']


def main():
    compiler = str(pathlib.Path(sys.argv[1]).resolve())
    out = pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else 'tb/tmp/rotbit')
    out.mkdir(parents=True, exist_ok=True)
    failed = 0
    cfile, asmfile = out / 'rotbit.c', out / 'rotbit.asm'
    cfile.write_text(SOURCE, encoding='utf-8')
    subprocess.run([compiler, '-mmcs51', '--fverbose-asm', *OPTIONS, '-S', str(cfile), '-o', str(asmfile)], check=True)
    asmtext = asmfile.read_text(encoding='utf-8')
    for name, function, marker, fires in CASES:
        body = re.search(rf'^_{function}:\n(.*?)(?=^_\w+:|\Z)', asmtext, re.M | re.S)
        ok = body is not None and (marker in body[1]) == fires
        print(f'{"PASS" if ok else "FAIL"} {"FIRE" if fires else "KEEP"} {name}')
        failed += not ok
    iram = sim.run(compiler, out, 'run', SOURCE, OPTIONS)
    result = [iram[0x30 + 2 * i] | iram[0x31 + 2 * i] << 8 for i in range(len(EXPECTED))]
    ok = result == EXPECTED
    print(f'{"PASS" if ok else "FAIL"} run: {result} expected {EXPECTED}')
    failed += not ok
    print(f'{len(CASES) + 1 - failed}/{len(CASES) + 1} rotation bit checks passed')
    return bool(failed)


if __name__ == '__main__':
    sys.exit(main())
