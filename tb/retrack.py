#!/usr/bin/env python3

import pathlib
import re
import subprocess
import sys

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
    for name, passed in checks:
        print(f'{"PASS" if passed else "FAIL"} {name}')
    print(f'{sum(passed for _, passed in checks)}/{len(checks)} retrack checks passed')
    return not all(passed for _, passed in checks)


if __name__ == '__main__':
    sys.exit(main())
