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
    for name, passed in checks:
        print(f'{"PASS" if passed else "FAIL"} {name}')
    print(f'{sum(passed for _, passed in checks)}/{len(checks)} retrack checks passed')
    return not all(passed for _, passed in checks)


if __name__ == '__main__':
    sys.exit(main())
