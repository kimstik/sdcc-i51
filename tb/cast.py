#!/usr/bin/env python3

import pathlib
import re
import subprocess
import sys

SOURCE = """
__idata unsigned char buffer[32];
volatile unsigned short input;

void compare_cast(unsigned char *output)
{
    unsigned short pos = input;
    while (pos < 32)
        *output++ = buffer[pos++];
}

unsigned char compare_signed(short pos)
{
    return (unsigned int)pos < 32;
}

unsigned char compare_width(unsigned short pos)
{
    return (unsigned char)pos < 32;
}

unsigned char compare_volatile(void)
{
    return (unsigned int)input < 32;
}
"""


def main():
    compiler = str(pathlib.Path(sys.argv[1]).resolve())
    out = pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else 'tb/tmp/cast')
    out.mkdir(parents=True, exist_ok=True)
    source = out / 'cast.c'
    asmfile = out / 'cast.asm'
    source.write_text(SOURCE, encoding='utf-8')
    subprocess.run([compiler, '-mmcs51', '--model-small', '--std-c99', '--dump-i-code', '-S', str(source), '-o', str(asmfile)], check=True)
    asm = asmfile.read_text(encoding='utf-8')
    packed = asmfile.with_suffix('.dumppack').read_text(encoding='utf-8')
    checks = []
    for name, keep in [('compare_cast', False), ('compare_signed', True), ('compare_width', True), ('compare_volatile', True)]:
        body = re.search(rf'\bproc _{name}\b(.*?)\beproc _{name}\b', packed, re.S)
        cast = body is not None and re.search(r'= \((?:unsigned-|signed-)?(?:char|int)\b[^)]*\)', body[1]) is not None
        checks.append((f'{name}: CAST', body is not None and cast == keep))
    body = re.search(r'^_compare_cast:\s*\n(.*?)(?=^_[A-Za-z_]\w*:|\Z)', asm, re.M | re.S)
    checks.append(('compare_cast: stack', body is not None and not re.search(r'^\s*(?:push|pop)\s', body[1], re.M)))
    checks.append(('compare_cast: body', body is not None and re.search(r'\blcall\s+__gptrput\b', body[1]) is not None and re.search(r'\bsubb\s+a,\s*#0x20\b', body[1]) is not None))
    for name, passed in checks:
        print(f'{"PASS" if passed else "FAIL"} {name}')
    if not all(passed for _, passed in checks):
        print(asm)
        print(packed)
        return 1
    print(f'{len(checks)}/{len(checks)} CAST checks passed')
    return 0


if __name__ == '__main__':
    sys.exit(main())
