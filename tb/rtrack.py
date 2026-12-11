#!/usr/bin/env python3

import pathlib
import subprocess
import sys

# The register tracker sees inline asm only when the instruction is separated
# from its operands by a tab. The preprocessor turns tabs into spaces, so these
# sources go through --c1mode, which takes preprocessed code on stdin.
SOURCE = """__xdata unsigned char aa[4], bb[4];
__sfr __at (0x82) dpl_sfr;
void external(void);
void test(void) __naked { __asm
%s
ret
__endasm; }
"""

# name, asm, line that must stay as often as written (True) or go at least once (False)
CASES = [
    ('same symbol', 'mov\tdptr,#_aa\ninc\tdptr\nmov\tdptr,#(_aa + 1)\nmovx\t@dptr,a', 'mov\tdptr,#(_aa + 1)', False),
    ('increment carries', 'mov\tdptr,#(_aa + 255)\ninc\tdptr\nmov\tdptr,#(_aa + 256)\nmovx\t@dptr,a', 'mov\tdptr,#(_aa + 256)', False),
    ('different symbol', 'mov\tdptr,#_aa\nmov\tdptr,#(_bb + 1)\nmovx\t@dptr,a', 'mov\tdptr,#(_bb + 1)', True),
    ('unknown high byte', 'mov\tdptr,#_aa\nmov\tdph,r7\nmov\tdptr,#(_aa + 1)\nmovx\t@dptr,a', 'mov\tdptr,#(_aa + 1)', True),
    ('location counter', 'mov\tdptr,#(_aa + 1 + .)\ninc\tdptr\nmov\tdptr,#(_aa + 2 + .)\nmovx\t@dptr,a', 'mov\tdptr,#(_aa + 2 + .)', True),
    # "." differs between two equal lines
    ('location counter repeated', 'mov\tdptr,#(_aa + .)\nmovx\t@dptr,a\nmov\tdptr,#(_aa + .)\nmovx\t@dptr,a', 'mov\tdptr,#(_aa + .)', True),
    ('offset wraps', 'mov\tdptr,#(_aa + 65535)\ninc\tdptr\nmov\tdptr,#_aa\nmovx\t@dptr,a', 'mov\tdptr,#_aa', True),
    ('call', 'mov\tdptr,#_aa\nlcall\t_external\nmov\tdptr,#(_aa + 1)\nmovx\t@dptr,a', 'mov\tdptr,#(_aa + 1)', True),
    # 11 / 3 leaves A = 3, B = 2; a remainder taken from the quotient would claim B = 0
    ('div remainder', 'mov\ta,#0x0b\nmov\tb,#0x03\ndiv\tab\nmov\tb,#0x00\nmov\t0x90,b', 'mov\tb,#0x00', True),
    ('div by zero', 'mov\ta,#0x07\nmov\tb,#0x00\ndiv\tab\nmov\tb,#0x02\nmov\t0x90,b', 'mov\tb,#0x02', True),
    # the byte after DPL is DPH
    ('sfr offset', 'mov\tdph,#0x01\nmov\t(_dpl_sfr + 1),#0x02\nmov\tdph,#0x01\nmov\t0x90,dph', 'mov\tdph,#0x01', True),
]


def main():
    compiler = str(pathlib.Path(sys.argv[1]).resolve())
    out = pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else 'tb/tmp/rtrack')
    out.mkdir(parents=True, exist_ok=True)
    passed = 0
    for i, (name, asm, line, keep) in enumerate(CASES):
        asmfile = out / f'case{i}.asm'
        asmfile.unlink(missing_ok=True)
        run = subprocess.run([compiler, '-mmcs51', '--c1mode', '--no-peep', '-o', str(asmfile)], input=SOURCE % asm, text=True)
        lines = [l.split(';')[0].strip() for l in asmfile.read_text(encoding='utf-8').splitlines()] if asmfile.exists() else []
        written, left = asm.split('\n').count(line), lines.count(line)
        ok = run.returncode == 0 and (left == written if keep else left < written)
        passed += ok
        print(f'{"PASS" if ok else "FAIL"} {name}')
    print(f'{passed}/{len(CASES)} rtrack checks passed')
    return passed != len(CASES)


if __name__ == '__main__':
    sys.exit(main())
