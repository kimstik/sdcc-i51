#!/usr/bin/env python3

import pathlib
import re
import subprocess
import sys

# A C declaration cannot prove the binding or radix in force at an inline read.
TABLE = 'const __code unsigned char table[266] = {0};\n'
READ = 'void f(void) __naked { __asm\n%s\nmovc a,@a+dptr\nmov 0x30,a\ncpl c\ncpl c\nret\n__endasm; }'
PAIR = r'cpl\s+c\s+cpl\s+c'

# name, options, source, line that must be kept
CASES = [
    # a match must not extend into protected inline asm: "jnz .+5" would land in the middle of mov
    ('match protected', [], 'unsigned char x;\nvoid f(void) { if (x) { __asm sjmp .+5 __endasm; } x = 5; }', r'sjmp\s+\.\+5'),
    # a trailing comment must not hide the register an operand reads
    ('operand before comment', ['--peep-asm'], 'void f(void) __naked { __asm\nmov r2,#8\nmov r3,#0x55\nloop:\nmov a,dpl\nrlc a\nmov a,r3 ; read r3\nrlc a\nmov r3,a\ndjnz r2,loop\nmov dpl,r3\nret\n__endasm; }', r'mov\s+r3,#0x55'),
    ('alternate MOVC entry', ['--peep-asm'], TABLE + READ % 'fetch = 9\nclr a\nmov dptr,#12\njz fetch\nmov dptr,#_table', PAIR),
    ('redefined MOVC base', ['--peep-asm'], TABLE + 'void start(void) __naked { __asm\n.define _table, "0"\n__endasm; }\n'
     + READ % 'mov dptr,#_table' + '\nvoid end(void) __naked { __asm\n.undefine _table\n__endasm; }', PAIR),
    ('inherited radix', ['--peep-asm'], TABLE + 'void start(void) __naked { __asm\n.radix h\n__endasm; }\n'
     + READ % 'mov dptr,#(_table+10)' + '\nvoid end(void) __naked { __asm\n.radix d\n__endasm; }', PAIR),
]


def main():
    compiler = str(pathlib.Path(sys.argv[1]).resolve())
    out = pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else 'tb/tmp/inline')
    out.mkdir(parents=True, exist_ok=True)
    passed = 0
    for i, (name, options, source, line) in enumerate(CASES):
        cfile, asmfile = out / f'case{i}.c', out / f'case{i}.asm'
        cfile.write_text(source + '\n', encoding='utf-8')
        asmfile.unlink(missing_ok=True)
        run = subprocess.run([compiler, '-mmcs51', *options, '-S', str(cfile), '-o', str(asmfile)])
        ok = run.returncode == 0 and re.search(rf'^\s*{line}\s*$', asmfile.read_text(encoding='utf-8'), re.M) is not None
        passed += ok
        print(f'{"PASS" if ok else "FAIL"} {name}')
    print(f'{passed}/{len(CASES)} inline checks passed')
    return passed != len(CASES)


if __name__ == '__main__':
    sys.exit(main())
