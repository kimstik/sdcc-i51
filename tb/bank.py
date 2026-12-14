#!/usr/bin/env python3
"""Bank correctness checks using linked physical IRAM sentinels and rule output.

Usage: bank.py compiler assembler linker simulator [output-directory]
"""
import os
from pathlib import Path
import re
import subprocess
import sys

SOURCE = """__sfr __at (0xd0) psw_alias;
__sbit __at (0xd3) rs_alias;
__data __at (7) unsigned char abs7;
void test(void) __naked { __asm
%s
00999$:
sjmp\t00999$
__endasm; }
"""

# Every case stores its observations in fixed physical DATA addresses.
CASES = [
    ('different-bank-direct', 'ar7 = 7\nmov\tpsw,#8\nmov\tr7,#5\nmov\tar7,#3\nmov\tr7,#3\nmov\t0x30,0x07\nmov\t0x31,0x0f', [3, 3]),
    ('same-bank-nonzero', 'ar7 = 15\nmov\tpsw,#8\nmov\tr7,#5\nmov\tar7,#3\nmov\tr7,#3\nmov\t0x30,0x0f', [3]),
    ('absolute-data-read', 'mov\tpsw,#0\nmov\tr7,#5\nmov\ta,_abs7\nmov\tr7,#7\nmov\t0x30,a\nmov\t0x31,0x07', [5, 7]),
    ('numeric-data-read', 'mov\tpsw,#0\nmov\tr7,#5\nmov\ta,0x07\nmov\tr7,#7\nmov\t0x30,a\nmov\t0x31,0x07', [5, 7]),
    ('rs-alias', 'ar7 = 7\nmov\tpsw,#0\nmov\tr7,#5\nsetb\t_rs_alias\nmov\tr7,#3\nclr\t_rs_alias\nmov\t0x30,r7', [5]),
    ('psw-alias', 'ar7 = 7\nmov\tpsw,#0\nmov\tr7,#5\nmov\t_psw_alias,#8\nmov\tr7,#3\nmov\t_psw_alias,#0\nmov\t0x30,r7', [5]),
    ('jbc-target', 'ar7 = 7\nmov\tpsw,#8\nmov\tr7,#3\njbc\t0xd3,00991$\nmov\t0x30,#0xee\nsjmp\t00992$\n00991$:\nmov\tr7,#5\nmov\t0x30,0x07\nmov\t0x31,0x0f\n00992$:', [5, 3]),
    ('join-different', 'ar7 = 7\nmov\tpsw,#0\nmov\tr7,#5\nsetb\tc\njc\t00991$\nmov\tpsw,#8\nsjmp\t00992$\n00991$:\nmov\tpsw,#0\n00992$:\nmov\tar7,#3\nmov\t0x30,0x07\nmov\t0x31,0x0f', [3, 0x66]),
    ('backedge', 'ar7 = 7\nmov\tpsw,#0\nmov\tr7,#5\nmov\ta,#2\n00991$:\nmov\tar7,#3\nmov\tpsw,#8\ndjnz\tacc,00991$\nmov\t0x30,0x07\nmov\t0x31,0x0f', [3, 0x66]),
    ('jbc-fallthrough', 'ar7 = 7\nmov\tpsw,#0\nmov\tr7,#5\njbc\t0xd3,00991$\nmov\tar7,#3\nsjmp\t00992$\n00991$:\nmov\t0x30,#0xee\n00992$:\nmov\t0x30,0x07', [3]),
    ('psw-inc', 'ar7 = 7\nmov\ta,#1\nmov\tpsw,#7\nmov\tr7,#5\ninc\tpsw\nmov\tr7,#3\nmov\tpsw,#0\nmov\t0x30,r7', [5]),
    ('psw-pop', 'ar7 = 7\nmov\tsp,#0x60\nmov\ta,#8\npush\tacc\nmov\tpsw,#0\nmov\tr7,#5\npop\tpsw\nmov\tr7,#3\nmov\tpsw,#0\nmov\t0x30,r7', [5]),
    ('psw-xch', 'ar7 = 7\nmov\tpsw,#0\nmov\tr7,#5\nmov\ta,#8\nxch\ta,_psw_alias\nmov\tr7,#3\nmov\tpsw,#0\nmov\t0x30,r7', [5]),
    ('computed-target', 'ar7=7\nmov\tpsw,#0\njb\t0x00,00971$\nmov\tpsw,#8\nmov\tdptr,#00972$\nclr\ta\njmp\t@a+dptr\n00971$:\nmov\tpsw,#0\nsjmp\t00972$\n00972$:\ndec\tar7\nmov\t0x30,0x07\nmov\t0x31,0x0f', [84, 102]),
    ('local-call-target', 'ar7=7\nmov\tpsw,#0\njb\t0x00,00971$\nmov\tpsw,#8\nlcall\t00972$\nsjmp\t00999$\n00971$:\nmov\tpsw,#0\n00972$:\ndec\tar7\nmov\t0x30,0x07\nmov\t0x31,0x0f', [84, 102]),
    ('dot-relative', 'ar7 = 15\nmov\tpsw,#0\njnb\t0x00,.+6\nmov\tpsw,#8\ndec\tar7\nmov\t0x30,0x07\nmov\t0x31,0x0f', [0x55, 0x65]),
    ('unknown-entry', 'ar7 = 15\ndec\tar7\nmov\t0x30,0x07\nmov\t0x31,0x0f', [0x55, 0x65]),
    ('psw-anl', 'ar7 = 7\nmov\tpsw,#8\nmov\tr7,#5\nanl\tpsw,#0xe7\nmov\tr7,#5\nmov\tpsw,#8\nmov\t0x30,r7\nmov\t0x31,0x07', [5, 5]),
    ('psw-orl', 'ar7 = 7\nmov\tpsw,#0\nmov\tr7,#5\norl\tpsw,#0x18\nmov\tr7,#5\nmov\tpsw,#0\nmov\t0x30,0x1f\nmov\t0x31,r7', [5, 5]),
    ('psw-xrl', 'mov\tpsw,#8\nmov\tr7,#5\nxrl\tpsw,#0x18\nmov\tr7,#5\nmov\tpsw,#0\nmov\t0x30,0x17\nmov\t0x31,0x0f', [5, 5]),
    ('psw-dec', 'mov\ta,#0\nmov\tpsw,#8\nmov\tr7,#5\ndec\tpsw\nmov\tr7,#5\nmov\tpsw,#0\nmov\t0x30,0x07\nmov\t0x31,0x0f', [5, 5]),
    ('psw-djnz', 'mov\ta,#0\nmov\tpsw,#0x10\nmov\tr7,#5\ndjnz\tpsw,00991$\n00991$:\nmov\tr7,#5\nmov\tpsw,#0\nmov\t0x30,0x17\nmov\t0x31,0x0f', [5, 5]),
    ('rs1-bit', 'mov\tpsw,#0\nmov\tr7,#5\nsetb\tpsw.4\nmov\tr7,#5\nclr\tpsw.4\nmov\t0x30,0x17\nmov\t0x31,0x07', [5, 5]),
    ('flag-only', 'ar7 = 15\nmov\tpsw,#8\nmov\tr7,#5\nsetb\tpsw.5\norl\tpsw,#0x80\nanl\tpsw,#0xdf\nmov\tr7,#3\nmov\tpsw,#0\nmov\t0x30,0x0f', [3]),
    ('ar7-inc', 'ar7 = 7\nmov\tpsw,#8\nmov\tr7,#5\ninc\tar7\nmov\t0x30,r7\nmov\t0x31,0x07', [5, 0x56]),
    ('ar7-xch', 'ar7 = 7\nmov\tpsw,#8\nmov\tr7,#5\nmov\ta,#9\nxch\ta,ar7\nmov\t0x30,r7\nmov\t0x31,a\nmov\t0x32,0x07', [5, 0x55, 9]),
    ('ar7-anl', 'ar7 = 7\nmov\tpsw,#8\nmov\tr7,#0x0f\nanl\tar7,#0x03\nmov\t0x30,r7\nmov\t0x31,0x07', [0x0f, 1]),
    ('ar7-pop', 'ar7 = 7\nmov\tsp,#0x60\nmov\tpsw,#8\nmov\tr7,#5\nmov\ta,#9\npush\tacc\npop\tar7\nmov\t0x30,r7\nmov\t0x31,0x07', [5, 9]),
    ('register-index', 'mov\tpsw,#0\nmov\tr3,#0x40\nmov\ta,#1\nmov\tr4,a\ncjne\tr4,#0x01,00991$\nmov\tr4,#0x02\n00991$:\nmov\t0x30,0x04\nmov\t0x31,0x03', [2, 64]),
    ('asm-call-bank', 'ar7 = 7\nmov\tsp,#0x60\nmov\tpsw,#0\nmov\tr7,#5\nlcall\tbank1sub\nmov\tr7,#5\nmov\tar7,#3\nmov\t0x30,0x07\nmov\t0x31,0x0f\nsjmp\tbankdone\nbank1sub:\nmov\tpsw,#8\nret\nbankdone:', [3, 5]),
]


def run(command, *, input=None):
    flags = {'creationflags': subprocess.IDLE_PRIORITY_CLASS} if os.name == 'nt' else {}
    result = subprocess.run(command, input=input, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60, **flags)
    if result.returncode:
        raise RuntimeError(f'{command}: exit {result.returncode}\n{result.stdout}')
    return result.stdout


def main():
    if len(sys.argv) < 5 or not all(sys.argv[1:5]):
        raise SystemExit(__doc__)
    compiler, assembler, linker, simulator = [str(Path(x).resolve()) for x in sys.argv[1:5]]
    output = Path(sys.argv[5] if len(sys.argv) > 5 else 'tb/tmp/bank').resolve()
    output.mkdir(parents=True, exist_ok=True)
    passed = 0
    total = 0
    for name, asm, expected in CASES:
        for mode, flags in [('nopeep', ['--no-peep']), ('peep', ['--peep-asm'])]:
            stem = output / f'{name}-{mode}'
            source = SOURCE % asm
            stem.with_suffix('.c').write_text(source)
            run([compiler, '-mmcs51', '--c1mode', *flags, '-o', str(stem.with_suffix('.asm'))], input=source)
            run([assembler, '-plosgff', str(stem.with_suffix('.asm'))])
            stem.with_suffix('.lk').write_text('\n'.join(['-i', '-m', '-a CSEG=0', '-a REG_BANK_0=0', stem.with_suffix('.rel').as_posix(), '-e', '']))
            run([linker, '-nf', str(stem.with_suffix('.lk'))])
            # s51 treats a Windows drive colon as a load specification. Use a console load command with quoted path.
            image = os.path.relpath(stem.with_suffix('.ihx')).replace('\\', '/')
            commands = 'set memory iram 0x20 0\nset memory iram 7 0x55\nset memory iram 15 0x66\nstep 80\ndump iram 0x30 0x37\nquit\n'
            log = run([simulator, '-q', '-c', '-', image], input=commands)
            stem.with_suffix('.sim').write_text(log)
            matches = re.findall(r'^0x30\s+((?:[0-9a-fA-F]{2} ){7}[0-9a-fA-F]{2})', log, re.M)
            observed = [int(x, 16) for x in matches[-1].split()] if matches else []
            ok = observed[:len(expected)] == expected
            total += 1
            passed += ok
            print(f'{"PASS" if ok else "FAIL"} {name}/{mode}: {observed[:len(expected)]} expected {expected}')
    # Positive optimization must still work in every known nonzero bank.
    for bank in [1, 2, 3]:
        stem = output / f'positive-bank{bank}'
        source = SOURCE % f'ar7 = {bank * 8 + 7}\nmov\tpsw,#{bank * 8}\ndec\tar7\nmov\t0x30,r7'
        run([compiler, '-mmcs51', '--c1mode', '--peep-asm', '-o', str(stem.with_suffix('.asm'))], input=source)
        text = stem.with_suffix('.asm').read_text()
        ok = re.search(r'^\s*dec\s+r7\s*$', text, re.M) is not None
        total += 1
        passed += ok
        print(f'{"PASS" if ok else "FAIL"} positive bank{bank} normalization')
    # Entry/CFG contracts and inherited compiler-generated equates.
    structural = [
        ('inherited-bank2', 'unsigned char seed(void) __using(2) { return 1; }\n' + SOURCE % 'mov\tpsw,#16\ndec\tar7\nmov\t0x30,r7', True),
        ('equal-bank1-join', '' + SOURCE % 'ar7=15\nmov\tpsw,#8\njc\t00991$\nmov\tpsw,#8\nsjmp\t00992$\n00991$:\nmov\tpsw,#8\n00992$:\ndec\tar7\nmov\t0x30,r7', True),
        ('unknown-entry', '' + SOURCE % 'ar7=15\ndec\tar7\nmov\t0x30,r7', False),
        ('jbc-unknown-other-rs', '' + SOURCE % 'ar7=7\njbc\t0xd3,00991$\nsjmp\t00992$\n00991$:\ndec\tar7\n00992$:', False),
        ('flag-only-positive', SOURCE % 'ar7=15\nmov\tpsw,#8\norl\tpsw,#0x80\nsetb\tpsw.5\ndec\tar7\nmov\t0x30,r7', True),
        ('asm-call-unknown', 'void ext(void);\n' + SOURCE % 'ar7=15\nmov\tpsw,#8\nlcall\t_ext\ndec\tar7\nmov\t0x30,r7', False),
        ('local-call-unknown', SOURCE % 'ar7=15\nmov\tpsw,#8\nlcall\t00991$\n00991$:\ndec\tar7\nmov\t0x30,r7', False),
        ('cjne-immediate-keeps-labels', SOURCE % 'ar7=15\nmov\tpsw,#8\ncjne\tr6,#0x09,00991$\n00991$:\ndec\tar7\nmov\t0x30,r7', True),
    ]
    for name, source, normalize in structural:
        stem = output / name
        run([compiler, '-mmcs51', '--c1mode', '--peep-asm', '-o', str(stem.with_suffix('.asm'))], input=source)
        run([assembler, '-plosgff', str(stem.with_suffix('.asm'))])
        body = stem.with_suffix('.asm').read_text().split('_test:', 1)[1]
        ok = bool(re.search(r'^\s*dec\s+r7\s*$', body, re.M)) == normalize
        total += 1
        passed += ok
        print(f'{"PASS" if ok else "FAIL"} {name} normalization={normalize}')
    print(f'{passed}/{total} bank checks passed')
    return passed != total


if __name__ == '__main__':
    raise SystemExit(main())
