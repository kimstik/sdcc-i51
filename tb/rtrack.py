#!/usr/bin/env python3

import pathlib
import subprocess
import sys

import sim

# The register tracker follows generated code, not inline asm. A test puts
# its lines into generated code with a peephole rule that replaces the line
# "mov _P1,#0x5a" of test(); the tracker sees them when the peephole pass
# re-runs it. The asm sources go through --c1mode, which takes preprocessed
# code on stdin, so that their tabs survive. Inline asm is protected unless
# --peep-asm is given.
RULED_SOURCE = """__xdata unsigned char aa[4], bb[4];
__sfr __at (0x82) dpl_sfr;
__sfr __at (0x90) P1;
__data __at (0x07) unsigned char r7_alias;
void external(void);
void test(void) { P1 = 0x5a; }
"""

SOURCE = """void test(void) __naked { __asm
%s
ret
__endasm; }
"""

# name, lines, line that must stay as often as written (True), go at least once (False) or be left that often (a number)
RULED = [
    ('increment carries', 'mov\tdptr,#(_aa + 255)\ninc\tdptr\nmov\tdptr,#(_aa + 256)\nmovx\t@dptr,a', 'mov\tdptr,#(_aa + 256)', False),
    ('different symbol', 'mov\tdptr,#_aa\nmov\tdptr,#(_bb + 1)\nmovx\t@dptr,a', 'mov\tdptr,#(_bb + 1)', True),
    ('unknown high byte', 'mov\tdptr,#_aa\nmov\tdph,r7\nmov\tdptr,#(_aa + 1)\nmovx\t@dptr,a', 'mov\tdptr,#(_aa + 1)', True),
    ('offset wraps', 'mov\tdptr,#(_aa + 65535)\ninc\tdptr\nmov\tdptr,#_aa\nmovx\t@dptr,a', 'mov\tdptr,#_aa', True),
    ('call', 'mov\tdptr,#_aa\nlcall\t_external\nmov\tdptr,#(_aa + 1)\nmovx\t@dptr,a', 'mov\tdptr,#(_aa + 1)', True),
    # 11 / 3 leaves A = 3, B = 2; a remainder taken from the quotient would claim B = 0
    ('div remainder', 'mov\ta,#0x0b\nmov\tb,#0x03\ndiv\tab\nmov\tb,#0x00\nmov\t0x90,b', 'mov\tb,#0x00', True),
    ('div by zero', 'mov\ta,#0x07\nmov\tb,#0x00\ndiv\tab\nmov\tb,#0x02\nmov\t0x90,b', 'mov\tb,#0x02', True),
    # the byte after DPL is DPH
    ('sfr offset', 'mov\tdph,#0x01\nmov\t(_dpl_sfr + 1),#0x02\nmov\tdph,#0x01\nmov\t0x90,dph', 'mov\tdph,#0x01', True),
    # in bank 0, address 7 is r7
    ('indirect write', 'mov\tr7,#0x05\nmov\tr0,#0x07\ninc\t@r0\nmov\tr7,#0x05\nmov\t0x90,r7', 'mov\tr7,#0x05', True),
    # the write through the address is followed: the second load becomes "dec r7" and "inc r7"
    ('direct address', 'mov\tr7,#0x05\ninc\t0x07\nmov\tr7,#0x05\nmov\t0x90,r7', 'dec\tr7', 1),
    ('absolute variable', 'mov\tr7,#0x05\ndec\t_r7_alias\nmov\tr7,#0x05\nmov\t0x90,r7', 'inc\tr7', 1),
    # a register bank switch
    ('inc psw', 'mov\tpsw,#0x07\nmov\tr7,#0x05\ninc\tpsw\nmov\tr7,#0x05\nmov\t0x90,r7', 'mov\tr7,#0x05', True),
    ('dec psw', 'mov\tpsw,#0x08\nmov\tr7,#0x05\ndec\tpsw\nmov\tr7,#0x05\nmov\t0x90,r7', 'mov\tr7,#0x05', True),
    ('xch psw', 'mov\tr7,#0x05\nmov\ta,#0x08\nxch\ta,psw\nmov\tr7,#0x05\nmov\t0x90,r7', 'mov\tr7,#0x05', True),
    # an expression, not the literal 1
    ('literal expression', 'mov\ta,#0x01+0x02\nmov\ta,#0x01\nmov\t0x90,a', 'mov\ta,#0x01', True),
    ('literal', 'mov\ta,#0x01\nmov\ta,#0x01\nmov\t0x90,a', 'mov\ta,#0x01', False),
    ('copy back', 'mov\tr7,a\nmov\ta,r7\nmov\t0x90,a', 'mov\ta,r7', False),
    # the movx keeps the rules run after the tracker from folding "inc dptr" back into the literal
    ('ruled same symbol', 'mov\tdptr,#_aa\nmovx\t@dptr,a\ninc\tdptr\nmov\tdptr,#(_aa + 1)', 'mov\tdptr,#(_aa + 1)', False),
    ('location counter', 'mov\tdptr,#(_aa + 1 + .)\ninc\tdptr\nmov\tdptr,#(_aa + 2 + .)', 'mov\tdptr,#(_aa + 2 + .)', True),
    # "." differs between two equal lines
    ('location counter repeated', 'mov\tdptr,#(_aa + .)\nmovx\t@dptr,a\nmov\tdptr,#(_aa + .)', 'mov\tdptr,#(_aa + .)', True),
]

# protected inline asm stays as written, both during generation (--no-peep)
# and when the peephole pass re-runs the tracker; name, options, asm, line
PROTECTED = [
    ('protected', [], 'mov\tr7,a\nmov\ta,r7\nmov\t0x90,a', 'mov\ta,r7'),
    # --peep-asm keeps a block using the location counter protected
    ('protected location counter', ['--peep-asm'], 'mov\ta,dpl\nsjmp\t.+3\nmov\tr7,a\nmov\ta,r7\ninc\ta\nmov\tdpl,a', 'mov\ta,r7'),
]

# inline asm between two stores of 5: a block without code changes nothing,
# so the second "mov a,#0x05" goes; after a line of code A is unknown, so it
# stays; name, options, asm, how many "mov a,#0x05" are left (without and with --no-peep)
FOLLOWED_SOURCE = """__xdata unsigned char xx, yy;
void test(void) { xx = 5; __asm
%s
__endasm; yy = 5; }
"""

FOLLOWED = [
    ('comment only', [], '; only a comment', 1),
    ('comment only, --peep-asm', ['--peep-asm'], '; only a comment', 1),
    # an equate cannot redefine a name of generated code: that would be a second definition
    ('equate', [], 'some_value = 0x10', 1),
    ('other register', [], 'mov\tr7,#0x01', 2),
    # with --peep-asm the rules remove the dead load, then no line of the block is left (not with --no-peep)
    ('other register, --peep-asm', ['--peep-asm'], 'mov\tr7,#0x01', (1, 2)),
    ('same value', [], 'mov\ta,#0x05', 3),
    ('new value', [], 'mov\ta,#0x60', 2),
    ('location counter', [], 'sjmp\t.+2\nmov\ta,#0x05', 3),
    ('location counter, --peep-asm', ['--peep-asm'], 'sjmp\t.+2\nmov\ta,#0x05', 3),
    ('data byte', [], '.db\t0x00\nmov\ta,#0x05', 3),
    ('unknown mnemonic', [], 'some_macro\nmov\ta,#0x05', 3),
    ('upper case', [], 'NOP\nmov\ta,#0x05', 3),
    ('label', [], 'mov\tr7,#0x01\n00099$:', 2),
]

# the same at run time; asm strings keep their tabs through the preprocessor
RUN_SOURCE = """__xdata unsigned char xx, yy[6];
__data __at (0x30) unsigned char result[6];
__bit flag;
void new_value(void) { xx = 5; __asm__ ("mov\\ta,#0x06"); yy[0] = 5; }
void comment_only(void) { xx = 5; __asm__ ("; only a comment"); yy[1] = 5; }
void other_register(void) { xx = 5; __asm__ ("mov\\tr7,#0x01"); yy[2] = 5; }
// the data bytes are "sjmp .+4" over the second load of A
void data_jump(void) { xx = 5; __asm__ ("mov\\ta,#0x06\\n\\t.db\\t0x80,0x02\\n\\tmov\\ta,#0x05"); yy[3] = 5; }
void location_jump(void) { xx = 5; __asm__ ("mov\\ta,#0x06\\n\\tsjmp\\t.+4\\n\\tmov\\ta,#0x05"); yy[4] = 5; }
// with flag clear the label is reached with A = 6
void label_join(void) { xx = 5; __asm__ ("mov\\ta,#0x06\\n\\tjnb\\t_flag,00090$\\n\\tmov\\ta,#0x05\\n00090$:"); yy[5] = 5; }
void main(void)
{
  unsigned char i;
  flag = 0;
  new_value(); comment_only(); other_register(); data_jump(); location_jump(); label_join();
  for (i = 0; i < 6; i++) result[i] = yy[i];
}
"""


# A two-byte MOV must remain between the target label and the next instruction.
# Run the same check when the reference and the label belong to different blocks.
LAYOUT_SOURCE = r'''
__xdata unsigned char x, y;
__data __at (0x30) unsigned char result[10];
void local(void) {
  x = 5;
  __asm__ ("sjmp\t(00001$+2)\n00001$:\n\tmov\ta,#0x07\n");
  y = 9;
}
void split(void) {
  x = 5;
  __asm__ ("sjmp\t(00002$ + 2)\n");
  __asm__ ("00002$:\n\tmov\ta,#0x07\n");
  y = 9;
}
unsigned char read_pc(void) __naked {
  __asm__ ("clr\ta\n\tmovc\ta,@a+pc\n\tcpl\tc\n\tcpl\tc\n\tmov\tdpl,a\n\tret\n");
}
unsigned char distance(void) __naked {
  __asm__ ("mov\ta,#2\n00004$:\n\tcpl\tc\n\tcpl\tc\n00005$:\n"
           "\tmov\tdpl,#0\n\tcjne\ta,#(00005$-00004$),00006$\n\tinc\tdpl\n00006$:\n\tret\n");
}
unsigned char alias_jump(void) __naked {
  __asm__ ("mov\tdpl,#1\n\tclr\ta\n\tsjmp\tjumpdest\nbaseaddr:\n"
           "\tcpl\tc\n\tcpl\tc\n\tmov\tdpl,a\n\tret\njumpdest = baseaddr + 2\n");
}
unsigned char adjust_return(void) __naked {
  __asm__ ("mov\ta,#1\n\tlcall\t00007$\n\tcpl\tc\n\tcpl\tc\n\tdec\ta\n\tnop\n\tmov\tdpl,a\n\tret\n"
           "00007$:\n\tpop\tdph\n\tpop\tdpl\n\tinc\tdptr\n\tinc\tdptr\n\tpush\tdpl\n\tpush\tdph\n\tret\n");
}
unsigned char read_self(void) __naked {
  __asm__ ("cpl\tc\n\tcpl\tc\n\tclr\ta\n\tmov\tdptr,#_read_self\n\tmovc\ta,@a+dptr\n\tmov\tdpl,a\n\tret\n");
}
unsigned char read_join(void) __naked {
  __asm__ ("cpl\tc\n\tcpl\tc\n\tclr\ta\n\tmov\tdptr,#_read_join\n\tjz\t00008$\n"
           "\tmov\tdptr,#0x1234\n00008$:\n\tmovc\ta,@a+dptr\n\tmov\tdpl,a\n\tret\n");
}
void ordinary(void) __naked {
  __asm__ ("sjmp\t00003$\n00003$:\n\tcpl\tc\n\tcpl\tc\n\tret\n");
}
void main(void) {
  x = y = 0; local(); result[0] = x; result[1] = y;
  x = y = 0; split(); result[2] = x; result[3] = y;
  result[4] = read_pc(); result[5] = distance(); result[6] = alias_jump();
  result[7] = adjust_return(); result[8] = read_self(); result[9] = read_join();
}
'''


def main():
    compiler = str(pathlib.Path(sys.argv[1]).resolve())
    out = pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else 'tb/tmp/rtrack')
    out.mkdir(parents=True, exist_ok=True)
    passed = 0
    cases = [(name, ['--peep-file'], asm, line, keep) for name, asm, line, keep in RULED]
    cases += [(f'{name}{peep}', options + peep.split(), asm, line, True) for name, options, asm, line in PROTECTED for peep in ('', ' --no-peep')]
    for i, (name, options, asm, line, keep) in enumerate(cases):
        asmfile = out / f'case{i}.asm'
        asmfile.unlink(missing_ok=True)
        source = SOURCE % asm
        if options[-1:] == ['--peep-file']:
            rule = out / f'case{i}.def'
            rule.write_text('replace {\n\tmov\t_P1,#0x5a\n} by {\n\t%s\n}\n' % asm.replace('\n', '\n\t'), encoding='utf-8')
            options = options + [str(rule)]
            source = RULED_SOURCE
        run = subprocess.run([compiler, '-mmcs51', '--c1mode', *options, '-o', str(asmfile)], input=source, text=True)
        lines = [l.split(';')[0].strip() for l in asmfile.read_text(encoding='utf-8').splitlines()] if asmfile.exists() else []
        written, left = asm.split('\n').count(line), lines.count(line)
        ok = run.returncode == 0 and (left == keep if type(keep) is int else left == written if keep else left < written)
        passed += ok
        print(f'{"PASS" if ok else "FAIL"} {name}')
    followed = [(f'{name}{peep}', options + peep.split(), asm, left[bool(peep)] if type(left) is tuple else left)
                for name, options, asm, left in FOLLOWED for peep in ('', ' --no-peep')]
    for i, (name, options, asm, left) in enumerate(followed):
        asmfile = out / f'followed{i}.asm'
        asmfile.unlink(missing_ok=True)
        run = subprocess.run([compiler, '-mmcs51', '--c1mode', *options, '-o', str(asmfile)], input=FOLLOWED_SOURCE % asm, text=True)
        lines = [l.split(';')[0].strip() for l in asmfile.read_text(encoding='utf-8').splitlines()] if asmfile.exists() else []
        ok = run.returncode == 0 and lines.count('mov\ta,#0x05') == left
        passed += ok
        print(f'{"PASS" if ok else "FAIL"} followed {name}')
    for options in ([], ['--no-peep']):
        iram = sim.run(compiler, out, 'run' + ''.join(options).replace('-', '_'), RUN_SOURCE, options)
        result = [iram[0x30 + i] for i in range(6)]
        ok = result == [5] * 6
        passed += ok
        print(f'{"PASS" if ok else "FAIL"} run {" ".join(options)}: {result}')
    for name, options in [('layout', []), ('layout_peep', ['--peep-asm'])]:
        iram = sim.run(compiler, out, name, LAYOUT_SOURCE, options)
        result = [iram[0x30 + i] for i in range(10)]
        text = (out / f'{name}.asm').read_text(encoding='utf-8')
        ordinary = text.split('_ordinary:', 1)[1].split('_main:', 1)[0]
        complements = [line for line in ordinary.splitlines() if line.split(';')[0].split() == ['cpl', 'c']]
        # MOVC sees opcode B3 (CPL C); the pair is two bytes; jumpdest reaches MOV DPL,A.
        ok = result == [5, 9, 5, 9, 0xb3, 1, 0, 0, 0xb3, 0xb3] and len(complements) == (0 if options else 2)
        passed += ok
        print(f'{"PASS" if ok else "FAIL"} {name}: {result}, ordinary: {len(complements)} cpl')
    total = len(cases) + len(followed) + 4
    print(f'{passed}/{total} rtrack checks passed')
    return passed != total


if __name__ == '__main__':
    sys.exit(main())
