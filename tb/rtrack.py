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
volatile __data __at (0x08) unsigned char bytes[2];
volatile __data unsigned char out;
__data unsigned char plain;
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
    # INC reads a potentially volatile byte. Only its target must be forgotten.
    ('indirect write', 'mov\tr7,#0x05\nmov\tr0,#0x07\ninc\t@r0\nmov\tr7,#0x05\nmov\t0x90,r7', 'mov\tr7,#0x05', 2),
    ('disjoint indirect write', 'mov\tr7,#0x05\nmov\tr0,#0x06\ninc\t@r0\nmov\tr7,#0x05\nmov\t0x90,r7', 'mov\tr7,#0x05', 1),
    # A second indirect load may observe a different value, even at the same address.
    ('indirect reload', 'mov\tr0,#0x08\nmov\ta,@r0\nmov\tr7,a\nclr\tc\nmov\ta,@r0\nmov\ta,r7\nmov\t_out,a', 'mov\ta,r7', 1),
    ('generic unknown', 'mov\tr7,a\nmov\ta,0x31\nlcall\t__gptrput\nmov\ta,0x32\nmov\ta,r7\nmov\t0x90,a', 'mov\ta,r7', 1),
    ('generic unknown alias', 'mov\tr7,#0x05\nlcall\t__gptrput\nmov\tr7,#0x05\nmov\t0x90,r7', 'mov\tr7,#0x05', 2),
    ('generic far', 'mov\tr7,#0x05\nmov\tb,#0x00\nlcall\t__gptrput\nmov\tr7,#0x05\nmov\t0x90,r7', 'mov\tr7,#0x05', 1),
    ('generic outside banks', 'mov\tr7,#0x05\nmov\tdpl,#0x20\nlcall\t__gptrput\nmov\tr7,#0x05\nmov\t0x90,r7', 'mov\tr7,#0x05', 1),
    ('generic near alias', 'mov\tr7,#0x05\nmov\tb,#0x40\nmov\tdpl,#0x07\nlcall\t__gptrput\nmov\tr7,#0x05\nmov\t0x90,r7', 'mov\tr7,#0x05', 2),
    ('generic near disjoint', 'mov\tr7,#0x05\nmov\tb,#0x40\nmov\tdpl,#0x06\nlcall\t__gptrput\nmov\tr7,#0x05\nmov\t0x90,r7', 'mov\tr7,#0x05', 1),
    ('unknown pointer', 'mov\tr7,#0x05\nmov\tr0,0x31\ninc\t@r0\nmov\tr7,#0x05\nmov\t0x90,r7', 'mov\tr7,#0x05', True),
    ('indirect bank switch', 'mov\tr0,#0x0f\nmov\t@r0,a\nmov\tpsw,#0x08\nmov\ta,r7\nmov\t0x90,a', 'mov\ta,r7', 0),
    ('different bank', 'mov\tr7,a\nmov\tpsw,#0x08\nmov\ta,r7\nmov\t0x90,a', 'mov\ta,r7', 1),
    ('unknown bank', 'mov\tr7,a\nmov\tpsw,0x30\nmov\ta,r7\nmov\t0x90,a', 'mov\ta,r7', 1),
    ('unknown bank write', 'mov\tr7,a\nmov\tpsw,0x30\nmov\tr7,#0x07\nmov\tpsw,#0x00\nmov\ta,r7\nmov\t0x90,a', 'mov\ta,r7', 1),
    ('unknown stable selector', 'mov\tpsw,0x30\nmov\tr4,a\ninc\tdptr\nmov\ta,r4\nmov\t0x90,a', 'mov\ta,r4', 0),
    ('unknown rewritten selector', 'mov\tpsw,0x30\nmov\tr4,a\nmov\tpsw,0x31\nmov\ta,r4\nmov\t0x90,a', 'mov\ta,r4', 1),
    ('possible alias', 'mov\tpsw,0x30\nmov\tr4,a\ninc\t0x0c\nmov\ta,r4\nmov\t0x90,a', 'mov\ta,r4', 1),
    ('disjoint alias', 'mov\tpsw,0x30\nmov\tr4,a\ninc\t0x0d\nmov\ta,r4\nmov\t0x90,a', 'mov\ta,r4', 0),
    ('restored unknown value', 'mov\tpsw,0x30\nmov\tr4,a\nmov\tb,a\ninc\tr4\nmov\tr4,b\nmov\ta,r4\nmov\t0x90,a', 'mov\ta,r4', 0),
    ('restore bank', 'mov\tr7,a\nsetb\t0xd3\nmov\tr7,#0x07\nclr\t0xd3\nmov\ta,r7\nmov\t0x90,a', 'mov\ta,r7', 0),
    # Numeric register aliases are tracked; SDCC marks __at objects volatile.
    ('direct address', 'mov\tr7,#0x05\ninc\t0x07\nmov\tr7,#0x05\nmov\t0x90,r7', 'dec\tr7', 1),
    ('direct decrement', 'mov\tr7,#0x05\ndec\t0x07\nmov\tr7,#0x05\nmov\t0x90,r7', 'inc\tr7', 1),
    ('absolute variable', 'mov\tr7,#0x05\ndec\t_r7_alias\nmov\tr7,#0x05\nmov\t0x90,r7', 'mov\tr7,#0x05', 2),
    ('volatile reload', 'mov\ta,_r7_alias\nmov\ta,_r7_alias\nmov\t0x90,a', 'mov\ta,_r7_alias', 2),
    ('volatile add', 'mov\ta,r1\nmov\t_out,r1\nmov\ta,0x33\nadd\ta,_out\nmov\t0x90,a', 'add\ta,_out', 1),
    ('volatile stores', 'mov\ta,r1\nmov\t_out,r1\nadd\ta,#0x02\nmov\t_out,a', 'mov\t_out,a', 2),
    ('aliasing addend', 'mov\ta,r1\nmov\t_plain,r1\nadd\ta,@r0\nmov\t_plain,a', 'mov\t_plain,a', 2),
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

# An earlier store does not predict the value of a volatile indirect read.
for op, initial in [('add', 'clr\ta'), ('anl', 'mov\ta,#0xff'), ('orl', 'clr\ta'), ('xrl', 'clr\ta'), ('xch', 'clr\ta')]:
    body = f'mov\tr0,#0x08\nmov\t@r0,#0x05\n{initial}\n{op}\ta,@r0\nmov\t_out,a\nmov\ta,#0x05\nmov\t_plain,a'
    RULED.append(('indirect ' + op, body, 'mov\ta,#0x05', 1))

for offset in ('1', '0x0001'):
    body = f'mov\tr0,#0x09\nmov\t@r0,#0x05\nmov\ta,(_bytes + {offset})\nmov\t_P1,a\nmov\ta,#0x05\nmov\t_plain,a'
    RULED.append(('absolute offset ' + offset, body, 'mov\ta,#0x05', 1))

# Restart after insertion so 214 and 303 actually see these instructions.
RESTART = [('self alias', 'mov\tr0,#0x00\nmov\ta,#0x30\nmov\t@r0,a\nadd\ta,#0x02\nmov\t@r0,a\nmov\t_out,r0', 'mov\t@r0,a', 2)]
for name, access, keep in [('read modify write', 'inc\t@r1', 1), ('generic read', 'lcall\t__gptrget', 1),
                           ('direct offset read', 'mov\t_out,(rbank0 + 4)', 1), ('external read', 'movx\ta,@r0', 0),
                           ('indirect store', 'mov\t@r0,a', 0)]:
    RESTART.append((name, 'mov\tr4,a\n' + access + '\nmov\tr4,#0x00\nmov\t_plain,r4', 'mov\tr4,a', keep))

# The frame pointer lives in DSEG. Writing it preserves the selected bank,
# so POP/PUSH can disappear only when the subsequent R0 write kills ar0.
for name, setup, use, keep in [('frame', 'mov\tbp,sp', '', 0), ('selector', 'mov\tpsw,0x31', '', 1),
                               ('live', 'mov\tbp,sp', 'mov\t_out,r0\n', 1)]:
    body = f'{setup}\npop\tar0\npush\tar0\n{use}mov\ta,bp\nadd\ta,#0x27\nmov\tr0,a\nmov\tdpl,@r0\nmov\t_out,dpl'
    RESTART.append(('bp ' + name, body, 'pop\tar0', keep))

for name, setup, keep in [('tag hit', 'mov\tb,#0x40\nmov\tdptr,#0x0004', 1),
                          ('tag miss', 'mov\tb,#0x80\nmov\tdptr,#0x0004', 0),
                          ('near miss', 'mov\tb,#0x40\nmov\tdptr,#0x0005', 0)]:
    body = setup + '\nmov\tr4,#0x35\nlcall\t__gptrget\nmov\tr4,#0x22\nmov\t_plain,r4'
    RESTART.append(('generic ' + name, body, 'mov\tr4,#0x35', keep))

for name, between, operand in [('unchanged', 'clr\tc', 'r3,a'), ('changed A', 'inc\ta', 'ar3,r4'), ('changed R4', 'inc\tr4', 'ar3,r4')]:
    RULED.append(('equal ' + name, 'mov\ta,r4\n' + between + '\nmov\tar3,r4\ninc\tr3\nmov\t_out,r3', 'mov\t' + operand, 1))

# The linker can place ordinary DATA in an unreserved bank.
for selector, keep in [('0x30', 1), ('#0x08', 1), ('#0x00', 0)]:
    body = f'mov\tpsw,{selector}\nmov\tr4,a\nmov\tb,_out\nmov\t_P1,r4\nmov\tr4,#0x00\nmov\t_plain,b\nmov\t_out,r4'
    RESTART.append(('DATA bank ' + selector, body, 'mov\tr4,a', keep))

# Only a generic helper can ignore the high byte for near/paged pointers.
for name, between, consumer, count in [
    ('same tag', 'clr\tc\nrrc\ta', 'lcall\t__gptrput', 1),
    ('other tag', 'mov\tb,#0x00', 'lcall\t__gptrput', 2),
    ('other high byte', 'inc\tr3', 'lcall\t__gptrput', 2),
    ('other selector', 'mov\tpsw,#0x08', 'lcall\t__gptrput', 2),
    ('other path', 'jc\t00091$\ninc\tr3\n00091$:', 'lcall\t__gptrput', 2),
    ('ordinary read', 'clr\tc', 'mov\t0x90,dph\nlcall\t__gptrput', 2),
]:
    load = 'mov\tdph,r3'
    RULED.append(('generic ' + name, '\n'.join([load, 'lcall\t__gptrget', between, load, consumer]), load, count))

for name, between, src in [
    ('live original', 'clr\tc', 'r7'),
    ('changed original', 'inc\tr7', 'r4'),
    ('changed copy', 'inc\tr4', 'r4'),
    ('switched bank', 'mov\tpsw,#0x08', 'r4'),
]:
    RULED.append(('copy ' + name, 'mov\tar4,r7\n' + between + '\nmov\tb,r4\nlcall\t__gptrget', 'mov\tb,' + src, 1))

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


# Use generated lines, not INLINEASM, so this exercises retracking. The
# scratch bytes at 0x30 and above are outside all four register banks.
BANK_SOURCE = '''__sfr __at (0x90) P1;
__data unsigned char reserve[0x40]; /* keep the return address above 0x3f */
void main(void) { P1 = 0x5a; }
'''
BANK_LINES = '''mov r7,#0x05
mov r0,#0x07
inc @r0
mov r7,#0x05
mov 0x30,r7
mov a,0x30
mov r0,#0x0f
mov @r0,a
mov psw,#0x08
mov a,r7
mov 0x31,a
mov r7,#0x19
setb 0xd4
mov r7,#0x29
clr 0xd3
mov r7,#0x39
mov psw,#0x00
mov r7,#0x05
mov 0x32,r7
mov 0x33,0x0f
mov 0x34,0x17
mov 0x35,0x1f
mov 0x36,#0x08
mov psw,0x36
mov r7,#0x44
mov psw,#0x08
mov r7,#0x19
mov 0x37,r7
mov r1,0x30
mov r5,#0x22
mov @r1,#0x43
mov 0x38,0x05
mov r1,#0x09
mov @r1,#0x0f
mov @r1,#0x53
mov 0x39,r7
mov psw,#0x00
mov r5,#0x43
mov r0,0x30
mov @r0,#0x66
mov r5,#0x43
mov 0x3a,r5
mov psw,0x36
mov a,0x30
mov r4,a
inc 0x0d
mov a,r4
mov 0x3b,a
inc 0x0c
mov a,r4
mov 0x3c,a
mov b,a
inc r4
mov r4,b
mov a,r4
mov 0x3d,a
mov 0x04,#0x25
mov 0x3e,#0x00
mov psw,0x3e
mov a,r4
mov 0x3f,a'''


def bank_values(compiler, out):
    rule = out / 'physical.def'
    asm = '\n\t'.join(line.replace(' ', '\t', 1) for line in BANK_LINES.splitlines())
    rule.write_text('replace {\n\tmov\t_P1,#0x5a\n} by {\n\t' + asm + '\n}\n', encoding='utf-8')
    ram = sim.run(compiler, out, 'physical', BANK_SOURCE, ['--peep-file', str(rule.resolve())])
    result = [ram[i] for i in range(0x30, 0x40)]
    print('physical:', result)
    # Bank 1: R4 is 0x0c, not 0x0d. Bank 0: R4 is 0x04.
    return result == [5, 5, 5, 0x19, 0x39, 0x29, 8, 0x19, 0x43, 0x53, 0x43, 5, 6, 6, 0, 0x25]


ALIAS_SOURCE = '__data unsigned char reserve[0x40], plain; void main(void) { plain = 0x5a; }'


def run_alias(compiler, out, name, body):
    rule = out / f'{name}.def'
    # A preformatted case may deliberately mix spaces and tabs.
    asm = (body if '\t' in body else body.replace(' ', '\t')).replace(';', '\n\t')
    label = ' if newLabel(%1)' if '%1:' in asm else ''
    rule.write_text('replace restart {\n\tmov\t_plain,#0x5a\n} by {\n\t' + asm + '\n}' + label + '\n', encoding='utf-8')
    ram = sim.run(compiler, out, name, ALIAS_SOURCE, ['--peep-file', str(rule.resolve())])
    main = (out / f'{name}.asm').read_text(encoding='utf-8').split('_main:', 1)[1].split('_sim_startup:', 1)[0]
    return ram, [line.split(';')[0].split() for line in main.splitlines()]


def bank_aliases(compiler, out):
    # SDAS starts in decimal. Address 024 is R0 in bank 3, not R4 in bank 2.
    source = '''__data unsigned char reserve[0x40];
void main(void) __naked { __asm
    ar2 = 2
    ar0 = 24
    mov 0x18,#0x11
    mov psw,#0x18
    mov r0,#0x35
    mov 0x30,024
    mov r0,#0x22
    mov 0x31,r0
    mov psw,#0x00
    ret
__endasm; }
'''
    ram = sim.run(compiler, out, 'decimal', source, ['--peep-asm'])
    ok = (ram[0x30], ram[0x31]) == (0x35, 0x22)
    print(f'{"PASS" if ok else "FAIL"} decimal address: {ram[0x30]}, {ram[0x31]}')
    yield ok

    cases = [('selector', 'mov 0x1c,#0x11;mov psw,#0x10;mov r4,#0x35;mov psw,#024;mov r4,#0x35;mov 0x30,r4;mov psw,#0x00')]
    for name, dst in [('indirect', '@r0'), ('direct', '0x04'), ('disjoint', '0x32')]:
        cases.append(('save_' + name, f'mov r0,#0x04;mov r4,#0x35;push ar4;mov {dst},#0x22;pop ar4;mov 0x30,r4'))
    for name, body in cases:
        ram, lines = run_alias(compiler, out, name, body)
        pair = any(l in (['push', 'ar4'], ['pop', 'ar4']) for l in lines)
        ok = ram[0x30] == 0x35 and (name != 'save_disjoint' or (not pair and ram[0x32] == 0x22))
        print(f'{"PASS" if ok else "FAIL"} {name}: {ram[0x30]}, saved: {pair}')
        yield ok

    for name, operand, expected in [('literal', '0x0005', 5), ('expression', '0x00+6', 6)]:
        rule = out / f'{name}.def'
        asm = f'clr\ta\n\tmov\t_plain,#{operand}\n\tmov\t0x30,_plain'
        rule.write_text('replace {\n\tmov\t_plain,#0x5a\n} by {\n\t' + asm + '\n}\n', encoding='utf-8')
        ram = sim.run(compiler, out, name, ALIAS_SOURCE, ['--peep-file', str(rule.resolve())])
        ok = ram[0x30] == expected
        print(f'{"PASS" if ok else "FAIL"} {name}: {ram[0x30]}')
        yield ok


def pointer_aliases(compiler, out):
    # Keep the input store away from MOV A,0x32 to prevent store forwarding.
    setup = 'mov 0x32,#0x04;mov 0x33,#0x00;mov 0x04,#0x11;mov 0x05,#0x44;mov 0x24,#0x45;mov 0x26,#0x46;'
    bank = 'mov 0x0c,#0x12;mov 0x08,#0x0c;mov 0x34,#0x08;mov psw,0x33;mov r0,#0x24'
    hit = 'mov a,0x32;anl a,#0x1f;mov r0,a'
    miss = 'mov a,0x32;orl a,#0x20;mov r0,a'
    # name, pointer, expected byte, can remove MOV R4,#0x35 on every path
    cases = [
        ('exact', 'mov r0,#0x04', 0x35, False),
        ('neighbor', 'mov r0,#0x05', 0x44, True),
        ('outside', 'mov r0,#0x24', 0x45, True),
        ('unknown', 'mov r0,0x32', 0x35, False),
        ('pointer_write', 'mov r0,#0x24;mov r1,#0x00;mov @r1,#0x04', 0x35, False),
        ('masked_hit', 'mov a,0x32;anl a,#0x08;orl a,#0x04;mov r0,a', 0x35, False),
        ('anl', hit, 0x35, False),
        ('orl', miss, 0x45, True),
        # Both selector masks are 15. Bank 1 has its own R0 pointing at R4.
        ('stable', bank, 0x45, True),
        ('switch', bank + ';mov psw,0x34', 0x35, False),
        ('join_taken', 'mov a,0x33;mov r0,#0x04;jz %1;mov r0,#0x24;%1:', 0x35, False),
        ('join_fall', 'mov a,0x32;mov r0,#0x04;jz %1;mov r0,#0x24;%1:', 0x45, False),
        ('join_outside', 'mov a,0x32;mov r0,#0x24;jz %1;mov r0,#0x26;%1:', 0x46, True),
    ]
    for name, pointer, expected, dead in cases:
        body = setup + pointer + ';mov r4,#0x35;mov 0x30,@r0;mov r4,#0x22;mov 0x31,r4;mov psw,#0x00'
        ram, code = run_alias(compiler, out, name, body)
        # A known address never licenses suppressing a potentially volatile read.
        ok = (ram[0x30], ram[0x31]) == (expected, 0x22) and code.count(['mov', '0x30,@r0']) == 1
        print(f'{"PASS" if ok else "FAIL"} read {name}: {ram[0x30]}, {ram[0x31]}')
        yield ok
        if dead:
            removed = ['mov', 'r4,#0x35'] not in code
            print(f'{"PASS" if removed else "FAIL"} optimize {name}')
            yield removed

    # A possible write invalidates R4. A disjoint one should preserve it.
    # 0 and 4 include the pointer itself and R4. The mask must survive invalidating R0.
    self_alias = 'mov a,0x32;anl a,#0x04;mov r0,a'
    join = 'mov a,0x33;mov r0,#0x04;jz %1;mov r0,#0x24;%1:'
    for name, pointer, middle, loads in [('write_anl', hit, 0x36, 2), ('write_orl', miss, 0x35, 1), ('write_self', self_alias, 0x36, 2),
                                        ('write_join_hit', join, 0x36, 2), ('write_join_miss', join.replace('#0x04', '#0x26'), 0x35, 1)]:
        body = setup + pointer + ';mov r4,#0x35;mov 0x30,r4;inc @r0;mov 0x31,r4;mov r4,#0x35;mov 0x32,r4'
        ram, code = run_alias(compiler, out, name, body)
        values = [ram[i] for i in range(0x30, 0x33)]
        ok = values == [0x35, middle, 0x35] and code.count(['inc', '@r0']) == 1
        print(f'{"PASS" if ok else "FAIL"} {name}: {values}')
        yield ok
        count = code.count(['mov', 'r4,#0x35'])
        print(f'{"PASS" if count == loads else "FAIL"} {name} loads: {count}')
        yield count == loads

    # The second iteration reads the candidate, unlike the first.
    body = setup + 'mov r2,#0x02;mov r4,#0x35;mov r0,#0x24;%1:;mov 0x30,@r0;mov r0,#0x04;djnz r2,%1;mov r4,#0x22;mov 0x31,r4'
    ram, _ = run_alias(compiler, out, 'back_edge', body)
    ok = (ram[0x30], ram[0x31]) == (0x35, 0x22)
    print(f'{"PASS" if ok else "FAIL"} back edge: {ram[0x30]}, {ram[0x31]}')
    yield ok

    # R0 is live as an address, not as the byte at that address.
    body = 'mov 0x00,#0x25;mov 0x25,#0x11;mov 0x24,#0x45;mov r0,#0x24;mov 0x30,@r0;mov r0,#0x22;mov 0x31,r0'
    ram, _ = run_alias(compiler, out, 'address_use', body)
    ok = (ram[0x30], ram[0x31]) == (0x45, 0x22)
    print(f'{"PASS" if ok else "FAIL"} address use: {ram[0x30]}, {ram[0x31]}')
    yield ok

    # Writing the byte just read back to itself is harmless. Changing the pointer is not.
    for dst, addr, expected, reads in [('ar2', 2, 0x25, 1), ('ar0', 0x24, 0x45, 2), ('0x00', 0x24, 0x45, 2)]:
        body = f'mov 0x25,#0x45;mov 0x{addr:02x},#0x25;mov r0,#0x{addr:02x};mov {dst},@r0;mov a,@r0;mov 0x30,a;mov 0x31,{dst}'
        ram, code = run_alias(compiler, out, 'reread_' + dst, body)
        count = sum(len(op) == 2 and op[1].endswith(',@r0') for op in code)
        ok = (ram[0x30], ram[0x31], count) == (expected, 0x25, reads)
        print(f'{"PASS" if ok else "FAIL"} reread {dst}: {ram[0x30]}, {ram[0x31]}, {count} reads')
        yield ok

    # If the load leaves R0 alone, writing the byte back is redundant.
    body = 'mov 0x24,#0x45;mov r0,#0x24;mov a,@r0;mov @r0,a;mov 0x30,a;mov 0x31,0x24'
    ram, code = run_alias(compiler, out, 'restore_same', body)
    ok = ram[0x30] == ram[0x31] == 0x45 and ['mov', '@r0,a'] not in code
    print(f'{"PASS" if ok else "FAIL"} restore through unchanged R0: {ram[0x30]}, {ram[0x31]}')
    yield ok

    # A reverse copy through @R0 writes the new target when the load changed R0.
    body = 'mov 0x25,#0x45;mov 0x24,#0x25;mov r0,#0x24;mov ar0,@r0;mov @r0,ar0;mov 0x30,0x25'
    ram, _ = run_alias(compiler, out, 'restore_pointer', body)
    ok = ram[0x30] == 0x25
    print(f'{"PASS" if ok else "FAIL"} restore through changed R0: {ram[0x30]}')
    yield ok

    # Whitespace after the mnemonic does not change the indirect write.
    for op, expected in [('inc', 0x36), ('dec', 0x34)]:
        body = 'mov\t0x32,#0x04;mov\t0x35,#0x11;mov\ta,0x32;anl\ta,#0x0f;mov\tr0,a;mov\tr4,#0x35;mov\t0x30,r4;'
        body += f'{op}\t @r0;mov\t0x31,r4;mov\tr4,#0x35;mov\t0x32,r4'
        ram, code = run_alias(compiler, out, op + '_space', body)
        values = [ram[i] for i in range(0x30, 0x33)]
        ok = values == [0x35, expected, 0x35] and [op, '@r0'] in code and ['mov', 'a,0x32'] in code
        print(f'{"PASS" if ok else "FAIL"} indirect {op}: {values}')
        yield ok

    # PUSH writes R4 after SP moves below bank 0. A is no longer a copy.
    for name, addr, restore in [('push_alias', '#0x03', '0x3f'), ('push_expr', '#0x03 + 0', '0x3f + 0'), ('push_src', '0x34 + 0', '0x3f + 0')]:
        body = f'mov\t0x3f,sp;mov\t0x34,#0x03;mov\tsp,{addr};mov\tpsw,#0x00;mov\t0x33,#0x11;mov\t0x32,#0x04;mov\ta,0x32;orl\ta,#0x20;mov\tr4,a;'
        ram, code = run_alias(compiler, out, name, body + f'push\t0x33;mov\t0x30,r4;mov\tar3,r4;mov\t0x31,r3;mov\tsp,{restore}')
        ok = (ram[0x30], ram[0x31]) == (0x11, 0x11) and ['push', '0x33'] in code
        print(f'{"PASS" if ok else "FAIL"} {name}: {ram[0x30]}, {ram[0x31]}')
        yield ok

    # XCH writes its second operand. The selector may be named in either case.
    for reg in ('psw', 'PSW'):
        body = f'mov 0x0c,#0x12;mov a,#0x08;xch a,{reg};mov r0,#0x0c;mov r4,#0x35;mov 0x30,@r0;mov r4,#0x22;mov 0x31,r4;mov psw,#0x00'
        ram, code = run_alias(compiler, out, 'exchange_' + ('upper' if reg.isupper() else 'lower'), body)
        ok = (ram[0x30], ram[0x31]) == (0x35, 0x22) and ['xch', 'a,' + reg] in code
        print(f'{"PASS" if ok else "FAIL"} exchange {reg}: {ram[0x30]}, {ram[0x31]}')
        yield ok

    # POP implicitly reads the current stack byte. In bank 1 this is R4.
    body = 'mov 0x35,sp;mov sp,#0x0c;mov 0x0c,#0x12;mov 0x33,#0x08;mov 0x24,#0x45;mov psw,0x33;mov r0,#0x24;'
    body += 'mov r4,#0x35;mov 0x30,@r0;pop 0x31;mov r4,#0x22;mov 0x32,r4;mov psw,#0x00;mov sp,0x35'
    ram, code = run_alias(compiler, out, 'pop_alias', body)
    values = [ram[i] for i in range(0x30, 0x33)]
    ok = values == [0x45, 0x35, 0x22] and ['pop', '0x31'] in code
    print(f'{"PASS" if ok else "FAIL"} POP alias: {values}')
    yield ok

    # With SP=5, RET reads the low return byte from R4. Either landing
    # restores the real stack and returns to the simulator's breakpoint.
    targets = '''
void wrong(void) __naked { __asm mov sp,0x3f
    mov 0x31,#0x12
    ret __endasm; }
void right(void) __naked { __asm mov sp,0x3f
    mov 0x31,#0x35
    ret __endasm; }
'''
    for inst in ('ret', 'reti'):
        rule = out / f'{inst}_alias.def'
        body = 'mov 0x3f,sp;mov sp,#0x05;mov 0x05,#0x00;mov 0x04,#_wrong;mov 0x24,#0x45;mov r0,#0x24;mov r4,#_right;mov 0x30,@r0;'
        asm = (body + inst).replace(' ', '\t').replace(';', '\n\t')
        rule.write_text('replace restart {\n\tmov\t_plain,#0x5a\n} by {\n\t' + asm + '\n}\n', encoding='utf-8')
        ram = sim.run(compiler, out, inst + '_alias', targets + ALIAS_SOURCE, ['--peep-file', str(rule.resolve())])
        ok = (ram[0x30], ram[0x31]) == (0x45, 0x35)
        print(f'{"PASS" if ok else "FAIL"} {inst} alias: {ram[0x30]}, {ram[0x31]}')
        yield ok

    # JBC clears the bit on its taken edge, also with a space after the opcode.
    body = 'mov\t0x32,#0x01;mov\t0x31,#0x00;mov\ta,0x32;orl\ta,#0x20;jbc acc.5,%1;ret;%1:;anl\ta,#0x20;mov\ta,#0x20;mov\t0x31,a'
    ram, code = run_alias(compiler, out, 'jbc_space', body)
    ok = ram[0x31] == 0x20 and any(line and line[0] == 'jbc' for line in code)
    print(f'{"PASS" if ok else "FAIL"} JBC taken: {ram[0x31]}')
    yield ok

    # An assembler expression is not the register before the first space.
    body = 'mov\t0x03,#0x11;mov\t0x04,#0x35;mov\t0x05,#0x12;mov\ta,r4;clr\tc;mov\tar3 + 2,r4;mov\t0x30,r3;mov\t0x31,r5'
    ram, _ = run_alias(compiler, out, 'dst_offset', body)
    ok = (ram[0x30], ram[0x31]) == (0x11, 0x35)
    print(f'{"PASS" if ok else "FAIL"} destination offset: {ram[0x30]}, {ram[0x31]}')
    yield ok

    # Struct members nest offsets. Both forms name R4: the store kills the
    # first load and the reload stays. A wrong offset would drop the reload.
    for name, dst in [('nested_add', '((rbank0 + 2) + 2)'), ('nested_sub', '((rbank0 + 6) - 2)')]:
        ram, code = run_alias(compiler, out, name, f'mov\tr4,#0x35;mov\t{dst},#0x22;mov\tr4,#0x35;mov\t0x30,r4')
        ok = ram[0x30] == 0x35 and code.count(['mov', 'r4,#0x35']) == 1
        print(f'{"PASS" if ok else "FAIL"} {name}: {ram[0x30]}')
        yield ok

    # SDAS reads $$04 as the hexadecimal number 4, i.e. R4, not as a symbol.
    ram, code = run_alias(compiler, out, 'radix', 'mov\tr4,#0x35;mov\t0x30,$$04;mov\tr4,#0x22;mov\t0x31,r4')
    ok = (ram[0x30], ram[0x31]) == (0x35, 0x22) and ['mov', 'r4,#0x35'] in code
    print(f'{"PASS" if ok else "FAIL"} radix prefix: {ram[0x30]}, {ram[0x31]}')
    yield ok

    # The target is outside register RAM but is precisely the saved byte.
    for name, access, expected in [('read', 'mov 0x30,@r0', (0x35, 0x35)), ('write', 'mov @r0,#0x22', (0x11, 0x22))]:
        body = 'mov 0x32,sp;mov sp,#0x3e;mov 0x3f,#0x12;mov 0x30,#0x11;mov r0,#0x3f;mov r4,#0x35;push ar4;'
        ram, code = run_alias(compiler, out, 'slot_' + name, body + access + ';pop ar4;mov 0x31,r4;mov sp,0x32')
        ok = (ram[0x30], ram[0x31]) == expected and ['push', 'ar4'] in code and ['pop', 'ar4'] in code
        print(f'{"PASS" if ok else "FAIL"} stack {name}: {ram[0x30]}, {ram[0x31]}')
        yield ok


def alias_reads(compiler, out):
    # The explicit R4 use can be replaced, but the earlier write feeds @Ri.
    source = '''__sfr __at (0x90) P1;
volatile __data unsigned char sink, out, last;
__data __at (0x30) unsigned char result[3];
void main(void) { P1 = 0x5a; result[0] = sink; result[1] = out; result[2] = last; }
'''
    cases = [('tag', 'mov r0,#0x04;mov r7,#0x35;mov ar4,r7;mov a,@r0;mov b,r4;mov r4,#0x00;mov _sink,a;mov _out,b', 'b,r7'),
             ('store', 'mov r1,#0x04;mov a,#0x35;mov r4,a;mov _sink,@r1;mov _out,r4;mov r4,#0x00', '_out,a'),
             ('nested', 'mov a,#0x35;mov r4,a;mov _sink,((rbank0+3)+1);mov _out,r4;mov r4,#0x00', '_out,a')]
    for name, body, operand in cases:
        rule = out / f'{name}.def'
        # Initialize the backing byte independently of writes to the R4 operand.
        asm = ('mov 0x04,#0x21;' + body + ';mov _last,r4').replace(';', '\n\t').replace(' ', '\t')
        rule.write_text('replace {\n\tmov\t_P1,#0x5a\n} by {\n\t' + asm + '\n}\n', encoding='utf-8')
        ram = sim.run(compiler, out, name, source, ['--peep-file', str(rule.resolve())])
        lines = (out / f'{name}.asm').read_text(encoding='utf-8').splitlines()
        values = [ram[i] for i in range(0x30, 0x33)]
        ok = values == [0x35, 0x35, 0] and any(l.split(';')[0].split() == ['mov', operand] for l in lines)
        print(f'{"PASS" if ok else "FAIL"} indirect read {name}: {values}')
        yield ok


def main():
    compiler = str(pathlib.Path(sys.argv[1]).resolve())
    out = pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else 'tb/tmp/rtrack')
    out.mkdir(parents=True, exist_ok=True)
    passed = 0
    cases = [(name, ['--peep-file'], asm, line, keep) for name, asm, line, keep in RULED]
    cases += [(name, ['--peep-file'], asm, line, keep) for name, asm, line, keep in RESTART]
    cases += [(f'{name}{peep}', options + peep.split(), asm, line, True) for name, options, asm, line in PROTECTED for peep in ('', ' --no-peep')]
    for i, (name, options, asm, line, keep) in enumerate(cases):
        asmfile = out / f'case{i}.asm'
        asmfile.unlink(missing_ok=True)
        source = SOURCE % asm
        if options[-1:] == ['--peep-file']:
            rule = out / f'case{i}.def'
            # Volatile iCode from P1 would itself prevent rule 214.b.
            restart = (name, asm, line, keep) in RESTART
            action, trigger = ('replace restart', 'plain') if restart else ('replace', 'P1')
            rule.write_text(f'{action} {{\n\tmov\t_{trigger},#0x5a\n}} by {{\n\t' + asm.replace('\n', '\n\t') + '\n}\n', encoding='utf-8')
            options = options + [str(rule)]
            source = RULED_SOURCE.replace('P1 =', trigger + ' =')
            if '_bytes' in asm:
                source = source.replace('P1 =', 'out = bytes[0]; P1 =')
        run = subprocess.run([compiler, '-mmcs51', '--c1mode', *options, '-o', str(asmfile)], input=source, text=True)
        lines = [l.split(';')[0].strip() for l in asmfile.read_text(encoding='utf-8').splitlines()] if asmfile.exists() else []
        written, left = asm.split('\n').count(line), lines.count(line)
        if name.startswith('DATA bank ') or name == 'direct offset read':
            # Count only the store before the aliasing read. The later zero
            # assignment may independently become CLR A / MOV R4,A.
            read = 'mov\tb,_out' if name.startswith('DATA bank ') else 'mov\t_out,(rbank0 + 4)'
            left = lines[:lines.index(read)].count(line) if lines.count(read) == 1 else -1
        ok = run.returncode == 0 and (left == keep if type(keep) is int else left == written if keep else left < written)
        if name.startswith('bp '):
            ok = ok and lines.count('push\tar0') == keep and 'add\ta,#0x27' in lines and 'mov\tdpl,@r0' in lines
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
    passed += bank_values(compiler, out)
    source = '''volatile __data __at (0x08) unsigned char v;
void test(void) { (void)v; (void)v; }
'''
    for peep in ([], ['--no-peep']):
        asmfile = out / ('absolute_nopeep.asm' if peep else 'absolute.asm')
        asmfile.unlink(missing_ok=True)
        subprocess.run([compiler, '-mmcs51', '--c1mode', *peep, '-o', str(asmfile)], input=source, text=True, check=True)
        reads = sum(l.split(';')[0].split() == ['mov', 'a,_v'] for l in asmfile.read_text(encoding='utf-8').splitlines())
        passed += reads == 2
        print(f'{"PASS" if reads == 2 else "FAIL"} absolute reads {peep}: {reads}')
    # The final generic write becomes a tail jump. No high-byte reload needed.
    source = '''struct S { unsigned char head[10], value; };
void foo(struct S *p) __reentrant { p->value >>= 1; }
'''
    asmfile = out / 'field.asm'
    subprocess.run([compiler, '-mmcs51', '--model-large', '--opt-code-size', '--c1mode', '-o', str(asmfile)], input=source, text=True, check=True)
    lines = [line.split(';')[0].split() for line in asmfile.read_text(encoding='utf-8').splitlines()]
    code = [line for line in lines if line]
    start = code.index(['lcall', '__gptrget'])
    ok = code[start + 1:start + 4] == [['clr', 'c'], ['rrc', 'a'], ['ljmp', '__gptrput']]
    passed += ok
    print(f'{"PASS" if ok else "FAIL"} field tail call')
    aliases = list(alias_reads(compiler, out)) + list(bank_aliases(compiler, out)) + list(pointer_aliases(compiler, out))
    passed += sum(aliases)
    total = len(cases) + len(followed) + len(aliases) + 8
    print(f'{passed}/{total} rtrack checks passed')
    return passed != total


if __name__ == '__main__':
    sys.exit(main())
