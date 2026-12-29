#!/usr/bin/env python3

# Optimizations of the peephole pass, checked in the code and in uCsim.
# Each group is one program. A check counts the lines of the code of a
# function: a line equal to the instruction, or, for text starting with ';',
# a comment containing the rest. A probe "P1 = n" is rewritten by a probe
# rule only if the register is unused after it; --peep-file rules run after
# the default rules. The run compares the values main() leaves in memory
# with the values computed here. A group marked extra needs the rules of
# peep_mcs51.def, which only the new_peep variant (the default) builds in.

import pathlib
import re
import subprocess
import sys

import sim


def asm(*lines):
    return '__asm__ ("' + '\\n'.join(l.replace('\t', '\\t') for l in lines) + '");'


def ror(v):
    return (v >> 1 | v << 7) & 0xff


def rol(v):
    return (v << 1 | v >> 7) & 0xff


GROUPS = []

# A reentrant function gets its bit parameters in bits[0..7]. The write of
# such a bit before the call must survive the dead store removal.
GROUPS.append(dict(name='bit parameters', source="""
__data __at (0x30) unsigned char result[6];
volatile unsigned char in, got;
void foo(__bit b) __reentrant { got = b; }
void bar(__bit a, __bit b) __reentrant { got = a * 2 + b; }
void call_bit(unsigned char x) { foo(x & 4); got |= 0x10; }
void tail_bit(unsigned char x) { foo(x & 4); }
void tail_bits(unsigned char x) { bar(x & 1, x & 2); }
void main(void)
{
  in = 4; call_bit(in); result[0] = got;
  in = 0; call_bit(in); result[1] = got;
  in = 4; tail_bit(in); result[2] = got;
  in = 0; tail_bit(in); result[3] = got;
  in = 1; tail_bits(in); result[4] = got;
  in = 2; tail_bits(in); result[5] = got;
}
""", expected=[0x11, 0x10, 1, 0, 2, 1]))

# A call through an address cast to a function type reads the parameters of
# that type: char, int, long, a generic pointer, bits of a reentrant function,
# as a jump or a call, through a literal address or a function pointer. The
# addresses jump to the functions; every function stores what it gets.
TYPES = [  # name, parameter, attribute, argument of x, how the function stores it, bytes stored, argument in Python
    ('c', 'unsigned char', '', 'x + 1', 'got[0] = v;', lambda x: [x + 1]),
    ('i', 'unsigned int', '', '(x << 8) | (unsigned char)(x + 1)', 'got[0] = v; got[1] = v >> 8;', lambda x: [x + 1, x]),
    ('l', 'unsigned long', '', '0x00345600UL | x | ((unsigned long)x << 24)', 'got[0] = v; got[1] = v >> 8; got[2] = v >> 16; got[3] = v >> 24;',
     lambda x: [x, 0x56, 0x34, x]),
    # a generic pointer to idata carries the tag 0x40
    ('p', 'char *', '', '(char *)&obj[x & 1]', 'unsigned long u = (unsigned long)v; got[0] = u; got[1] = u >> 8; got[2] = u >> 16;',
     lambda x: [0xe0 + (x & 1), 0x00, 0x40]),
    ('r', 'unsigned char', ' __reentrant', 'x ^ 0x0f', 'got[0] = v;', lambda x: [x ^ 0x0f]),
    ('b', '__bit', ' __reentrant', 'x & 4', 'got[0] = v ? 0x11 : 0x22;', lambda x: [0x11 if x & 4 else 0x22]),
]
FORMS = [('lit_%s', '((%s_fn)0x%04x)'), ('lit_%s_call', '((%s_fn)0x%04x)'), ('ptr_%s', 'fp_%s'), ('ptr_%s_call', 'fp_%s')]
CALLS = [(form % t[0], t, x) for t in TYPES for form, _ in FORMS for x in ((0x45, 0x42) if t[0] == 'b' else (0x45,))]


def calls_source():
    text = '__sfr __at (0x90) P1;\n__idata __at (0xa0) unsigned char result[%d];\n' % sum(len(t[5](x)) for _, t, x in CALLS)
    text += '__idata __at (0xe0) char obj[2];\nvolatile unsigned char got[4], after;\n'
    trampolines = ''
    for k, (n, ptype, attr, arg, store, _) in enumerate(TYPES):
        address = 0x1200 + 8 * k
        text += 'typedef void (*%s_fn)(%s)%s;\n%s_fn fp_%s;\n' % (n, ptype, attr, n, n)
        text += 'void take_%s(%s v)%s { %s }\n' % (n, ptype, attr, store)
        trampolines += '\t.org 0x%04x\n\tljmp _take_%s\n' % (address, n)
        for form, callee in FORMS:
            target = callee % ((n, address) if '%04x' in callee else (n,))
            text += 'void %s(unsigned char x) { %s(%s);%s }\n' % (form % n, target, arg, ' after++;' if form.endswith('_call') else '')
    # the probe: dph is not a parameter of a char function; a jump to an address (lcall/ret merged) is not followed
    text += 'void probe_dph(void) { P1 = 1; ((c_fn)0x1200)(7); after++; }\n'
    text += 'void addresses(void) __naked { __asm\n\t.area ABS (ABS,CODE)\n%s\t.area CSEG (CODE)\n__endasm; }\n' % trampolines
    text += 'void main(void)\n{\n'
    for n, *_ in TYPES:
        text += '  fp_%s = take_%s;\n' % (n, n)
    i = 0
    for name, t, x in CALLS:
        size = len(t[5](x))
        text += '  %s(0x%02x);' % (name, x) + ''.join(' result[%d] = got[%d];' % (i + j, j) for j in range(size)) + '\n'
        i += size
    return text + '}\n'


for options in ([], ['--stack-auto']):
    GROUPS.append(dict(name=' '.join(['calls'] + options), source=calls_source(), probes=[(1, 'dph')], base=0xa0, options=options,
                       checks=[('probe_dph', '; <unused dph>', 1)], expected=[b for _, t, x in CALLS for b in t[5](x)]))

# A jump out of the function, "ljmp _f" from "lcall _f; ret" or from a call of
# a noreturn function, reads what the call of f followed by the return reads.
TAIL = """
__sfr __at (0x90) P1;
__data __at (0x30) unsigned char result[8];
volatile unsigned char got0, got1, got2, got3;
void foo(unsigned char s) { got0 = s; }
void bar(unsigned long v) { got0 = v; got1 = v >> 8; got2 = v >> 16; got3 = v >> 24; }
_Noreturn void stop(unsigned char s) { got0 = s; for (;;); }
unsigned char keep_dpl(void) __naked { __asm
  ret
__endasm; }
void dead_r7(void) { P1 = 1; foo(1); }
void dead_dph(void) { P1 = 2; foo(2); }
unsigned char returned_dpl(void) { __asm
  mov dpl,#0x5a
__endasm; P1 = 3; return keep_dpl(); }
void noreturn_r7(void) { P1 = 4; stop(4); }
void asm_jump(void) { P1 = 5; __asm
  ljmp _foo
__endasm; }
void live_long(unsigned char x) { bar(0x00345600 | x | ((unsigned long)x << 24)); }
void main(void)
{
  dead_r7(); result[0] = got0;
  dead_dph(); result[1] = got0;
  result[2] = returned_dpl();
  live_long(0x81); result[3] = got0; result[4] = got1; result[5] = got2; result[6] = got3;
}
"""
TAIL_PROBES = [(1, 'r7'), (2, 'dph'), (3, 'dpl'), (4, 'r7'), (5, 'r7')]
GROUPS.append(dict(name='tail jump', source=TAIL, probes=TAIL_PROBES, expected=[1, 2, 0x5a, 0x81, 0x56, 0x34, 0x81], checks=[
    ('dead_r7', '; <unused r7>', 1),  # a caller saved register
    ('dead_dph', '; <unused dph>', 1),  # a register not a parameter
    ('returned_dpl', '; <unused dpl>', 0),  # the naked callee keeps DPL, which then returns from returned_dpl
    ('noreturn_r7', '; <unused r7>', 1),
    ('asm_jump', '; <unused r7>', 0),  # the target of a jump in inline assembler need not return to the caller
]))
# with --peep-asm a jump without iCode may come from inline assembler
GROUPS.append(dict(name='tail jump --peep-asm', source=TAIL, probes=TAIL_PROBES, options=['--peep-asm'], checks=[('dead_r7', '; <unused r7>', 0)]))
# a banked call jumps to a helper, whose register use is not known
GROUPS.append(dict(name='tail jump --model-huge', source=TAIL, probes=TAIL_PROBES, options=['--model-huge'], checks=[('dead_r7', '; <unused r7>', 0)]))

# The register tracker pass after the rules drops a reload "mov a,rN" when A
# still holds rN; the rules then run once more and drop the "mov rN,a" this
# left dead. A copy still read after A changed must stay.
GROUPS.append(dict(name='dead copy', source="""
__data __at (0x30) unsigned char result[8];
__xdata unsigned char p[8];
unsigned char foo(unsigned char s) { return s & 6; }
unsigned char dead_copy(unsigned char s)
{
  unsigned char r = foo(s);
  if (r) { p[6] = r; return 1; }
  r = foo(s >> 4);
  if (r) { p[6] = r; return 2; }
  return 0;
}
unsigned char live_copy(unsigned char s)
{
  unsigned char r = foo(s);
  if (r) { p[6] = r; p[5] = 0x11; p[7] = r; return 1; }
  return 0;
}
void main(void)
{
  result[0] = dead_copy(0x16); result[1] = p[6];
  result[2] = dead_copy(0x41); result[3] = p[6];
  result[4] = dead_copy(0x81); result[5] = p[6];
  result[6] = live_copy(0x04); result[7] = p[7];
}
""", checks=[('dead_copy', 'mov\tr7,a', 0), ('live_copy', 'mov\tr7,a', 1)], expected=[1, 6, 2, 4, 0, 4, 1, 4]))

# Use generated MOVC for rule 1036. Inline MOVC may read the instructions
# themselves. The continue gives the join a second incoming edge.
GROUPS.append(dict(name='conditional shift', extra=True, source="""
const __code unsigned char table[128] = {0xff, 0x80};
__data __at (0x30) unsigned char result[6];
unsigned char step(unsigned char x) {
    unsigned char n = 8;
    do {
        if (x == 0xff) continue;
        if (x & 1) x = table[x >> 1];
        else x >>= 1;
    } while (--n);
    return x;
}
void main(void) {
    for (unsigned char i = 0; i < 6; i++) result[i] = step(i);
}
""", checks=[('step', '; <rule 1036 ', 1)], expected=[0, 0xff, 0xff, 1, 0xff, 0]))


# Both MOVC and #. protect an entire inline function from the peephole pass.
# Expand MOVX placeholders after that check and restart at the built-in rules.
def shift_case(name, *prefix, carry='clr', marker='r0'):
    body = asm(*prefix, 'mov\ta,r4', 'jnb\tacc.0,00010$', carry + '\tc', 'rrc\ta', f'movx\ta,@{marker}', 'mov\tr4,a', 'sjmp\t00011$',
               '00010$:', 'mov\ta,r4', 'clr\tc', 'rrc\ta', 'mov\tr4,a', '00011$:', 'mov\t0x90,a', 'mov\t0x91,r4', 'ret')
    return f'void {name}(void) __naked {{ {body} }}\n'


GROUPS.append(dict(name='conditional shift guards', extra=True, options=['--peep-asm'],
    source=shift_case('shared') + shift_case('entry', 'jb\t0x90,00010$') + shift_case('carry', carry='setb') + shift_case('location', marker='r1'),
    rules=''.join(f'replace restart {{\n\tmovx\ta,@{reg}\n}} by {{\n\tmov\tdptr,#{addr}\n\tmovc\ta,@a+dptr\n}}\n'
                  for reg, addr in [('r0', '0x1234'), ('r1', '.')]),
    checks=[('shared', '; <rule 1036 ', 1),
            ('entry', '; <rule 1036 ', 0), ('entry', 'movc\ta,@a+dptr', 1),
            ('carry', '; <rule 1036 ', 0), ('carry', 'movc\ta,@a+dptr', 1),
            ('location', '; <rule 1036 ', 0), ('location', 'movc\ta,@a+dptr', 1), ('location', 'mov\tdptr,#.', 1)]))

# A bit test after a one-bit rotation of a dead A tests the neighbour bit
# before the rotation (rules 1039a-d). The rotation must stay when A is read
# on an edge. Every byte is tested; the results are summed, keyed by the byte.
ROT_TESTS = [
    lambda v: 1 if not (v >> 1) & 1 else 2,
    lambda v: 1 if (v >> 2) & 1 else 2,
    lambda v: 1 if (v >> 7) & 1 else 2,
    lambda v: (ror(v) + 1) & 0xff if ror(v) & 1 else 0x55,
    lambda v: (ror(v) + 1) & 0xff if ror(v) & 1 else 0xaa,
    lambda v: bin(v).count('1') & 1 if rol(v) & 1 else 0x55,
]
GROUPS.append(dict(name='rotation bit', options=['--peep-asm'], width=2, extra=True, source="""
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
       asm('mov\ta,dpl', 'rl\ta', 'jb\tacc.0,00014$', 'mov\ta,#0x55', 'sjmp\t00015$', '00014$:', 'mov\tc,p', 'clr\ta', 'rlc\ta', '00015$:', 'mov\tdpl,a', 'ret')),
    checks=[('rr_jb', '; <rule 1039a ', 1), ('rr_jnb', '; <rule 1039b ', 1), ('rl_jnb', '; <rule 1039d ', 1),
            ('target_a', '; <rule 1039', 0), ('fallthrough_a', '; <rule 1039', 0), ('parity', '; <rule 1039', 0)],
    expected=[sum(t(v) ^ v for v in range(256)) for t in ROT_TESTS]))

# The register tracker at a local label: when every way into it is known,
# the jumps seen before it and the fall-through, it keeps the values and
# copies they agree on; a taken jz leaves A and its copies zero. Each
# function is called with arguments that take every way in.
JOIN = """
__xdata unsigned char buf[4];
unsigned char n;
__data __at (0x30) unsigned char result[16];
// A and dpl are zero where jz jumps to
unsigned char jz_zero(unsigned char x) { if (x) return 7; return 0; }
// A is not zero where jnz jumps to
unsigned char jnz_edge(unsigned char x) { if (!x) return 7; return 0; }
// two jumps and the fall-through, all with the same dptr
unsigned char join_same(unsigned char x) { buf[1] = x; if (x == 0 || x == 2) n++; return buf[1]; }
// the jump has another dptr
unsigned char join_differs(unsigned char x) { buf[0] = x; if (x) buf[1] = x; return buf[1]; }
// the label is the target of a later jump
unsigned char backward(unsigned char x) { unsigned char a = 0; do { a += buf[1]; } while (--x); return a; }
// A and r6 are copies on both ways in
unsigned char copy_same(unsigned char x) { unsigned char r = x; if (x) n++; return r + r; }
// not on the jump
unsigned char copy_differs(unsigned char x) { unsigned char r = 9; if (x) r = x; return r + r; }
void main(void)
{
  unsigned char i = 0;
%s}
"""
JOIN_CALLS = [('jz_zero', 0, 0), ('jz_zero', 5, 7), ('jnz_edge', 5, 0), ('jnz_edge', 0, 7),
              ('join_same', 0, 0), ('join_same', 2, 2), ('join_same', 1, 1), ('join_differs', 0, 0x55), ('join_differs', 1, 1),
              ('backward', 2, 0xaa), ('backward', 1, 0x55), ('copy_same', 2, 4), ('copy_same', 0, 0), ('copy_differs', 2, 4), ('copy_differs', 0, 18)]
GROUPS.append(dict(name='join', source=JOIN % ''.join('  buf[1] = 0x55; result[%d] = %s(%d);\n' % (i, f, x) for i, (f, x, _) in enumerate(JOIN_CALLS)),
                   checks=[  # function, line, how often it must be left (of how often generated)
                       ('jz_zero', 'mov\tdpl, #0x00', 0),  # of 1
                       ('jnz_edge', 'mov\tdpl, #0x00', 1),
                       ('join_same', 'mov\tdptr,#(_buf + 0x0001)', 1),  # of 2
                       ('join_differs', 'mov\tdptr,#(_buf + 0x0001)', 1),
                       ('backward', 'mov\tdptr,#(_buf + 0x0001)', 1),
                       ('copy_same', 'add\ta,r6', 1), ('copy_same', 'mov\ta,r6', 0),  # of 1
                       ('copy_differs', 'mov\ta,r6', 1),
                   ], expected=[v for _, _, v in JOIN_CALLS], each=True))

# Inline assembler is user code: the tracker must not carry what it knew
# across a line of it, nor into a label it may enter. Each function stores
# 5 (7) before and after the block, so a tracker that believes A or r7
# still holds a value set in the block drops the load of the second store.
ASM = r"""
__xdata unsigned char x, y[16];
__data __at (0x30) unsigned char result[16];
// a label and an instruction on one line
void label_line(void) { x = 5; __asm__ ("\tsjmp\t00001$\n00001$:mov\ta,#0x07\n"); y[0] = 5; }
// push through a stack pointer moved into the register bank writes r7
void push_bank(void) { x = 5; __asm__ ("\tmov\tr7,#0x05\n\tclr\ta\n\tmov\tr6,sp\n\tmov\tsp,#0x06\n\tpush\tacc\n\tmov\tsp,r6\n"); y[1] = 5; }
// an indirect write to r7
void indirect(void) { x = 5; __asm__ ("\tmov\tr7,#0x05\n\tmov\tr0,#0x07\n\tmov\t@r0,#0x00\n"); y[2] = 5; }
// writes to r7 and A by address
void direct_r7(void) { x = 5; __asm__ ("\tmov\tr7,#0x05\n\tmov\t0x07,#0x00\n"); y[3] = 5; }
void direct_a(void) { x = 5; __asm__ ("\tmov\ta,#0x05\n\tmov\t0xe0,#0x00\n"); y[4] = 5; }
// spellings the tracker may not parse
void upper(void) { x = 5; __asm__ ("\tCLR\tA\n"); y[5] = 5; }
void blank(void) { x = 5; __asm__ ("\tinc\t a\n"); y[6] = 5; }
// a jump to the next instruction falls into the label after the block
void dot(unsigned char c) { if (c) y[7] = 7; else __asm__ ("\tmov\ta,#0x09\n\tsjmp\t.+2\n"); y[8] = 7; }
// "102$" is the label "00102$"
void alias_jump(unsigned char c) { x = 5; if (c == 3) __asm__ ("\tmov\ta,#0x09\n\tsjmp\t102$\n"); y[9] = 5; }
void alias_cjne(unsigned char c) { x = 5; if (c == 3) { __asm__ ("\tmov\ta,#0x09\n\tcjne\ta,#0x00,102$\n"); x = 5; } y[10] = 5; }
%s
void main(void)
{
  unsigned char i;
  for (i = 0; i < 16; i++) y[i] = 0;
  label_line(); push_bank(); indirect(); direct_r7(); direct_a(); upper(); blank();
  dot(0); alias_jump(3); alias_cjne(3);%s
  for (i = 0; i < 16; i++) result[i] = y[i];
}
"""
ASM_EXPECTED = [5, 5, 5, 5, 5, 5, 5, 0, 7, 5, 5]
# Not with --peep-asm, as the manual warns: the rules may change the size of
# the code a jump to a label plus offset or a computed jump depends on (both
# skip "mov a,#0x07", so A holds the 5 of x after the block), and may remove
# a label no line of its function names.
ASM_PROTECTED = (r"""
void offset_jump(void) { x = 5; __asm__ ("\tsjmp\t(00001$+2)\n00001$:\n\tmov\ta,#0x07\n"); y[11] = 7; }
void computed_jump(void) { x = 5; __asm__ ("\tmov\tdptr,#00001$\n\tmov\ta,#0x02\n\tjmp\t@a+dptr\n00001$:\n\tmov\ta,#0x07\n"); y[12] = 7; }
// a global label in a block, entered from another function
void global_label(void) { x = 5; __asm__ ("\tsjmp\tglob\nglob:\n"); y[13] = 5; }
void enter_global(void) { __asm__ ("\tmov\ta,#0x09\n\tljmp\tglob\n"); }""",
                 " offset_jump(); computed_jump(); global_label(); y[14] = y[13]; y[13] = 0; enter_global();")
for options in ([], ['--no-peep']):
    GROUPS.append(dict(name=' '.join(['asm'] + options), options=options, source=ASM % ASM_PROTECTED, expected=ASM_EXPECTED + [7, 7, 5, 5], each=True))
GROUPS.append(dict(name='asm --peep-asm', options=['--peep-asm'], source=ASM % ('', ''), expected=ASM_EXPECTED, each=True))

# A store to a spill location that no line of its function reads is dead,
# even when a call or a jump follows it: no other code names the location.
# fire() leaves its boolean in a register and the carry stored to its spill
# bit before the call is never read; keep() reads both spill bits after the
# call, so both stores stay. A spill location the final code does not name
# gets no storage; one still named without storage does not link.
GROUPS.append(dict(name='spill', source="""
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
""", checks=[(None, 'mov\t_fire_sloc0_1_0,c', 0), (None, 'mov\t_keep_sloc0_1_0,c', 1), (None, 'mov\t_keep_sloc1_1_0,c', 1),
             (None, '_fire_sloc0_1_0:', 0), (None, '_keep_sloc0_1_0:', 1), (None, '_keep_sloc1_1_0:', 1)],
    # (spill_step != 0) + n, then (p > q) ^ (n > 3)
    expected=[0 + 7, 1 + 2, 1 ^ 0, 1 ^ 1, 0 ^ 1, 0 ^ 0]))


# "return v != 0" stores the carry to a spill bit and complements it; rule
# 265 turns that into "cpl c" after the "cpl c" of the "!=", and rule 262
# removes the pair once the dead spill store is gone. Every byte is tested.
GROUPS.append(dict(name='cpl', width=2, source="""
__data __at (0x30) unsigned int result[4];
unsigned char v;
unsigned char nonzero(void) { return v != 0; }
unsigned char zero(void) { return !v; }
void main(void)
{
  unsigned int i;
  result[0] = result[1] = result[2] = result[3] = 0;
  for (i = 0; i < 256; i++)
    {
      v = i;
      result[0] += nonzero() ? i : 0;
      result[1] += zero() ? 0 : i;
      result[2] += nonzero();
      result[3] += zero();
    }
}
""", checks=[('nonzero', 'cpl\tc', 0), ('zero', 'cpl\tc', 1)], expected=[sum(range(256)), sum(range(256)), 255, 1]))


def lines(text, function):
    if function is None:
        return text.splitlines()
    body = re.search(rf'^_{function}:\n(.*?)(?=^_\w+:|\Z)', text, re.M | re.S)
    return body[1].splitlines() if body else []


def count(lines, text):
    if text.startswith(';'):
        return sum(text[1:].lstrip() in l.partition(';')[2] for l in lines)
    return sum(l.split(';')[0].strip() == text for l in lines)


def main():
    compiler = str(pathlib.Path(sys.argv[1]).resolve())
    out = pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else 'tb/tmp/opt')
    variant = sys.argv[3] if len(sys.argv) > 3 else 'new_peep'
    passed = total = 0
    for g, group in enumerate(GROUPS):
        if group.get('extra') and variant != 'new_peep':
            print(f'SKIP {group["name"]}: the {variant} variant lacks the rules of peep_mcs51.def')
            continue
        name, options, gout = group['name'], list(group.get('options', [])), out / f'g{g}'
        gout.mkdir(parents=True, exist_ok=True)
        rules = group.get('rules', '')
        for n, r in group.get('probes', []):
            rules += f"replace {{\n\tmov\t_P1,#0x{n:02x}\n}} by {{\n\t; <unused {r}>\n\tmov\t_P1,#0xff\n}} if notUsed('{r}')\n"
        if rules:
            (gout / 'probe.def').write_text(rules, encoding='utf-8')
            options += ['--peep-file', str(gout / 'probe.def')]
        results = []
        if group.get('checks'):
            (gout / 'opt.c').write_text(group['source'], encoding='utf-8')
            subprocess.run([compiler, '-mmcs51', '--fverbose-asm', *options, '-S', str(gout / 'opt.c'), '-o', str(gout / 'opt.asm')], check=True)
            text = (gout / 'opt.asm').read_text(encoding='utf-8')
            for function, line, expected in group['checks']:
                found = count(lines(text, function), line)
                results.append((found == expected, f'{function or "file"}: "{line}" {found}, expected {expected}'))
        if 'expected' in group:
            expected, base, width = group['expected'], group.get('base', 0x30), group.get('width', 1)
            try:
                iram = sim.run(compiler, gout, 'run', group['source'], options)
                got = [sum(iram[base + width * i + j] << 8 * j for j in range(width)) for i in range(len(expected))]
            except subprocess.CalledProcessError:
                got = None
            if group.get('each'):
                results += [(got is not None and got[i] == e, f'run [{i}] {got and got[i]}, expected {e}') for i, e in enumerate(expected)]
            else:
                results.append((got == expected, f'run {got}, expected {expected}'))
        for ok, text in results:
            print(f'{"PASS" if ok else "FAIL"} {name}: {text}')
            passed += ok
            total += 1
    print(f'{passed}/{total} optimization checks passed')
    return passed != total


if __name__ == '__main__':
    sys.exit(main())
