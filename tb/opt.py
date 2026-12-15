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
# copies they agree on; a taken jz leaves A and its copies zero. Each case
# is a function of --peep-asm code, so the peephole pass tracks it like
# generated code (in a known register bank, unlike a naked function); each
# function is called with arguments that take every way in.
JOIN = {
    # A is zero where jz jumps to, A and dpl are copies
    'jz_zero': 'mov\ta,dpl\njz\t00001$\nmov\tdpl,#0x07\nret\n00001$:\nclr\ta\nmov\tdpl,a\nret',
    # A is not zero where jnz jumps to
    'jnz_edge': 'mov\ta,dpl\njnz\t00002$\nmov\tdpl,#0x07\nret\n00002$:\nclr\ta\nmov\tdpl,a\nret',
    # two jumps and the fall-through, all with the same dptr
    'join_same': 'mov\ta,dpl\nmov\tdptr,#(_buf + 0x0001)\njz\t00003$\ncjne\ta,#0x01,00003$\nsetb\tc\n'
                 '00003$:\nmov\tdptr,#(_buf + 0x0001)\nmovx\ta,@dptr\nmov\tdpl,a\nret',
    # the jump has another dptr
    'join_differs': 'mov\ta,dpl\nmov\tdptr,#_buf\njz\t00004$\ninc\tdptr\n'
                    '00004$:\nmov\tdptr,#(_buf + 0x0001)\nmovx\ta,@dptr\nmov\tdpl,a\nret',
    # a global label may be entered from elsewhere
    'join_global': 'mov\ta,dpl\nmov\tdptr,#(_buf + 0x0001)\njz\tjoin_global_here\nmovx\t@dptr,a\n'
                   'join_global_here:\nmov\tdptr,#(_buf + 0x0001)\nmovx\ta,@dptr\nmov\tdpl,a\nret',
    # the label is also the target of a later jump, with another dptr
    'backward': 'mov\tr7,dpl\nmov\tdptr,#(_buf + 0x0001)\nmov\ta,r7\njnz\t00005$\nmov\tdpl,#0x00\nret\n'
                '00005$:\nmov\tdptr,#(_buf + 0x0001)\nmovx\ta,@dptr\ninc\ta\nmovx\t@dptr,a\ninc\tdptr\ndjnz\tr7,00005$\nmov\tdpl,a\nret',
    # A and r4 are copies on both ways in
    'copy_same': 'mov\ta,dpl\nmov\tr4,a\njz\t00006$\nsetb\tc\n'
                 '00006$:\nmov\ta,r4\nadd\ta,r4\nmov\tdpl,a\nret',
    # not on the jump
    'copy_differs': 'mov\ta,dpl\nmov\tr4,#0x09\njz\t00007$\nmov\tr4,a\n'
                    '00007$:\nmov\ta,r4\nadd\ta,r4\nmov\tdpl,a\nret',
}
JOIN_CALLS = [
    ('jz_zero(0)', 0x00), ('jz_zero(5)', 0x07), ('jnz_edge(5)', 0x00), ('jnz_edge(0)', 0x07),
    ('join_same(0)', 0x55), ('join_same(2)', 0x55), ('join_same(1)', 0x55),
    ('join_differs(0)', 0x55), ('join_differs(1)', 0x55), ('join_global(0)', 0x55), ('join_global(1)', 0x01),
    ('backward(2)', 0x57), ('backward(0)', 0x00),
    ('copy_same(2)', 0x04), ('copy_same(0)', 0x00),
    ('copy_differs(2)', 0x04), ('copy_differs(0)', 0x12),
]
# the value is returned by the assembler
GROUPS.append(dict(name='join', options=['--peep-asm'], source='#pragma disable_warning 59\n__xdata unsigned char buf[4];\n'
                   '__data __at (0x30) unsigned char result[%d];\n' % len(JOIN_CALLS)
                   + ''.join('unsigned char %s(unsigned char x) { x; __asm__ ("%s"); }\n' % (n, a.replace('\t', '\\t').replace('\n', '\\n')) for n, a in JOIN.items())
                   + 'void main(void) {\n' + ''.join('buf[0] = 0x44; buf[1] = 0x55; buf[2] = 0x66; result[%d] = %s;\n' % (i, c) for i, (c, _) in enumerate(JOIN_CALLS)) + '}\n',
                   checks=[  # function, line, how often it must be left (of how often written)
                       ('jz_zero', 'clr\ta', 0),  # of 1
                       ('jnz_edge', 'clr\ta', 1),  # of 1
                       ('join_same', 'mov\tdptr,#(_buf + 0x0001)', 1),  # of 2
                       ('join_differs', 'mov\tdptr,#(_buf + 0x0001)', 1),  # of 1
                       ('join_global', 'mov\tdptr,#(_buf + 0x0001)', 2),  # of 2
                       ('backward', 'mov\tdptr,#(_buf + 0x0001)', 2),  # of 2
                       ('copy_same', 'mov\ta,r4', 0),  # of 1
                       ('copy_differs', 'mov\ta,r4', 1),  # of 1
                   ], expected=[v for _, v in JOIN_CALLS], each=True))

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
        if group.get('probes'):
            rules = ''.join(f"replace {{\n\tmov\t_P1,#0x{n:02x}\n}} by {{\n\t; <unused {r}>\n\tmov\t_P1,#0xff\n}} if notUsed('{r}')\n" for n, r in group['probes'])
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
