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

# The direct and relative operands can select different physical bytes.
OBSERVE = '\nmov\t0x30,0x07\nmov\t0x31,0x0f'
DROP_B = "replace {\n\tmov\tb,#1\n} by {\n} if notUsed('b')\n"
SLOTS = 'rslot = 0x30\narslot = 0x31\n'

# Rules 238.a-d save several bytes, then remove the reverse copies. The
# last store can overwrite either the first source or the saved byte.
def reverse_moves(count, restored, last):
    pairs = [(f'0x{0x38+i:02x}', f'0x{0x30+i:02x}') for i in range(count)]
    pairs[-1] = last, '0x40'
    return '\n'.join([f'mov\t{d},{s}' for d, s in pairs] + [f'mov\t{s},{d}' for d, s in pairs[:restored]])


# Every case stores its observations in fixed physical DATA addresses.
CASES = [
    # SDAS recognizes register modes before looking up direct symbols.
    # A bank label only exists if the compiler has allocated the bank.
    # A spelling-only replacement must not affect a preceding use.
    *((f'bank-name-{name}', 'ar7 = 7\nmov\tpsw,#0\nmov\trbank3,#8\ninc\tar7' + OBSERVE + tail,
       [0x56, 0x66], {}, 'replace {\n\tinc\tar7\n} by {\n\tinc\tr7\n}\n' + rule,
       r'inc\s+' + expect + r'\b') for name, tail, rule, expect in [
          ('plain', '\nrbank3 = 0xd0', '', 'ar7'),
          ('edit', '\nrbank3 = 0xd0', 'replace {\n\trbank3 = 0xd0\n} by {\n\trbank3 = 0xD0\n}\n', 'ar7'),
          ('next', '\n00998$:\nsjmp\t00998$\n__endasm; }\nvoid bind(void) __naked { __asm\nrbank3 = 0xd0', '', 'ar7')]),
    ('bank-name-clear', 'ar7 = 7\nrbank3 = 0x35\nmov\tpsw,#0\nmov\trbank3,#8\ninc\tar7' + OBSERVE,
     [0x56, 0x66], {}, 'replace {\n\tinc\tar7\n} by {\n\tinc\tr7\n}\n', r'inc\s+r7\b'),
    ('mode-upper', 'ar7 = 7\nR0 = 0xd0\nmov\t0xd0,#8\nMOV\tR0,#0\ninc\tar7' + OBSERVE, [0x56, 0x66]),
    ('mode-forced', 'ar7 = 7\nR0 = 0xd0\nmov\t0xd0,#0\nMOV\t*R0,#8\ninc\tar7' + OBSERVE, [0x56, 0x66]),
    ('mode-safe', 'ar7 = 7\nR0 = 0xd0\nmov\t0xd0,#0\nMOV\tR0,#8\ninc\tar7' + OBSERVE, [0x56, 0x66], {}, None, r'inc\s+r7\b'),
    # Later assignments are already visible on the final assembler pass.
    *((f'mode-{name}-{case}', before + f'ar7 = 7\nmov\t0xd0,#0\n{op}\tB,#8\ninc\tar7' + OBSERVE + after, [0x56, 0x66])
      for op, case in [('MOV', 'upper'), ('mov', 'lower')] for name, before, after in (
        ('late', '', '\nB = 0xd0'),
        ('next', '', '\n00998$:\nsjmp\t00998$\n__endasm; }\nvoid late(void) __naked { __asm\nB = 0xd0'),
        ('prior', '.iifne 1,B=0xd0\nljmp\t_next\n__endasm; }\nvoid next(void) __naked { __asm\n', ''))),
    ('mode-unshadowed', 'ar7 = 7\nmov\tpsw,#0\nmov\tB,#8\ninc\tar7' + OBSERVE, [0x56, 0x66], {}, None, r'inc\s+r7\b'),
    ('mode-same', 'ar7 = 7\nmov\tpsw,#0\nmov\tB,#8\ninc\tar7' + OBSERVE + '\nB = 0xf0', [0x56, 0x66], {}, None, r'inc\s+r7\b'),
    ('mode-late-psw', 'ar7 = 7\nmov\t0xd0,#8\nmov\tpsw,#0\ninc\tar7' + OBSERVE + '\npsw = 0x35', [0x56, 0x66]),
    ('mode-late-bit', 'ar7 = 7\nmov\t0xd0,#0\nsetb\tb.0\ninc\tar7' + OBSERVE + '\nb.0 = 0xd3', [0x56, 0x66]),
    ('mode-late-expr', 'ar7 = 7\nmov\t0xd0,#0\nmov\t(B+1),#8\ninc\tar7' + OBSERVE + '\nB = 0xcf', [0x56, 0x66]),
    ('mode-radix', '.radix h\nljmp\t_next\n__endasm; }\nvoid next(void) __naked { __asm\nar7 = 0x0f\nMOV\t0xd0,#40\ninc\tar7' + OBSERVE, [0x55, 0x67]),
    # An address is also consumed by a read-only operand of 177.c.
    *((f'input-read-{name}', f'mov\t0x30,#0x12\nmov\t0x30,{op}\n{op} = 0x30', [0x12], {0x30: 0x55})
      for name,op in [('cpu', 'B'), ('dpl', 'dpl')]),
    ('input-read-clear', 'mov\t0xf0,#0x42\nmov\t0x30,#0x12\nmov\t0x30,B\nB = 0xf0', [0x42], {0x30: 0x55}, None,
     r'mov\s+0xf0,#0x42\s+mov\s+0x30,B'),
    # A peripheral bit is not intrinsically disjoint from the selector.
    *((f'input-bit-{name}', f'ar7 = 7\nmov\t0xd0,#0\nsetb\t{op}\ninc\tar7' + OBSERVE + f'\n{op} = 0xd3', [0x56, 0x66])
      for name,op in [('lower','ea'),('upper','EA'),('timer','tr1')]),
    ('input-bit-clear', 'ar7 = 7\nmov\t0xd0,#0\nsetb\tea\ninc\tar7' + OBSERVE + '\nea = 0xaf', [0x56, 0x66], {}, None, r'inc\s+r7\b'),
    # An external rule changes the syntax, not the effective address. A
    # later rule must not use a binding hidden by the new statement.
    *((f'input-edit-{name}', 'ar7 = 7\nslot = 0x30\nslot = 0xd0\nmov\t0xd0,#0\nmov\tslot,#8\ninc\tar7' + OBSERVE,
       [0x56, 0x66], {}, 'replace {\n\tslot = 0xd0\n} by {\n\t' + replacement + '\n}\n'
       'replace {\n\tinc\tar%1\n} by {\n\tinc\tr%1\n}\n', pattern)
      for name,replacement,pattern in [('conditional','.iifne 1,slot=0xd0',r'inc\s+ar7\b'),('known','.equ slot,0xd0',r'\.equ\s+slot,0xd0')]),
    ('input-edit-clear', 'ar7 = 7\nslot = 0xd0\nslot = 0x30\nmov\t0xd0,#0\nmov\tslot,#8\ninc\tar7' + OBSERVE,
     [0x56, 0x66], {}, 'replace {\n\tslot = 0x30\n} by {\n\t.equ slot,0x30\n}\n'
     'replace {\n\tinc\tar%1\n} by {\n\tinc\tr%1\n}\n', r'\.equ\s+slot,0x30[\s\S]+inc\s+r7\b'),
    ('fold-acc', 'mov\ta,#0x12\nxrl\ta,#0x80\nmov\t0x30,a', [0x92], {}, None, r'mov\s+a,#\(0x12 \^ 0x80\)'),
    # A register suffix is a digit, not the rest of an assembler symbol.
    ('symbol-r', SLOTS + 'mov\ta,#1\norl\trslot,a', [0x21, 8], {0x30: 0x20, 0x31: 8}),
    ('symbol-ar', SLOTS + 'inc\tarslot', [0x20, 9], {0x30: 0x20, 0x31: 8}),
    ('symbol-direct', SLOTS + 'mov\trslot,#1\nmov\tarslot,0x32', [1, 2], {0x30: 0x20, 0x31: 8, 0x32: 2}),
    ('symbol-digit', 'r7tmp = 0x30\nar7tmp = 0x31\nmov\tr7tmp,#1\nmov\tar7tmp,0x32', [1, 2], {0x30: 0x20, 0x31: 8, 0x32: 2}),
    # The comma delimits the second operand even when the first is a spaced expression.
    ('symbol-spaced', 'arslot = 0x32\nrslot = 0x31\nmov\t0x60 / 2,arslot', [2], {0x31: 1, 0x32: 2},
     'replace {\n\tmov\t0x60 / 2,ar%1\n} by {\n\tmov\t0x60 / 2,r%1\n}\n'),
    ('rule-branch-prefix', 'sjmp\trloop\nrloop:\nmov\t0x30,#0x11', [0x11], {},
     'replace {\n\tsjmp\tr%1\nr%1:\n} by {\n\tnop\nr%1:\n}\n', r'nop\s+rloop:'),
    ('rule-label-prefix', 'rloop:\nnop\nmov\t0x30,#0x11', [0x11], {}, 'replace {\nr%1:\n\tnop\n} by {\nr%1:\n}\n', r'rloop:\s+mov\b'),
    # Check the expanded operands, including an alias constructed across a substitution boundary.
    ('rule-ar', 'ar7 = 7\nmov\tpsw,0x31\ninc\tr7' + OBSERVE, [0x55, 0x67], {0x31: 8}, 'replace {\n\tinc\t%1\n} by {\n\tinc\ta%1\n}\n'),
    ('rule-bank', 'ar7 = 15\nmov\tpsw,#0\ninc\t0x07' + OBSERVE, [0x56, 0x66], {}, 'replace {\n\tinc\t0x0%1\n} by {\n\tinc\tar%1\n}\n'),
    # A forced direct address still has to match the selected bank. The
    # prefix occurs only on the replacement side, outside the inline filter.
    *((f'rule-direct-{name}', f'{name} = 15\nmov\tpsw,#0\ninc\t0x07' + OBSERVE, [0x56, 0x66], {},
       'replace {\n\tinc\t0x0%1\n} by {\n\tinc\t*' + name[:-1] + '%1\n}\n') for name in ('ar7', 'r7')),
    ('rule-direct-ok', 'ar7 = 7\nmov\tpsw,#0\ninc\t0x07' + OBSERVE, [0x56, 0x66], {},
     'replace {\n\tinc\t0x0%1\n} by {\n\tinc\t*ar%1\n}\n', r'inc\s+\*ar7\b'),
    ('rule-r', 'ar7 = 7\nmov\tpsw,0x31\ninc\t0x07' + OBSERVE, [0x56, 0x66], {0x31: 8}, 'replace {\n\tinc\t0x0%1\n} by {\n\tinc\tr%1\n}\n'),
    # Substituting a label or a target must not introduce a register use.
    ('rule-label-only', 'ar7 = 7\nmov\tpsw,0x31\nr7:\nnop\ninc\t0x30', [1], {0x30: 0, 0x31: 8},
     "replace {\n%1:\n\tnop\n} by {\n%1:\n} if same(%1 'r7')\n", r'r7:\s+inc\s+0x30'),
    ('rule-target-only', 'mov\tpsw,0x31\nnop\nsjmp\tr7\nr7:\ninc\t0x30', [1], {0x30: 0, 0x31: 8},
     'replace {\n\tnop\n\tsjmp\t%1\n} by {\n\tsjmp\t%1\n}\n', r'mov\s+psw,0x31\s+sjmp\s+r7'),
    # The same spelling after a colon is an actual operand, not a label.
    ('rule-label-inst', 'ar7 = 7\nmov\tpsw,0x31\nr7:\ninc\t0x07' + OBSERVE, [0x56, 0x66], {0x31: 8},
     'replace {\n%1:\n\tinc\t0x07\n} by {\n%1:\tinc\tr7\n}\n'),
    # A label or target named r7 is not an input register.
    ('rule-r-label', 'ar7 = 7\nmov\tpsw,0x31\nr7:\ninc\t0x07' + OBSERVE, [0x56, 0x66], {0x31: 8},
     'replace {\nr7:\n\tinc\t0x07\n} by {\nr7:\n\tinc\tr7\n}\n'),
    ('rule-r-target', 'ar7 = 7\nmov\tpsw,0x31\ninc\t0x07\nsjmp\tr7\nr7:' + OBSERVE, [0x56, 0x66], {0x31: 8},
     'replace {\n\tinc\t0x07\n\tsjmp\t%1\n} by {\n\tinc\tr7\n\tsjmp\t%1\n}\n'),
    ('rule-upper', 'ar7 = 7\nmov\tpsw,0x31\ninc\t0x07' + OBSERVE, [0x56, 0x66], {0x31: 8}, 'replace {\n\tinc\t0x0%1\n} by {\n\tinc\tR%1\n}\n'),
    # The first rule inserts a balanced pair, the second must not unlink just the POP.
    ('rule-pair', 'ar6 = 6\nar7 = 15\nmov\tpsw,#0\nmov\tsp,#0x40\nnop\nmov\t0x30,sp\nmov\t0x31,0x0f', [0x40, 0x66], {},
     'replace {\n\tnop\n} by {\n\tpush\tar6\n\tpop\tar6\n}\nreplace {\n\tpush\tar%1\n} by {\n\tinc\tar7\n} if deadMove(%1)\n'),
    # If the matched tail is the mate, the splice owns both lines. A
    # single-line match still has to remove the mate outside the match.
    *((name, 'ar6 = 6\nmov\t0xd0,#0\nmov\t0x81,#0x40\nnop\nmov\t0x30,0x81', [0x40], {},
       'replace {\n\tnop\n} by {\n\tpush\tar6\n\tpop\tar6\n}\nreplace {\n\tpush\tar%1\n' + tail + '} by {\n} if deadMove(%1)\n',
       r'mov\s+0x81,#0x40\s+mov\s+0x30,0x81')
      for name, tail in [('rule-pair-inside', '\tpop\tar%1\n'), ('rule-pair-outside', '')]),
    # A failed condition after deadMove must not leave an unmatched PUSH.
    ('rule-pair-reject', 'ar6 = 6\nmov\tpsw,#0\nmov\tsp,#0x40\nnop\nmov\t0x30,sp', [0x40], {},
     "replace {\n\tnop\n} by {\n\tpush\tar6\n\tpop\tar6\n}\nreplace {\n\tpush\tar%1\n} by {\n} if deadMove(%1), same(%1 '7')\n", r'push\s+ar6\s+pop\s+ar6'),
    # A fresh label is visible to the next restriction. Only a counted jump may be folded here.
    ('rule-label', 'ar7 = 7\nmov\tpsw,#0\ninc\t0x07' + OBSERVE, [0x56, 0x66], {},
     'replace {\n\tinc\t0x0%10\n} by {\n\tinc\tr%10\n\tsjmp\t%2\n%2:\n} if newLabel(%2 0), labelRefCountChange(%2 +1)\n'
     'replace {\n\tsjmp\t%1\n%1:\n} by {\n\tnop\n} if labelRefCount(%1 1), labelRefCountChange(%1 -1)\n', r'inc\s+r7\s+nop\b'),
    # The condition, not matchLine, binds the register suffix. The rejected
    # rewrite must leave the reference for the next rule to consume.
    ('rule-bind', 'ar7 = 15\nmov\tpsw,#0\ninc\t0x07\nsjmp\t00950$\n00950$:' + OBSERVE, [0x56, 0x66], {},
     'replace {\n\tinc\t0x0%1\n\tsjmp\t%2\n%2:\n} by {\n\tinc\tar%3\n%2:\n} if labelRefCount(%2 1), removeParentheses(%1 %3), labelRefCountChange(%2 -1)\n'
     'replace {\n\tsjmp\t%1\n%1:\n} by {\n\tnop\n%1:\n} if labelRefCount(%1 1), labelRefCountChange(%1 -1)\n', r'inc\s+0x07\s+nop\s+00950\$:'),
    ('rule-bind-ok', 'ar7 = 7\nmov\tpsw,#0\ninc\t0x07' + OBSERVE, [0x56, 0x66], {},
     "replace {\n\tinc\t0x0%1\n} by {\n\tinc\tr%3\n} if same(%1 '7'), removeParentheses(%1 %3)\n", r'inc\s+r7\b'),
    # A later restriction may still reject a match. Both the original
    # reference and the next free label number must survive the refusal.
    ('rule-ref-reject', 'sjmp\t00950$\n00950$:\nmov\t0x30,#1', [1], {},
     'replace {\n\tsjmp\t%1\n%1:\n} by {\n%1:\n} if newLabel(%2), labelRefCountChange(%1 -1), labelRefCount(%1 3)\n'
     'replace {\n\tsjmp\t%1\n%1:\n} by {\n\tnop\n%2:\n%1:\n} if labelRefCount(%1 1), newLabel(%2 0), labelRefCountChange(%1 -1)\n', r'nop\s+01000\$:\s+00950\$:'),
    # Both fresh labels must be distinct, and each count must be visible to
    # following conditions and to a later rule after the match commits.
    ('rule-two-labels', 'inc\t0x30', [1], {0x30: 0},
     'replace {\n\tinc\t0x30\n} by {\n\tsjmp\t%1\n%1:\n\tsjmp\t%2\n%2:\n\tmov\t0x30,#1\n} if newLabel(%1 0), newLabel(%2), notSame(%1 %2), labelRefCountChange(%1 1), labelRefCount(%1 1), labelRefCount(%2 1)\n'
     'replace {\n\tsjmp\t%1\n%1:\n} by {\n\tnop\n} if labelRefCount(%1 1), labelRefCountChange(%1 -1)\n', r'nop\s+nop\s+mov\s+0x30,#1'),
    # No matching POP. The failed pairing must not consume the jump reference.
    ('rule-pair-missing', 'ar6 = 6\nmov\tpsw,#0\nmov\tsp,#0x40\ninc\tsp\nsjmp\t00950$\n00950$:\nmov\t0x30,sp', [0x41], {},
     'replace {\n\tinc\tsp\n} by {\n\tpush\tar6\n}\nreplace {\n\tpush\tar%1\n\tsjmp\t%2\n%2:\n} by {\n%2:\n} if labelRefCountChange(%2 -1), deadMove(%1)\n'
     'replace {\n\tsjmp\t%1\n%1:\n} by {\n\tnop\n%1:\n} if labelRefCount(%1 1), labelRefCountChange(%1 -1)\n', r'push\s+ar6\s+nop\s+00950\$:'),
    # The second MOV reads the physical byte written by the first, even through a different spelling.
    ('alias-relative', 'ar7 = 7\nmov\tpsw,#0\nmov\tr7,#0x12\nmov\tr7,0x07\nmov\t0x30,0x07', [0x12]),
    ('alias-direct', 'ar7 = 7\nmov\tpsw,#0\nmov\tr7,#0x12\nmov\tar7,0x07\nmov\t0x30,0x07', [0x12]),
    ('alias-reverse', 'ar7 = 7\nmov\tpsw,#0\nmov\tar7,#0x12\nmov\tr7,0x07\nmov\t0x30,0x07', [0x12]),
    ('alias-equate', 'ar7 = 15\nslot = 15\nmov\tpsw,#8\nmov\tr7,#0x12\nmov\tar7,slot\nmov\t0x30,0x0f', [0x12]),
    ('alias-indirect', 'ar0 = 0\nar7 = 7\nmov\tpsw,#0\nmov\tr0,#7\nmov\tr7,#0x12\nmov\tar7,@r0\nmov\t0x30,0x07', [0x12]),
    ('alias-unknown', 'mov\tpsw,0x32\nmov\tr7,#0x12\nmov\tr7,0x0f\nmov\t0x30,0x0f', [0x12], {0x32: 8}),
    ('alias-disjoint', 'ar7 = 15\nmov\tpsw,#8\nmov\tr7,#0x12\nmov\tar7,0x07\nmov\t0x30,0x0f', [0x55], {}, None, r'mov\s+psw,#8\s+mov\s+(?:a?r7),0x07'),
    ('alias-acc', 'mov\ta,#0x12\nmov\ta,ACC\nmov\t0x30,a', [0x12]),
    # R4 may alias either direct operand. Neither is a proven self-copy.
    ('alias-may-both', 'mov\tpsw,0x32\nmov\tr4,0x04\nmov\tr4,0x0c\nmov\t0x30,r4', [0x11], {0x32: 8, 4: 0x11, 12: 0x77}),
    # Forwarding removes the write to R4. A reload from its selected byte
    # observes that write, except when the source or destination is R4.
    *((f'alias-forward-{name}', 'ar3 = 0x0b\nar4 = 0x0c\nslot = 0x0c\nmov\tpsw,#8\n'
       f'mov\tr4,{src}\nmov\tar{dst},r4\nmov\tr4,{last}\nmov\t0x30,r4\nmov\t0x31,r3', expected,
       {4: 0x77, 5: 0x11, 11: 0x33, 12: 0x77}, None,
       rf'mov\s+psw,#8\s+mov\s+r{dst},{src}\s+mov\s+r4,{last}\b' if forward else r'mov\s+ar3,r4\b')
      for name, src, dst, last, expected, forward in [
          ('selected', '0x05', 3, '0x0c', [0x11, 0x11], False), ('equate', '0x05', 3, 'slot', [0x11, 0x11], False),
          ('separate', '0x05', 3, '0x04', [0x77, 0x11], True), ('source', '0x0c', 3, 'slot', [0x77, 0x77], True),
          ('destination', '0x05', 4, '0x0c', [0x11, 0x33], True)]),
    # Writing the accumulator also writes the parity bit read through PSW.
    ('alias-parity', 'mov\tpsw,#0\nmov\ta,#1\nmov\ta,psw\nmov\t0x30,a', [1]),
    ('alias-parity-address', 'mov\tpsw,#0\nmov\ta,#1\nmov\ta,0xd0\nmov\t0x30,a', [1]),
    ('alias-ie', 'mov\tie,#0x12\nmov\tie,0xa8\nmov\t0x30,ie', [0x12]),
    ('alias-ie-disjoint', 'mov\ta,#0x12\nmov\ta,ie\nmov\t0x30,a', [0], {}, None, r'_test:\s+(?:;[^\n]*\s+)*mov\s+a,ie'),
    # SP is a byte register. A bit with the same address belongs to P0.
    ('alias-sp', 'mov\tsp,#0x5a\nmov\t0x30,sp\nmov\ta,sp\nmov\t0x31,a', [0x5a, 0x5a], {}, None, r'mov\s+a,sp\s+mov\s+0x30,a'),
    ('alias-bit-sp', 'setb\tc\nmov\t0x81,c\nmov\tc,0x81\nmov\t0x30,sp', [7], {}, None, r'mov\s+0x81,c\s+mov\s+c,0x81'),
    # DPL is a CPU byte in ADD, but the same direct field in MOV bit,C selects P0.2.
    ('alias-dpl-add', 'mov\tdpl,0x31\ninc\tdpl\nmov\ta,dpl\nadd\ta,acc\nmov\t0x30,a', [0x8a], {0x31: 0x44}, None, r'mov\s+a,dpl\s+add\s+a,dpl'),
    ('alias-dpl-bit', 'setb\tc\nmov\tdpl,c\nmov\tc,dpl\nmov\t0x30,sp', [7], {}, None, r'mov\s+dpl,c\s+mov\s+c,dpl'),
    # SDAS parses /name as an expression, even when name is a register
    # elsewhere. Reading a pin twice is observable; reading bit RAM is not.
    *((f'alias-invert-{name}', setup + f'setb\tc\nanl\tc,/{name}\nanl\tc,/{name}\nmov\t0x30,sp', [7], {},
       'replace {\n\tanl\tc,/%1\n\tanl\tc,/%1\n} by {\n\tanl\tc,/%1\n} if notVolatile(%1)\n',
       rf'setb\s+c\s+' + (rf'anl\s+c,/{name}\s+' * reads) + r'mov\s+0x30,sp')
      for name, setup, reads in [('dpl', '', 2), ('r0', 'r0 = 0x82\n', 2), ('c', 'c = 0x82\n', 2), ('r1', 'r1 = 0x02\n', 1)]),
    # Bit expressions use case-sensitive equates. The last definition of
    # the whole name wins, including when the name contains a dot.
    *((f'alias-live-{name}', setup + f'mov\tb,#1\nsetb\tc\nanl\tc,/{bit}\nmov\t0x00,c\nmov\tb,#0\nmov\t0x30,0x20', [result], {},
       DROP_B,
       (r'mov\s+b,#1\s+' if not result else r'(?:_test:|=\s*1)\s+(?:;[^\n]*\s+)*') + r'setb\s+c')
      for name, setup, bit, result in [('b', '', 'b', 0), ('b0', '', 'b.0', 0), ('alias', 'pin = 0xf0\n', 'pin', 0), ('ram', '', '0x01', 1),
                                       ('name', 'pin = 1\n', 'pin', 1), ('case', 'pin = 0xf0\nPIN = 1\n', 'PIN', 1), ('dot', 'b.0 = 1\n', 'b.0', 1)]),
    # SETB addresses a bit even when its name also denotes a byte.
    # B and ACC keep the upper seven bits. DPL and DPH are not written at all.
    *((f'alias-partial-{bit}', f'mov\t{reg},#0x42\nsetb\t{bit}\nmov\t0x30,{reg}', [value], {},
       f"replace {{\n\tmov\t{reg},#0x42\n}} by {{\n}} if notUsed('{reg}')\n")
      for bit, reg, value in [('b', 'b', 0x43), ('acc', 'a', 0x43), ('dpl', 'dpl', 0x42), ('dph', 'dph', 0x42)]),
    # The address lookup for MOV C,bit must agree with ANL C,/bit.
    *((f'alias-bit-read-{name}', f'{name} = 0xf0\nmov\tb,#1\nmov\tc,{name}\nmov\t0x00,c\nmov\tb,#0\nmov\t0x30,0x20', [1], {}, DROP_B)
      for name in ('pin', 'ar0', 'p1.0', 'PIn', 'dpl')),
    ('alias-byte-read', 'p1 = 0xf0\nmov\tb,#1\nmov\t0x30,p1\nmov\tb,#0', [1], {}, DROP_B),
    ('alias-byte-disjoint', 'slot = 0x31\nmov\tb,#1\nmov\t0x30,slot\nmov\tb,#0', [0x35], {0x31: 0x35}, DROP_B,
     r'slot\s+= 0x31\s+mov\s+0x30,slot'),
    # Both bits start set. The first notUsed sees RAM. The same ANL
    # reads B after the rule changes pin, so the second must keep the load.
    # The rule edits the binding only when B is dead. The following
    # function must not rely on either version of the pending assignment.
    *((f'choice-{name}', 'ljmp\t_next\n__endasm; }\nvoid choose(void) __naked { __asm\nslot = 0xd0\nmov\tb,#1\nmov\tb,#0\n00998$:\nsjmp\t00998$\n__endasm; }\n'
       'void next(void) __naked { __asm\nar7 = 7\nmov\t0xd0,#0\nmov\tslot,#8\ninc\tar7' + OBSERVE + tail,
       [0x56, 0x66], {},
       'replace {\n\tslot = 0xd0\n\tmov\tb,#1\n} by {\n\tslot = 0x35\n\tmov\tb,#1\n} if notUsed(\'b\')\n'
       'replace {\n\tinc\tar%1\n} by {\n\tinc\tr%1\n}\n',pattern)
      for name,tail,pattern in [('accept','',r'slot\s+= 0x35'), ('reject','\nb = 0x34',r'slot\s+= 0xd0[\s\S]*inc\s+ar7\b')]),
    ('alias-live-rebind', 'pin = 1\nmov\t0x20,#2\nmov\tb,#1\nsetb\tc\nanl\tc,/pin\nmov\t0x00,c\nmov\tb,#0\nmov\t0x30,0x20', [2], {},
     "replace {\n\tpin = 1\n\tmov\t0x20,#2\n\tmov\tb,#1\n} by {\n\tpin\t= 0xf0\n\tmov\t0x20,#2\n\tmov\tb,#1\n} if notUsed('b')\n" + DROP_B,
     r'pin\s+= 0xf0\s+mov\s+0x20,#2\s+mov\s+b,#1\s+setb\s+c'),
    # The assembler sees the final equates of the preceding function.
    *((f'alias-across-{reg}-{after}', f'pin = {before}\nljmp\t_next\n__endasm; }}\nvoid next(void) __naked {{ __asm\n'
       f'mov\t0x20,#2\nmov\t{reg},#1\nsetb\tc\nanl\tc,/pin\nmov\t0x00,c\nmov\t{reg},#0\nmov\t0x30,0x20', [2], {},
       f"replace {{\n\tpin = {before}\n}} by {{\n\tpin\t= {after}\n}}\nreplace {{\n\tmov\t{reg},#1\n}} by {{\n}} if notUsed('{reg}')\n",
       rf'pin\s+= {after}\s+ljmp\s+_next[\s\S]*?mov\s+0x20,#2\s+' + ('' if after == '1' else rf'mov\s+{reg},#1\s+') + r'setb\s+c')
      for reg, addr in [('a', '0xe0'), ('b', '0xf0')] for before, after in [('1', addr), (addr, '1')]),
    # The bit symbol supplies no evidence for a relative register in the replacement.
    ('rule-bit-name', 'r0 = 0x82\nmov\tpsw,0x32\nanl\tc,/r0\ninc\t0x00\nmov\t0x30,0x00\nmov\t0x31,0x08', [0x56, 0x66], {0x32: 8, 0: 0x55, 8: 0x66},
     'replace {\n\tanl\tc,/%1\n\tinc\t0x00\n} by {\n\tanl\tc,/%1\n\tinc\t%1\n}\n'),
    ('alias-dpl-label', 'lab1:clr\tdpl\nlab2:setb\tdpl\nmov\t0x30,sp', [7], {},
     'replace {\nlab1:clr\t%1\nlab2:setb\t%1\n} by {\nlab1:\nlab2:setb\t%1\n} if notVolatile(%1)\n', r'lab1:clr\s+dpl\s+lab2:setb\s+dpl'),
    # A DPTR load changes neither the saved bit nor carry. A byte store can change either.
    ('alias-bit-save', 'setb\tc\nmov\t0x00,c\nmov\tdptr,#0x1234\nmov\tc,0x00\nmov\t0x01,c\nmov\t0x30,0x20\nmov\t0x31,dpl\nmov\t0x32,dph', [3, 0x34, 0x12], {}, None, r'mov\s+dptr,#0x1234\s+mov\s+0x01,c'),
    ('alias-bit-clobber', 'setb\tc\nmov\t0x00,c\nmov\t0x20,#0\nmov\tc,0x00\nmov\t0x01,c\nmov\t0x30,0x20', [0]),
    ('alias-carry-clobber', 'setb\tc\nmov\t0x00,c\nmov\tpsw,#0\nmov\tc,0x00\nmov\t0x01,c\nmov\t0x30,0x20', [3]),
    # DPTR covers both direct bytes even when they are named numerically.
    ('alias-dptr-low', 'mov\tdpl,#0x45\nmov\t0x38,0x82\nmov\tdptr,#0x1234\nmov\t0x82,0x38\nmov\t0x30,dpl\nmov\t0x31,dph', [0x45, 0x12]),
    ('alias-dptr-high', 'mov\tdph,#0x45\nmov\t0x38,0x83\nmov\tdptr,#0x1234\nmov\t0x83,0x38\nmov\t0x30,dpl\nmov\t0x31,dph', [0x34, 0x45]),
    # The same SFR address can read RX and write TX. Check accesses, not just final RAM.
    ('alias-sbuf-rx', 'mov\ta,#0x12\nmov\tsbuf,a\nmov\t0x30,#1\nmov\ta,sbuf\nmov\t0x31,a', [1, 0], {}, None, r'mov\s+sbuf,a\s+mov\s+0x30,#1\s+mov\s+a,sbuf'),
    ('alias-sbuf-tx', 'mov\tsbuf,a\nmov\tsbuf,0x30', [0x42], {0x30: 0x42}, None, r'mov\s+sbuf,a\s+mov\s+sbuf,0x30'),
    ('alias-p1', 'mov\t0x30,p1\nmov\ta,p1', [0xff], {}, None, r'mov\s+0x30,p1\s+mov\s+a,p1'),
    ('alias-port', 'port = 0x90\nmov\t0x30,port\nmov\ta,port', [0xff], {}, None, r'mov\s+0x30,port\s+mov\s+a,port'),
    ('alias-sfr', 'mov\t0x30,0x90\nmov\ta,0x90', [0xff], {}, None, r'mov\s+0x30,0x90\s+mov\s+a,0x90'),
    # SDAS looks up the entire identifier before interpreting a dotted bit name.
    ('alias-dot', 'ar0 = 0\np1.0 = 0xd3\nmov\tpsw,#0\nsetb\tp1.0\nmov\ta,#0x11\nmov\tr0,a\nmov\ta,ar0\nmov\t0x30,a\nmov\t0x31,0x08', [0x77, 0x11], {0: 0x77}),
    # C is a register in either case. CY is a direct address, not the carry operand.
    ('alias-rs-upper', 'ar0 = 0\nmov\tpsw,#0\nsetb\tc\nmov\t0xd3,C\nmov\ta,#0x11\nmov\tr0,a\nmov\ta,ar0\nmov\t0x30,a\nmov\t0x31,0x08', [0x77, 0x11], {0: 0x77}),
    ('alias-rs-cy', 'ar0 = 0\nmov\tpsw,#0\nmov\t0xd7,#8\nmov\tpsw,cy\nmov\ta,#0x11\nmov\tr0,a\nmov\ta,ar0\nmov\t0x30,a\nmov\t0x31,0x08', [0x77, 0x11], {0: 0x77}),
    # The address field of MOV bit,C indexes bits, not bytes.
    ('alias-bit-byte', 'setb\tc\nmov\t0x00,c\nmov\t0x00,#0x12\nmov\t0x30,0x20\nmov\t0x31,0x00', [1, 0x12]),
    # No whitespace is required before a comment. The source is still carry.
    ('alias-bit-comment', 'setb\tc\nmov\t0x00,c;copy\nmov\t0x00,#0x12\nmov\t0x30,0x20', [1]),
    ('alias-restore-comment', 'setb\tc\nmov\t0x38,0x20\nmov\t0x00,c;copy\nmov\t0x20,0x38\nmov\t0x30,0x20', [0]),
    # The destination of the load and the source of the store are stable even if R0 changes.
    ('alias-load-forward', 'ar0 = 0\nmov\tpsw,#0\nmov\tar0,@r0\nmov\ta,ar0\nmov\t0x30,a\nmov\t0x31,@r0', [0x25, 0x45], {0: 0x24, 0x24: 0x25, 0x25: 0x45}, None, r'mov\s+a,@r0\s+mov\s+r0,a'),
    ('alias-store-forward', 'ar0 = 0\nmov\tpsw,#0\nmov\tb,0x32\nmov\t@r0,b\nmov\ta,b\nmov\t0x30,a\nmov\t0x31,0x00', [0x26, 0x26], {0: 0, 0x32: 0x26}, None, r'mov\s+a,b\s+mov\s+@r0,a'),
    ('alias-byte-bit', 'setb\tc\nmov\t0x00,#0x12\nmov\t0x00,C\nmov\t0x30,0x20\nmov\t0x31,0x00', [1, 0x12], {0: 7}),
    # ar0 is an equate, not a register, in MOV bit,C. Bit 0 is in byte 0x20.
    ('alias-238b-bit-ar', 'ar0 = 0\nmov\tpsw,#0\nsetb\tc\nmov\t0x38,0x20\nmov\t0x39,0x31\nmov\t0x3a,0x20\nmov\tar0,c\nmov\t0x20,0x38\nmov\t0x31,0x39\nmov\t0x20,0x3a\nmov\t0x30,0x20\nmov\t0x32,r0', {0x30: 0, 0x32: 0x45}, {0: 0x45}),
    ('alias-238c-bit', 'setb\tc\nmov\t0x38,0x20\nmov\t0x39,32\nmov\t0x3a,0x40\nmov\t0x00,c\nmov\t0x20,0x38\nmov\t32,0x39\nmov\t0x30,0x20', [0]),
    ('alias-carry', 'clr\tc\nsetb\t0x00\nmov\tc,0x00\nmov\tc,0xd7\nmov\t0x01,c\nmov\t0x30,0x20', [3]),
    ('alias-238a', 'slot = 0x30\n' + reverse_moves(8, 4, 'slot'), [0x11], {0x30: 0x11, 0x40: 0x77}),
    ('alias-238b', 'slot = 0x38\n' + reverse_moves(4, 3, 'slot'), [0x77], {0x30: 0x11, 0x40: 0x77}),
    ('alias-238c', 'slot = 0x30\n' + reverse_moves(4, 2, 'slot'), [0x11], {0x30: 0x11, 0x40: 0x77}),
    ('alias-238d', 'r7tmp = 0x38\nar7tmp = 0x38\n' + reverse_moves(3, 3, 'r7tmp').replace('0x38', 'ar7tmp'), [0x77], {0x30: 0x11, 0x40: 0x77}),
    # The first write precedes the save of the same byte. Swapping the first two
    # writes would instead clobber the saved source and require its restoration.
    ('alias-save-after', 'slot = 0x38\nmov\t0x38,0x30\nmov\t0x39,slot\nmov\t0x3a,0x32\nmov\t0x30,0x38\nmov\tslot,0x39\nmov\t0x32,0x3a',
     [0x11], {0x30: 0x11, 0x38: 0x77}, None, r'mov\s+0x3a,0x32\s+00999\$:'),
    ('alias-save-before', 'slot = 0x38\nmov\t0x39,slot\nmov\t0x38,0x30\nmov\t0x3a,0x32\nmov\tslot,0x39\nmov\t0x30,0x38\nmov\t0x32,0x3a',
     {0x30: 0x77, 0x38: 0x77}, {0x30: 0x11, 0x38: 0x77}),
    # Repeated reads are harmless when no destination can change the source.
    ('alias-238a-repeat', reverse_moves(8, 4, '0x3f').replace('0x32', '0x30'), [0x11], {0x30: 0x11}, None, r'mov\s+0x3f,0x40\s+00999\$:'),
    ('alias-238c-repeat', reverse_moves(4, 2, '0x3b').replace('0x31', '48'), [0x11], {0x30: 0x11}, None, r'mov\s+0x3b,0x40\s+00999\$:'),
    # Introduce the expression after the inline layout check, or it would suppress all rewrites.
    ('alias-expr', 'slot = 0x38\nmov\tslot,#0x77\nmov\t0x30,0x38', [0x77], {0x38: 0x11},
     'replace {\n\tslot = 0x38\n} by {\n\tslot = 0x70 / 2\n}\n'
     'replace {\n\tmov\t%1,#0x77\n\tmov\t0x30,%2\n} by {\n\tmov\t0x30,%2\n\tmov\t%1,#0x77\n} if operandsNotRelated(%1 %2)\n', r'slot\s*=\s*0x70 / 2'),
    ('alias-238-ok', reverse_moves(3, 3, '0x3a'), [0x11], {0x30: 0x11, 0x40: 0x77}, None, r'mov\s+0x3a,0x40\s+00999\$:'),
    ('rule-ref', 'ar7 = 15\nmov\tpsw,#0\nsjmp\t00950$\n00950$:\nmov\t0x30,0x0f', [0x66], {},
     'replace {\n\tsjmp\t%1\n%1:\n} by {\n\tinc\tar7\n%1:\n} if labelRefCountChange(%1 -1)\n'
     'replace {\n\tsjmp\t%1\n%1:\n} by {\n\tnop\n%1:\n} if labelRefCount(%1 1), labelRefCountChange(%1 -1)\n', r'nop\s+00950\$:'),
    # Both spellings in the second scope name a single transaction entry.
    # A rejected edit must not change either scope's count.
    ('scope-transaction', 'sjmp\t00950$\n00950$:nop\nanchor::\nsjmp\t00950$\n950$:\nmov\t0x30,#1', [1], {},
     'replace {\n\tsjmp\t%1\n%2:\n} by {\n%2:\n} if labelRefCountChange(%1 -1), labelRefCount(%2 2)\n'
     'replace {\n\tsjmp\t%1\n%2:\n} by {\n\tnop\n%2:\n} if labelRefCount(%2 1), labelRefCountChange(%1 -1), labelRefCount(%2 0)\n', r'anchor::\s+nop\s+950\$:'),
    # Rebuilding the bank graph must not change the scope keys of the reference table.
    ('scope-injected', 'ar7=7\nnop\nsjmp\t00991$\nmov\t0x30,#1\n00991$:\nmov\tpsw,#0\ndec\tar7\nother::\n00991$:\nmov\t0x30,#2', [2], {},
     'replace {\n\tnop\n\tsjmp\t%1\n} by {\ninjected:nop\n\tsjmp\t%1\n} if labelRefCountChange(%1 0)\n'
     'replace {\n\tdec\tar%1\n} by {\n\tdec\tr%1\n}\n'
     'replace {\n%1:\n} by {\n} if labelRefCount(%1 0)\n', r'\bnop\s+sjmp\s+00991\$\s+mov\s+0x30,#1\s+00991\$:\s+mov\s+psw,#0\s+dec\s+r7\b'),
    # This target depends on the scope, even if the anchor has a trailing comment.
    *((f'scope-cross-{name}', '00991$:mov\t0x30,#1\nclr\ta\ncjne\ta,#1,anchor\ninc\t0x30\n' + anchor + '\nsjmp\t991$\nnop\n00991$:mov\t0x30,#2', [2])
      for name, anchor in [('comment', 'anchor:;here'), ('space', 'anchor: ;here'), ('tab', 'anchor\t:;here')]),
    ('scope-dotted', '00991$:clr\tc\nanchor.x:;here\nmov\ta,#0x80\nclr\tc\nrlc\ta\nmov\tacc.0,c\nsjmp\t00991$\nnop\n00991$:\naddc\ta,#0\nmov\t0x30,a', [2]),
    ('scope-erase', 'nop\nguard:\nmov\t0x30,#3', [3], {}, 'replace {\n\tnop\nguard:\n} by {\n\tnop\n}\n', r'\bnop\s+guard:'),
    ('scope-rename', 'nop\nguard:\nmov\t0x30,#3', [3], {}, 'replace {\n\tnop\n%1:\n} by {\n\tnop\nnew%1:\n} if same(%1 \'guard\')\n', r'\bnop\s+guard:'),
    ('scope-move', 'nop\nguard:\nmov\t0x30,#3', [3], {}, 'replace {\n\tnop\n%1:\n} by {\n%1:\n\tnop\n}\n', r'\bnop\s+guard:'),
    ('scope-expand', 'nop\nsjmp\tguard\nguard:\nmov\t0x30,#3', [3], {}, 'replace {\n\tnop\n\tsjmp\t%1\n} by {\n%1x:nop\n\tsjmp\t%1\n}\n', r'(?m)^\s*nop\s+sjmp\s+guard\b'),
    # A copied end anchor keeps its own scope, including the following temporary.
    ('scope-end', '00991$:nop\nsjmp\trloop\nrloop:\nsjmp\t00991$\n00991$:\nmov\t0x30,#4', [4], {},
     'replace {\n\tsjmp\tr%1\nr%1:\n} by {\n\tnop\nr%1:\n}\n'
     'replace {\nrloop:\n\tsjmp\t%1\n%1:\n} by {\nrloop:\n\tnop\n%1:\n} if labelRefCount(%1 1), labelRefCountChange(%1 -1)\n', r'\bnop\s+rloop:\s+nop\s+00991\$:'),
    # The SJMP shortcut must stay short: the crossing JZ is at +127.
    ('scope-limit', 'clr\ta\njz\t00993$\nsjmp\t00991$\nnop\n00991$:\nsjmp\t00992$\nnop\n00992$:;target\n' +
     121 * 'nop\n' + '00993$:mov\t0x30,#4', [4], {}, None, r'sjmp\s+00992\$\s+(?:;[^\n]*\s+)*nop'),
    # Only the first branch grows. Distances are relative to the end of the crossing branch.
    *((f'span-forward-{126+i}', 'clr\ta\njz\t00973$\nsjmp\t00971$\nnop\n00971$:\nljmp\t00972$\n' +
       (120+i)*'nop\n' + '00973$:mov\t0x30,#4\n' + 8*'nop\n' + '00972$:nop', [4], {}, None,
       r'jz\s+00973\$\s+' + (r'sjmp\s+00971\$' if i else r'ljmp\s+00972\$')) for i in (0,1)),
    *((f'span-backward-{127+i}', '00970$:clr\ta\nsjmp\t00971$\nnop\n00971$:\nljmp\t00972$\n' +
       (118+i)*'nop\n' + 'jnz\t00970$\n' + 8*'nop\n' + '00972$:mov\t0x30,#5', [5], {}, None,
       r'clr\s+a\s+' + (r'sjmp\s+00971\$' if i else r'ljmp\s+00972\$')) for i in (0,1)),
    # Both inputs cost 124 bytes if each INC is encoded as a register. A direct INC costs two.
    *((f'span-size-{op}', 'ar7=7\nr7tmp=0x35\nljmp\t00975$\n00974$:\n' + 4*f'inc\t{op}\n' + 120*'nop\n' +
       '00975$:mov\t0x30,#6', [6], {}, None, jump + r'\s+00975\$') for op,jump in [('r7tmp','ljmp'),('r7','sjmp')]),
    # A PSW write or a jump after a label is still an instruction. Check the
    # jump itself too: without it the physical direct increment alone would pass.
    ('attached', 'ar7 = 7\nmov\tpsw,#0\n00970$:mov\tpsw,#8\ninc\tar7' + OBSERVE, [0x56, 0x66], {}, None, r'00970\$:\s*mov\s+psw,#8'),
    ('attached-edge', 'ar7 = 7\nmov\tpsw,#0\nmov\tpsw,#8\n00970$:sjmp\t00971$\nmov\tpsw,#0\n00971$:\ninc\tar7' + OBSERVE,
     [0x56, 0x66], {}, None, r'00970\$:\s*sjmp\s+00971\$'),
    ('attached-expanded', 'ar7 = 7\nmov\tpsw,#0\nmov\tpsw,#8\ninc\tar7' + OBSERVE, [0x56, 0x66], {},
     'replace {\n\tmov\tpsw,#8\n} by {\n%1:mov\tpsw,#8\n} if newLabel(%1 0)\n'
     'replace {\n\tinc\tar%1\n} by {\n\tinc\tr%1\n}\n', r'\d+\$:\s*mov\s+psw,#8'),
    # Numeric labels belong to the last non-local label. Jump threading
    # must not copy a jump out of the compound line into a different scope.
    ('attached-scope', 'sjmp\tentry\n00991$:mov\t0x30,#1\nsjmp\tdone\nentry:sjmp\t00991$\n00991$:mov\t0x30,#2\ndone:nop', [2]),
    ('attached-local', 'sjmp\tentry\nentry:sjmp\t00991$\n00991$:mov\t0x30,#2', [2]),
    # Decimal temporary names belong to the preceding named label. The
    # carry at the second target is independent of the first target.
    *((f'scope-{name}', first + '\n' + anchor + '\nmov\ta,#0x80\nclr\tc\nrlc\ta\nmov\tacc.0,c\nsjmp\t00991$\nnop\n' +
       dest + ':\n' + ('clr\tc\n' if dead else '') + 'addc\ta,#0\nmov\t0x30,a', [1 if dead else 2], {}, None,
       r'\brl\s+a\b' if dead else r'\brlc\s+a\b')
      for name, first, anchor, dest, dead in [
          ('live', '00991$:clr\tc', 'anchor::', '00991$', False),
          ('split', '00991$:\nclr\tc', 'anchor::', '00991$', False),
          ('decimal', '00991$:clr\tc', 'anchor::', '991$', False),
          ('anchor', '00991$:clr\tc', 'anchor:', '00991$', False),
          ('dead', '00991$:addc\ta,#0', 'anchor::', '00991$', True)]),
    ('scope-forward', 'sjmp\tentry\n00991$:mov\t0x30,#1\nsjmp\tdone\nentry:\nsjmp\t00991$\n00991$:mov\t0x30,#2\ndone:nop', [2]),
    ('scope-bank', 'ar7=15\n00991$:nop\nanchor::\nmov\tpsw,#8\nsjmp\t991$\nmov\tpsw,#0\n00991$:\ndec\tar7' + OBSERVE,
     [0x55, 0x65], {}, None, r'\bdec\s+r7\b'),
    ('scope-count', '00991$:nop\nanchor::\nsjmp\t00991$\n00991$:\nmov\t0x30,#1', [1], {},
     'replace {\n\tsjmp\t%1\n%1:\n} by {\n\tnop\n%1:\n} if labelRefCount(%1 1), labelRefCountChange(%1 -1)\n', r'nop\s+00991\$:'),
    ('scope-used-from', '00991$:clr\ta\nanchor::\nmov\ta,#3\nanl\ta,#0x01\njnz\t00991$\nclr\ta\n00991$:\nmov\t0x30,a', [1], {},
     "replace {\n\tanl\ta,#0x01\n\tjnz\t%1\n} by {\n\tjb\tacc.0,%1\n} if notUsed('a'), notUsedFrom(%1 'a')\n"),
    # Growing the first SJMP to LJMP would take the JZ from +127 to +128.
    ('attached-limit', 'clr\ta\njz\t00973$\nsjmp\t00971$\n00971$:ljmp\t00972$\n' + 122 * 'nop\n' + '00973$:mov\t0x30,#4\n00972$:nop', [4]),
    # Keep threading ordinary jumps. The intermediate label is standalone.
    ('standalone-forward', 'sjmp\t00971$\nnop\n00971$:\nsjmp\t00972$\nnop\n00972$:\nmov\t0x30,#5', [5], {}, None, r'sjmp\s+00972\$\s+(?:;[^\n]*\s+)*nop'),
    # Each attached MOV contributes three bytes to the branch distance.
    *((f'attached-span-{count}', 'ljmp\t00971$\n' + count * 'mov\t0x30,#8\n' + '00971$:\ninc\t0x30', [1], {0x30: 0},
       'replace {\n\tmov\t0x30,#8\n} by {\n%1:mov\t0x30,#8\n} if newLabel(%1 0)\n'
       'replace {\n\tljmp\t%1\n} by {\n\tsjmp\t%1\n} if labelInRange(%1)\n',
       rf'{jump}\s+00971\$\s+(?:\d+\$:\s*mov\s+0x30,#8\s+){{{count}}}00971\$:')
      for count, jump in [(1, 'sjmp'), (43, 'ljmp')]),
    # A user rule can still match and replace the whole labelled line.
    ('attached-match', 'entry:inc\t0x30', [1], {0x30: 0},
     'replace {\n%1:inc\t0x30\n} by {\n%1:mov\t0x30,#1\n}\n', r'entry:\s*mov\s+0x30,#1'),
    ('different-bank-direct', 'ar7 = 7\nmov\tpsw,#8\nmov\tr7,#5\nmov\tar7,#3\nmov\tr7,#3\nmov\t0x30,0x07\nmov\t0x31,0x0f', [3, 3]),
    ('same-bank-nonzero', 'ar7 = 15\nmov\tpsw,#8\nmov\tr7,#5\nmov\tar7,#3\nmov\tr7,#3\nmov\t0x30,0x0f', [3]),
    ('absolute-data-read', 'mov\tpsw,#0\nmov\tr7,#5\nmov\ta,_abs7\nmov\tr7,#7\nmov\t0x30,a\nmov\t0x31,0x07', [5, 7]),
    # The linker places this naked function at 0. CPL C encodes as B3.
    ('numeric-code-read', 'cpl\tc\ncpl\tc\nclr\ta\nmov\tdptr,#0\nmovc\ta,@a+dptr\nmov\t0x30,a', [0xb3]),
    ('numeric-data-read', 'mov\tpsw,#0\nmov\tr7,#5\nmov\ta,0x07\nmov\tr7,#7\nmov\t0x30,a\nmov\t0x31,0x07', [5, 7]),
    ('rs-alias', 'ar7 = 7\nmov\tpsw,#0\nmov\tr7,#5\nsetb\t_rs_alias\nmov\tr7,#3\nclr\t_rs_alias\nmov\t0x30,r7', [5]),
    ('psw-alias', 'ar7 = 7\nmov\tpsw,#0\nmov\tr7,#5\nmov\t_psw_alias,#8\nmov\tr7,#3\nmov\t_psw_alias,#0\nmov\t0x30,r7', [5]),
    ('asm-psw-offset', '_base = 0xcf\nar7 = 7\nmov\tpsw,#0\nmov\t(_base + 1),0x31\ndec\tar7\nmov\t0x30,0x07\nmov\t0x32,0x0f', {0x30: 0x54, 0x32: 0x66}, {0x31: 8}),
    ('asm-rs-offset', '_base = 0xd2\nar7 = 7\nmov\tpsw,#0\nsetb\t(_base + 1)\ndec\tar7\nmov\t0x30,0x07\nmov\t0x31,0x0f', [0x54, 0x66]),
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
    # A comma in a trailing comment is not an operand separator.
    ('comment-comma', 'ar7 = 7\nmov\tpsw,#0\njb\t0x00,00971$\nmov\tpsw,#8\nsjmp\t00972$ ; go,on\n00971$:\nmov\tpsw,#0\n00972$:\ndec\tar7\nmov\t0x30,0x07\nmov\t0x31,0x0f', [0x54, 0x66]),
    # The bank selected from a runtime value is unknown until set again.
    ('psw-direct-0', 'mov\tpsw,#0\nmov\tr6,#5\nmov\tpsw,0x31\nmov\tr6,#7\nmov\tpsw,#0\nmov\t0x30,r6', [7], {0x31: 0}),
    ('psw-direct-8', 'mov\tpsw,#0\nmov\tr6,#5\nmov\tpsw,0x31\nmov\tr6,#7\nmov\tpsw,#0\nmov\t0x30,r6', [5], {0x31: 8}),
    ('psw-pop-0', 'mov\tsp,#0x60\nmov\ta,0x31\npush\tacc\nmov\tpsw,#0\nmov\tr6,#5\npop\tpsw\nmov\tr6,#7\nmov\tpsw,#0\nmov\t0x30,r6', [7], {0x31: 0}),
    ('psw-pop-8', 'mov\tsp,#0x60\nmov\ta,0x31\npush\tacc\nmov\tpsw,#0\nmov\tr6,#5\npop\tpsw\nmov\tr6,#7\nmov\tpsw,#0\nmov\t0x30,r6', [5], {0x31: 8}),
    ('psw-xch-0', 'mov\tpsw,#0\nmov\tr6,#5\nmov\ta,0x31\nxch\ta,psw\nmov\tr6,#7\nmov\tpsw,#0\nmov\t0x30,r6', [7], {0x31: 0}),
    ('psw-xch-8', 'mov\tpsw,#0\nmov\tr6,#5\nmov\ta,0x31\nxch\ta,psw\nmov\tr6,#7\nmov\tpsw,#0\nmov\t0x30,r6', [5], {0x31: 8}),
    # Direct addresses never follow the selected bank, in banks 2 and 3 as well.
    ('direct-banks23', 'mov\tpsw,#16\nmov\tr7,#0x99\nmov\t0x30,0x07\nmov\t0x31,_abs7\nmov\t0x32,0x1f\nmov\t0x33,0x17\nmov\tpsw,#24\nmov\t0x34,r7\nmov\t0x35,0x17',
     [0x41, 0x41, 0x44, 0x99, 0x44, 0x99], {7: 0x41, 15: 0x42, 23: 0x43, 31: 0x44}),
    # Raw equates for a register byte and for PSW, and an equate expression.
    ('raw-equates', 'bankmem = 0x07\npsweq = 0xd0\nmov\tpsw,#0\nmov\tr7,#5\nmov\tbankmem,#3\nmov\t0x30,r7\nmov\tpsweq,#8\nmov\tr7,#9\nmov\t(bankmem+1),#0x21\nmov\t0x31,r0\nmov\tpsweq,#0\nmov\t0x32,r7\nmov\t0x33,0x0f',
     [3, 0x21, 3, 9]),
    # Indirect writes reach register bytes; bit address 0 is byte 0x20, not register 0.
    ('indirect-bit', 'mov\tpsw,#0\nmov\tr6,#5\nmov\tr0,#6\nmov\t@r0,#7\nmov\t0x30,r6\nmov\tr1,#6\nmov\ta,#0x9a\nxch\ta,@r1\nmov\t0x31,r6\nmov\t0x32,a\nmov\ta,#0x05\nxchd\ta,@r1\nmov\t0x33,r6\nmov\t0x34,a\nmov\tr0,#5\nsetb\t0x00\nmov\t0x35,r0\nmov\t0x36,0x20',
     [7, 0x9a, 7, 0x95, 0x0a, 5, 1]),
    # Same-bank direct writes and ACC/B/DPL aliases end tracked values; other-bank writes do not.
    ('alias-writes', 'mov\tpsw,#8\nmov\tr7,#5\nmov\tr6,#5\nmov\t0x0f,#9\nmov\ta,r7\nmov\t0x30,a\nmov\t0x07,#0x11\nmov\t0x31,r6\nmov\ta,#3\nmov\t0xe0,#4\nmov\t0x32,a\nmov\tb,#6\nmov\t0xf0,#7\nmov\t0x33,b\nmov\tr5,a\nmov\t0xe0,#8\nmov\t0x34,r5\nmov\tdptr,#0x1234\nmov\t0x82,#0x55\nmov\t0x35,dpl\nmov\tpsw,#0',
     [9, 5, 4, 7, 4, 0x55]),
    # Unreachable bank change between a jump and its target.
    ('unreachable-change', 'ar7 = 15\nmov\tpsw,#8\nsjmp\t00991$\nmov\tpsw,#0\n00991$:\ndec\tar7\nmov\t0x30,0x0f\nmov\tpsw,#0', [0x65]),
    # JBC of RS0 with RS1 from a runtime value: RS0 is clear on both edges, RS1 is kept.
    ('jbc-rs1-0', 'ar7 = 7\nmov\tpsw,0x31\njbc\t0xd3,00991$\nmov\t0x32,#0x11\nsjmp\t00992$\n00991$:\nmov\t0x32,#0x22\n00992$:\nmov\t0x33,ar7\nmov\t0x34,r7\nmov\tpsw,#0',
     {0x32: 0x11, 0x33: 0x55, 0x34: 0x55}, {0x31: 0, 7: 0x55, 15: 0x66, 23: 0x77, 31: 0x88}),
    ('jbc-rs1-8', 'ar7 = 7\nmov\tpsw,0x31\njbc\t0xd3,00991$\nmov\t0x32,#0x11\nsjmp\t00992$\n00991$:\nmov\t0x32,#0x22\n00992$:\nmov\t0x33,ar7\nmov\t0x34,r7\nmov\tpsw,#0',
     {0x32: 0x22, 0x33: 0x55, 0x34: 0x55}, {0x31: 8, 7: 0x55, 15: 0x66, 23: 0x77, 31: 0x88}),
    ('jbc-rs1-16', 'ar7 = 7\nmov\tpsw,0x31\njbc\t0xd3,00991$\nmov\t0x32,#0x11\nsjmp\t00992$\n00991$:\nmov\t0x32,#0x22\n00992$:\nmov\t0x33,ar7\nmov\t0x34,r7\nmov\tpsw,#0',
     {0x32: 0x11, 0x33: 0x55, 0x34: 0x77}, {0x31: 16, 7: 0x55, 15: 0x66, 23: 0x77, 31: 0x88}),
    ('jbc-rs1-24', 'ar7 = 7\nmov\tpsw,0x31\njbc\t0xd3,00991$\nmov\t0x32,#0x11\nsjmp\t00992$\n00991$:\nmov\t0x32,#0x22\n00992$:\nmov\t0x33,ar7\nmov\t0x34,r7\nmov\tpsw,#0',
     {0x32: 0x22, 0x33: 0x55, 0x34: 0x77}, {0x31: 24, 7: 0x55, 15: 0x66, 23: 0x77, 31: 0x88}),
    # JBC of a RAM bit keeps the bank on both edges.
    ('jbc-ram-0', 'ar7 = 15\nmov\tpsw,#8\nmov\tr7,#5\njbc\t0x00,00991$\nmov\t0x30,#0x11\nsjmp\t00992$\n00991$:\nmov\t0x30,#0x22\n00992$:\nmov\tar7,#3\nmov\t0x31,0x0f\nmov\t0x32,0x00\nmov\t0x33,0x20\nmov\tpsw,#0',
     [0x11, 3, 0x5a, 0], {0x20: 0, 0: 0x5a}),
    ('jbc-ram-1', 'ar7 = 15\nmov\tpsw,#8\nmov\tr7,#5\njbc\t0x00,00991$\nmov\t0x30,#0x11\nsjmp\t00992$\n00991$:\nmov\t0x30,#0x22\n00992$:\nmov\tar7,#3\nmov\t0x31,0x0f\nmov\t0x32,0x00\nmov\t0x33,0x20\nmov\tpsw,#0',
     [0x22, 3, 0x5a, 0], {0x20: 1, 0: 0x5a}),
    # DJNZ of PSW: the target is reached in the decremented bank; DJNZ of a counter at one falls through.
    ('djnz-psw', 'ar7 = 7\nmov\tpsw,#8\ndjnz\tpsw,00991$\nmov\t0x30,#0x11\nsjmp\t00992$\n00991$:\nmov\t0x30,#0x22\n00992$:\nmov\tr7,#3\nmov\tpsw,#0\nmov\t0x31,0x07\nmov\t0x32,0x0f\nmov\t0x40,#1\ndjnz\t0x40,00993$\nmov\t0x33,#0x33\nsjmp\t00994$\n00993$:\nmov\t0x33,#0x44\n00994$:',
     [0x22, 3, 0x66, 0x33]),
    # A line removed by register tracking ahead of a bank-sensitive candidate.
    ('rewrite-match', 'ar7 = 15\nmov\tpsw,#8\nmov\tr7,#5\nmov\tr7,#5\ndec\tar7\nmov\t0x30,0x0f\nmov\tpsw,#0', [4]),
    ('rewrite-mismatch', 'ar7 = 7\nmov\tpsw,#8\nmov\tr7,#5\nmov\tr7,#5\ndec\tar7\nmov\t0x30,0x07\nmov\t0x31,0x0f\nmov\tpsw,#0', [0x54, 5]),
]

# Generated C: cross-bank calls, interrupts entering from other banks, absolute objects.  Sinks are s[0..15] at 0x30.
C_HEAD = """__sfr __at (0xd0) PSW;
__sfr __at (0xa8) IE;
__sfr __at (0xb8) IP;
__sbit __at (0x8d) TF0;
__sbit __at (0x89) IE0;
__sbit __at (0x88) IT0;
volatile __data __at (0x30) unsigned char s[16];
void startup (void) __naked
{
  __asm
  .area GSINIT0 (CODE)
__sdcc_gsinit_startup::
  mov sp,#0x5f
  .area CSEG (CODE)
__mcs51_genRAMCLEAR == 0
__mcs51_genXINIT == 0
__mcs51_genXRAMCLEAR == 0
  __endasm;
}
"""

WORK = """unsigned char work1 (unsigned char x) __using (1) { unsigned char y = x + 1, z = x + 2; TF0 = 1; return x + y + z; }
"""

# SPX points one byte past the frame. PSW selects the bank of the R0
# cursor, including while restoring the interrupted program's PSW.
def interrupt_frame(bank, call, alias, tail='', body=None):
    callee = """void clobber(void) { __asm
    mov r0,#0xf0
    mov r1,#0xf1
    mov r7,#0xf7
    mov bits,#0x57
__endasm; }""" if call else ''
    action = 'clobber();' if call else ''
    if isinstance(call, str):
        callee += '\n' + call
        action = 'wrapper();'
    equate = 'psw = 0x34' if alias else ''
    if body is None:
        body = """    __asm
    mov 0x35,0xd0
    anl 0x35,#0x18
    mov 0x36,spx
    mov 0x82,#1
    mov 0x83,#2
    mov 0xf0,#3
    mov a,#4
    __endasm;"""
    return f"""void init_xstack(void) __naked {{ __asm
__sdcc_init_xstack::
    spx = 0x45
    {equate}
__endasm; }}
{callee}
void handler(void) __interrupt(0) __using({bank}) {{
{body}
    {action}{tail}
}}
void main(void) __naked {{ __asm
    mov spx,#0x80
    mov 0xa0,#0xff
    mov 0x00,#0x51
    mov 0x01,#0x52
    mov 0x07,#0x58
    mov 0x10,#0x72
    mov 0x34,#0x27
    {'mov bits,#0x96' if call else ''}
    mov 0xf0,#0xa1
    mov dptr,#0x4352
    mov a,#0x5a
    mov 0xd0,#0x90
    lcall _handler
    mov 0x30,sp
    mov 0x31,0xf0
    mov 0x32,0x82
    mov 0x33,0x83
    mov 0x37,0xd0
    mov 0x38,a
    mov 0x39,spx
    mov 0x3a,0x00
    mov 0x3b,0x01
    mov 0x3c,0x07
    mov 0x3d,0x10
    {'mov 0x3e,bits' if call else ''}
    mov 0x3f,#0xa5
00999$:
    sjmp 00999$
sdcc_atomic_maybe_rollback::
    reti
__endasm; }}
"""


# Enter from bank 2 with carry set. Selecting bank 1 supplies both
# register addresses and PSW values, even without a write to Rn.
def read_bank(code, helper=''):
    body=code if code.startswith('s[') else f'__asm\n    {code}\n__endasm;'
    return helper + f'''void handler(void) __interrupt(0) __using(1) {{ {body} }}
void main(void) __naked {{ __asm
    mov 0x08,#0x45
    mov 0x10,#0x46
    mov 0x45,#0xa3
    mov 0x46,#0xca
    mov a,#0
    mov 0xd0,#0x90
    lcall _handler
    mov 0x31,0xd0
    mov 0x32,sp
    mov 0x33,#0x5a
00999$:
    sjmp 00999$
sdcc_atomic_maybe_rollback::
    reti
__endasm; }}
'''


# Check the saved CPU registers as well as the return address. The
# interrupted code uses bank 2 with carry set and even parity in A.
def packed_isr(bits, addresses, statement):
    return f"""__sfr{bits} __at ({addresses}) pair;
void handler(void) __interrupt(0) {{ {statement} }}
void main(void) __naked {{ __asm
    mov 0xf0,#0xa1
    mov dptr,#0x4352
    mov a,#0x5a
    mov 0xd0,#0x90
    lcall _handler
    mov 0x30,sp
    mov 0x31,0xf0
    mov 0x32,0x82
    mov 0x33,0x83
    mov 0x34,0xd0
    mov 0x35,a
    mov 0x36,#0xa5
00999$:
    sjmp 00999$
__endasm; }}
"""


# The linker, not the ISR translation unit, decides whether the last
# store changes RS. Bank 1 is also reserved in the other translation
# unit. Restoring it with RS=1 overwrites the loop's own R1 and R2.
def external_irq(declaration, address, statement):
    return (f"""extern {declaration} reg;
extern void notify(void);
void timer(void) __interrupt(1) {{ notify(); {statement} }}
void main(void) {{
    IE = 0x82;
    TF0 = 1;
    while (!s[0]) {{}}
    IE = 0;
    s[1] = PSW & 0x18;
    s[2] = 0xa5;
    for (;;) {{}}
}}
void rollback(void) __naked {{ __asm
sdcc_atomic_maybe_rollback::
    reti
__endasm; }}
""", f"""{declaration.split()[0]} __at ({address}) reg;
extern volatile __data unsigned char s[];
void notify(void) {{ s[0]++; }}
void reserve(void) __using(1) {{}}
""")


# Enter with CY=1 and A=0. A jump around ADD must not borrow its CY.
# Even when selection is dead, arithmetic still needs a PSW save.
FLAG_CASES = [
    ('chain', 'add a,#0x11\n    addc a,#3', 0x14, False),
    *((name, op + '\n    add a,#0x11\n    addc a,#3', 0x59, True)
      for name, op in [('attached', '00991$:mov a,r0'), ('call', 'lcall _probe'), ('acall', '00991$:ACALL _probe')]),
    ('bypass', 'jz 00991$\n    add a,#0x11\n00991$:\n    addc a,#3', 3, True),
    ('clear', 'clr c\n    addc a,#0x11\n    addc a,#3', 0x14, False),
    ('load', 'mov c,0xe0\n    addc a,#0x11\n    addc a,#3', 0x14, False),
    ('or-in', 'orl c,0xe0\n    addc a,#0x11\n    addc a,#3', 0x14, True),
    ('skipped', 'jz 00991$\n    clr c\n00991$:\n    addc a,#3', 3, True),
    ('carry-in', 'addc a,#0x11\n    addc a,#3', 0x14, True),
    ('ac-in', 'mul ab\n    da a', 0, True),
    ('bank-in', 'add a,#0x11\n    addc a,r0', 0x56, True),
    # Both immediate and forward references are assembler symbols,
    # not the compiler's relocatable bit bank.
    *((name, code + '\n    add a,#0x11\n    addc a,#3', 0x1c, True) for name, code in [
        ('upper', 'BITS = 0xd0\n    mov a,BITS'), ('late', 'mov a,Bits\n    Bits = 0xd0')]),
]

PREDEFS = [
    ('late', 'EA + 0x41', 'EA = 0x41', 0x82),
    ('lower', 'ea + 0x41', 'EA = 0x41', 0xf0),
    ('other', 'TF2 + 0x21', '', 0xf0),
    ('mixed', 'Ea', 'Ea = 0x83', 0x83),
    ('dot', 'IE.7', 'IE.7 = 0x82', 0x82),
    ('hole', 'IE.6', 'IE.6 = 0x83', 0x83),
]

# The harness places DSEG at 0x40. Sample the stores and the interrupted state.
DATA_ISR = [
    ('two', '', 'static volatile __data unsigned int x, y; x = 0x2817; y = 0x4a39;', '',
     {16: 0x17, 17: 0x28, 18: 0x39, 19: 0x4a}, [1, 1]),
    ('one', '', 'static volatile __data unsigned char buf[2]; buf[1] = 0x53;', '', {16: 0, 17: 0x53}, [1]),
    ('reloc', '', 'static volatile __data unsigned char obj; obj = 0x64;', '', {16: 0x64}, []),
    ('zero', '', 'static volatile __data unsigned char obj; obj = 0x64;', '', {16: 0x64}, []),
    ('ends', '', 'static volatile __data unsigned char Buf[4]; Buf[0] = 0x15; Buf[3] = 0x62;', '',
     {16: 0x15, 17: 0, 18: 0, 19: 0x62}, [3]),
    # Preserve the relocatable value across SDAS passes but change the
    # binding seen by the handler. The high byte now writes DPH.
    ('shadow', 'static volatile __data unsigned char slot[2];\n__sfr __at (0x83) witness;\n'
     'void bind(void) __naked { __asm\n    saved = _slot\n    _slot = DPL\n    ret\n__endasm; }\n',
     'slot[1] = 0x37; s[7] = witness;', '_slot = saved', {7: 0x37, 16: 0, 17: 0}, [1]),
    # Another unit places the register at B. Here only the declaration is known.
    ('bare', 'extern volatile __sfr slot;\n__sfr __at (0xf0) witness;\n',
     'slot = 0x37; s[7] = witness;', '', {7: 0x37}, []),
    # An absolute object can reach B.
    ('placed', 'volatile __data __at (0xef) unsigned char slot[2];\n__sfr __at (0xf0) witness;\n',
     'slot[1] = 0x37; s[7] = witness;', '', {7: 0x37}, [1]),
    # Introduce an out-of-object expression after the inline layout check,
    # without dereferencing an invalid C pointer. 0x40 + 0x42 addresses DPL.
    ('outside', 'static volatile __data unsigned char slot[2];\n__sfr __at (0x82) witness;\n',
     'slot[0] = 0x21; witness = 0x37; s[7] = witness;', '', {7: 0x37, 16: 0x21, 17: 0}, [0x42]),
]

# An equate in a different function can change a relocatable destination.
# Sample the physical SFR before RETI as well as its restored value.
def moved_data(before, after, offset=1, target=0x83):
    header = (f'static volatile __data unsigned char slot[{offset+1}];\n'
              f'__sfr __at ({target:#x}) witness;\n')
    return (header + before + packed_isr(16, '0x8382', f'slot[{offset}] = 0x37; s[7] = witness;') + after +
            'void rollback(void) __naked { __asm\nsdcc_atomic_maybe_rollback::\n    reti\n__endasm; }\n')


MOVED = [
    # The last DSEG dot, not the earlier .ds, determines the linked size.
    ('dot', moved_data('void bind(void) __naked { __asm\n    .area DSEG (DATA)\n    . = (_slot + 1)\n'
                       '    .area CSEG (CODE)\n    ret\n__endasm; }\n', '', 3, 0x82), ['--data-loc', '0x7f'], '82'),
    # Case folding joins the label and the uppercase assignment.
    ('fold', moved_data('void bind(void) __naked { __asm\n    saved = _slot\n    _SLOT = DPL\n    ret\n__endasm; }\n',
                        'void unbind(void) __naked { __asm\n    _SLOT = saved\n    ret\n__endasm; }\n'), ['-Wa-z'], '83'),
    # Both directives inherit a real C iCode when replacing a single MOV.
    ('rule', moved_data('__sfr __at (0x90) marker;\nvoid bind(void) { marker = 0x17; }\n',
                        'void unbind(void) { marker = 0x18; }\n'), ['--peep-file', 'data-bind'], '83'),
]

# Without -N an assigned global uses its current value. With -N its
# relocation uses the definition exported at the start of the last pass.
# Static CODE assignments are emitted after the function lists.
EVENTS = [
    # SDAS consumes a long identifier but retains at most NCPS-1 bytes.
    *((f'key-{n}', f'void bind(void) __naked {{ __asm\n    {key} =: 0x90\n    {key}x =: 0x82\n    ret\n__endasm; }}\n',
       key, '', ['-Wa-N'], addr) for n, addr in [(254, '90'), (255, '82')] for key in ['t' * n]),
    # Startup declares the symbol global again on the final pass. No
    # export existed for this name; verify the actual relocation below.
    ('prelude', '', '__mcs51_genXINIT', '__mcs51_genXINIT =: 0x90\n    a_ == 0x82', ['-Wa-N'], '82'),
    *((name, f'void bind(void) __naked {{ __asm\n    {head}\n    ret\n__endasm; }}\n', 'tgt', tail, args, addr)
      for name, head, tail, args, addr in [
          ('space', 'tgt == 0x90', 'tgt == 0x82', ['-Wa-p, -N'], '82'),
          ('group', 'tgt == 0x90', 'tgt = 0x82', ['-Wa-Iinc -pN'], '82'),
          ('local', 'tgt =: 0x90', 'tgt =: 0x82', ['-Wa-N'], '90'),
          ('prefix', '.lclequ tgt,0x90', 'tgt == 0x82', ['-Wa-N'], '90'),
          ('infix', 'tgt .lclequ 0x90', 'tgt == 0x82', ['-Wa-N'], '90'),
          ('retain', 'tgt = 0x90', 'tgt == 0x82', ['-Wa-N'], '82')]),
    ('numeric', '', '0x90', '', ['-Wa-zN'], '90'),
    ('global', 'void bind(void) __naked { __asm\n    tgt == 0x90\n    ret\n__endasm; }\n',
     'tgt', 'tgt == 0x82', [], '90'),
    ('reloc', 'void bind(void) __naked { __asm\n    tgt == 0x90\n    ret\n__endasm; }\n',
     'tgt', 'tgt == 0x82', ['-Wa-N'], '82'),
    ('code', 'const __code __at (0x82) unsigned char where;\n', '_where', '_where = 0x90', [], '82'),
]

# The write must use the linked PSW address, not the declaration.
# A byte store selects bank 2; clearing RS0 in bank 1 selects bank 0.
def cursor_case(name, decl, stmt, before='', after='', unit=''):
    def bind(text, ident):
        return f'void {ident}(void) __naked {{ __asm\n    {text}\n    ret\n__endasm; }}\n' if text else ''
    source = decl + bind(before, 'before') + interrupt_frame(1, False, False, body=stmt) + bind(after, 'after')
    if name.startswith('runtime'):
        source = source.replace('spx = 0x45', '', 1)
    return ('c-bank-exit-' + name, (source, unit) if unit else source,
            {0: 0x61, 1: 0xa1, 2: 0x52, 3: 0x43, 7: 0x90, 8: 0x5a, 9: 0x80, 10: 0x51, 13: 0x72, 15: 0xa5},
            dict.fromkeys(range(16), 0), [['--xstack'], ['--xstack', '--no-peep']])


CURSOR_CASES = [
    # SDAS processes the rest of a true immediate conditional as code.
    *(cursor_case('emit-' + op, '', 'IE = 16;', before='.' + op + ' 1') for op in ('db', 'byte', 'fcb', 'dw', 'word', 'fdb', 'ds', 'blkb', 'blkw', 'rmb', 'rs')),
    cursor_case('conditional', '', 'IE = 16;', before='.iifne 1, _IE = 0xd0'),
    cursor_case('runtime', '', 'IE = 16;', after='spx = 0x45'),
    cursor_case('runtime-write', '', 'PSW = 16;', after='spx = 0x45'),
    cursor_case('stable', '', 'IE = 8;', before='_IE = 0xd0'),
    cursor_case('forward', '', 'IE = 16;', before='_IE = B', after='B = 0xd0'),
    cursor_case('offset', 'volatile __data __at(0xcf) unsigned char where[2];\n', 'where[1] = 16;'),
    cursor_case('early', '', 'IE = 16;', before='_IE = 0xd0'),
    cursor_case('late', '', 'IE = 16;', after='_IE = 0xd0'),
    cursor_case('clear', '', 'IT0 = 0;', before='_IT0 = 0xd3'),
    cursor_case('known', '', 'IE = 16;'),
    cursor_case('read', '', 's[5] = IE;', before='_IE = 0xd0'),
    cursor_case('extern', 'extern volatile __sfr where;\n', 'where = 16;', after='_where = 0xd0'),
    cursor_case('linked', 'extern volatile __sfr where;\n', 'where = 16;', unit='__sfr __at(0xd0) where;\n'),
    cursor_case('indirect', 'volatile __idata __at (0xd0) unsigned char p;\n', 'p = 16;'),
]

# The active bank is known again after PSW = 0, not the stack.
# RET with SP = 8 reads its low byte from R7. A back edge can carry
# this effect even if neither the selector nor the exit path changes.
def stack_path(body):
    return (f"""extern volatile __sfr cursor;
extern volatile unsigned long sample;
long probe(void) {{
    {body}
    return sample == 0xfffff1f0UL;
}}
void main(void) __naked {{ __asm
    mov 0x06,#8
    mov 0x07,#1
    lcall _probe
    mov 0x30,dpl
00999$:
    sjmp 00999$
    .area SPRETURN (ABS,CODE)
    .org 0x0100
    mov 0x30,#0xa5
00997$:
    sjmp 00997$
    .org 0x0108
    mov 0x30,#0x5a
00998$:
    sjmp 00998$
    .area CSEG (CODE)
__endasm; }}
""", '__sfr __at (0x81) cursor;\nvolatile __data __at (0x34) unsigned long sample;\n')


STACK_PATHS = [
    ('read', '', 1),
    ('store', 'cursor = 7; PSW = 0;', 0xa5),
    ('join', 'if (s[1]) { cursor = 7; PSW = 0; }', 0xa5),
    ('loop', 'while (s[1]) { cursor = 7; PSW = 0; s[1] = 0; }', 0xa5),
]


# The caller starts with SP = 7. Removing the return address exposes R7 to POP.
SP_READER = """void probe(void) { s[0] = 8; }
void main(void) __naked { __asm
    mov sp,#7
    mov r7,#0x55
    lcall _probe
    mov 0x31,sp
    mov 0x32,#0xa5
00999$:
    sjmp 00999$
__endasm; }
"""

# --nostdlib leaves out the frame pointer of --stack-auto.
FRAME = """void frame(void) __naked { __asm
    .area DSEG (DATA)
bp::
    .ds 1
    .area CSEG (CODE)
__endasm; }
"""

# The trampoline of mcs51-common/crtbank.s
TRAMPOLINE = """void lib(void) __naked { __asm
_PSBANK = 0xb0
sdcc_banked_jump::
    xch a,r0
    push acc
    mov a,r1
    push acc
    mov a,r2
    anl a,#0x0F
    anl _PSBANK,#0xF0
    orl _PSBANK,a
    xch a,r0
    ret
sdcc_banked_call::
    push _PSBANK
    xch a,r0
    push acc
    mov a,r1
    push acc
    mov a,r2
    anl a,#0x0F
    anl _PSBANK,#0xF0
    orl _PSBANK,a
    xch a,r0
    ret
sdcc_banked_ret::
    pop _PSBANK
    ret
__endasm; }
"""
BANKED = """unsigned char step(unsigned char x) __banked { return (x << 1) ^ s[4]; }
void quiet(void) __banked { s[0] = 0x33; }
void old(void) __banked { s[0] = 0x44; }
void peek(void) __banked __naked { __asm
    mov 0x30,r7
    ljmp sdcc_banked_ret
__endasm; }
"""
C_CASES = [
    *(('c-side-' + name + str(value), SP_READER,
       {0: 8, 1: 7, 2: 0xa5, 4: int(bool(value)), 5: int(value or name == 'same')}, dict.fromkeys(range(6), 0) | {3: value},
       [['--no-peep', '--peep-file', 'side-' + name]]) for name in ('same', 'other') for value in (0, 1)),
    *(('c-pop-read-' + mode, SP_READER, {0: 8, 1: 7, 2: 0xa5}, {0: 0, 1: 0, 2: 0},
       [['--no-peep', '--peep-file', mode + '-' + action] for action in ('raw', 'scan')]) for mode in ('flat', 'pop')),
    ('c-tail-typed', 'void old(void) { s[0] = 42; }\nvoid take(unsigned char v) { s[0] = v; }\nvoid probe(void) { old(); }\nvoid main(void) { probe(); s[1] = 0xa5; for (;;) {} }\n', {0: 42, 1: 165}, {0: 0, 1: 0}, [['--no-peep', '--peep-file', 'tail-raw'], ['--no-peep', '--peep-file', 'tail']]),
    ('c-tail-naked', 'void old(void) { s[0] = 42; }\nvoid take(void) __naked {\n    __asm\n        mov 0x30,dpl\n        ret\n    __endasm;\n}\nvoid probe(void) { old(); }\nvoid main(void) { probe(); s[1] = 0xa5; for (;;) {} }\n', {0: 42, 1: 165}, {0: 0, 1: 0}, [['--no-peep', '--peep-file', 'tail-raw'], ['--no-peep', '--peep-file', 'tail']]),
    ('c-tail-unused', 'void old(void) { s[0] = 42; }\nvoid take(void) { s[0] = 42; }\nvoid probe(void) { old(); }\nvoid main(void) { probe(); s[1] = 0xa5; for (;;) {} }\n', {0: 42, 1: 165}, {0: 0, 1: 0}, [['--no-peep', '--peep-file', 'tail-raw'], ['--no-peep', '--peep-file', 'tail']]),
    ('c-tail-declared', 'void old(void) { s[0] = 42; }\nvoid take(unsigned char v) __naked {\n    __asm\n        mov 0x30,dpl\n        ret\n    __endasm;\n}\nvoid probe(void) { old(); }\nvoid main(void) { probe(); s[1] = 0xa5; for (;;) {} }\n', {0: 42, 1: 165}, {0: 0, 1: 0}, [['--no-peep', '--peep-file', 'tail-raw'], ['--no-peep', '--peep-file', 'tail']]),
    # A zero-extended byte is returned in DPTR without a stop in Rn. A
    # signed byte needs its top bit after DPL is written.
    *((f'c-return-{kind}', (decl + 'int probe(' + ('unsigned char v' if kind == 'param' else 'void') + ') { ' + code + ' }\n'
       'void main(void) { int v; ' + setup + 'v = probe(' + ('s[2]' if kind == 'param' else '') + '); s[0] = v; s[1] = v >> 8; for (;;) {} }\n', FRAME),
       {0: want & 255, 1: want >> 8}, {0: 0x55, 1: 0x55, 2: 0xa5, 3: other}, [[], ['--no-peep'], ['--stack-auto']])
      for kind, decl, setup, code, other, want in [
        ('equal', '', '', 'return s[2] == s[3];', 0xa5, 1),
        ('differ', '', '', 'return s[2] == s[3];', 0x5a, 0),
        ('bit', '__bit f;\n', 'f = s[2] & 1; ', 'return f;', 0, 1),
        ('byte', '', '', 'return s[2];', 0, 0xa5),
        ('expr', '', '', 'return (unsigned char)(s[2] ^ s[3]);', 0x0f, 0xaa),
        ('idata', '__idata unsigned char q;\n', 'q = s[2]; ', 'return q;', 0, 0xa5),
        ('code', 'const __code unsigned char t[] = {1, 0x82, 3};\n', '', 'return t[s[3]];', 1, 0x82),
        ('local', '', '', 'volatile unsigned char x = s[2]; return x;', 0, 0xa5),
        ('param', '', '', 'return v;', 0, 0xa5),
        ('dpl', '__sfr __at (0x82) DPL;\n', '', 'DPL = s[2]; return DPL;', 0, 0xa5),
        ('dph', '__sfr __at (0x83) DPH;\n', '', 'DPH = s[2]; return DPH;', 0, 0xa5),
        ('two', '', '', 'if (s[3]) return s[2]; return 0x1234;', 1, 0xa5),
        ('other', '', '', 'if (s[3]) return s[2]; return 0x1234;', 0, 0x1234),
        ('signed', '', '', 'return (signed char)s[2];', 0, 0xffa5),
        ('sum', '', '', 'return s[2] + s[3];', 0xf0, 0x195)]),
    # Far sources stay in Rn. A known zero in A serves DPH unless DPL is
    # an immediate too, which makes one MOV DPTR.
    *((f'c-return-{kind}', (decl + 'int probe(void) ' + attr + ' { ' + code + ' }\n'
       'void main(void) { int v; ' + setup + 'v = probe(); s[0] = v; s[1] = v >> 8; for (;;) {} }\n', FRAME),
       {0: want & 255, 1: want >> 8}, {0: 0x55, 1: 0x55, 2: 0xa5, 3: other}, [[], ['--no-peep'], ['--stack-auto'], ['--model-large']])
      for kind, attr, decl, setup, code, other, want in [
        ('xdata', '', '__xdata unsigned char q;\n', 'q = s[2]; ', 'return q;', 0, 0xa5),
        ('xptr', '', '__xdata unsigned char q; __xdata unsigned char * __data p;\n', 'q = s[2]; p = &q; ', 'return *p;', 0, 0xa5),
        ('call', '', 'unsigned char f(void) { return s[2]; }\n', '', 'return f();', 0, 0xa5),
        ('bitcall', '', '__bit f(void) { return s[2] & 1; }\n', '', 'return f();', 0, 1),
        ('critical', '__critical', '', '', 'return s[2];', 0, 0xa5),
        ('div', '', '', '', 'return (unsigned char)(s[2] / s[3]);', 3, 55),
        ('reused', '', 'unsigned char q;\n', '', 'unsigned char t = s[2] ^ s[3]; q = t; return t;', 0x0f, 0xaa),
        ('loop', '', '', '', 'unsigned char i = 0; while (s[3]) { s[3]--; i += 3; } return i;', 5, 15),
        ('zero', '', '', '', 'while (s[3]) s[3]--; return 0x34;', 5, 0x34)]),
    # A finished counter leaves zero in Rn while A holds something else.
    *((f'c-return-{kind}', (decl + 'int probe(void) { ' + code + ' }\n'
       'void main(void) { int v = probe(); s[0] = v; s[1] = v >> 8; for (;;) {} }\n', FRAME),
       {0: want & 255, 1: want >> 8}, {0: 0x55, 1: 0x55, 2: 0xa5, 3: 0x3c}, [[], ['--no-peep'], ['--stack-auto'], ['--model-large']])
      for kind, decl, code, want in [
        ('count', '', 'unsigned char i, n = 0; for (i = 9; i; i--) if (s[3] & i) n++; return n;', 6),
        ('rotate', '', 'unsigned char i, v = s[2]; for (i = 3; i; i--) v = (v << 1) | (v >> 7); return v;', 0x2d),
        ('count-pair', '', 'unsigned char i; for (i = 9; i; i--) s[3] ^= i; return 0x34;', 0x34),
        ('count-more', '', 'unsigned char i, n = 0; for (i = 9; i != 1; i--) if (s[3] & i) n++; return n;', 6),
        ('count-call', 'void f(void) { s[3]++; }\n', 'unsigned char i, n = 0; for (i = 9; i; i--) if (s[3] & i) n++; f(); return n;', 6),
        # The load of the unused high byte must stay dead.
        ('dead', '', 'return !((long)*(int * __data *)(s + 3) & 1);', 1)]),
    # MOVX works through A. It has to survive even if the handler itself leaves it alone.
    *((f'c-frame-exclude-{name}', interrupt_frame(bank, call, False, tail, body).replace('void handler', '#pragma exclude acc\nvoid handler'),
       {0: 0x61, 1: 0xa1, 2: 0x52, 3: 0x43, 4: 0x27, 5: 1, 7: 0x90, 8: 0x5a, 9: 0x80, 10: 0x51, 11: 0x52, 12: 0x58, 13: 0x72,
        **({14: 0x96} if call else {}), 15: 0xa5}, dict.fromkeys(range(16), 0), [flags, flags + ['--no-peep']])
      for call, tail, body in [('void wrapper(void);', '\n}\n#pragma exclude none\nvoid wrapper(void) {\n    __asm\n    inc 0x35\n    __endasm;', '')]
      for name, bank, call, tail, body, flags in [
          ('call', 0, call, tail, body, []), ('call-bank', 1, call, tail, body, []),
          ('call-x', 0, call, tail, body, ['--xstack']), ('call-bank-x', 1, call, tail, body, ['--xstack']),
          ('leaf', 1, False, '', '    s[5] = 1;', []), ('leaf-x', 1, False, '', '    s[5] = 1;', ['--xstack'])]),
    # The runtime library stays in the declared bank and never calls back.
    *((f'c-frame-divide-{bank}', (interrupt_frame(bank, 'unsigned value;', False, '', '    value = s[4] + 0x100;\n    s[5] = value / 10;').replace('wrapper();', ''),
                                  'unsigned __divuint(unsigned x, unsigned y) { unsigned q = 0; while (x >= y) { x -= y; q++; } return q; }\n'),
       {0: 0x61, 1: 0xa1, 2: 0x52, 3: 0x43, 4: 0x27, 5: 29, 7: 0x90, 8: 0x5a, 9: 0x80, 10: 0x51, 11: 0x52, 12: 0x58, 13: 0x72, 14: 0x96, 15: 0xa5},
       dict.fromkeys(range(16), 0), [[], ['--no-peep'], ['--xstack']]) for bank in (0, 1)),
    # A directive without an effect on any symbol leaves later functions alone.
    *((f'c-directive-{kind}', f'void note(void) __naked {{ __asm\n    nop\n{text}\n    ret\n__endasm; }}\n'
       'void probe(void) { if (s[3] == 3) s[1] = 1; else s[1] = 0; s[0] = s[1]; }\nvoid main(void) { probe(); for (;;) {} }\n',
       {0: 1, 1: 1}, {0: 0x55, 1: 0x55, 3: 3}, [flags])
      for kind, text, flags in [('none', '', []), ('globl', '    .globl _other, _another ; two\n_other:\n_another:', []),
          ('ascii', '    .ascii "a;b" ; c', []), ('asciz', '    .ASCIZ /a"b/', []), ('strs', '    .strs "ab\\"', []),
          ('title', '    .title Any; text', []), ('list', '    .nlist\n    .list ; on\n    .page', []),
          ('list-args', '    .list (src)', []), ('even', '    .even', []), ('odd', '    .odd ; one', []),
          # -N keeps locality across the passes of SDAS.
          ('globl-none', '', ['-Wa-N']), ('globl-reloc', '    .globl _other\n_other:', ['-Wa-N'])]),
    # Two bits of this module are different objects. A volatile one is read again.
    *((f'c-bits-{kind}', (f'unsigned char in;\n{decl} __bit f2;\n__bit f3;\nvoid probe(void) {{ {qual} __bit b = in >= 5; f2 = b; f3 = !b; }}\n'
                          'void main(void) { in = 7; probe(); s[0] = f2; s[1] = f3; for (;;) {} }\n', '__bit f2;\n' if decl else 'char unused;\n'),
       {0: 1, 1: 0}, {0: 0x55, 1: 0x55}, [[], ['--no-peep']])
      for kind, decl, qual in [('local', '', ''), ('volatile', '', 'volatile'), ('extern', 'extern', '')]),
    # The compiler saves every register around its own calls in such a function. An inline call can clobber any of them.
    *((f'c-saves-{kind}', ("""void junk(void) __naked { __asm
    mov r0,#1
    mov r5,#2
    mov r6,#3
    ret
__endasm; }
#pragma callee_saves probe
void probe(unsigned char *q) { unsigned char i; for (i = 0; i != 3; i++) s[i] = q[i] ^ i;""" + code + """ }
void main(void) __naked { __asm
""" + ''.join(f'    mov r{i},#{0xa0 + i}\n' for i in range(8)) + """    mov dptr,#0x003c
    mov b,#0x40
    lcall _probe
""" + ''.join(f'    mov {0x33 + i},r{i}\n' for i in range(8)) + """00999$:
    sjmp 00999$
__endasm; }
""", 'void lib(void) __naked { __asm\n__gptrget::\n    push 0x00\n    mov r0,0x82\n    mov a,@r0\n    pop 0x00\n    ret\n__endasm; }\n'),
       {0: 0x11, 1: 0x23, 2: 0x31, **{3 + i: 0xa0 + i for i in range(8)}}, {12: 0x11, 13: 0x22, 14: 0x33}, [[], ['--no-peep']])
      for kind, code in [('own', ''), ('inline', '\n    __asm\n    lcall _junk\n    __endasm;\n')]),
    # A module can define the library helper itself and leave its declared bank there.
    *((f'c-frame-helper-{bank}', interrupt_frame(bank, 'unsigned value;\nvoid other(void) __using(2) { __asm\n    mov r0,#0xee\n__endasm; }\n'
         'unsigned __divuint(unsigned x, unsigned y) { unsigned q = 0; while (x >= y) { x -= y; q++; } other(); return q; }',
         False, '', '    value = s[4] + 0x100;\n    s[5] = value / 10;').replace('wrapper();', ''),
       {0: 0x61, 1: 0xa1, 2: 0x52, 3: 0x43, 4: 0x27, 5: 29, 7: 0x90, 8: 0x5a, 9: 0x80, 10: 0x51, 11: 0x52, 12: 0x58, 13: 0x72, 14: 0x96, 15: 0xa5},
       dict.fromkeys(range(16), 0), [[], ['--no-peep'], ['--xstack']]) for bank in (0, 1)),
    # Two C names of one bit. An address given with __bit counts like one given with __sbit.
    *((f'c-bits-at-{kind}', f'{x};\n{y};\nvoid probe(void) {{ x = s[3] >= 5; y = 0; if (x) s[0] = 1; else s[0] = 2; }}\nvoid main(void) {{ probe(); for (;;) {{}} }}\n',
       {0: want}, {0: 0x55, 3: 9}, [[], ['--peep-file', 'same-bit']])
      for kind, x, y, want in [('same', '__bit __at(0x00) x', '__bit __at(0x00) y', 2), ('other', '__bit __at(0x10) x', '__bit __at(0x11) y', 1),
          ('port', '__sbit __at(0x90) x', '__bit __at(0x90) y', 2), ('flag', '__bit __at(0xd5) x', '__sbit __at(0xd5) y', 2)]),
    # A pointer just stored in DATA is still in DPTR and B when it is passed on.
    ('c-param-pass', """void take(unsigned char *p) __naked { __asm
    mov 0x30,dpl
    mov 0x31,dph
    mov 0x32,b
    ret
__endasm; }
unsigned char *kept;
void probe(unsigned char *q) {
  kept = q;
  take(kept);
  s[3] = (unsigned int)kept;
  s[4] = (unsigned int)kept >> 8;
}
void main(void) { probe((unsigned char *)0x401234); for (;;) {} }
""", {0: 0x34, 1: 0x12, 2: 0x40, 3: 0x34, 4: 0x12}, dict.fromkeys(range(5), 0), [[], ['--no-peep']]),
    # The handler writes only DATA: an object of another module, or its own frame.
    *((f'c-frame-{kind}', (interrupt_frame(0, decl, False, '', body).replace('wrapper();', '').replace('bits', '0x20'), other),
       {0: 0x61, 1: 0xa1, 2: 0x52, 3: 0x43, 5: 0x27, 7: 0x90, 8: 0x5a, 9: 0x80, 10: 0x51, 11: 0x52, 12: 0x58, 13: 0x72, 14: 0x96, 15: 0xa5},
       dict.fromkeys(range(16), 0), [flags, [*flags, '--no-peep']])
      for kind, decl, body, other, flags in [
          ('data', 'extern __data unsigned char n[2];', '    n[1] = s[4];\n    s[5] = n[1];', '__data unsigned char n[2];\n', []),
          ('local', 'void none(void) {}', '    volatile unsigned char x;\n    x = s[4];\n    s[5] = x;', FRAME, ['--stack-auto'])]),
    # A number names no line of this function.
    ('c-number-exit', 'void probe(void) { ((void (*)(void))0x1234)(); }\nvoid main(void) { s[0] = 1; for (;;) {} }\n', {0: 1}, {0: 0}, [[]]),
    # The unused result of a function without side effects removes its call.
    ('c-frame-pure', interrupt_frame(2, '_Bool same(_Bool x) __using(2) { return x; }', False, '', '    s[5] = s[4];\n    same(1);').replace('wrapper();', '').replace('bits', '0x20'),
     {0: 0x61, 1: 0xa1, 2: 0x52, 3: 0x43, 5: 0x27, 7: 0x90, 8: 0x5a, 9: 0x80, 10: 0x51, 11: 0x52, 12: 0x58, 13: 0x72, 14: 0x96, 15: 0xa5},
     dict.fromkeys(range(16), 0), [[], ['--no-peep']]),
    # The carry stays valid while B is loaded: B holds no bit variable.
    ('c-carry-byte', """_Bool any(_Bool a, _Bool b, _Bool c, _Bool d) { return a | b | c | d; }
unsigned char probe(unsigned char i) { return any(i & 1, i & 2, i & 4, i & 8) != (i != 0) ? 1 : 2; }
void main(void) { s[0] = probe(0); s[1] = probe(6); s[2] = probe(16); for (;;) {} }
""", {0: 2, 1: 2, 2: 1}, dict.fromkeys(range(3), 0), [[], ['--no-peep']]),
    # Two names can share a byte the compiler cannot know about, so the first store counts.
    *((f'c-alias-{kind}', (f"""extern __data unsigned char peer[6];
{decl} __data unsigned char own[6];
void probe(void) {{ own[{i}] = 0; own[{i}] = peer[{j}]; }}
void main(void) {{ own[{i}] = s[1]; probe(); s[0] = own[{i}]; for (;;) {{}} }}
{late}""", other), {0: 0}, {0: 0x55, 1: 0x77}, [[], ['--no-peep']])
      for kind, decl, i, j, late, other in [
          ('late', '', 3, 2, 'void bind(void) __naked { __asm\n    _peer = _own + 1\n    ret\n__endasm; }\n', None),
          ('linked', 'extern', 5, 4, '', '__data __at (0x70) unsigned char own[6];\n__data __at (0x71) unsigned char peer[6];\n'),
          ('size', 'extern', 5, 1, '', '__data unsigned char own[4];\n__data unsigned char peer[6];\n')]),
    # The call of a function without side effects is removed, the one in the assembly stays. s[14] shows R5.
    ('c-frame-asm-call', (interrupt_frame(0, 'void junk(void);\n_Bool same(_Bool x) __using(2) { return x; }', False, '',
       '    s[5] = s[4];\n    same(1);\n    __asm\n    lcall _junk\n    __endasm;').replace('wrapper();', '').replace('bits', '0x05'),
       'void junk(void) __naked { __asm\n    mov r0,#0xf0\n    mov r1,#0xf1\n    mov r5,#0xf5\n    mov r7,#0xf7\n    ret\n__endasm; }\n'),
     {0: 0x61, 1: 0xa1, 2: 0x52, 3: 0x43, 5: 0x27, 7: 0x90, 8: 0x5a, 9: 0x80, 10: 0x51, 11: 0x52, 12: 0x58, 13: 0x72, 14: 0x96, 15: 0xa5},
     dict.fromkeys(range(16), 0), [[], ['--no-peep']]),
    # An external __bit may be a flag in PSW, but it is no bit of A or B. s[14] shows the byte with the bit.
    *((f'c-frame-{kind}', (interrupt_frame(0, decl, False, '', body).replace('wrapper();', '').replace('bits', byte), other),
       {0: 0x61, 1: 0xa1, 2: 0x52, 3: 0x43, 5: 0x27, 7: 0x90, 8: 0x5a, 9: 0x80, 10: 0x51, 11: 0x52, 12: 0x58, 13: 0x72, 14: want, 15: 0xa5},
       dict.fromkeys(range(16), 0), [[], ['--no-peep']])
      for kind, decl, body, byte, want, other in [
          ('flag', '__bit flag;', '    flag = 1;\n    s[5] = 0x27;', '0x20', 0x97, None),
          ('pin', 'extern __bit flag;', '    flag = 1;\n    s[5] = 0x27;', '0x90', 0x97, '__bit __at (0x90) flag;\n'),
          ('psw', 'extern __bit flag;', '    flag = !flag;\n    s[5] = 0x27;', '0x2f', 0x96, '__bit __at (0xd5) flag;\n'),
          ('critical', 'void none(void) {}', '    __critical { s[5] = 0x27; }', '0x2f', 0x96, None),
          # Bytes 0x54 and 6 of this object are PSW and DPL.
          ('array', 'volatile __data __at (0x7c) unsigned char wide[0x60];', '    wide[0x54] = 0;\n    wide[6] = 1;\n    s[5] = 0x27;', '0x2f', 0x96, None),
          # R0 of the interrupted bank 2 must survive, so the selection stays.
          ('pointer', 'void none(void) {}', '    *(volatile __idata unsigned char *)s[4] = 0;\n    s[5] = 0x27;', '0x2f', 0x96, None)]),
    # An external bit can be RS1. The epilogue must not restore bank 2 with the registers of bank 2.
    *((f'c-frame-select-{kind}', (interrupt_frame(0, 'void peer(void);\nvoid spare(void) __using(2);\n' + decl, False, '',
         '    extern __bit flag;\n    spare();\n    peer();\n    flag = 1;\n    s[5] = 0x27;').replace('wrapper();', '').replace('bits', '0x2f') + late,
       'void peer(void) {}\nvoid spare(void) __using(2) { __asm\n    mov r0,#1\n__endasm; }\n' + other),
       {0: 0x61, 1: 0xa1, 2: 0x52, 3: 0x43, 5: 0x27, 7: 0x90, 8: 0x5a, 9: 0x80, 10: 0x51, 11: 0x52, 12: 0x58, 13: 0x72, 14: 0x96, 15: 0xa5},
       dict.fromkeys(range(16), 0), [[], ['--no-peep'], ['--xstack'], ['--xstack', '--no-peep']])
      for kind, decl, late, other in [
          ('local', '__bit __at (0xd4) flag;', '', ''),
          ('late', 'extern __bit flag;', '\nvoid bind(void) __naked { __asm\n    _flag = 0xd4\n    ret\n__endasm; }\n', ''),
          ('linked', 'extern __bit flag;', '', '__bit __at (0xd4) flag;\n')]),
    # Between two calls the bank is selected once. s[14] shows bits.
    ('c-frame-calls', (interrupt_frame(1, 'void peer(void);', False, '', '    peer();\n    peer();\n    s[5] = 0x27;').replace('wrapper();', ''),
       'void peer(void) { __asm\n    mov r0,#1\n__endasm; }\n'),
     {0: 0x61, 1: 0xa1, 2: 0x52, 3: 0x43, 5: 0x27, 7: 0x90, 8: 0x5a, 9: 0x80, 10: 0x51, 11: 0x52, 12: 0x58, 13: 0x72, 14: 0x96, 15: 0xa5},
     dict.fromkeys(range(16), 0), [[], ['--no-peep'], ['--xstack']]),
    # __gptrget preserves Rn. The frame saves only the pointer register in use, but A, B and DPTR.
    ('c-frame-gptr', (interrupt_frame(0, 'typedef unsigned char *ptr; volatile __data __at (0x40) ptr gp;', False, '', '    gp = (unsigned char *)&s[4];\n    s[s[4] - 0x22] = *gp;').replace('wrapper();', '').replace('bits', '0x2f'),
       'void lib(void) __naked { __asm\n__gptrget::\n    mov b,r0\n    mov r0,dpl\n    mov a,@r0\n    mov r0,b\n    mov dph,#0\n    ret\n__endasm; }\n'),
     {0: 0x61, 1: 0xa1, 2: 0x52, 3: 0x43, 5: 0x27, 7: 0x90, 8: 0x5a, 9: 0x80, 10: 0x51, 11: 0x52, 12: 0x58, 13: 0x72, 14: 0x96, 15: 0xa5},
     dict.fromkeys(range(16), 0), [[], ['--no-peep'], ['--xstack']]),
    # It borrows R0 of the selected bank, so it must not find the byte of the interrupted code there.
    ('c-frame-gptr-bank', (interrupt_frame(1, '/**/', False, '', '    s[5] = *(unsigned char *)0x400010;').replace('wrapper();', '').replace('bits', '0x2f'),
       'void lib(void) __naked { __asm\n__gptrget::\n    mov b,r0\n    mov r0,dpl\n    mov a,@r0\n    mov r0,b\n    mov dph,#0\n    ret\n__endasm; }\n'),
     {0: 0x61, 1: 0xa1, 2: 0x52, 3: 0x43, 5: 0x72, 7: 0x90, 8: 0x5a, 9: 0x80, 10: 0x51, 11: 0x52, 12: 0x58, 13: 0x72, 14: 0x96, 15: 0xa5},
     dict.fromkeys(range(16), 0), [[], ['--no-peep'], ['--xstack']]),
    # A banked call goes through a trampoline. The type of the callee still tells which registers are dead.
    ('c-banked-call', (BANKED + 'void probe(unsigned char a, unsigned char b) {\n    s[0] = step(step(step(a))) ^ b;\n    s[1] = step(step(b)) ^ a;\n}\n'
       'void main(void) { probe(s[2], s[3]); s[5] = 0xa5; for (;;) {} }\n', TRAMPOLINE + FRAME),
     {0: 0xc0, 1: 0xa2, 5: 0xa5}, {0: 0, 1: 0, 2: 0x11, 3: 0x23, 4: 0x15, 5: 0}, [[], ['--no-peep'], ['--stack-auto'], ['--model-large']]),
    *((f'c-banked-{kind}', (BANKED + 'void probe(void) {\n    s[6] = 7;\n    ' + call + ';\n}\n'
       'void main(void) { probe(); s[5] = 0xa5; for (;;) {} }\n', TRAMPOLINE),
       {0: want, 5: 0xa5, 6: 8}, {0: 0, 4: 0x15, 5: 0, 6: 0}, [['--no-peep', '--peep-file', 'banked-drop']])
      for kind, call, want in [('dead', 'quiet()', 0x33), ('naked', 'peek()', 0x5a), ('rule', 'old()', 0x5a)]),
    # The same bank mismatch, left behind by the callee.
    ('c-frame-select-callee', (interrupt_frame(0, 'void peer(void);\nvoid spare(void) __using(2);', False, '', '    spare();\n    peer();\n    s[5] = 0x27;').replace('wrapper();', '').replace('bits', '0x2f'),
       '__bit __at (0xd4) flag;\nvoid peer(void) { flag = 1; }\nvoid spare(void) __using(2) { __asm\n    mov r0,#1\n__endasm; }\n'),
     {0: 0x61, 1: 0xa1, 2: 0x52, 3: 0x43, 5: 0x27, 7: 0x90, 8: 0x5a, 9: 0x80, 10: 0x51, 11: 0x52, 12: 0x58, 13: 0x72, 14: 0x96, 15: 0xa5},
     dict.fromkeys(range(16), 0), [[], ['--no-peep'], ['--xstack']]),
    # A local RET resumes at the call to take, which reads DPL.
    *((f'c-local-ret-{op}', 'void old(void) { s[0] = 42; }\nvoid take(unsigned char v) { s[0] = v; }\n'
       'void probe(void) { old(); }\nvoid main(void) { probe(); s[1] = 0xa5; for (;;) {} }\n',
       {0: 42, 1: 0xa5}, {0: 0, 1: 0}, [['--no-peep', '--peep-file', 'local-' + op + suffix] for suffix in ('-raw', '-notUsed')])
      for op in ('lcall', 'acall')),
    # A jump into CJNE's immediate 0x06 executes INC @R0 even when the
    # dispatcher returns the right result. Check the adjacent byte too.
    *((f'c-dispatch-{i}', 'void probe(void) { s[0] = 0x55; }\nvoid main(void) { probe(); for (;;) {} }\n',
       {0: 10 if not i else 240, 1: 0x45}, {0: 0x55, 1: 0x45, 2: i},
       [['--peep-file', 'dispatch'], ['--no-peep', '--peep-file', 'dispatch']]) for i in (0, 6, 7)),
    # A CODE address matching PSW is not a selector write. The callee
    # stores its argument in s[0], overwrites DPL with 0x73 and returns.
    *((f'c-code-call-{addr:02x}', f'''const __code __at ({addr}) unsigned char sink[] = {{0x85,0x82,0x30,0x75,0x82,0x73,0x22}};
unsigned char probe(void) {{ ((void (*)(unsigned char)){addr})(42); return 42; }}
void main(void) {{ s[1] = probe(); for (;;) {{}} }}
''', {0: 42, 1: 42}, {0: 0, 1: 0x55}, [[], ['--peep-file', 'short-call'], ['--acall-ajmp', '--peep-file', 'short-call']]) for addr in (0xd0, 0xe0)),
    # A CODE address matching PSW is not a selector write. The callee
    # stores its argument in s[0], overwrites DPL with 0x73 and returns.
    *((f'c-code-barrier-{addr:02x}', f'''const __code __at ({addr}) unsigned char sink[] = {{0x85,0x82,0x30,0x75,0x82,0x73,0x22}};
unsigned char probe(void) {{ __asm nop __endasm; ((void (*)(unsigned char)){addr})(42); return 42; }}
void main(void) {{ s[1] = probe(); for (;;) {{}} }}
''', {0: 42, 1: 42}, {0: 0, 1: 0x55}, [[], ['--acall-ajmp']]) for addr in (0xd0, 0xe0)),
    # Changing the target changes the parameter list, even when the
    # replacement inherits CALL from the original void function.
    *((f'c-argument-{kind}-{op}', 'void old(void) { s[0] = 42; }\n' + callee +
       'void probe(void) { old(); }\nvoid main(void) { probe(); s[1] = 0xa5; for (;;) {} }\n',
       {0: 42, 1: 0xa5}, {0: 0, 1: 0}, [['--no-peep', '--peep-file', 'arg-' + kind + '-' + op + suffix] for suffix in ('-raw', '')])
      for kind, callee in [('byte', 'void take(unsigned char v) { s[0] = v; }\n'),
                           ('bit', 'void take(__bit v) __reentrant { s[0] = v ? 42 : 0; }\n'),
                           ('unused', '')] for op in ('lcall', 'acall', 'ljmp', 'ajmp') if kind != 'unused' or op != 'lcall'),
    # A label can move with the code without obeying the C bank ABI.
    # Keep both physical R7 bytes observable, with and without rule 236.f.
    *((f'c-call-bank-{kind}', 'void sink(void) __naked { __asm\n' + callee + 'ret\n__endasm; }\n'
       'void probe(void) { s[1] = 34; }\nvoid main(void) { probe(); for (;;) {} }\n' + tail,
       {1: 34, 2: 0x65}, {1: 0x55, 2: 0x65}, [['--no-peep', '--peep-file', 'call-' + kind + suffix] for suffix in ('-raw', '')])
      for kind, callee, tail in [('switch', 'mov 0xd0,#8\n', ''), ('reset', 'mov 0xd0,#8\n', ''),
          ('shadow', '', 'void bind(void) __naked { __asm\npsw = 0x35\n__endasm; }\n'), ('plain', '', '')]),
    # An absolute target may be a genuine function, an external symbol,
    # or an assignment in a different function seen on the final pass.
    *((f'c-callee-{kind}', before + 'void probe(void) { s[1] = 34; }\nvoid main(void) { probe(); for (;;) {} }\n' + after,
       {1: 34}, {1: 0x55}, [['--peep-file', 'callee', *flags]])
      for kind, before, after, flags in [
          ('early', 'void bind(void) __naked { __asm\n_sink = _probe+7\n__endasm; }\n', '', []),
          ('late', '', 'void bind(void) __naked { __asm\n_sink = _probe+7\n__endasm; }\n', []),
          ('fold', '', 'void bind(void) __naked { __asm\n_SINK = _probe+7\n__endasm; }\n', ['-Wa-z']),
          ('prior', 'void sink(void) {}\n', '', []), ('next', '', 'void sink(void) {}\n', [])]),
    ('c-callee-short', 'void sink(void) { s[0] = 1; }\nvoid probe(void) { sink(); s[1] = 34; }\nvoid main(void) { probe(); for (;;) {} }\n',
     {0: 1, 1: 34}, {0: 0, 1: 0x55}, [['--acall-ajmp', '--no-peep', '--peep-file', 'short-call']]),
    # The taken edge must reach the store even if retrack drops the
    # redundant MOV. Only an assembler label moves with the store.
    *((f'c-target-{kind}-{path}', 'void probe(void) { s[1] = 34; }\nvoid main(void) { probe(); for (;;) {} }\n',
       {1: 34}, {0: value, 1: 0x55}, [['--peep-file', 'target-' + kind]])
      for kind in ('dot', 'expr', 'named', 'alias', 'late', 'directive', 'local', 'hidden', 'infix') for path, value in [('taken', 0x23), ('fall', 0x22)]),
    # Both reads of sample[0] are volatile. The address is unknown in
    # this unit, but comparing A with a direct byte does not write A.
    *((f'c-compare-{name}', ("""extern volatile __data unsigned char sample[2];
int probe(void) { return sample[0] == 34 && sample[1] == 33 && sample[0] == 34; }
void main(void) { s[0] = probe(); for (;;) {} }
""", 'volatile __data __at (0x34) unsigned char sample[2];\n'), {0: result}, {0: 0x55, 4: x, 5: y}, [[], ['--no-peep']])
      for name, x, y, result in [('equal', 34, 33, 1), ('first', 33, 33, 0), ('second', 34, 34, 0)]),
    *(('c-sp-' + name, stack_path(body), {0: want}, {0: 0, 1: 1, 4: 0xf0, 5: 0xf1, 6: 0xff, 7: 0xff}, [[], ['--no-peep'], ['--peep-file', 'no-match'], *([['--peep-file', 'write-sp']] if body else [])])
      for name, body, want in STACK_PATHS),
    # Both edges of the bit branch are observable, including when the
    # physical bit only becomes known to the linker.
    *((f'c-test-bit-{bit}', (f"""extern volatile __bit gate;
int probe(void) {{ return s[1] == 255 && gate && s[2] == 254; }}
void main(void) {{ gate = {bit}; s[0] = probe(); for (;;) {{}} }}
""", 'volatile __bit __at(0x08) gate;\n'), {0: bit}, {0: 0x55, 1: 255, 2: 254}, [[], ['--no-peep']]) for bit in (0, 1)),
    *CURSOR_CASES,
    # A later global assignment can redirect even a C store away from
    # the declared SFR. The external cursor must stay in the ISR bank.
    ('c-cursor-reloc', interrupt_frame(1, False, False, body='IE = 16;') +
     'void bind(void) __naked { __asm\n    _IE = 0xd0\n    ret\n__endasm; }\n',
     {0: 0x61, 1: 0xa1, 2: 0x52, 3: 0x43, 7: 0x90, 8: 0x5a, 9: 0x80, 13: 0x72, 15: 0xa5},
     dict.fromkeys(range(16), 0), [['--xstack', *mode, *args] for mode in ([], ['--no-peep']) for args in ([], ['-Wa-N'])]),
    *((f'c-event-{name}', decl + packed_isr(16, '0x8382', f'__asm\n    mov {dest},#0x37\n    mov 0x37,0x82\n__endasm;') +
       f'void rollback(void) __naked {{ __asm\n    {tail}\nsdcc_atomic_maybe_rollback::\n    reti\n__endasm; }}\n',
       {0: 0x61, 1: 0xa1, 2: 0x52, 3: 0x43, 4: 0x90, 5: 0x5a, 6: 0xa5, 7: 0x37 if addr == '82' else 0x52},
       dict.fromkeys(range(8), 0), [args, ['--no-peep', *args]]) for name, decl, dest, tail, args, addr in EVENTS),
    *((f'c-moved-{name}', body, {0: 0x61, 1: 0xa1, 2: 0x52, 3: 0x43, 4: 0x90, 5: 0x5a, 6: 0xa5, 7: 0x37},
       dict.fromkeys(range(8), 0), [args, ['--no-peep', *args]]) for name, body, args, _ in MOVED),
    *((f'c-isr-data-{name}', (source, '__sfr __at (0xf0) slot;\n') if name == 'bare' else source,
       {0: 0x61, 1: 0xa1, 2: 0x52, 3: 0x43, 4: 0x90, 5: 0x5a, 6: 0xa5, **ram}, dict.fromkeys(range(20), 0),
       [['-Wa-N'], ['--no-peep', '-Wa-N']] if name == 'reloc' else
       [['--peep-file', 'data-range'] if name == 'outside' else [], ['--no-peep']])
      for name, decl, stmt, tail, ram, _ in DATA_ISR
      for source in [decl + packed_isr(16, '0x8382', stmt) +
                     f'void rollback(void) __naked {{ __asm\n    {tail}\nsdcc_atomic_maybe_rollback::\n    reti\n__endasm; }}\n']),
    # Predefined names are installed once, not on every pass. A late
    # assignment to EA changes the next evaluation of the first equate.
    *((f'c-predef-{name}', 'extern __data unsigned char dst;\n' +
       f'void bind(void) __naked {{ __asm\n    _dst = {rhs}\n    ret\n__endasm; }}\n' +
       packed_isr(16, '0x8382', 'dst = 1;') +
       f'void rollback(void) __naked {{ __asm\n    {tail}\nsdcc_atomic_maybe_rollback::\n    reti\n__endasm; }}\n',
       {0: 0x61, 1: 0xa1, 2: 0x52, 3: 0x43, 4: 0x90, 5: 0x5a, 6: 0xa5}, dict.fromkeys(range(7), 0),
       [[], ['--no-peep']]) for name, rhs, tail, addr in PREDEFS),
    # A C declaration is not proof of the final address. Even an ISR
    # written entirely in C can see an equate from a later function.
    *((f'c-rebind-{name}', decl + ('' if late else binder) + packed_isr(16, '0x8382', stmt) +
       (binder if late else '') + 'void rollback(void) __naked { __asm\nsdcc_atomic_maybe_rollback::\n    reti\n__endasm; }\n',
       {0: 0x61, 1: 0xa1, 2: 0x52, 3: 0x43, 4: 0x90, 5: 0x5a, 6: 0xa5}, dict.fromkeys(range(7), 0), [[], ['--no-peep']])
      for decl, variants in [
          ('extern __data unsigned char dst;\n', [
              ('edge', False, '_dst = EA + 0x41', '__asm\n    sjmp here\nhere:\n    mov _dst,#1\n__endasm;'),
              ('direct', False, '_dst = EA + 0x41', '__asm mov _dst,#1 __endasm;'),
              ('literal', False, '_dst = 0xf0', '__asm mov _dst,#1 __endasm;'),
              *((f'{kind}-{when}', late, '_dst = ' + rhs, 'dst = 1;') for when, late in [('before', False), ('after', True)]
                for kind, rhs in [('literal', '0xf0'), ('expr', 'EA + 0x41')])]),
          ('__sfr __at(0xf0) regB;\n', [
              ('neighbor', True, 'push 0x82\n    pop 0x82\n    _regB = 0x90', '__asm nop __endasm; regB = 1;'),
              *((f'{kind}-{when}', late, '_regB = 0x83', prefix + 'regB = 1;') for when, late in [('before', False), ('after', True)]
                for kind, prefix in [('inline', '__asm nop __endasm; '), ('c', '')])])]
      for name, late, eq, stmt in variants
      for binder in [f'void bind(void) __naked {{ __asm\n    {eq}\n    ret\n__endasm; }}\n']),
    # The linker, not the ISR's translation unit, chooses the physical registers.
    # A single inline NOP defers analysis beyond the lifetime of this function's iCode.
    *((f'c-leaf-{name}', (f'extern {decl} reg;\n' + packed_isr(16, '0x8786', '__asm nop __endasm; ' + stmt) +
       'void rollback(void) __naked { __asm\nsdcc_atomic_maybe_rollback::\n    reti\n__endasm; }\n',
       f'{decl} __at ({addr}) reg;\n'), {0: 0x61, 1: 0xa1, 2: 0x52, 3: 0x43, 4: 0x90, 5: 0x5a, 6: 0xa5},
       dict.fromkeys(range(7), 0), [[], ['--no-peep']]) for name, decl, addr, stmt in [
          ('byte', '__sfr', '0x82', 'reg = 0x37;'), ('bit', '__sbit', '0xf1', 'reg = 1;'),
          ('pair', '__sfr16', '0x8382', 'reg = 0x1234;')]),
    # A named label is not an assignment. A PUSH in another function has no binding effect.
    *((f'c-scope-{name}', packed_isr(16, '0x8382', f'__asm\n    {body}\n__endasm;') +
       f'void rollback(void) __naked {{ __asm\n    {tail}\nsdcc_atomic_maybe_rollback::\n    reti\n__endasm; }}\n',
       {0: 0x61, 1: 0xa1, 2: 0x52, 3: 0x43, 4: 0x90, 5: 0x5a, 6: 0xa5},
       dict.fromkeys(range(7), 0), [[], ['--no-peep']]) for name, body, tail in [
          ('named', 'sjmp done\n    nop\ndone:\n    nop', ''), ('neighbor', 'nop', 'push acc\n    pop acc\n    ret'),
          ('attached', 'sjmp done\n    nop\ndone:nop', '')]),
    # SDAS carries final bindings between passes. Expressions read symbols,
    # whereas an unforced MOV A is an accumulator mode.
    *((f'c-bind-{name}', packed_isr(16, '0x8382', f'__asm\n    {body}\n__endasm;') +
       f'void tail(void) __naked {{ __asm\n    {tail}\nsdcc_atomic_maybe_rollback::\n    reti\n__endasm; }}\n',
       {0: 0x61, 1: 0xa1, 2: 0x52, 3: 0x43, 4: 0x90, 5: 0x5a, 6: 0xa5, 7: target},
       dict.fromkeys(range(8), 0), [[], ['--no-peep']])
      for name, body, tail, target in [
          ('expr', 'mov B,#1\n    mov 0x37,0x82', 'A = 0x82\n    B = A', 1),
          ('prefix', 'mov B,#1\n    mov 0x37,0x82', '.equ B,0x82', 1),
          ('mode', 'mov A,#1\n    mov 0x37,a', 'A = 0x82', 1),
          ('lower', 'mov B,#1\n    mov 0x37,0xf0', 'b = 0x82', 1),
          ('shadow', 'B = 0x83\n    mov B,#1\n    mov 0x37,0x83', 'B = 0x82', 1),
          ('copy', 'mov slot,#1\n    mov 0x37,0x82', 'slot = B\n    B = 0x82', 1),
          ('bit', 'setb B.0\n    mov 0x37,a', '.equ B.0,0xe0', 0x5b)]),
    # The helper returns by a jump instead of a call/return pair.
    *((f'c-jump-out-{name}', read_bank('ljmp _probe\nprobe_done:\n    ' + tail + 'mov 0x30,a',
       'void probe(void) __naked { __asm\n    mov a,r0\n    ljmp probe_done\n__endasm; }\n'),
       {0: result, 1: 0x90, 2: 0x61, 3: 0x5a}, dict.fromkeys(range(4), 0), [[], ['--no-peep']])
      for name, tail, result in [('plain', '', 0x45), ('chain', 'add a,#0x11\n    addc a,#3\n    ', 0x59)]),
    *((f'c-flags-{name}', read_bank(code + '\n    mov 0x30,a',
       'void probe(void) __naked { __asm\n    mov a,r0\n    ret\n__endasm; }\n' if '_probe' in code else ''),
       {0: value, 1: 0x90, 2: 0x61, 3: 0x5a},
       dict.fromkeys(range(4), 0), [[], ['--no-peep']]) for name, code, value, _ in FLAG_CASES),
    ('c-ac-set', read_bank('mul ab\n    da a\n    mov 0x30,a').replace('mov 0xd0,#0x90', 'mov 0xd0,#0xd0'),
     {0: 0, 1: 0xd0, 2: 0x61, 3: 0x5a}, dict.fromkeys(range(4), 0), [[], ['--no-peep']]),
    *((f'c-external-{name}', external_irq(decl, addr, stmt), {0: 1, 1: 0, 2: 0xa5}, dict.fromkeys(range(3), 0), [[], ['--no-peep']])
      for name, decl, addr, stmt in [
          ('byte', '__sfr', '0xd0', 'reg = 8;'), ('bit', '__sbit', '0xd3', 'reg = 1;'),
          ('pair', '__sfr16', '0xd082', 'reg = 0x0811;'), ('known', '__sfr __at (0x82)', '0x82', 'reg = 0x37;')]),
    # Direct DATA can reach PSW (with warning 298), indirect DATA cannot.
    *((f'c-address-{name}', decl + ' P;\n' + interrupt_frame(1, False, False, body='    P = 0;'),
       {0: 0x61, 1: 0xa1, 2: 0x52, 3: 0x43, 7: 0x90, 8: 0x5a, 9: 0x80, 10: 0x51, 15: 0xa5},
       dict.fromkeys(range(16), 0), [['--xstack'], ['--xstack', '--no-peep']])
      for name, decl in [('direct', '__data __at (0xd0) unsigned char'), ('span', '__data __at (0xcf) unsigned int'),
                         ('indirect', '__idata __at (0xd0) unsigned char')]),
    # Exercise both projections independently. With TR0 and TR1 clear,
    # the four counter bytes are stable. These are not consecutive in
    # the order specified by the declaration. A narrowed equate can
    # send both the high read and the high write to the wrong address.
    ('c-packed-timers', """__sfr32 __at (0x8d8b8c8a) counters;
volatile __data __at (0x40) unsigned long sample;
void handler(void) __interrupt(0) {
    sample = counters;
    counters = 0x55443322UL;
}
void main(void) __naked { __asm
    mov 0x88,#0
    mov 0x8a,#0x65
    mov 0x8c,#0x76
    mov 0x8b,#0x87
    mov 0x8d,#0x98
    lcall _handler
    mov 0x30,0x8a
    mov 0x31,0x8c
    mov 0x32,0x8b
    mov 0x33,0x8d
    mov 0x34,sp
    mov 0x35,#0xa5
00999$:
    sjmp 00999$
__endasm; }
""", {0: 0x22, 1: 0x33, 2: 0x44, 3: 0x55, 4: 0x61, 5: 0xa5, 16: 0x65, 17: 0x76, 18: 0x87, 19: 0x98},
     dict.fromkeys(range(20), 0), [[], ['--no-peep']]),
    *((f'c-packed-{name}', packed_isr(bits, addr, stmt),
       {0: 0x61, 1: 0xa1, 2: 0x52, 3: 0x43, 4: 0x90, 5: 0x5a, 6: 0xa5, **extra},
       dict.fromkeys(range(12), 0), [[], ['--no-peep']])
      for name, bits, addr, stmt, extra in [
          ('lo', 16, '0x83d0', 'pair = 0x2208;', {}),
          ('hi', 16, '0xd082', 'pair = 0x0811;', {}),
          ('dptr', 16, '0x8382', 'pair = 0x2211;', {}),
          ('quad', 32, '0xd0f08382', 'pair = 0x08332211UL;', {}),
          ('read', 16, '0x8382', '*(volatile __data unsigned int *)(s + 8) = pair;', {8: 0x52, 9: 0x43})]),
    # The body can switch away from the private cursor bank. Restoring
    # through R0 of bank 2 must not change the ordinary byte at 0x10.
    *((f'c-exit-{name}', interrupt_frame(1, False, False, tail),
       {0: 0x61, 1: 0xa1, 2: 0x52, 3: 0x43, 5: 8, 6: 0x84, 7: 0x90, 8: 0x5a, 9: 0x80, 13: 0x72, 15: 0xa5},
       dict.fromkeys(range(16), 0), [['--xstack'], ['--xstack', '--no-peep']])
      for name, tail in [('psw', 'PSW = 16;'), ('join', 'if (s[5]) PSW = 16;')]),
    *((f'c-read-{name}', read_bank(code), {0: value, 1: 0x90, 2: 0x61, 3: 0x5a}, dict.fromkeys(range(4), 0), [[], ['--no-peep']])
      for name, code, value in [
          ('r0', 'mov 0x30,r0', 0x45),
          ('indirect', 'mov 0x30,@r0', 0xa3),
          ('psw', 'mov 0x30,0xd0', 8),
          ('c-psw', 's[0] = PSW;', 8),
          ('rs', 'mov c,0xd3\n    clr a\n    rlc a\n    mov 0x30,a', 1),
          ('carry', 'clr a\n    rlc a\n    mov 0x30,a', 0),
          ('none', 'mov 0x30,#0x69', 0x69)]),
    *((f'c-frame-{name}', interrupt_frame(bank, call, alias),
       {0: 0x61, 1: 0xa1, 2: 0x52, 3: 0x43, 4: 0x27, 5: bank << 3, 6: top, 7: 0x90, 8: 0x5a, 9: 0x80,
        10: 0x51, 11: 0x52, 12: 0x58, 13: 0x72, **({14: 0x96} if call else {}), 15: 0xa5},
       dict.fromkeys(range(16), 0), [flags, flags + ['--no-peep']])
      for name, bank, call, alias, flags, top in [
          ('internal', 1, True, False, [], 0x80),
          ('alias', 1, False, True, ['--xstack'], 0x84),
          ('leaf', 1, False, False, ['--xstack'], 0x84),
          ('call', 1, True, False, ['--xstack'], 0x8d),
          ('alias-call', 1, True, True, ['--xstack'], 0x8d),
          ('cursor', 0, True, False, ['--xstack'], 0x8d),
          ('nested', 1, 'void wrapper(void) __using(1) { clobber(); }', False, [], 0x80),
          ('nested-x', 1, 'void wrapper(void) __using(1) { clobber(); }', False, ['--xstack'], 0x8d),
          ('naked', 0, 'void wrapper(void) __naked __using(1) { __asm ret __endasm; }', False, ['--xstack'], 0x95),
          ('naked-bank', 1, 'void wrapper(void) __naked __using(2) { __asm\n    push psw\n    mov psw,#0x10\n    mov r0,#0xfa\n    pop psw\n    ret\n__endasm; }', False, [], 0x80),
          ('naked-zero', 1, 'void wrapper(void) __naked { __asm\n    mov 0x07,#0xfa\n    ret\n__endasm; }', False, [], 0x80),
          ('handler', 1, 'void wrapper(void) __interrupt __using(2) { __asm mov r0,#0xfa __endasm; }', False, [], 0x80),
          ('handler-zero', 0, 'void wrapper(void) __interrupt __using(2) { __asm mov r0,#0xfa __endasm; }', False, [], 0x80),
          ('other', 0, 'void wrapper(void) __using(2) { __asm mov r0,#0xfa __endasm; }', False, ['--xstack'], 0x95),
          ('private', 1, 'void wrapper(void) __using(1) { __asm mov r7,#0xfe __endasm; }', False, ['--xstack'], 0x85)]),
    ('c-cross-bank-call', """unsigned char other (unsigned char x) __using (1) { s[2] = PSW & 0x18; s[3] = x; return x + 4; }
unsigned char caller (unsigned char x) { unsigned char y = other (x); return x * 2 + y; }
void main (void) { s[0] = caller (3); s[1] = PSW & 0x18; for (;;); }
""", {0: 13, 1: 0, 2: 8, 3: 3}, {}, [[], ['--no-peep']]),
    ('c-bit-return', """__bit hb (unsigned char x) __using (1) { return x & 1; }
__bit hs (unsigned char x) __using (2) { return x & 1; }
void c2 (unsigned char x, unsigned char i) __using (2) { s[i] = hb (x) ? 0x11 : 0x22; s[i + 1] = hs (x) ? 0x33 : 0x44; s[i + 2] = PSW & 0x18; }
void main (void) { c2 (1, 0); c2 (2, 3); s[6] = PSW & 0x18; for (;;); }
""", {0: 0x11, 1: 0x33, 2: 0x10, 3: 0x22, 4: 0x44, 5: 0x10, 6: 0}, {}, [[], ['--no-peep']]),
    ('c-reentrant-pointer', """typedef unsigned char (*fp1) (unsigned char) __using (1);
unsigned char reent (unsigned char x) __reentrant { return x <= 1 ? x : x + reent (x - 1); }
unsigned char other (unsigned char x) __using (1) { s[4] = PSW & 0x18; return x + 4; }
fp1 volatile g;
void main (void) { g = other; s[0] = reent (3); s[1] = g (3); s[2] = PSW & 0x18; for (;;); }
""", {0: 6, 1: 7, 2: 0, 4: 8}, {}, [[], ['--no-peep'], ['--stack-auto'], ['--callee-saves', 'other']]),
    ('c-isr-other-banks', """void ext0_isr (void) __interrupt (0) { s[15]++; s[14] = PSW & 0x18; }
unsigned char other (unsigned char x) { s[13] = 4; return x + 1; }
void t0_isr (void) __interrupt (1) __using (2) { s[12] = other (s[12]); s[11] = PSW & 0x18; }
""" + WORK + """unsigned char work3 (unsigned char x) __using (3) { unsigned char y = x + 1, z = x + 2; IE0 = 1; return x + y + z; }
void main (void) { unsigned char k = s[6] * 3; IT0 = 1; IE = 0x83; s[0] = work1 (3); s[1] = work3 (4); s[2] = PSW & 0x18; s[3] = k + 1; for (;;); }
""", {0: 12, 1: 15, 2: 0, 3: 7, 11: 0x10, 12: 5, 13: 4, 14: 0, 15: 5}, {6: 2, 12: 4, 15: 4}, [[], ['--no-peep']]),
    ('c-isr-nested', """unsigned char helper (unsigned char x) { return x + 1; }
void ext0_isr (void) __interrupt (0) __using (3) { unsigned char a = s[10]; s[10] = a + 1; s[9] = PSW & 0x18; }
void t0_isr (void) __interrupt (1) { unsigned char a = helper (s[8]); IE0 = 1; s[8] = a + helper (a); s[7] = PSW & 0x18; }
""" + WORK + """void main (void) { unsigned char k = s[6] * 3; IT0 = 1; IP = 0x01; IE = 0x83; s[0] = work1 (3); s[5] = k + 1; for (;;); }
""", {0: 12, 5: 7, 7: 0, 8: 5, 9: 0x18, 10: 0x21}, {6: 2, 8: 1, 10: 0x20}, [[], ['--no-peep']]),
    # No restartable atomics here: the inline ISR return stub is just RETI.
    # A later assignment can change an SDAS predefined symbol even before
    # its first occurrence in the final pass. Save the physical register,
    # never the user's alias. A stray POP also corrupts the return address.
    *((f'c-save-{name}', f"""void handler(void) __interrupt(0) {{ __asm
    {body}
__endasm; }}
void main(void) __naked {{ __asm
    mov 0xf0,#0xa1
    mov 0x82,#0x52
    lcall _handler
    mov 0x30,sp
    mov 0x31,0xf0
    mov 0x32,0x82
    mov 0x33,#0xa5
00999$:
    sjmp 00999$
sdcc_atomic_maybe_rollback::
    reti
__endasm; }}
{tail}""", {0: 0x61, 1: 0xa1, 2: 0x52, 3: 0xa5, 4: slot}, {0: 0, 1: 0, 2: 0, 3: 0, 4: 0x27}, [[], ['--fixed-regbank'], ['--no-peep']])
      for name, body, tail, slot in [
          ('unused', 'b = 0x34', '', 0x27),
          ('used', 'b = 0x34\n    mov b,#0x19\n    mov 0xf0,#1', '', 0x19),
          ('overlap', 'b = 0x82\n    mov b,#0x19', '', 0x27),
          ('late', 'mov 0x82,#0x19', 'void tail(void) __naked { __asm\n    dpl = 0x34\n__endasm; }', 0x27)]),
    ('c-absolute', """volatile __data __at (7) unsigned char a7;
volatile __data __at (15) unsigned char a15;
volatile __data __at (31) unsigned char a31;
unsigned char probe (unsigned char x) __using (2) { a7 = 1; a15 = 2; a31 = 4; s[0] = a7; s[1] = a15; s[2] = a31; return x + a15; }
void main (void) { s[4] = probe (9); s[5] = a7; for (;;); }
""", {0: 1, 1: 2, 2: 4, 4: 11, 5: 1}, {}, [[], ['--no-peep']]),
    ('c-absolute-span', """volatile __data __at (7) unsigned int span;
void put (unsigned int v) __using (2) { span = v; s[0] = *(volatile __data unsigned char *) 7; s[1] = *(volatile __data unsigned char *) 8; }
void main (void) { put (0x1234); for (;;); }
""", {0: 0x34, 1: 0x12}, {}, [[], ['--no-peep']]),
    ('c-fixed-regbank', """void ext0_isr (void) __interrupt (0) { s[15]++; }
void main (void) { unsigned char k = s[6] * 3; IT0 = 1; IE = 0x81; IE0 = 1; s[0] = k + s[15]; for (;;); }
""", {0: 11, 15: 5}, {6: 2, 15: 4}, [[], ['--fixed-regbank'], ['--fixed-regbank', '--no-peep']]),
    ('c-flags', """__bit carry_of (unsigned char a, unsigned char b) __using (1) { return (unsigned int) a + b > 255; }
unsigned char mul8 (unsigned char a, unsigned char b) __using (1) { return (unsigned int) (a * b) >> 3; }
unsigned char div8 (unsigned char a, unsigned char b) __using (1) { return a / b; }
unsigned int add16 (unsigned int a, unsigned int b) __using (1) { return a + b; }
unsigned int sub16 (unsigned int a, unsigned int b) __using (2) { return a - b; }
void main (void) { s[0] = carry_of (200, 100); s[1] = carry_of (20, 10); s[2] = mul8 (30, 10); s[7] = div8 (200, 7); s[3] = carry_of (s[6], 0xff); s[4] = add16 (0x01ff, 1) >> 8; s[5] = sub16 (0x0100, 1); for (;;); }
""", {0: 1, 1: 0, 2: 37, 3: 1, 4: 2, 5: 0xff, 7: 28}, {6: 2}, [[], ['--no-peep']]),
]


def run(command, *, input=None, **kwargs):
    flags = {'creationflags': subprocess.CREATE_NO_WINDOW | subprocess.IDLE_PRIORITY_CLASS} if os.name == 'nt' else {}
    result = subprocess.run(command, input=input, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60, **flags, **kwargs)
    if result.returncode:
        raise RuntimeError(f'{command}: exit {result.returncode}\n{result.stdout}')
    return result.stdout


def fmt(values):
    return {hex(a): hex(v) for a, v in values.items()}


# s51 treats a Windows drive colon as a load specification, so the image path is relative.
# Controls for 115.a,c-m: A cannot feed any comparison, and must be dead on both exits.
def compare115(name, regs, expected, *, before='', fall='clr\ta\nmov\t0x30,#1', taken='clr\ta\nnop', r7=17, optimize=False):
    prefix = 'clr\ta' if name[0] in 'acde' else 'mov\ta,#0x01'
    suffix = 'cpl\ta' if name[0] in 'acde' else 'clr\ta'
    branch = 'jz' if name[0] in 'jklm' else 'jnz'
    test = [f'cjne\t{op},00991$' for op in regs]
    body = '\n'.join([before + 'ar7=7\nmov\tpsw,#0', 'mov\ta,#0x42', 'nop', prefix, *test, suffix, '00991$:', f'{branch}\t00992$', fall, '00992$:', taken])
    wanted = r'cjne\s+[^\n]+,00992\$' if name[0] in 'fghi' else r'sjmp\s+00992\$'
    if not optimize:
        wanted = r'cjne\s+[^\n]+,00991\$[\s\S]*?\bj[n]?z\s+00992\$'
    return 'cmp115-' + name, body, [expected], {0x30: 0, 7: r7, 0x32: 0}, None, wanted


def zero115(name, dst, value, fall, taken, *, optimize=False):
    asm = f'ar7=7\nar0=0\nmov\tpsw,#0\nmov\ta,#{value}\nsetb\tc\nmov\t{dst},a\ncjne\t{dst},#0x00,00991$\nsjmp\t00992$\n00991$:\n{fall}\n00992$:\n{taken}'
    return 'cmp115-b-' + name, asm, [0], {0: 0, 0x30: 0, 0x31: 0}, None, r'jz\s+00992\$' if optimize else r'cjne\s+[^\n]+,00991\$'


CASES += [
    # An equate whose name starts with a jump mnemonic is not a jump.
    *((f'prefix257-{op}', 'sjmp\t00971$\nnop\n00971$:\n' + op + 'Destination = 0\nmov\t0x30,#4\nljmp\tDone\n' +
       128 * 'nop\n' + 'Destination:\nmov\t0x30,#5\nDone:\nnop', [4], {0x30: 0}, None, r'sjmp\s+00971\$')
      for op in ('ljmp', 'sjmp', 'ajmp')),
    ('equate-mnemonic', 'sjmp\t00971$\nnop\n00971$:\nljmp = 0\nmov\t0x30,#4', [4], {}, None, r'sjmp\s+00971\$'),
    # SDAS resumes parsing after an equate. DEC on the same line still costs one or two bytes.
    ('equate257', 'clr\ta\njz\t00973$\nsjmp\t00971$\nk = 0x0 dec a\n00971$:\nljmp\t00972$\n' +
     121 * 'nop\n' + '00973$:mov\t0x30,#4\n' + 8 * 'nop\n' + '00972$:nop', [4], {0x30: 0}, None, r'sjmp\s+00971\$'),
    compare115('g-equate', ['r7,#17'] * 2, 4, r7=18, fall='clr\ta\n' + 'k = 0x0 dec 48\n' * 5 + 'nop\n' * 114, taken='clr\ta\nmov\t0x30,#4'),
    # No label or comment boundary is needed after an ordinary numeric equate.
    ('equate-plain', 'clr\ta\njz\t00973$\nsjmp\t00971$\nk = 0x0deca  ; dec a\nnop\n00971$:\nljmp\t00972$ ;ok\n' +
     120 * 'nop\n' + '00973$:mov\t0x30,#4\n' + 8 * 'nop\n' + '00972$:nop', [4], {}, None, r'jz\s+00973\$\s+ljmp\s+00972\$'),
    ('thread-decimal', 'sjmp\t971$\nnop\n00971$:\nsjmp\t00972$;ok\nnop\n00972$:\nmov\t0x30,#5', [5], {}, None, r'sjmp\s+00972\$\s+(?:;[^\n]*\s+)*nop'),
    # Threading the first edge would alternate between its two targets. Check the sentinel after 120 steps.
    ('thread-cycle', 'mov\t0x30,#7\nsjmp\t00971$\nnop\n00971$:\nsjmp\t00972$\nnop\n00972$:\nsjmp\t00971$', [7], {}, None, r'sjmp\s+00971\$\s+nop\s+00971\$:'),
    # SDAS dispatches an opcode before considering infix .equ syntax.
    *((f'infix-{op}', '.equ = 0x30\nclr\ta\njz\t00973$\nsjmp\t971$\n' + op + '\t.equ +0\n00971$:\nljmp\t00972$\n' +
       120 * 'nop\n' + '00973$:mov\t0x30,#4\n' + 8 * 'nop\n' + '00972$:nop', [4], {0x30: 0}, None, r'sjmp\s+971\$')
      for op in ('dec', 'INC')),
    # Ordinary infix assignments cost zero bytes; this span can safely grow by one.
    ('infix-name', 'clr\ta\njz\t00973$\nsjmp\t971$\ndecimal .equ 0\nnop\n00971$:\nljmp\t00972$\n' +
     120 * 'nop\n' + '00973$:mov\t0x30,#4\n' + 8 * 'nop\n' + '00972$:nop', [4], {}, None, r'jz\s+00973\$\s+ljmp\s+00972\$'),
    # A stable destination permits shortening the incoming path. A two-cycle does not.
    ('thread-fixed', 'mov\t0x30,#7\njz\t00971$\nnop\nsjmp\t00972$\n00971$:\nsjmp\t00973$\n00972$:\nnop\n00973$:\nsjmp\t00973$', [7], {}, None, r'jz\s+00973\$'),
    ('thread-cycle-tail', 'mov\t0x30,#7\nsjmp\t00970$\nnop\n00970$:\nsjmp\t00971$\nnop\n00971$:\nsjmp\t00972$\nnop\n00972$:\nsjmp\t00971$', [7], {}, None, r'sjmp\s+00970\$\s+nop\s+00970\$:'),
    # CSEG=0. The absolute address points at MOV; growth would make it point at INC.
    *((f'absolute-{name}', before + 'clr\ta\nsjmp\t971$\nnop\n00971$:\nljmp\tdst\ninc\ta\nmov\t0x30,a' + after,
       [0], {0x30: 0x55}, None, r'sjmp\s+971\$') for name, before, after in [
       ('prefix', 'dst = 8\n', ''), ('suffix', '', '\ndst = 8'), ('other', '', '\n__endasm; }\nvoid other(void) __naked { __asm\ndst = 8')]),
    # A different absolute edge can depend on the width of a perfectly local match.
    ('absolute-neighbor', 'dst = 10\nclr\ta\nljmp\tdst\nsjmp\t971$\nnop\n00971$:\nljmp\t00972$\nmov\t0x30,a\n00977$:sjmp\t00977$\n' +
     128 * 'nop\n' + '00972$:nop', [0], {0x30: 0x55}, None, r'sjmp\s+971\$'),
    # All lengths and polarities. Repeated reads are legal, not pairwise conflicts.
    *(compare115(tag + '-ok', ['r7,#17'] * n, int(group == 'fghi'), optimize=True)
      for group in ('acde', 'fghi', 'jklm') for n, tag in enumerate(group, 1)),
    compare115('f-scope', ['a,#0x01'], 1, before='00991$:\nnop\nanchor::\n'),
    compare115('e-input', ['r7,#17'] * 3 + ['A,0x32'], 0),
    compare115('i-input', ['r7,#17'] * 3 + ['A,#1'], 1),
    compare115('m-input', ['r7,#17'] * 3 + ['a,#1'], 0),
    compare115('f-fall', ['r7,#17'], 0, fall='mov\t0x30,a'),
    compare115('f-taken', ['r7,#17'], 1, r7=18, taken='mov\t0x30,a'),
    compare115('a-fall', ['r7,#17'], 0, r7=18, fall='mov\t0x30,0xe0'),
    compare115('j-taken', ['r7,#17'], 0, taken='mov\t0x30,acc'),
    compare115('f-parity', ['r7,#17'], 1, r7=18, taken='mov\tc,p\nclr\ta\nrlc\ta\nmov\t0x30,a'),
    compare115('j-psw', ['r7,#17'], 1, r7=18, fall='mov\t0x30,0xd0'),
    # A single redirected CJNE has the same forward displacement as JNZ.
    compare115('f-near-limit', ['r7,#17'], 4, r7=18, fall='nop\n' * 126 + 'clr\ta', taken='clr\ta\nmov\t0x30,#4', optimize=True),
    # JNZ +125 is legal, but the first of two redirected CJNE would need +128.
    compare115('g-range', ['r7,#17'] * 2, 4, r7=18, fall='nop\n' * 124 + 'clr\ta', taken='clr\ta\nmov\t0x30,#4'),
    # 115.b eliminates a CY definition. @R0 may write R0 itself and change the reload address.
    zero115('ok', 'r7', 3, 'clr\tc', 'clr\tc\nmov\t0x30,psw', optimize=True),
    zero115('carry-fall', 'r7', 3, 'mov\t0x30,psw', 'clr\tc'),
    zero115('carry-taken', 'r7', 0, 'clr\tc', 'mov\t0x30,psw'),
    zero115('pointer', '@r0', 0x31, 'clr\tc\nmov\t0x30,#1', 'clr\tc'),
]


def live115(value):
    # 115.b keeps the MOV. R7, A and P are all live; only CY is killed here.
    name, asm, _, init, rule, shape = zero115(f'live-{value}', 'r7', value, 'inc\t0x33', 'clr\tc\nmov\t0x30,r7\nmov\t0x31,a\nmov\t0x32,psw', optimize=True)
    return name, asm, [value, value, value.bit_count() & 1, int(value != 0)], {**init, 0x33: 0}, rule, shape


CASES += [
    live115(0), live115(7),
    # Preserve the exact baseline/full6 differential, not just an equivalent input.
    ('cmp115-original', '00991$:\nnop\nanchor::\nclr\ta\nnop\nmov\ta,#0x01\ncjne\ta,#0x01,00991$\nclr\ta\n00991$:\njnz\t00992$\nmov\t0x30,#1\n00992$:\nnop', [1], {0x30: 0}, None, r'cjne\s+a,#0x01,00991\$'),
    # Same +125, using a 2-byte direct INC. Requires exact Rn recognition in instructionSize.
    compare115('g-symbol', ['r7,#17'] * 2, 4, r7=18, before='r7tmp=0x35\n', fall='clr\ta\n' + 'inc\tr7tmp\n' * 62, taken='clr\ta\nmov\t0x30,#4'),
]


def simulate(simulator, image, init, steps, expected, stem):
    commands = ''.join(f'set memory iram {a:#x} {v:#x}\n' for a, v in init.items())
    commands += f'step {steps}\ndump iram 0x30 0x47\nquit\n'
    log = run([simulator, '-q', '-c', '-', image], input=commands)
    stem.with_suffix('.sim').write_text(log)
    memory = {}
    for row, data in re.findall(r'^(0x[34][08])\s+((?:[0-9a-fA-F]{2} ){7}[0-9a-fA-F]{2})', log, re.M):
        for i, x in enumerate(data.split()):
            memory[int(row, 16) + i] = int(x, 16)
    observed = {a: memory.get(a) for a in expected}
    return observed == expected, fmt({a: v for a, v in observed.items() if v is not None})


def case_stem(output, name, flags):
    return output / (name + ''.join('-' + f.strip('-').replace(' ', '_') for f in flags))


def main():
    if len(sys.argv) < 5 or not all(sys.argv[1:5]):
        raise SystemExit(__doc__)
    compiler, assembler, linker, simulator = [str(Path(x).resolve()) for x in sys.argv[1:5]]
    output = Path(sys.argv[5] if len(sys.argv) > 5 else 'tb/tmp/bank').resolve()
    output.mkdir(parents=True, exist_ok=True)
    passed = 0
    total = 0
    for name, asm, expected, *options in CASES:
        init = {0x20: 0, 7: 0x55, 15: 0x66, **(options[0] if options else {})}
        if isinstance(expected, list):
            expected = {0x30 + i: v for i, v in enumerate(expected)}
        for mode, flags in [('nopeep', ['--no-peep']), ('peep', ['--peep-asm'])]:
            stem = output / f'{name}-{mode}'
            if mode == 'peep' and len(options) > 1 and options[1]:
                rule = stem.with_suffix('.def')
                rule.write_text(options[1], encoding='ascii')
                flags += ['--no-peep', '--peep-file', str(rule)]
            source = SOURCE % asm
            stem.with_suffix('.c').write_text(source)
            run([compiler, '-mmcs51', '--c1mode', *flags, '-o', str(stem.with_suffix('.asm'))], input=source)
            run([assembler, '-plosgff', str(stem.with_suffix('.asm'))])
            stem.with_suffix('.lk').write_text('\n'.join(['-i', '-m', '-a CSEG=0', '-a REG_BANK_0=0', stem.with_suffix('.rel').as_posix(), '-e', '']))
            run([linker, '-nf', str(stem.with_suffix('.lk'))])
            ok, observed = simulate(simulator, os.path.relpath(stem.with_suffix('.ihx')).replace('\\', '/'), init, 120, expected, stem)
            if mode == 'peep' and len(options) > 2:
                ok &= bool(re.search(options[2], stem.with_suffix('.asm').read_text()))
            total += 1
            passed += ok
            print(f'{"PASS" if ok else "FAIL"} {name}/{mode}: {observed} expected {fmt(expected)}')
    for op in ('lcall', 'acall'):
        rule = ('replace {\n\tlcall\t_old\n%1:\n} by {\n\tmov\tdpl,#0x73\n\tmov\tdpl,#0x2a\n\t' + op + '\t%1\n'
                '\tlcall\t_take\n%1:\n} if labelRefCount(%1 0), labelRefCountChange(%1 1)\n')
        (output / ('local-' + op + '-raw')).write_text(rule)
        (output / ('local-' + op + '-notUsed')).write_text(rule + "replace {\n\tmov\tdpl,#0x2a\n} by {\n\t; unused argument\n} if notUsed('dpl')\n")
    (output / 'tail-raw').write_text('replace {\n\tlcall\t_old\n%1:\n\tret\n} by {\n\tmov\tdpl,#0x73\n\tmov\tdpl,#0x2a\n\tljmp\t_take\n} if labelRefCount(%1 0)\n')
    (output / 'tail').write_text("replace {\n\tlcall\t_old\n%1:\n\tret\n} by {\n\tmov\tdpl,#0x73\n\tmov\tdpl,#0x2a\n\tljmp\t_take\n} if labelRefCount(%1 0)\nreplace {\n\tmov\tdpl,#0x2a\n} by {\n\t; unused argument\n} if notUsed('dpl')\n")
    for mode, body in [('flat', 'mov\tr7,#0x08\n\tmov\t0x30,#0x08'),
                       ('pop', 'pop\t0x83\n\tpop\t0x82\n\tmov\tr7,#0x08\n\tpop\t0x30\n\tpush\t0x30\n\tpush\t0x82\n\tpush\t0x83')]:
        rule = 'replace restart retrack {\n\tmov\t_s,#0x08\n} by {\n\t' + body + '\n}\n'
        (output / (mode + '-raw')).write_text(rule)
        (output / (mode + '-scan')).write_text("replace {\n\tmov\tr7,#0x08\n} by {\n\t; dead register\n} if notUsed('r7')\n" + rule)
    # The first edit creates a closed diamond. The next one either preserves
    # the outgoing edge of a smaller match or skips the store at its target.
    for name, target in [('same', '00997$'), ('other', '00998$')]:
        (output / ('side-' + name)).write_text(
            'replace restart {\n\tmov\ta,0x33\n\tjz\t00997$\n} by {\n\tmov\ta,0x33\n\tnop\n\tjz\t' + target + '\n}\n'
            "replace {\n\tmov\tr7,#0x08\n} by {\n\t; dead register\n} if notUsed('r7')\n"
            'replace restart {\n\tmov\t_s,#0x08\n} by {\n\tmov\ta,0x33\n\tjz\t00997$\n\tmov\t0x34,#1\n'
            '00997$:\n\tmov\t0x35,#1\n00998$:\n\tmov\tr7,#0x08\n\tmov\t0x30,#0x08\n}\n')
    (output / 'no-match').write_text('// No changes to the instruction list.\n')
    (output / 'write-sp').write_text('replace {\n\tmov\t_cursor,#0x07\n} by {\n\tmov\t0x81,#0x07\n}\n')
    (output / 'dispatch').write_text('''replace restart {
 mov	_s,#0x55
} by {
 bound = 0x05
 mov	r0,#0x31
 clr	c
 mov	a,#bound
 subb	a,0x32
 jc	%1
%2:
 mov	a,0x32
 add	a,0x32
 add	a,0x32
 mov	dptr,#%3
 jmp	@a+dptr
%1:
 mov	0x30,#0xf0
 ret
%3:
 mov	0x30,#0x0a
} if newLabel(%1), newLabel(%2), newLabel(%3)
''')
    for kind, reset in [('switch', ''), ('reset', '\tmov\t0xd0,#0\n'), ('shadow', '\tmov\t0xd0,#8\n\tmov\tpsw,#0\n'), ('plain', '\tmov\t0xd0,#8\n\tmov\tpsw,#0\n')]:
        rule = ('replace {\n\tmov\t(_s + 0x0001),#0x22\n} by {\n\tmov\t0x07,#0x21\n\tmov\t0x0f,#0x65\n\tlcall\t_sink\n'
                + reset + '\tinc\tar7\n\tmov\t0xd0,#0\n\tmov\t0x31,0x07\n\tmov\t0x32,0x0f\n}\n')
        (output / ('call-' + kind + '-raw')).write_text(rule)
        (output / ('call-' + kind)).write_text(rule + 'replace {\n\tinc\tar%1\n} by {\n\tinc\tr%1\n}\n')
    for kind, setup, arg, reg in [('byte', 'mov\tdpl,#0x73', 'mov\tdpl,#0x2a', 'dpl'),
                                  ('bit', 'clr\tbits[0]', 'setb\tbits[0]', 'bits[0]'),
                                  ('unused', 'mov\tdpl,#0x73', 'mov\tdpl,#0x2a', 'dpl')]:
        for op in ('lcall', 'acall', 'ljmp', 'ajmp'):
            if kind == 'unused' and op == 'lcall':
                continue
            target = '_old' if kind == 'unused' else '_take'
            rule = 'replace {\n\tlcall\t_old\n} by {\n\t' + setup + '\n\t' + arg + '\n\t' + op + '\t' + target + '\n}\n'
            name = 'arg-' + kind + '-' + op
            (output / (name + '-raw')).write_text(rule)
            (output / name).write_text(rule + 'replace {\n\t' + arg + '\n} by {\n\t; unused argument\n} if notUsed(\'' + reg + '\')\n')
    (output / 'callee').write_text('replace {\n\tmov\t(_s + 0x0001),#0x22\n} by {\n\tmov\ta,#0x22\n\tlcall\t_sink\n\tmov\t0x31,a\n}\n')
    (output / 'same-bit').write_text('replace {\n\tmov\t%1,c\n\tclr\t%2\n\tjnb\t%1,%3\n} by {\n\tmov\t%1,c\n\tclr\t%2\n\tjnc\t%3\n} if operandsNotRelated(%1 %2)\n')
    (output / 'short-call').write_text('replace {\n\tlcall\t%1\n} by {\n\tacall\t%1\n} if useAcallAjmp\n')
    for kind, assign in [('hidden', 'tag = 0'), ('infix', 'tag .equ 0')]:
        (output / ('target-' + kind)).write_text('replace {\n\tmov\t(_s + 0x0001),#0x22\n} by {\n'
            f'\tmov\ta,#0x22\n\t{assign} cjne\ta,0x30,.+5\n\tmov\ta,#0x22\n\tmov\t0x31,a\n}}\n')
    for kind, target, before, label, after in [
        ('dot', '.+5', '', '', ''), ('expr', '(. + 5)', '', '', ''),
        ('alias', 'sink', 'sink = _probe+7\n', '', ''),
        ('late', 'sink', '', '', 'sink = _probe+7\n'),
        ('directive', 'sink', '.equ sink,_probe+7\n', '', ''),
        ('named', '%1', '', '%1:\n', ''), ('local', '987$', '', '00987$:\n', ''),
    ]:
        condition = ' if newLabel(%1)' if kind == 'named' else ''
        (output / ('target-' + kind)).write_text('replace {\n\tmov\t(_s + 0x0001),#0x22\n} by {\n'
            f'{before}\tmov\ta,#0x22\n\tcjne\ta,0x30,{target}\n\tmov\ta,#0x22\n{label}\tmov\t0x31,a\n{after}}}{condition}\n')
    (output / 'data-range').write_text('replace {\n\tmov\t_witness,#0x37\n} by {\n\tmov\t(_slot + 0x42),#0x37\n}\n')
    (output / 'data-bind').write_text('replace {\n\tmov\t_marker,#0x17\n} by {\n\tsaved = _slot\n\t.equ _slot,DPL\n}\n'
                                     'replace {\n\tmov\t_marker,#0x18\n} by {\n\t.equ _slot,saved\n}\n')
    old, peek = ['\n'.join(f'\tmov\tr{i},#{x}' for i, x in enumerate((f'_{f}', f'(_{f} >> 8)', f'(_{f} >> 16)'))) for f in ('old', 'peek')]
    (output / 'banked-drop').write_text(f'replace {{\n{old}\n}} by {{\n{peek}\n}}\n'
                                        "replace {\n\tmov\t(_s + 0x0006),#0x07\n} by {\n\tmov\tr7,#0x5a\n\tmov\t(_s + 0x0006),#0x08\n}\n"
                                        "replace {\n\tmov\tr7,#0x5a\n} by {\n\t; unused\n} if notUsed('r7')\n")
    for name, body, expected, init, variants in C_CASES:
        expected = {0x30 + i: v for i, v in expected.items()}
        init = {0x30 + i: v for i, v in init.items()}
        source, helper = body if isinstance(body, tuple) else (body, None)
        for flags in variants:
            stem = case_stem(output, name, flags)
            head = C_HEAD.replace('__mcs51_genXINIT == 0\n', '') if name == 'c-event-prelude' else C_HEAD
            stem.with_suffix('.c').write_text(head + source)
            env = dict(os.environ, PATH=os.path.dirname(assembler) + os.pathsep + os.environ.get('PATH', ''))
            placement = [] if '--data-loc' in flags else ['--data-loc', '0x40']
            cmd = [compiler, '-mmcs51', '--nostdlib', *placement, *flags]
            inputs = [stem.with_suffix('.c').name]
            if helper:
                unit = output / (stem.name + '-helper.c')
                unit.write_text(helper)
                run([*cmd, '-c', unit.name], cwd=output, env=env)
                inputs.append(unit.with_suffix('.rel').name)
            run([*cmd, *inputs], cwd=output, env=env)
            ok, observed = simulate(simulator, os.path.relpath(stem.with_suffix('.ihx')).replace('\\', '/'), init, 5000, expected, stem)
            if name.startswith('c-side-'):
                probe = stem.with_suffix('.asm').read_text().split('_probe:', 1)[1].split('_main:', 1)[0]
                same = flags[-1] == 'side-same'
                ok &= ('nop\n\tjz\t' + ('00997$' if same else '00998$')) in probe
                ok &= ('mov\tr7,#0x08' in probe) != same
            if name.startswith('c-pop-read-'):
                probe = stem.with_suffix('.asm').read_text().split('_probe:', 1)[1].split('_main:', 1)[0]
                ok &= ('pop\t0x30' if name.endswith('-pop') else 'mov\t0x30,#0x08') in probe
                ok &= ('mov\tr7,#0x08' in probe) == (flags[-1] != 'flat-scan')
            if name.startswith('c-tail-'):
                probe = stem.with_suffix('.asm').read_text().split('_probe:', 1)[1].split('_main:', 1)[0]
                ok &= 'ljmp\t_take' in probe and 'mov\tdpl,#0x73' in probe
                ok &= ('mov\tdpl,#0x2a' in probe) == (name != 'c-tail-unused' or flags[-1] == 'tail-raw')
            if name.startswith('c-local-ret-'):
                probe = stem.with_suffix('.asm').read_text().split('_probe:', 1)[1].split('_main:', 1)[0]
                op = name.rsplit('-', 1)[1]
                ok &= bool(re.search(r'mov\s+dpl,#0x73\s+mov\s+dpl,#0x2a\s+' + op + r'\s+(\d+\$)\s+lcall\s+_take\s+\1:\s+ret\b', probe))
            if name.startswith('c-dispatch-'):
                body = stem.with_suffix('.asm').read_text().split('_probe:', 1)[1].split('_main:', 1)[0]
                ok &= 'jmp\t@a+dptr' in body and 'subb\ta,0x32' in body
            if name.startswith('c-call-bank-'):
                probe = stem.with_suffix('.asm').read_text().split('_probe:', 1)[1].split('_main:', 1)[0]
                fired = 'lcall\t_sink' in probe
                # A late conflict can select the original before either rule.
                if not name.endswith('-shadow'):
                    ok &= fired
                elif not fired:
                    ok &= 'mov\t(_s + 0x0001),#0x22' in probe
                short = not flags[-1].endswith('-raw') and name.endswith(('-reset', '-plain'))
                ok &= ('inc\tr7' in probe) == short
                ok &= ('inc\tar7' in probe) == (fired and not short)
            if name.startswith('c-return-'):
                probe = stem.with_suffix('.asm').read_text().split('_probe:', 1)[1].split('_main:', 1)[0]
                ok &= not re.search(r'\bmov\s+(dp[lh]),\s*\1\b', probe)
                if name in ('c-return-count', 'c-return-rotate') and '--no-peep' not in flags:
                    ok &= bool(re.search(r'\bmov\s+dph,\s*r[0-7]\b|\bclr\s+a\n\s*mov\s+dph,\s*a\b', probe))
                if name == 'c-return-dead' and not {'--no-peep', '--model-large'} & {*flags}:
                    ok &= not re.search(r'\bmov\s+r[0-7],\s*#0x00|\bmov\s+dph,\s*r[0-7]\b', probe)
                if name == 'c-return-count-pair' and '--no-peep' not in flags:
                    ok &= bool(re.search(r'\bmov\s+dptr,\s*#0x0034\b', probe))
                # With --model-large the byte is reloaded from XDATA, so A is not zero.
                if name == 'c-return-zero' and '--no-peep' not in flags or name == 'c-return-loop' and not {'--no-peep', '--model-large'} & {*flags}:
                    ok &= bool(re.search(r'\bmov\s+' + (r'dph,\s*a' if name == 'c-return-loop' else r'dptr,\s*#0x0034') + r'\b', probe))
                if name[9:] in ('equal', 'differ', 'bit', 'byte', 'expr', 'idata', 'code'):
                    ok &= not re.search(r'\bmov\s+dp[lh],\s*r\d', probe)
            if name.startswith('c-argument-'):
                probe = stem.with_suffix('.asm').read_text().split('_probe:', 1)[1].split('_main:', 1)[0]
                _, _, kind, op = name.split('-')
                target = '_old' if kind == 'unused' else '_take'
                ok &= op + '\t' + target in probe
                arg = 'setb\tbits[0]' if kind == 'bit' else 'mov\tdpl,#0x2a'
                ok &= (arg in probe) == (flags[-1].endswith('-raw') or kind != 'unused')
            if name.startswith(('c-frame-exclude-', 'c-frame-divide-')):
                handler = stem.with_suffix('.asm').read_text().split('_handler:', 1)[1].split('_main:', 1)[0]
                ok &= not re.search(r'\b0x1[0-7]\b', handler)
            if name.startswith('c-directive-'):
                probe, plain = (re.sub(r'(?m)^;.*\n', '', p.with_suffix('.asm').read_text().split('_probe:', 1)[1].split('_main:', 1)[0])
                                for p in (stem, case_stem(output, 'c-directive-globl-none' if flags else 'c-directive-none', flags)))
                ok &= (probe == plain) == (name != 'c-directive-globl-reloc')
            if name.startswith('c-bits-at-') and flags:
                probe = stem.with_suffix('.asm').read_text().split('_probe:', 1)[1].split('_main:', 1)[0]
                ok &= bool(re.search(r'\bjnc\b', probe)) == (name == 'c-bits-at-other')
            elif name.startswith('c-bits-') and not name.startswith('c-bits-at-'):
                probe = stem.with_suffix('.asm').read_text().split('_probe:', 1)[1].split('_main:', 1)[0]
                ok &= bool(re.search(r'\bmov\s+c,\s*_probe_b_', probe)) == (name != 'c-bits-local' or '--no-peep' in flags)
            if name.startswith('c-saves-'):
                probe = stem.with_suffix('.asm').read_text().split('_probe:', 1)[1].split('_main:', 1)[0]
                saved = set(re.findall(r'\bpush\s+ar([0-7])', probe))
                # Only the peephole pass removes what the function never writes.
                ok &= {*'056'} <= saved if name == 'c-saves-inline' or '--no-peep' in flags else \
                    saved <= set(re.findall(r'\b(?:mov|inc|dec|djnz|xch)\s+r([0-7])\b', probe))
            if name in ('c-frame-data', 'c-frame-local') and '--no-peep' not in flags:
                handler = stem.with_suffix('.asm').read_text().split('_handler:', 1)[1].split('_main:', 1)[0]
                ok &= not re.search(r'\bpush\s+(?:0xf0|0x82|0x83|b|dpl|dph)\b', handler)
            if name == 'c-param-pass' and not flags:
                probe = stem.with_suffix('.asm').read_text().split('_probe:', 1)[1].split('_main:', 1)[0]
                ok &= not re.search(r'\bmov\s+dpl,\s*_kept\b', probe.split('_take', 1)[0])
            if name == 'c-frame-pure' and not flags:
                handler = stem.with_suffix('.asm').read_text().split('_handler:', 1)[1].split('_main:', 1)[0]
                ok &= not re.search(r'\bpush\s+(?:0xf0|0x82|0x83|b|dpl|dph|bits)\b', handler) and 'lcall' not in handler
            if name == 'c-carry-byte' and not flags:
                probe = stem.with_suffix('.asm').read_text().split('_probe:', 1)[1].split('_main:', 1)[0]
                ok &= not re.search(r'\bmov\s+c,_probe_sloc', probe)
            if name in ('c-frame-flag', 'c-frame-pin', 'c-frame-critical') and not flags:
                handler = stem.with_suffix('.asm').read_text().split('_handler:', 1)[1].split('_main:', 1)[0]
                saved = re.findall(r'\bpush\s+(\S+)', handler)
                ok &= not saved if name == 'c-frame-flag' else len(saved) == 1 and saved[0] in ('psw', '0xd0')
                ok &= not re.search(r'\bmov\s+(psw|0xd0),', handler)
            if name == 'c-frame-gptr' and not flags:
                handler = stem.with_suffix('.asm').read_text().split('_handler:', 1)[1].split('_main:', 1)[0]
                saved = re.findall(r'\bpush\s+(\S+)', handler)
                ok &= 'lcall\t__gptrget' in handler and len({'0x00', '0x01', 'ar0', 'ar1'}.intersection(saved)) == 1
            if name.startswith('c-banked-') and '--no-peep' not in flags[:1]:
                probe = stem.with_suffix('.asm').read_text().split('_probe:', 1)[1].split('_main:', 1)[0]
                ok &= probe.count('lcall\tsdcc_banked_call') == 5 and len(re.findall(r'\bpush\s+ar7', probe)) <= 2
            elif name.startswith('c-banked-') and 'banked-drop' in flags[-1]:
                probe = stem.with_suffix('.asm').read_text().split('_probe:', 1)[1].split('_main:', 1)[0]
                ok &= 'sdcc_banked_call' in probe and bool(re.search(r'(?m)^\s*mov\s+r7,#0x5a', probe)) == (name != 'c-banked-dead')
            if name == 'c-frame-calls' and '--no-peep' not in flags:
                handler = stem.with_suffix('.asm').read_text().split('_handler:', 1)[1].split('_main:', 1)[0]
                ok &= not re.search(r'\bmov\s+(psw|0xd0),#\S+\s+mov\s+(psw|0xd0),#', re.sub(r';.*', '', handler))
            if name == 'c-number-exit':
                ok &= 'ljmp\t0x1234' in stem.with_suffix('.asm').read_text()
            if name.startswith('c-callee-'):
                body = stem.with_suffix('.asm').read_text().split('_probe:', 1)[1].split('_main:', 1)[0]
                if name == 'c-callee-short':
                    ok &= 'acall\t_sink' in body
                else:
                    ok &= ('lcall\t_sink' in body) == (name in ('c-callee-prior', 'c-callee-next'))
            if name.startswith('c-target-'):
                body = stem.with_suffix('.rst').read_text().split('_probe:', 1)[1].split('_main:', 1)[0]
                code = ' '.join(re.findall(r'^\s*[0-9A-F]{6} ((?:[0-9A-F]{2} )*[0-9A-F]{2})\s+\[', body, re.M))
                ok &= code == ('74 22 B5 30 00 F5 31 22' if name.startswith(('c-target-named-', 'c-target-local-')) else '75 31 22 22')
            if '--no-peep' not in flags and name.startswith(('c-sp-', 'c-test-bit-', 'c-compare-')):
                probe = stem.with_suffix('.asm').read_text().split('_probe:', 1)[1].split('_main:', 1)[0]
                if name.startswith('c-compare-'):
                    ok &= len(re.findall(r'\bcjne\s+a,[^\n]*_sample', probe)) == 3
                    ok &= bool(re.search(r'\bcjne\s+a,_sample,[^\n]+\s+dec\s+a\b', probe))
                elif name.startswith('c-sp-'):
                    ok &= bool(re.search(r'\bmov\s+r6,\s*a\b', probe)) == (name != 'c-sp-read')
                    if 'write-sp' in flags:
                        ok &= '0x81,#0x07' in probe
                else:
                    ok &= bool(re.search(r'\bjnb\s+_gate,[^\n]+\s+dec\s+a\b', probe))
            total += 1
            passed += ok
            print(f'{"PASS" if ok else "FAIL"} {stem.name}: {observed} expected {fmt(expected)}')
    # Check actual destinations and require the second selection only
    # when RS may differ from the private bank on entry to the epilogue.
    for name, _, _, _, variants in CURSOR_CASES:
        for flags in variants:
            stem = case_stem(output, name, flags)
            body = stem.with_suffix('.rst').read_text().split('_handler:', 1)[1].split('_main:', 1)[0]
            ops = re.findall(r'^\s*[0-9A-F]{6} ((?:[0-9A-F]{2} )+?)\s*\[', body, re.M)
            ops = [op.strip() for op in ops]
            case = name.removeprefix('c-bank-exit-')
            write = '75 A8 10' if case.startswith('emit-') else {'runtime': '75 A8 10', 'known': '75 A8 10', 'late': '75 A8 10', 'read': '85 D0 35', 'clear': 'C2 D3',
                     'indirect': '76 10', 'stable': '75 D0 08'}.get(case, '75 D0 10')
            change = case in ('conditional', 'runtime-write', 'early', 'clear', 'extern', 'linked', 'offset', 'forward')
            end = [write] + (['75 D0 08'] if change else []) + ['A8 45']
            ok = any(ops[i:i+len(end)] == end for i in range(len(ops))) and ops.count('75 D0 08') == 1 + change + (case == 'stable')
            passed += ok
            total += 1
            print(f'{"PASS" if ok else "FAIL"} {stem.name} cursor bank: {ops}')
    for name, _, _, _, args, addr in EVENTS:
        for flags in (args, ['--no-peep', *args]):
            stem = case_stem(output, 'c-event-' + name, flags)
            body = stem.with_suffix('.rst').read_text().split('_handler:', 1)[1].split('_main:', 1)[0]
            ops = re.findall(r'^\s*[0-9A-F]{6} ((?:C0|D0|75|85) [0-9A-F]{2}(?: [0-9A-F]{2})?)\s+\[', body, re.M)
            expected = [f'75 {addr} 37', '85 82 37']
            if addr == '82' or '--no-peep' in flags:
                expected = ['C0 82', *expected, 'D0 82']
            ok = [op for op in ops if op in ('C0 82', 'D0 82', *expected)] == expected
            total += 1
            passed += ok
            print(f'{"PASS" if ok else "FAIL"} {stem.name} physical MOV and save: {ops}')
    for name, _, args, addr in MOVED:
        for flags in (args, ['--no-peep', *args]):
            stem = case_stem(output, 'c-moved-' + name, flags)
            body = stem.with_suffix('.rst').read_text().split('_handler:', 1)[1].split('_main:', 1)[0]
            ops = re.findall(r'^\s*[0-9A-F]{6} ((?:C0|D0|75|85) [0-9A-F]{2}(?: [0-9A-F]{2})?)\s+\[', body, re.M)
            expected = [f'C0 {addr}', f'75 {addr} 37', f'85 {addr} 37', f'D0 {addr}']
            ok = [op for op in ops if op in expected] == expected
            if name == 'dot':
                ok &= bool(re.search(r'^A DSEG size 1 ', stem.with_suffix('.rel').read_text(), re.M))
            total += 1
            passed += ok
            print(f'{"PASS" if ok else "FAIL"} {stem.name} physical MOV and save: {ops}')
    for name, _, _, _, _, offsets in DATA_ISR:
        for control in (False, True):
            suffix = '-no-peep' if control else '-peep-file-data-range' if name == 'outside' else ''
            stem = output / (f'c-isr-data-{name}{suffix}' + ('-Wa-N' if name == 'reloc' else ''))
            body = stem.with_suffix('.rst').read_text().split('_handler:', 1)[1].split('_main:', 1)[0]
            stores = [int(n, 0) for n in re.findall(r'\]\s+\d+\s+mov\s+\(\w+\s*\+\s*(\w+)\),\s*#', body, re.M)]
            frame = re.findall(r'^\s*[0-9A-F]{6} (C0|D0) (82|83|F0)\s+\[', body, re.M)
            needed = ['82', '83', 'F0'] if control else {'shadow': ['83'], 'outside': ['82'], 'placed': ['F0'], 'bare': ['F0']}.get(name, [])
            ok = stores == ([] if control and name == 'outside' else offsets)
            # Link-time choices require preservation, not an exact alias mask.
            if name in ('outside', 'placed', 'bare') and not control:
                frame = [pair for pair in frame if pair[1] in needed]
            ok &= frame == [('C0', r) for r in needed] + [('D0', r) for r in reversed(needed)]
            passed += ok
            total += 1
            print(f'{"PASS" if ok else "FAIL"} {stem.name} offsets {stores}, frame {frame}')
    # A correct result alone would also accept saving all five registers.
    targets = [('rebind-' + k, 0xf0) for k in ('edge', 'direct', 'expr-before', 'expr-after')]
    targets += [('predef-' + k, a) for k, _, _, a in PREDEFS]
    for name, addr in targets:
        body = (output / f'c-{name}.asm').read_text().split('_handler:', 1)[1].split('_main:', 1)[0]
        frame = re.findall(r'^\s*(push|pop)\s+(\S+)', body, re.M)
        ok = frame == [('push', hex(addr)), ('pop', hex(addr))] and not re.search(r'^\s*mov\s+0xd0,', body, re.M)
        passed += ok
        total += 1
        print(f'{"PASS" if ok else "FAIL"} {name} frame: {frame}, expected {hex(addr)}')
    # All three leaf bodies are register neutral. A surplus frame can
    # also move a crossing relative branch out of range.
    for name in ('named', 'attached', 'neighbor'):
        body = (output / f'c-scope-{name}.asm').read_text().split('_handler:', 1)[1].split('_main:', 1)[0]
        frame = re.findall(r'^\s*(?:push|pop|mov\s+0xd0,).*', body, re.M)
        ok = not frame and (name != 'attached' or '\tdone:nop' in body)
        passed += ok
        total += 1
        print(f'{"PASS" if ok else "FAIL"} scope-{name} frame: {frame}')
    # Same final value, different number of volatile accesses. Check
    # both operations at the byte shared by two packed declarations.
    stem = output / 'sfr-overlap'
    source = """__sfr16 __at (0x8c8a) x;
__sfr16 __at (0x8d8c) y;
void test(void) { x = 0x1234; y ^= 0x0180; }
"""
    run([compiler, '-mmcs51', '--c1mode', '-o', str(stem.with_suffix('.asm'))], input=source)
    body = stem.with_suffix('.asm').read_text().split('_test:', 1)[1]
    accesses = re.findall(r'^\s*(\w+)\s+0x8c,([^;\s]+)', body, re.M)
    ok = accesses == [('mov', '#0x12'), ('xrl', '#0x80')]
    total += 1
    passed += ok
    print(f'{"PASS" if ok else "FAIL"} {stem.name}: {accesses}')
    for name, _, _, needed in FLAG_CASES:
        stem = output / f'c-flags-{name}.asm'
        body = stem.read_text().split('_handler:', 1)[1].split('_main:', 1)[0]
        saves = re.findall(r'^\s*(push|pop)\s+0xd0\b', body, re.M)
        selected = re.findall(r'^\s*mov\s+0xd0,\s*#0x08\b', body, re.M)
        ok = saves == ['push', 'pop'] and len(selected) == int(needed)
        passed += ok
        total += 1
        print(f'{"PASS" if ok else "FAIL"} {stem.name}: PSW {saves}, selections {len(selected)}')
    # Neither attached target can be rewritten. A rewrite of the first
    # jump would alternate forever. Do not accumulate optimizer comments.
    stem = output / 'attached-cycle'
    log = run([compiler, '-mmcs51', '--c1mode', '--peep-asm', '--no-peep-comments', '-o', str(stem.with_suffix('.asm'))],
              input=SOURCE % 'sjmp\t00971$\n00971$:sjmp\t00972$\n00972$:sjmp\t00971$')
    run([assembler, '-plosgff', str(stem.with_suffix('.asm'))])
    ok = 'warning 297' not in log and re.search(r'^\s*sjmp\s+00971\$\s+00971\$:', stem.with_suffix('.asm').read_text(), re.M) is not None
    passed += ok
    total += 1
    print(f'{"PASS" if ok else "FAIL"} {stem.name}: {log.strip()}')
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
        ('attached-symbol', SOURCE % 'entry:mov\tpsw,#8', True, r'^\s*entry:\s*mov\s+psw,#8$'),
        ('attached-prefix', SOURCE % 'sjmp\ttgt\ntgtx:ret\ntgt:mov\t0x30,#1', True, r'^\s*sjmp\s+tgt$'),
        ('attached-jump', SOURCE % 'entry::sjmp\t00991$\nmov\tpsw,#0\n00991$:\nnop', True, r'^\s*entry::\s*sjmp\s+00991\$$'),
        ('inherited-bank2', 'unsigned char seed(void) __using(2) { return 1; }\n' + SOURCE % 'mov\tpsw,#16\ndec\tar7\nmov\t0x30,r7', True),
        ('equal-bank1-join', '' + SOURCE % 'ar7=15\nmov\tpsw,#8\njc\t00991$\nmov\tpsw,#8\nsjmp\t00992$\n00991$:\nmov\tpsw,#8\n00992$:\ndec\tar7\nmov\t0x30,r7', True),
        ('unknown-entry', '' + SOURCE % 'ar7=15\ndec\tar7\nmov\t0x30,r7', False),
        ('jbc-unknown-other-rs', '' + SOURCE % 'ar7=7\njbc\t0xd3,00991$\nsjmp\t00992$\n00991$:\ndec\tar7\n00992$:', False),
        ('flag-only-positive', SOURCE % 'ar7=15\nmov\tpsw,#8\norl\tpsw,#0x80\nsetb\tpsw.5\ndec\tar7\nmov\t0x30,r7', True),
        ('asm-call-unknown', 'void ext(void);\n' + SOURCE % 'ar7=15\nmov\tpsw,#8\nlcall\t_ext\ndec\tar7\nmov\t0x30,r7', False),
        ('local-call-unknown', SOURCE % 'ar7=15\nmov\tpsw,#8\nlcall\t00991$\n00991$:\ndec\tar7\nmov\t0x30,r7', False),
        ('cjne-immediate-keeps-labels', SOURCE % 'ar7=15\nmov\tpsw,#8\ncjne\tr6,#0x09,00991$\n00991$:\ndec\tar7\nmov\t0x30,r7', True),
        ('unreachable-change-positive', SOURCE % 'ar7=15\nmov\tpsw,#8\nsjmp\t00991$\nmov\tpsw,#0\n00991$:\ndec\tar7\nmov\t0x30,r7', True),
        ('jbc-ram-positive', SOURCE % 'ar7=15\nmov\tpsw,#8\njbc\t0x00,00991$\n00991$:\ndec\tar7\nmov\t0x30,r7', True),
        ('unknown-entry-mov', SOURCE % 'ar7=7\nmov\tar7,#3\nmov\t0x30,r7', False, r'^\s*mov\s+r7,#'),
        ('unknown-global-label', SOURCE % 'ar7=15\nmov\tpsw,#8\nsjmp\tentry2\nentry2:\n00991$:\ndec\tar7\nmov\t0x30,r7', False),
        ('unknown-jbc-rs1', SOURCE % 'ar7=23\nmov\tpsw,0x31\njbc\t0xd4,00991$\n00991$:\ndec\tar7\nmov\t0x30,r7', False),
        ('unknown-psw-direct', SOURCE % 'ar7=15\nmov\tpsw,#8\nmov\tpsw,0x31\ndec\tar7\nmov\t0x30,r7', False),
    ]
    for name, source, normalize, *pattern in structural:
        stem = output / name
        run([compiler, '-mmcs51', '--c1mode', '--peep-asm', '-o', str(stem.with_suffix('.asm'))], input=source)
        run([assembler, '-plosgff', str(stem.with_suffix('.asm'))])
        body = stem.with_suffix('.asm').read_text().split('_test:', 1)[1]
        ok = bool(re.search(pattern[0] if pattern else r'^\s*dec\s+r7\s*$', body, re.M)) == normalize
        total += 1
        passed += ok
        print(f'{"PASS" if ok else "FAIL"} {name} normalization={normalize}')
    # A high-byte DATA store must not block removal of a redundant register load.
    stem = output / 'c-data-offset'
    source = C_HEAD + """unsigned int probe (unsigned int x, unsigned char y)
{
  static volatile __data unsigned int obj;
  obj = x;
  return (x << 8) | (y & 31);
}
void main (void)
{
  unsigned int value = probe (0x1234, 0xef);
  s[0] = value;
  s[1] = value >> 8;
  for (;;);
}
"""
    stem.with_suffix('.c').write_text(source)
    env = dict(os.environ, PATH=os.path.dirname(assembler) + os.pathsep + os.environ.get('PATH', ''))
    run([compiler, '-mmcs51', '--nostdlib', '--data-loc', '0x40', stem.with_suffix('.c').name], cwd=output, env=env)
    body = stem.with_suffix('.asm').read_text().split('_probe:', 1)[1].split('_main:', 1)[0]
    stores = re.findall(r'^\s*mov\s+\(_probe_obj_\d+_\d+\s*\+\s*1\),[^;\n]+', body, re.M)
    # Count all R5 loads, but only accept A as zero after a visible clear.
    code = [line.split(';', 1)[0].strip() for line in body.splitlines()]
    code = '\n'.join(line for line in code if line)
    loads = re.findall(r'^mov\s+r5,.*$', code, re.M)
    zero_loads = re.findall(r'^(?:mov\s+r5,#0x00|clr\s+a\n(?:mov\s+r[0-7],.*\n)*?mov\s+r5,a)$', code, re.M)
    ok = len(stores) == 1 and len(loads) == len(zero_loads) == 1
    total += 1
    passed += ok
    print(f'{"PASS" if ok else "FAIL"} c-data-offset: {len(stores)} high-byte stores, {len(zero_loads)} r5 zero loads')
    expected = {0x30: 0x0f, 0x31: 0x34}
    image = os.path.relpath(stem.with_suffix('.ihx')).replace('\\', '/')
    ok, observed = simulate(simulator, image, {}, 5000, expected, stem)
    total += 1
    passed += ok
    print(f'{"PASS" if ok else "FAIL"} {stem.name}/runtime: {observed} expected {fmt(expected)}')
    print(f'{passed}/{total} bank checks passed')
    return passed != total


if __name__ == '__main__':
    raise SystemExit(main())
