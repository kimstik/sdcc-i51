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
    # A failed condition after deadMove must not leave an unmatched PUSH.
    ('rule-pair-reject', 'ar6 = 6\nmov\tpsw,#0\nmov\tsp,#0x40\nnop\nmov\t0x30,sp', [0x40], {},
     "replace {\n\tnop\n} by {\n\tpush\tar6\n\tpop\tar6\n}\nreplace {\n\tpush\tar%1\n} by {\n} if deadMove(%1), same(%1 '7')\n", r'push\s+ar6\s+pop\s+ar6'),
    # A fresh label is visible to the next restriction. Only a counted jump may be folded here.
    ('rule-label', 'ar7 = 7\nmov\tpsw,#0\ninc\t0x07\nmov\t0x30,0x07\nmov\t0x31,0x0f', [0x56, 0x66], {},
     'replace {\n\tinc\t0x0%10\n} by {\n\tinc\tr%10\n\tsjmp\t%2\n%2:\n} if newLabel(%2 0), labelRefCountChange(%2 +1)\n'
     'replace {\n\tsjmp\t%1\n%1:\n} by {\n\tnop\n} if labelRefCount(%1 1), labelRefCountChange(%1 -1)\n', r'inc\s+r7\s+nop\b'),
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
    ('different-bank-direct', 'ar7 = 7\nmov\tpsw,#8\nmov\tr7,#5\nmov\tar7,#3\nmov\tr7,#3\nmov\t0x30,0x07\nmov\t0x31,0x0f', [3, 3]),
    ('same-bank-nonzero', 'ar7 = 15\nmov\tpsw,#8\nmov\tr7,#5\nmov\tar7,#3\nmov\tr7,#3\nmov\t0x30,0x0f', [3]),
    ('absolute-data-read', 'mov\tpsw,#0\nmov\tr7,#5\nmov\ta,_abs7\nmov\tr7,#7\nmov\t0x30,a\nmov\t0x31,0x07', [5, 7]),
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

C_CASES = [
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
    flags = {'creationflags': subprocess.IDLE_PRIORITY_CLASS} if os.name == 'nt' else {}
    result = subprocess.run(command, input=input, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60, **flags, **kwargs)
    if result.returncode:
        raise RuntimeError(f'{command}: exit {result.returncode}\n{result.stdout}')
    return result.stdout


def fmt(values):
    return {hex(a): hex(v) for a, v in values.items()}


# s51 treats a Windows drive colon as a load specification, so the image path is relative.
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
    for name, body, expected, init, variants in C_CASES:
        expected = {0x30 + i: v for i, v in expected.items()}
        init = {0x30 + i: v for i, v in init.items()}
        for flags in variants:
            stem = output / (name + ''.join('-' + f.strip('-') for f in flags))
            stem.with_suffix('.c').write_text(C_HEAD + body)
            env = dict(os.environ, PATH=os.path.dirname(assembler) + os.pathsep + os.environ.get('PATH', ''))
            run([compiler, '-mmcs51', '--nostdlib', '--data-loc', '0x40', *flags, stem.with_suffix('.c').name], cwd=output, env=env)
            ok, observed = simulate(simulator, os.path.relpath(stem.with_suffix('.ihx')).replace('\\', '/'), init, 5000, expected, stem)
            total += 1
            passed += ok
            print(f'{"PASS" if ok else "FAIL"} {stem.name}: {observed} expected {fmt(expected)}')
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
        ('unreachable-change-positive', SOURCE % 'ar7=15\nmov\tpsw,#8\nsjmp\t00991$\nmov\tpsw,#0\n00991$:\ndec\tar7\nmov\t0x30,r7', True),
        ('jbc-ram-positive', SOURCE % 'ar7=15\nmov\tpsw,#8\njbc\t0x00,00991$\n00991$:\ndec\tar7\nmov\t0x30,r7', True),
        ('unknown-entry-mov', SOURCE % 'ar7=7\nmov\tar7,#3\nmov\t0x30,r7', False, r'^\s*mov\s+r7,#'),
        ('unknown-global-label', SOURCE % 'ar7=15\nmov\tpsw,#8\nsjmp\t00991$\nentry2:\n00991$:\ndec\tar7\nmov\t0x30,r7', False),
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
