#!/usr/bin/env python3
"""Check paired jump vectors and fallback after a peephole rewrite."""

from pathlib import Path
import re
import sys

import sim

SOURCE = '''
__xdata __at (0x8123) volatile unsigned char cell;
__data __at (0x30) unsigned char result[16];
__xdata volatile unsigned char *get(unsigned char y) { return y ? &cell : 0; }
unsigned char foo(unsigned char x, unsigned char y) {
    switch (x) {
    case 0: {
        __xdata volatile unsigned char *p = get(y);
        if (!p) return 0;
        *p |= 4;
        return 1;
    }
''' + ''.join(f'    case {i}: return {3*i};\n' for i in range(1, 12)) + '''
    default: return 42;
    }
}
void main(void) {
    unsigned char i;
    cell = 0x81;
    result[0] = foo(0, 0);
    result[1] = cell;
    for (i = 0; i < 13; i++) result[i + 2] = foo(i, 1);
    result[15] = cell;
}
'''

# Each NOP preserves the live index. Only the last one changes the paired
# dispatch itself, so only that rewrite needs the conservative fallback.
INSERT = [
    ('guard', 'add\ta,#0xff - 0x0b', 'jc\t%1', r'add\s+a,#0xff - 0x0b\s+nop\s+jc\b'),
    ('load', 'jc\t%1', 'mov\ta,r%2', r'jc\s+\d+\$\s+nop\s+mov\s+a,r[0-7]'),
    ('rewritten', 'movc\ta,@a+pc', 'mov\tdpl,a', r'movc\s+a,@a\+pc\s+nop\s+mov\s+dpl,a'),
]


def check_entry(compiler, out):
    # The final slot jumps to the next instruction. Only the direct JZ
    # guarantees A == 0; the computed entry arrives with the table offset.
    source = '''
__data __at (0x30) unsigned char result[7];
volatile unsigned char x, y, value;
void foo(void) {
    if (!x) goto zero;
    switch (y) {
    case 4: zero: value = 0; break;
    case 0: value = 0x11; break;
    case 1: value = 0x22; break;
    case 2: value = 0x33; break;
    case 3: value = 0x44; break;
    default: value = 0xff; break;
    }
}
void main(void) {
    unsigned char i;
    x = 1;
    for (i = 0; i < 6; i++) { y = i; value = 0x99; foo(); result[i] = value; }
    x = 0; foo(); result[6] = value;
}
'''
    expected = [0x11, 0x22, 0x33, 0x44, 0, 0xff, 0]
    # The penultimate slot must survive even when it has the same destination.
    shared = source.replace('case 4: zero: value = 0;', 'case 4: case 3: zero: value = 0x55;').replace('case 3: value = 0x44; break;', '')
    # An extra three bytes in the table put the direct JZ out of range for rule 112.b.
    stores = ''.join(f'value = {i};\n' for i in range(1, 33))
    edge = source.replace('switch (y)', stores + 'switch (y)').replace('zero: value = 0;', 'zero: value = 0x55;')
    # A user rule can put a label between slots without changing the stride.
    first = source.replace('case 0:', 'case 0: case 1:').replace('case 1: value = 0x22; break;', '')
    last = source.replace('case 4: zero: value = 0; break;', '').replace('case 3:', 'case 3: case 4: zero:')
    twins = [0x11, 0x22, 0x33, 0x44, 0x44, 0xff, 0x44]

    def rewrite(name, before, after, cond=''):
        path = out / f'{name}.def'
        path.write_text(f'replace restart {{\n{before}\n}} by {{\n; test rewrite\n{after}\n}}{cond}\n', encoding='ascii')
        return ['--fverbose-asm', '--peep-file', str(path)]

    # The mixed rule straddles the table and the first case, losing iCode on the new jumps.
    pair = 'ljmp\t%1\nljmp\t%1'
    via = 'ljmp\t%2\n%2:\nljmp\t%1'
    case = '\n%3:\nmov\t_value,#0x11'
    refs = ' if newLabel(%2), labelRefCountChange(%1 -1)'
    inside = rewrite('inside', pair, via, refs)
    mixed = rewrite('mixed', pair + case, via + case, refs)
    # Both paths still reach the same destination. Removing the two CPLs
    # would shorten the first slot from three bytes to one.
    fall = rewrite('fall', pair, 'cpl\tc\ncpl\tc\nnop\nljmp\t%1', ' if labelRefCountChange(%1 -1)')
    # With a single iCode the entire table can shrink. Including JC in
    # the match loses the ADD's iCode, so labelJTInRange must decline.
    scale = 'mov\ta,r7\nadd\ta,r7\nadd\ta,r7'
    copy = 'mov\ta,r7\nmov\tb,a\nadd\ta,b\nadd\ta,b'
    guard = 'jc\t%1\n'
    # A final ADD alone does not prove that deleting it changes 3*y to 2*y.
    identity = 'mov\ta,r7\nnop\nadd\ta,r7\nadd\ta,r7\nadd\ta,#0x00'
    # Case 4 sets y to zero and dispatches again. Its SJMP would be
    # exactly -128 bytes; one extra NOP before dispatch puts it at -129.
    back = source.replace('if (!x) goto zero;', 'goto dispatch; again: y = 0;' + stores + 'value = 33; dispatch:')
    back = back.replace('case 4: zero: value = 0; break;', 'case 4: goto again;')
    repeated = [*expected[:4], 0x11, 0xff, 0xff]
    # A sixth jump after five slots would reach -130, outside the range checked for the table.
    pad = ''.join(f'value = {i};\n' for i in range(1, 37))
    extra = back.replace('value = 33; ', '').replace('case 0: ', 'case 0: ' + pad)
    # The fourth slot reaches +127 with a five-byte volatile increment,
    # +128 with two three-byte stores in its place.
    forward = last.replace('case 0: ', 'case 0: ' + pad + 'value++; ')
    beyond = forward.replace('value++;', 'value = 37; value = 38;')
    five = '\n'.join(f'ljmp\t%{i}' for i in range(1, 6))
    longer = rewrite('longer', scale, copy)
    with Path(longer[-1]).open('a', encoding='ascii') as rule:
        rule.write(f'replace restart {{\n{five}\n}} by {{\n{five}\nljmp\t%5\n}} if labelRefCount(%5 1), labelRefCountChange(%5 1)\n')
    passed = True
    for name, flags, program, want, slots in [
        ('last_slot', [], source, expected, ['ljmp'] * 4),
        ('short_slot', ['--acall-ajmp'], source, expected, ['ajmp'] * 5),
        ('no_peep', ['--no-peep'], source, expected, ['ljmp'] * 5),
        ('shared', [], shared, [0x11, 0x22, 0x33, 0x55, 0x55, 0xff, 0x55], ['ljmp'] * 4),
        ('distance', [], edge, [0x11, 0x22, 0x33, 0x44, 0x55, 0xff, 0x55], ['ljmp'] * 4),
        ('inside_only', ['--no-peep', *inside], first, [0x11, 0x11, *expected[2:]], ['ljmp'] * 5),
        ('inside', inside, first, [0x11, 0x11, *expected[2:]], ['ljmp'] * 4),
        ('mixed', mixed, last, twins, ['ljmp'] * 5),
        ('fall', fall, first, [0x11, 0x11, *expected[2:]], ['cpl', 'cpl', 'nop'] + ['ljmp'] * 3),
        ('identity', rewrite('identity', scale, identity), last, twins, ['ljmp'] * 5),
        ('scale', rewrite('scale', scale, copy), last, twins, ['sjmp'] * 5),
        ('back128', rewrite('back128', scale, copy), back, repeated, ['sjmp'] * 5),
        ('back129', rewrite('back129', scale, 'nop\n' + copy), back, repeated, ['ljmp'] * 5),
        ('forward127', rewrite('forward127', scale, copy), forward, twins, ['sjmp'] * 5),
        ('forward128', rewrite('forward128', scale, copy), beyond, twins, ['ljmp'] * 5),
        ('longer', longer, extra, repeated, ['ljmp'] * 6),
        ('guard', rewrite('guard', guard + scale, guard + copy), last, twins, ['ljmp'] * 5),
    ]:
        ram = sim.run(compiler, out, name, program, flags)
        got = [ram[0x30+i] for i in range(7)]
        asm = (out / f'{name}.asm').read_text(encoding='utf-8')
        body = asm.split('_foo:', 1)[1].split('_main:', 1)[0]
        # Labels and comments occupy no bytes. Retargeting a slot is legal.
        code = [line.split()[0] for line in body.partition('jmp\t@a+dptr')[2].splitlines()
                if line.strip() and not line.lstrip().startswith(';') and not line.endswith(':')]
        ok = got == want and code[:len(slots) + 1] == slots + ['mov']
        if '--peep-file' in flags:
            ok &= '; test rewrite' in body
        if name == 'distance':
            ok &= 'jz\t' in body
        print(f'{"PASS" if ok else "FAIL"} {name}: slots={code[:len(slots)]}, RAM={got}')
        passed &= ok
    return passed


def check_boundary(compiler, out):
    # Two switches in one function: PC-relative reads through 125 slots,
    # DPTR-relative reads above that. Exercise every slot and the default.
    def switch(count):
        cases = ''.join(f'case {i}: return {(17*i + 13) % 251};\n' for i in range(count))
        return 'switch (x) {\n' + cases + 'default: return 251; }\n'

    source = '''
__idata __at (0x30) unsigned char result[127];
unsigned char bar(unsigned char x, unsigned char y) {
    if (y) { %s } else { %s }
}
void main(void) {
    unsigned char x;
    for (x = 0; x < 127; x++) result[x] = bar(x, SELECT);
}
''' % (switch(125), switch(126))
    passed = True
    for select, count in [(1, 125), (0, 126)]:
        name = f'boundary{count}'
        ram = sim.run(compiler, out, name, source.replace('SELECT', str(select)), ['--opt-code-size'])
        asm = (out / f'{name}.asm').read_text(encoding='utf-8')
        pairs = re.findall(r'^\s*\.db\s+(\d+\$)(>>8)?\s*$', asm, re.M)
        ok = (len(pairs) == 502 and asm.count('-3-.') == 2 and asm.count('jmp\t@a+dptr') == 2
              and all(pairs[start+i+length] == (pairs[start+i][0], '>>8') and not pairs[start+i][1]
                      for start, length in [(0, 125), (250, 126)] for i in range(length))
              and all(ram[0x30+i] == ((17*i + 13) % 251 if i < count else 251) for i in range(127)))
        print(f'{"PASS" if ok else "FAIL"} {name}: {len(pairs)} vector bytes')
        passed &= ok
    # AJMP uses a two-byte stride. Slot 128 cannot be reached by doubling an eight-bit index.
    source = """
__idata __at (0x30) unsigned char result[130];
unsigned char foo(unsigned char x) { %s }
void main(void) {
    unsigned char i;
    for (i = 0; i < 130; i++) result[i] = foo(i);
}
"""
    for count, flags in [(128, []), (129, []), (129, ['--no-peep'])]:
        name = f'ajmp{count}' + ('_no_peep' if flags else '')
        ram = sim.run(compiler, out, name, source % switch(count), ['--acall-ajmp', *flags])
        asm = (out / f'{name}.asm').read_text(encoding='utf-8')
        table = asm.partition('jmp\t@a+dptr')[2]
        ok = (table.count('.db') == 258 if count == 129 else table.count('ajmp\t') >= 128)
        ok &= all(ram[0x30+i] == ((17*i + 13) % 251 if i < count else 251) for i in range(130))
        print(f'{"PASS" if ok else "FAIL"} {name}: slot 128 = {ram[0xb0]}')
        passed &= ok
    return passed


def main():
    compiler = str(Path(sys.argv[1]).resolve())
    out = Path(sys.argv[2]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    expected = [0, 0x81, 1, *range(3, 34, 3), 42, 0x85]
    failed = False
    for name, first, second, pattern in [('paired', '', '', r'^nop$'), *INSERT]:
        flags = []
        if first:
            rule = out / f'{name}.def'
            rule.write_text(f'replace {{\n    {first}\n    {second}\n}} by {{\n    {first}\n    nop\n    {second}\n}}\n', encoding='ascii')
            flags = ['--peep-file', str(rule)]
        ram = sim.run(compiler, out, name, SOURCE, ['--opt-code-size', *flags])
        got = [ram[0x30 + i] for i in range(16)]
        asm = (out / f'{name}.asm').read_text(encoding='utf-8')
        body = asm.split('_foo:', 1)[1].split('_main:', 1)[0]
        code = '\n'.join(line.split(';')[0].strip() for line in body.splitlines())
        changed = bool(re.search(pattern, code, re.M))
        path = code.split('lcall\t_get', 1)[-1].split('movx\ta,@dptr', 1)
        reloads = re.findall(r'^mov\s+dp[lh],\s*r[0-7]$', path[0], re.M)
        ok = (got == expected and code.count('-3-.') == 2 and code.count('.db') == 24
              and 'lcall\t_get' in code and len(path) == 2 and changed == bool(flags)
              and len(reloads) == (2 if name == 'rewritten' else 0))
        print(f'{"PASS" if ok else "FAIL"} {name}: changed={changed}, reloads={reloads}, RAM={got}')
        failed |= not ok
    failed |= not check_entry(compiler, out)
    return not check_boundary(compiler, out) or failed


if __name__ == '__main__':
    sys.exit(main())
