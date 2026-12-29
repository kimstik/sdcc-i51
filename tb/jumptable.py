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
    return not check_boundary(compiler, out) or failed


if __name__ == '__main__':
    sys.exit(main())
