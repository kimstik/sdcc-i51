#!/usr/bin/env python3

# The register tracker at a local label: when every way into it is known,
# the jumps seen before it and the fall-through, it keeps the values and
# copies they agree on; a taken jz leaves A and its copies zero. Each case
# is a function of --peep-asm code, so the peephole pass tracks it like
# generated code (in a known register bank, unlike a naked function);
# counted is how often a line is left, at run time each function is called
# with arguments that take every way in.

import pathlib
import subprocess
import sys

import sim

FUNCTIONS = {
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

# function, line, how often it is written, how often it must be left
COUNTS = [
    ('jz_zero', 'clr\ta', 1, 0),
    ('jnz_edge', 'clr\ta', 1, 1),
    ('join_same', 'mov\tdptr,#(_buf + 0x0001)', 2, 1),
    ('join_differs', 'mov\tdptr,#(_buf + 0x0001)', 1, 1),
    ('join_global', 'mov\tdptr,#(_buf + 0x0001)', 2, 2),
    ('backward', 'mov\tdptr,#(_buf + 0x0001)', 2, 2),
    ('copy_same', 'mov\ta,r4', 1, 0),
    ('copy_differs', 'mov\ta,r4', 1, 1),
]

# call, expected value
CALLS = [
    ('jz_zero(0)', 0x00), ('jz_zero(5)', 0x07), ('jnz_edge(5)', 0x00), ('jnz_edge(0)', 0x07),
    ('join_same(0)', 0x55), ('join_same(2)', 0x55), ('join_same(1)', 0x55),
    ('join_differs(0)', 0x55), ('join_differs(1)', 0x55), ('join_global(0)', 0x55), ('join_global(1)', 0x01),
    ('backward(2)', 0x57), ('backward(0)', 0x00),
    ('copy_same(2)', 0x04), ('copy_same(0)', 0x00),
    ('copy_differs(2)', 0x04), ('copy_differs(0)', 0x12),
]


def source():
    # the value is returned by the assembler
    text = '#pragma disable_warning 59\n__xdata unsigned char buf[4];\n__data __at (0x30) unsigned char result[%d];\n' % len(CALLS)
    for name, asm in FUNCTIONS.items():
        text += 'unsigned char %s(unsigned char x) { x; __asm__ ("%s"); }\n' % (name, asm.replace('\t', '\\t').replace('\n', '\\n'))
    text += 'void main(void) {\n'
    for i, (call, _) in enumerate(CALLS):
        text += 'buf[0] = 0x44; buf[1] = 0x55; buf[2] = 0x66; result[%d] = %s;\n' % (i, call)
    return text + '}\n'


def main():
    compiler = str(pathlib.Path(sys.argv[1]).resolve())
    out = pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else 'tb/tmp/join')
    out.mkdir(parents=True, exist_ok=True)
    (out / 'join.c').write_text(source(), encoding='utf-8')
    subprocess.run([compiler, '-mmcs51', '--peep-asm', '-S', str(out / 'join.c'), '-o', str(out / 'join.asm')], check=True)
    body, name = {}, None
    for line in (out / 'join.asm').read_text(encoding='utf-8').splitlines():
        if line.startswith('_') and line.endswith(':'):
            name = line[1:-1] if line[1:-1] in FUNCTIONS else None
        elif name:
            body.setdefault(name, []).append(line.split(';')[0].strip())
    passed = 0
    for name, line, written, left in COUNTS:
        found = body.get(name, []).count(line)
        ok = found == left
        passed += ok
        print(f'{"PASS" if ok else "FAIL"} {name}: "{line}" {found} of {written} left, expected {left}')
    iram = sim.run(compiler, out, 'run', source(), ['--peep-asm'])
    for i, (call, expected) in enumerate(CALLS):
        ok = iram[0x30 + i] == expected
        passed += ok
        print(f'{"PASS" if ok else "FAIL"} run {call} = 0x{iram[0x30 + i]:02x}, expected 0x{expected:02x}')
    total = len(COUNTS) + len(CALLS)
    print(f'{passed}/{total} join checks passed')
    return passed != total


if __name__ == '__main__':
    sys.exit(main())
