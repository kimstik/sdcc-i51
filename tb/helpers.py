#!/usr/bin/env python3

# The mcs51 runtime helpers of the library, compiled with --peep-asm, run in
# uCsim: a caller keeps r0 and dptr across __gptrget, __gptrgetc and __gptrput,
# and __divuint divides. Their inline assembler ends in "ret" and calls
# nothing, so a peephole rule that takes it for a C function return or reads
# an operand with its comment breaks them.
# Usage: helpers.py <sdcc> <library source tree> <include dir> [out]

import pathlib
import re
import subprocess
import sys

import sim

# the harness calls __divuint with its second operand in ___divuint_PARM_2,
# the interface of the mcs51-small version (mcs51-small-stack-auto has another)
HELPERS = ['mcs51-common/_gptrget.c', 'mcs51-common/_gptrgetc.c', 'mcs51-common/_gptrput.c', 'mcs51-small/_divuint.c']

DIVISIONS = [(1000, 7), (65535, 257), (12345, 16), (0x1234, 0x1234), (0x8000, 3)]


def harness():
    lines = ['_B_5 = 0xf5', '_B_6 = 0xf6', '_B_7 = 0xf7']
    # read twice through a data space pointer: A, r0 and dph after each call, dpl after the second
    for helper, base in (('__gptrget', 0x30), ('__gptrgetc', 0x38)):
        lines += ['mov\tr0,#0x55', 'mov\tdptr,#0x0068', 'mov\tb,#0x40', f'lcall\t{helper}',
                  f'mov\t0x{base:02x},a', f'mov\t0x{base + 1:02x},r0', f'mov\t0x{base + 2:02x},dph', 'inc\tdptr', f'lcall\t{helper}',
                  f'mov\t0x{base + 3:02x},a', f'mov\t0x{base + 4:02x},r0', f'mov\t0x{base + 5:02x},dph', f'mov\t0x{base + 6:02x},dpl']
    # write twice through a data space pointer: r0 and dph after each call, dpl after the second, then the bytes
    lines += ['mov\tr0,#0x55', 'mov\tdptr,#0x006a', 'mov\tb,#0x40', 'mov\ta,#0x33', 'lcall\t__gptrput', 'mov\t0x40,r0', 'mov\t0x41,dph',
              'inc\tdptr', 'mov\ta,#0x44', 'lcall\t__gptrput', 'mov\t0x42,r0', 'mov\t0x43,dph', 'mov\t0x44,dpl', 'mov\t0x45,0x6a', 'mov\t0x46,0x6b']
    for i, (x, y) in enumerate(DIVISIONS):
        lines += [f'mov\tdptr,#0x{x:04x}', f'mov\t___divuint_PARM_2,#0x{y & 0xff:02x}', f'mov\t(___divuint_PARM_2 + 1),#0x{y >> 8:02x}',
                  'lcall\t___divuint', f'mov\t0x{0x48 + 2 * i:02x},dpl', f'mov\t0x{0x49 + 2 * i:02x},dph']
    return '__asm__ ("' + '\\n'.join(l.replace('\t', '\\t') for l in lines) + '");'


SOURCE = """
__data __at (0x30) unsigned char result[0x28];
__data __at (0x68) unsigned char cell[4];
// --xstack asks for the set-up of the external stack, which the helpers do not use
void init_xstack(void) __naked { __asm__ ("__sdcc_init_xstack::"); }
void main(void) { cell[0] = 0x11; cell[1] = 0x22; %s }
""" % harness()

EXPECTED = {0x30: [0x11, 0x55, 0x00, 0x22, 0x55, 0x00, 0x69], 0x38: [0x11, 0x55, 0x00, 0x22, 0x55, 0x00, 0x69],
            0x40: [0x55, 0x00, 0x55, 0x00, 0x6b, 0x33, 0x44], 0x48: [b for x, y in DIVISIONS for b in ((x // y) & 0xff, (x // y) >> 8)]}

MODES = {'pa': ['--peep-asm'], 'pax': ['--peep-asm', '--opt-code-size', '--stack-auto', '--xstack']}


def check_reload(compiler, out, objects):
    # Exercise retracking on generated instructions, with the actual helpers.
    # Use an unknown tag at compile time. The near call clears DPH; XDATA
    # needs the high byte. Switching from near to XDATA must reload it.
    source = '''__sfr __at (0x90) P1;
__data __at (0x30) unsigned char result[5];
__data __at (0x68) unsigned char cell;
__xdata __at (0x1268) unsigned char farcell;
__xdata __at (0x1368) unsigned char other;
void main(void) {
  cell = 42; farcell = 18; other = 0;
  P1 = 0x5a;
}
'''
    lines = ['mov 0x38,#0x12']
    for i, tag in enumerate((0x40, 0, 0x40, 0)):
        lines += [f'mov 0x39,#{tag:#04x}', 'mov r3,0x38', 'mov dpl,#0x68', 'mov dph,r3',
                  'mov b,0x39', 'lcall __gptrget', 'clr c', 'rrc a']
        if i == 1:
            lines += ['mov r7,a', 'dec r7']
        elif i == 2:
            lines += ['mov b,#0x00']
        elif i == 3:
            lines += ['inc r3']  # The write targets 0x1368, not 0x1268.
        lines += ['mov dph,r3']
        if i == 1:
            lines += ['mov a,r7']
        lines += ['lcall __gptrput']
        lines += ['mov a,0x68'] if not i else ['mov dptr,#0x1268', 'movx a,@dptr']
        lines += [f'mov {0x30+i:#04x},a']
    lines += ['mov dptr,#0x1368', 'movx a,@dptr', 'mov 0x34,a']
    rule = out / 'reload.def'
    rule.write_text('replace {\n\tmov\t_P1,#0x5a\n} by {\n' + ''.join('\t' + line.replace(' ', '\t', 1) + '\n' for line in lines) + '}\n', encoding='utf-8')
    ram = sim.run(compiler, out, 'reload', source, ['--peep-file', str(rule.resolve()), *objects])
    result = [ram[i] for i in range(0x30, 0x35)]
    text = (out / 'reload.asm').read_text(encoding='utf-8')
    loads = [block.split('lcall\t__gptrput')[0].count('mov\tdph,r3')
             for block in text.split('lcall\t__gptrget')[1:]]
    print('generic read/modify/write:', result, 'reloads:', loads)
    return result == [21, 8, 10, 10, 5] and loads == [0, 0, 1, 1]


def check_bank_read(compiler, out, objects):
    # The near helper reads RAM[DPL], even if R4 has no explicit uses left.
    source = '''__data unsigned char trigger;
__data __at (0x30) unsigned char result[2];
void main(void) { trigger = 0x5a; }
'''
    rule = out / 'bank_read.def'
    rule.write_text('''replace restart {
	mov	_trigger,#0x5a
} by {
	mov	0x04,#0x21
	mov	r7,#0x40
	mov	ar4,r7
	mov	dptr,#0x0004
	mov	b,r4
	lcall	__gptrget
	mov	0x30,a
	mov	r4,#0x00
	mov	0x31,r4
}
''', encoding='utf-8')
    ram = sim.run(compiler, out, 'bank_read', source, ['--peep-file', str(rule.resolve()), *objects])
    result = [ram[0x30], ram[0x31]]
    lines = (out / 'bank_read.asm').read_text(encoding='utf-8').splitlines()
    forwarded = any(line.split(';')[0].split() == ['mov', 'b,r7'] for line in lines)
    ok = result == [0x40, 0] and forwarded
    print('PASS' if ok else 'FAIL', 'generic bank read:', result, 'forwarded:', forwarded)
    return ok


def call_aliases(compiler, out, objects):
    source = '__data unsigned char reserve[0x40], plain; '
    caller = source + 'void f(void); void main(void) { f(); plain = 1; } void f(void) { plain = 2; }'
    main = source + 'void main(void) { plain = 0x5a; }'
    opaque = source + 'void f(void) __naked { __asm mov 0x30,0x04\nret __endasm; } void main(void) { plain = 0x5a; }'
    trigger = 'mov\t_plain,#0x5a'

    def check(name, src, match, body, call, expected):
        rule = out / f'{name}.def'
        asm = '\n\t'.join(body.split(';'))
        rule.write_text(f'replace restart {{\n\t{match}\n}} by {{\n\t{asm}\n}}\n', encoding='utf-8')
        ram = sim.run(compiler, out, name, src, ['--peep-file', str(rule.resolve()), *objects])
        result = [ram[0x30 + i] for i in range(len(expected))]
        code = (out / f'{name}.asm').read_text(encoding='utf-8').split('_main:', 1)[1]
        ok = result == expected and call in code
        print('PASS' if ok else 'FAIL', name, result)
        return ok

    # The runtime uses the hardware registers. Direct names in the caller
    # can denote different bytes. Observe both the tag and the high address
    # through their effects on IRAM and two pages of XDATA.
    setup = ('mov\t0x68,#42;mov\tdptr,#0x4068;mov\ta,#64;movx\t@dptr,a;mov\tdptr,#0x0068;mov\ta,#51;movx\t@dptr,a;'
             'mov\t0xf0,#0;mov\t0x38,#0;mov\tr3,0x38;mov\tdph,r3;mov\tb,#0x40;lcall\t__gptrget;inc\ta;'
             'mov\tdph,r3;lcall\t__gptrput;mov\t0x30,0x68;mov\tdptr,#0x0068;movx\ta,@dptr;mov\t0x31,a;'
             'mov\tdptr,#0x4068;movx\ta,@dptr;mov\t0x32,a')
    for name, binding, expected in [('same', 'dph = 0x83', [43, 51, 64]), ('tag', 'dph = 0xf0', [42, 43, 64]), ('high', 'b = 0x83', [42, 65, 64])]:
        src = 'void bind(void) __naked { __asm__ ("' + binding + '"); }\n' + main
        yield check('reload_' + name, src, trigger, setup, 'lcall\t__gptrput', expected)

    # A replacement inherits CALL iCode, not the original callee's effects.
    setup = 'mov\t0x04,#0x12;mov\t0x05,#0x45;mov\tb,#0x40;mov\tdptr,#0x0005;mov\tr4,#0x35;'
    for name, call in [('replaced_call', 'lcall\t__gptrget'), ('space_call', 'lcall __gptrget')]:
        yield check(name, caller, 'lcall\t_f', setup + call + ';mov\t0x30,r4;mov\t0x31,a', call, [0x35, 0x45])

    # A disjoint read does not prove that a later call cannot read R4.
    setup = 'mov\t0x04,#0x12;mov\tb,#0x40;mov\tdptr,#0x0004;mov\tr0,#0x24;mov\tr4,#0x35;mov\t0x32,@r0;'
    for name, src, call in [('gptrgetc', main, 'lcall\t__gptrgetc;mov\t0x30,a'), ('opaque', opaque, 'lcall\t_f')]:
        yield check(name, src, trigger, setup + call + ';mov\tr4,#0x22;mov\t0x31,r4', call.split(';')[0], [0x35, 0x22])

    # No intervening @Ri: only the callee reads RAM[4]. Forwarding A into
    # R3 must not expose the preceding R4 store to dead-move elimination.
    setup = 'mov\t0x04,#0x12;mov\tb,#0x40;mov\tdptr,#0x0004;mov\ta,#0x35;mov\tr4,a;clr\tc;mov\tar3,r4;inc\tr3;'
    for name, src, call in [('getc_direct', main, 'lcall\t__gptrgetc;mov\t0x30,a'), ('opaque_direct', opaque, 'lcall\t_f')]:
        yield check(name, src, trigger, setup + call + ';mov\tr4,#0x22;mov\t0x31,r4', call.split(';')[0], [0x35, 0x22])

    # The same read can occur after a tail jump, without a CALL iCode.
    yield check('opaque_tail', opaque, trigger, setup + 'mov\t0x31,#0x22;ljmp\t_f', 'ljmp\t_f', [0x35, 0x22])

    # Likewise for an indirect call: its PCALL iCode names the pointer type, not f.
    indirect = opaque.replace('void main(void) { plain = 0x5a; }', 'void (*volatile fp)(void) = f; void main(void) { fp (); plain = 1; }')
    yield check('opaque_pcall', indirect, 'lcall\tsdcc_call_dptr', setup + 'lcall\t_f;mov\tr4,#0x22;mov\t0x31,r4', 'lcall\t_f', [0x35, 0x22])

    # LCALL itself writes the low return byte to R4 when SP is 3.
    setup = 'mov\t0x3f,sp;mov\tsp,#0x03;mov\t0x24,#0x45;mov\tb,#0x40;mov\tdptr,#0x0024;mov\tr4,#0x35;mov\t0x30,r4;'
    body = setup + 'lcall\t__gptrget;mov\t0x32,r4;mov\tr4,#0x35;mov\t0x31,r4;mov\tsp,0x3f'
    yield check('stack_call', main, trigger, body, 'lcall\t__gptrget', [0x35, 0x35])


def received_pointer(compiler, out, flags):
    # A generic pointer parameter read once at offset 0, directly or through a
    # cast, stays in B:DPTR for __gptrget unless CDB needs a register location.
    # The read at offset 1 is a control.
    source = '''typedef struct pair { unsigned char lo, hi; } Pair;
__data Pair d; __idata Pair i; __xdata Pair x; __code const Pair c = {0xe1, 0x12};
__data __at (0x30) unsigned char result[8];
void init_xstack(void) __naked { __asm__ ("__sdcc_init_xstack::"); }
unsigned char lo(const Pair *p) { return p->lo; }
unsigned char hi(const Pair *p) { return p->hi; }
unsigned char byte(const Pair *p) { return *(const unsigned char *)p; }
unsigned int word(const unsigned int *p) { return *p; }
void main(void) {
  unsigned int w;
  d.lo = 0x85; d.hi = 0x30; i.lo = 0xf8; i.hi = 0x5b; x.lo = 0xff; x.hi = 0x5c;
  result[0] = lo(&d); result[1] = lo(&i); result[2] = lo(&x); result[3] = lo(&c);
  result[4] = byte(&x); result[5] = hi(&x); w = word((const unsigned int *)&i); result[6] = w; result[7] = w >> 8;
}
'''
    ram = sim.run(compiler, out, 'received', source, flags)
    asm = (out / 'received.asm').read_text(encoding='utf-8')
    debug = '--debug' in flags
    cdb = (out / 'received.cdb').read_text(encoding='utf-8').splitlines() if debug else []
    expected = [['mov', 'r5', 'dpl'], ['mov', 'r6', 'dph'], ['mov', 'r7', 'b']] if debug else []
    result = [ram[0x30 + n] for n in range(8)]
    ok = result == [0x85, 0xf8, 0xff, 0xe1, 0xff, 0x5c, 0xf8, 0x5b]
    for name in ('lo', 'byte', 'word'):
        body = asm.split(f'\n_{name}:', 1)[1].split('\n_', 1)[0]
        before, call, _ = body.partition('lcall\t__gptrget')
        lines = (line.split(';')[0] for line in before.splitlines())
        copies = [line.replace(',', ' ').split() for line in lines if re.search(r'\b(dpl|dph|b)\b', line)]
        record = next((line for line in cdb if line.startswith('S:L') and f'.{name}$p$' in line), '')
        if not call or copies != expected or (debug and not record.endswith(',R,0,0,[r5,r6,r7]')):
            print(name, copies, record)
            ok = False
    print('PASS' if ok else 'FAIL', 'received pointer:', out.name, ' '.join(f'{b:02x}' for b in result))
    return ok


def main():
    compiler = str(pathlib.Path(sys.argv[1]).resolve())
    root, include = pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3])
    out = pathlib.Path(sys.argv[4] if len(sys.argv) > 4 else 'tb/tmp/helpers')
    failed = 0
    for mode, options in MODES.items():
        objects = []
        for name in HELPERS:
            src, rel = root / name, (out / mode / pathlib.Path(name).name).with_suffix('.rel')
            rel.parent.mkdir(parents=True, exist_ok=True)
            subprocess.run([compiler, '-mmcs51', *options, f'-I{include}', '-c', str(src), '-o', str(rel)], check=True)
            objects.append(str(rel.resolve()))
        iram = sim.run(compiler, out / mode, 'run', SOURCE, options + objects)
        for base, expected in EXPECTED.items():
            result = [iram[base + i] for i in range(len(expected))]
            ok = result == expected
            failed += not ok
            print(f'{"PASS" if ok else "FAIL"} {mode} 0x{base:02x}: {" ".join(f"{b:02x}" for b in result)} expected {" ".join(f"{b:02x}" for b in expected)}')
        failed += not received_pointer(compiler, out / mode, options + objects)
        if mode == 'pax':  # --stack-auto emits parameter records for these leaf functions.
            failed += not received_pointer(compiler, out / 'debug', ['--debug', *options, *objects])
        if mode == 'pa':
            failed += not check_reload(compiler, out / mode, objects)
            failed += not check_bank_read(compiler, out / mode, objects)
            calls = list(call_aliases(compiler, out / mode, objects))
            failed += calls.count(False)
    total = len(MODES) * (len(EXPECTED) + 1) + 3 + len(calls)
    print(f'{total - failed}/{total} helper checks passed')
    return bool(failed)


if __name__ == '__main__':
    sys.exit(main())
